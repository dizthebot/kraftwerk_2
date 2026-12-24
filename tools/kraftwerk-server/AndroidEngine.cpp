//===- AndroidEngine.cpp - The Studio server in the Android app -----------===//
//
// JNI entry points of libkraftwerk.so (com.kraftwerk.studio.Engine). The app
// runs the server on a thread of its engine process (android:process), so a
// crash on a hostile input ends that process and not the UI's.
//
//===----------------------------------------------------------------------===//

#include "ServerMain.h"

#include "kraftwerk/Service/Https.h"

#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#include <string>
#include <thread>
#include <vector>

// Threads get 1 MB of stack on Android and 8 MB on Linux; the lifter and
// LLVM recurse deeper than 1 MB on large functions. Only address space is
// reserved, pages are used as the stack grows.
extern "C" int __real_pthread_create(pthread_t *, const pthread_attr_t *,
                                     void *(*)(void *), void *);
extern "C" int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                                     void *(*fn)(void *), void *arg) {
  if (attr)
    return __real_pthread_create(thread, attr, fn, arg);
  pthread_attr_t big;
  pthread_attr_init(&big);
  pthread_attr_setstacksize(&big, 8u << 20);
  int rc = __real_pthread_create(thread, &big, fn, arg);
  pthread_attr_destroy(&big);
  return rc;
}

namespace {
constexpr const char *kTag = "kraftwerk";

/// stdout and stderr go to logcat, line by line.
void forwardOutput() {
  int fds[2];
  if (pipe(fds) != 0)
    return;
  dup2(fds[1], STDOUT_FILENO);
  dup2(fds[1], STDERR_FILENO);
  close(fds[1]);
  std::thread([fd = fds[0]] {
    std::string line;
    char buf[1024];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0)
      for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] != '\n' && line.size() < 1000) {
          line += buf[i];
          continue;
        }
        __android_log_write(ANDROID_LOG_INFO, kTag, line.c_str());
        line.clear();
        if (buf[i] != '\n')
          line += buf[i];
      }
  }).detach();
}

std::vector<std::string> strings(JNIEnv *env, jobjectArray a) {
  std::vector<std::string> out;
  for (jsize i = 0, n = env->GetArrayLength(a); i < n; ++i) {
    auto s = static_cast<jstring>(env->GetObjectArrayElement(a, i));
    const char *c = env->GetStringUTFChars(s, nullptr);
    out.emplace_back(c ? c : "");
    if (c)
      env->ReleaseStringUTFChars(s, c);
    env->DeleteLocalRef(s);
  }
  return out;
}

JavaVM *vm = nullptr;
jobject engine = nullptr; // the Engine, a global reference
jmethodID httpsMethod = nullptr;
using kraftwerk::service::HttpsRequest;

/// The JNIEnv of this thread, attached while this lives.
struct Attached {
  JNIEnv *env = nullptr;
  bool mine = false;
  Attached() {
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) == JNI_EDETACHED)
      mine = vm->AttachCurrentThread(&env, nullptr) == JNI_OK;
  }
  ~Attached() {
    if (mine)
      vm->DetachCurrentThread();
  }
};

jbyteArray bytes(JNIEnv *env, const std::string &s) {
  jbyteArray a = env->NewByteArray(jsize(s.size()));
  if (a)
    env->SetByteArrayRegion(a, 0, jsize(s.size()), reinterpret_cast<const jbyte *>(s.data()));
  return a;
}

/// Engine.https: the strings as bytes (NewStringUTF wants valid UTF-8).
int javaHttps(const HttpsRequest &r, std::string &error) {
  Attached t;
  if (!t.env || t.env->PushLocalFrame(16) != 0) {
    error = "no Java thread";
    return 0;
  }
  jobjectArray texts = t.env->NewObjectArray(5, t.env->FindClass("[B"), nullptr);
  const std::string *parts[] = {&r.url, &r.method, &r.bearer, &r.accept, &r.userAgent};
  for (jsize i = 0; texts && i < 5; ++i)
    t.env->SetObjectArrayElement(texts, i, bytes(t.env, *parts[i]));
  jbyteArray failure = t.env->NewByteArray(300);
  jint status = 0;
  if (!t.env->ExceptionCheck())
    status = t.env->CallIntMethod(engine, httpsMethod, texts, r.json ? bytes(t.env, *r.json) : nullptr,
                                  jint(r.connectSeconds), jint(r.totalSeconds),
                                  jboolean(r.followRedirects), jlong(&r), failure);
  if (t.env->ExceptionCheck()) {
    t.env->ExceptionClear();
    error = "out of memory";
    status = 0;
  } else if (status == 0) {
    char text[301] = {};
    t.env->GetByteArrayRegion(failure, 0, 300, reinterpret_cast<jbyte *>(text));
    error = text;
  }
  t.env->PopLocalFrame(nullptr);
  return status;
}
} // namespace

/// For Engine.https: the next `n` bytes of the body of the request `request`;
/// false to stop it.
extern "C" JNIEXPORT jboolean JNICALL
Java_com_kraftwerk_studio_Engine_onData(JNIEnv *env, jobject, jlong request, jbyteArray data, jint n) {
  const auto &r = *reinterpret_cast<const HttpsRequest *>(request);
  std::string s(size_t(n), 0);
  env->GetByteArrayRegion(data, 0, n, reinterpret_cast<jbyte *>(s.data()));
  return r.onData(s.data(), s.size());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_kraftwerk_studio_Engine_isCancelled(JNIEnv *, jobject, jlong request) {
  const auto &r = *reinterpret_cast<const HttpsRequest *>(request);
  return r.isCancelled && r.isCancelled();
}

/// Runs the server until the process ends; returns its exit code. `args`
/// are command-line options, `environment` NAME, VALUE pairs. Calls
/// onReady(port) once the port is bound. At most once per process.
extern "C" JNIEXPORT jint JNICALL
Java_com_kraftwerk_studio_Engine_run(JNIEnv *env, jobject self, jobjectArray args,
                                     jobjectArray environment) {
  forwardOutput();
  std::vector<std::string> vars = strings(env, environment);
  for (size_t i = 0; i + 1 < vars.size(); i += 2)
    setenv(vars[i].c_str(), vars[i + 1].c_str(), 1);
  setenv("KRAFTWERK_APP", "1", 1);
  std::vector<std::string> opts = strings(env, args);
  std::vector<const char *> argv{"kraftwerk-server"};
  for (const std::string &o : opts)
    argv.push_back(o.c_str());
  argv.push_back(nullptr);
  jmethodID onReady =
      env->GetMethodID(env->GetObjectClass(self), "onReady", "(I)V");
  httpsMethod = env->GetMethodID(env->GetObjectClass(self), "https", "([[B[BIIZJ[B)I");
  if (!onReady || !httpsMethod || env->GetJavaVM(&vm) != JNI_OK)
    return 1;
  engine = env->NewGlobalRef(self);
  kraftwerk::service::hostHttps() = javaHttps;
  // `ready` is called on this thread.
  return kraftwerkServerMain(int(argv.size()) - 1, argv.data(), [&](unsigned port) {
    env->CallVoidMethod(self, onReady, jint(port));
  });
}

/// What the server is doing in the background: "" or "PERCENT TEXT" (-1: how
/// far is not known). After onReady.
extern "C" JNIEXPORT jstring JNICALL
Java_com_kraftwerk_studio_Engine_activity(JNIEnv *env, jobject) {
  ServerActivity a = kraftwerkServerActivity();
  std::string s = a.what.empty() ? "" : std::to_string(a.percent) + " " + a.what;
  // Names in binaries are any bytes; NewStringUTF aborts on invalid UTF-8.
  for (char &c : s)
    if (static_cast<unsigned char>(c) >= 0x80 || c == 0)
      c = '?';
  return env->NewStringUTF(s.c_str());
}
