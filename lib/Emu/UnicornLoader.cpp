//===- UnicornLoader.cpp - Load libunicorn at runtime (dlopen) ------------===//
//
// Kraftwerk's emulation features (the emulate/fuzz/snapshot/taint tools, PE
// loader emulation, the difftest harnesses) use Unicorn, which is GPL-2.0-only.
// To keep the Kraftwerk distribution free of GPL code, a runtime-loaded build
// (-DKRAFTWERK_UNICORN_RUNTIME=ON) compiles the emulation code against the
// Unicorn *headers* but does not link libunicorn. Instead, every uc_* entry
// point the emulation code calls is defined here as a thin forwarder to a
// libunicorn that the user installs themselves, resolved at startup with
// dlopen / LoadLibrary. If no libunicorn is present the forwarders fail
// cleanly and kraftwerk::unicornAvailable() (hence haveEmulator()) reports
// false, so the tools say the feature is unavailable.
//
// Nothing GPL is linked into or shipped with Kraftwerk: the user supplies the
// shared library, and the combination happens only on their own machine.
//
//===----------------------------------------------------------------------===//

#include <unicorn/unicorn.h>

#include <cstdarg>
#include <cstdint>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

#if defined(_WIN32)
using LibHandle = HMODULE;
LibHandle libOpen(const char *name) { return ::LoadLibraryA(name); }
void *libSym(LibHandle h, const char *sym) {
  return reinterpret_cast<void *>(::GetProcAddress(h, sym));
}
#else
using LibHandle = void *;
LibHandle libOpen(const char *name) {
  return ::dlopen(name, RTLD_NOW | RTLD_LOCAL);
}
void *libSym(LibHandle h, const char *sym) { return ::dlsym(h, sym); }
#endif

// The names a user-installed libunicorn 2.x goes by, per platform.
const char *const kNames[] = {
#if defined(_WIN32)
    "unicorn.dll",
    "libunicorn.dll",
#elif defined(__APPLE__)
    "libunicorn.2.dylib",
    "libunicorn.dylib",
    "/opt/homebrew/lib/libunicorn.2.dylib", // Homebrew, Apple Silicon
    "/opt/homebrew/lib/libunicorn.dylib",
    "/usr/local/lib/libunicorn.2.dylib", // Homebrew, Intel
    "/usr/local/lib/libunicorn.dylib",
#else
    "libunicorn.so.2",
    "libunicorn.so",
#endif
};

// Resolved libunicorn entry points. Field types are taken from the header with
// decltype, so a wrong signature here is a compile error, not a crash.
struct Api {
  bool ok = false;
  decltype(&::uc_open) open = nullptr;
  decltype(&::uc_close) close = nullptr;
  decltype(&::uc_free) free_ = nullptr;
  decltype(&::uc_strerror) strerror_ = nullptr;
  decltype(&::uc_reg_write) reg_write = nullptr;
  decltype(&::uc_reg_read) reg_read = nullptr;
  decltype(&::uc_mem_write) mem_write = nullptr;
  decltype(&::uc_mem_read) mem_read = nullptr;
  decltype(&::uc_mem_map) mem_map = nullptr;
  decltype(&::uc_mem_map_ptr) mem_map_ptr = nullptr;
  decltype(&::uc_mem_regions) mem_regions = nullptr;
  decltype(&::uc_emu_start) emu_start = nullptr;
  decltype(&::uc_emu_stop) emu_stop = nullptr;
  decltype(&::uc_hook_add) hook_add = nullptr;
  decltype(&::uc_hook_del) hook_del = nullptr;
  decltype(&::uc_context_alloc) context_alloc = nullptr;
  decltype(&::uc_context_save) context_save = nullptr;
  decltype(&::uc_context_restore) context_restore = nullptr;
  decltype(&::uc_context_free) context_free = nullptr;
  decltype(&::uc_ctl) ctl = nullptr;
};

Api loadApi() {
  Api a;
  LibHandle h = nullptr;
  for (const char *name : kNames) {
    h = libOpen(name);
    if (h)
      break;
  }
  if (!h)
    return a; // no libunicorn: a.ok stays false

#define KW_UC_SYM(field, sym)                                                  \
  a.field = reinterpret_cast<decltype(a.field)>(libSym(h, #sym));              \
  if (!a.field)                                                                \
    return Api{}; // an incompatible/old libunicorn: treat as unavailable

  KW_UC_SYM(open, uc_open)
  KW_UC_SYM(close, uc_close)
  KW_UC_SYM(free_, uc_free)
  KW_UC_SYM(strerror_, uc_strerror)
  KW_UC_SYM(reg_write, uc_reg_write)
  KW_UC_SYM(reg_read, uc_reg_read)
  KW_UC_SYM(mem_write, uc_mem_write)
  KW_UC_SYM(mem_read, uc_mem_read)
  KW_UC_SYM(mem_map, uc_mem_map)
  KW_UC_SYM(mem_map_ptr, uc_mem_map_ptr)
  KW_UC_SYM(mem_regions, uc_mem_regions)
  KW_UC_SYM(emu_start, uc_emu_start)
  KW_UC_SYM(emu_stop, uc_emu_stop)
  KW_UC_SYM(hook_add, uc_hook_add)
  KW_UC_SYM(hook_del, uc_hook_del)
  KW_UC_SYM(context_alloc, uc_context_alloc)
  KW_UC_SYM(context_save, uc_context_save)
  KW_UC_SYM(context_restore, uc_context_restore)
  KW_UC_SYM(context_free, uc_context_free)
  KW_UC_SYM(ctl, uc_ctl)
#undef KW_UC_SYM

  a.ok = true;
  return a;
}

const Api &api() {
  static const Api a = loadApi(); // resolved once, thread-safe (C++11 statics)
  return a;
}

} // namespace

namespace kraftwerk {
// True once libunicorn has been found and all required entry points resolved.
bool unicornAvailable() { return api().ok; }
} // namespace kraftwerk

// The uc_* entry points the emulation code links against. Each forwards to the
// runtime-loaded libunicorn, or returns an error if none was found.
extern "C" {

uc_err uc_open(uc_arch arch, uc_mode mode, uc_engine **uc) {
  const Api &a = api();
  return a.ok ? a.open(arch, mode, uc) : UC_ERR_HANDLE;
}
uc_err uc_close(uc_engine *uc) {
  const Api &a = api();
  return a.ok ? a.close(uc) : UC_ERR_HANDLE;
}
uc_err uc_free(void *mem) {
  const Api &a = api();
  return a.ok ? a.free_(mem) : UC_ERR_HANDLE;
}
const char *uc_strerror(uc_err code) {
  const Api &a = api();
  if (a.ok)
    return a.strerror_(code);
  return "the Unicorn runtime library (libunicorn) was not found; install it "
         "to enable emulation";
}
uc_err uc_reg_write(uc_engine *uc, int regid, const void *value) {
  const Api &a = api();
  return a.ok ? a.reg_write(uc, regid, value) : UC_ERR_HANDLE;
}
uc_err uc_reg_read(uc_engine *uc, int regid, void *value) {
  const Api &a = api();
  return a.ok ? a.reg_read(uc, regid, value) : UC_ERR_HANDLE;
}
uc_err uc_mem_write(uc_engine *uc, uint64_t address, const void *bytes,
                    size_t size) {
  const Api &a = api();
  return a.ok ? a.mem_write(uc, address, bytes, size) : UC_ERR_HANDLE;
}
uc_err uc_mem_read(uc_engine *uc, uint64_t address, void *bytes, size_t size) {
  const Api &a = api();
  return a.ok ? a.mem_read(uc, address, bytes, size) : UC_ERR_HANDLE;
}
uc_err uc_mem_map(uc_engine *uc, uint64_t address, size_t size,
                  uint32_t perms) {
  const Api &a = api();
  return a.ok ? a.mem_map(uc, address, size, perms) : UC_ERR_HANDLE;
}
uc_err uc_mem_map_ptr(uc_engine *uc, uint64_t address, size_t size,
                      uint32_t perms, void *ptr) {
  const Api &a = api();
  return a.ok ? a.mem_map_ptr(uc, address, size, perms, ptr) : UC_ERR_HANDLE;
}
uc_err uc_mem_regions(uc_engine *uc, uc_mem_region **regions, uint32_t *count) {
  const Api &a = api();
  return a.ok ? a.mem_regions(uc, regions, count) : UC_ERR_HANDLE;
}
uc_err uc_emu_start(uc_engine *uc, uint64_t begin, uint64_t until,
                    uint64_t timeout, size_t count) {
  const Api &a = api();
  return a.ok ? a.emu_start(uc, begin, until, timeout, count) : UC_ERR_HANDLE;
}
uc_err uc_emu_stop(uc_engine *uc) {
  const Api &a = api();
  return a.ok ? a.emu_stop(uc) : UC_ERR_HANDLE;
}
uc_err uc_hook_del(uc_engine *uc, uc_hook hh) {
  const Api &a = api();
  return a.ok ? a.hook_del(uc, hh) : UC_ERR_HANDLE;
}
uc_err uc_context_alloc(uc_engine *uc, uc_context **context) {
  const Api &a = api();
  return a.ok ? a.context_alloc(uc, context) : UC_ERR_HANDLE;
}
uc_err uc_context_save(uc_engine *uc, uc_context *context) {
  const Api &a = api();
  return a.ok ? a.context_save(uc, context) : UC_ERR_HANDLE;
}
uc_err uc_context_restore(uc_engine *uc, uc_context *context) {
  const Api &a = api();
  return a.ok ? a.context_restore(uc, context) : UC_ERR_HANDLE;
}
uc_err uc_context_free(uc_context *context) {
  const Api &a = api();
  return a.ok ? a.context_free(context) : UC_ERR_HANDLE;
}

// uc_hook_add is variadic: only UC_HOOK_INSN (and, unused here, UC_HOOK_TCG_
// OPCODE) read a trailing argument -- one int, the instruction id. Variadic
// arguments cannot be forwarded blind, so unpack the one case we use.
uc_err uc_hook_add(uc_engine *uc, uc_hook *hh, int type, void *callback,
                   void *user_data, uint64_t begin, uint64_t end, ...) {
  const Api &a = api();
  if (!a.ok)
    return UC_ERR_HANDLE;
  if (type & UC_HOOK_INSN) {
    va_list ap;
    va_start(ap, end);
    int insn = va_arg(ap, int);
    va_end(ap);
    return a.hook_add(uc, hh, type, callback, user_data, begin, end, insn);
  }
  return a.hook_add(uc, hh, type, callback, user_data, begin, end);
}

// uc_ctl is variadic; the control value encodes the argument count in bits
// 26.. (see UC_CTL in unicorn.h). Forward the two controls Kraftwerk uses:
// UC_CTL_CPU_MODEL (one int) and UC_CTL_TB_REMOVE_CACHE (two uint64_t).
// (va_start on the enum `control` matches upstream Unicorn's own uc_ctl; the
// -Wvarargs note about default argument promotion is harmless here.)
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wvarargs"
#endif
uc_err uc_ctl(uc_engine *uc, uc_control_type control, ...) {
  const Api &a = api();
  if (!a.ok)
    return UC_ERR_HANDLE;
  unsigned type = static_cast<unsigned>(control) & 0x03FFFFFFu;
  va_list ap;
  va_start(ap, control);
  uc_err r;
  if (type == UC_CTL_CPU_MODEL) {
    int model = va_arg(ap, int);
    r = a.ctl(uc, control, model);
  } else if (type == UC_CTL_TB_REMOVE_CACHE) {
    uint64_t lo = va_arg(ap, uint64_t);
    uint64_t hi = va_arg(ap, uint64_t);
    r = a.ctl(uc, control, lo, hi);
  } else {
    r = UC_ERR_ARG; // not forwarded through the shim
  }
  va_end(ap);
  return r;
}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

} // extern "C"
