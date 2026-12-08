//===- Lean.cpp - Lean 4 proofs of deobfuscation steps ----------------------===//

#include "kraftwerk/Support/Lean.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Program.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <optional>
#include <thread>

using namespace llvm;

namespace kraftwerk::lean {

const char *statusName(Status s) {
  switch (s) {
  case Status::Pending: return "pending";
  case Status::Proven: return "proven";
  case Status::Failed: return "failed";
  case Status::Timeout: return "timeout";
  case Status::Error: return "error";
  }
  return "?";
}

namespace {
thread_local Recording *current = nullptr;
std::atomic<Recording *> global{nullptr};
std::mutex globalMutex; // guards *global
} // namespace

RecordScope::RecordScope(Recording &r, bool processWide)
    : outer(current), processWide(processWide) {
  current = &r;
  if (processWide)
    global = &r;
}
RecordScope::~RecordScope() {
  current = outer;
  if (processWide)
    global = nullptr;
}

Recording *active() { return current ? current : global.load(); }

void add(StringRef kind, uint64_t addr, StringRef claim, StringRef body,
         unsigned inputs, unsigned inputBits) {
  Recording *r = active();
  if (!r)
    return;
  std::unique_lock<std::mutex> lock(globalMutex, std::defer_lock);
  if (r == global.load())
    lock.lock();
  std::string key = body.str();
  if (std::find(r->seen.begin(), r->seen.end(), key) != r->seen.end())
    return;
  if (r->theorems.size() >= r->maxTheorems) {
    ++r->dropped;
    return;
  }
  r->seen.push_back(std::move(key));
  Theorem t;
  t.name = "kw_" + std::to_string(r->theorems.size() + 1);
  t.kind = kind.str();
  t.addr = addr;
  t.claim = claim.str();
  t.text = "theorem " + t.name + " " + body.str();
  t.inputs = inputs;
  t.inputBits = inputBits;
  r->theorems.push_back(std::move(t));
}

void skip(StringRef reason) {
  Recording *r = active();
  if (!r)
    return;
  std::unique_lock<std::mutex> lock(globalMutex, std::defer_lock);
  if (r == global.load())
    lock.lock();
  if (r->skipped.size() < 200)
    r->skipped.push_back(reason.str());
}

std::string findLean(StringRef hint) {
  if (!hint.empty())
    return sys::fs::can_execute(hint) ? hint.str() : "";
  if (const char *e = getenv("KRAFTWERK_LEAN"))
    if (sys::fs::can_execute(e))
      return e;
  if (auto p = sys::findProgramByName("lean"))
    return *p;
  SmallString<256> home;
  if (sys::path::home_directory(home)) {
    sys::path::append(home, ".elan", "bin", "lean");
    if (sys::fs::can_execute(home))
      return std::string(home);
  }
  return "";
}

std::string fileText(std::vector<Theorem *> theorems, StringRef title,
                     unsigned satTimeoutSec) {
  std::string out;
  raw_string_ostream os(out);
  unsigned line = 1;
  auto emit = [&](StringRef s) {
    os << s << "\n";
    line += 1 + s.count('\n');
  };
  emit("-- " + (title.empty() ? std::string("Kraftwerk proof obligations")
                              : title.str()));
  emit("-- Each theorem says that one deobfuscation step is exact for every "
       "input:\n-- the facts it relied on can never fail to hold. "
       "Generated; checked with bv_decide.");
  emit("import Std.Tactic.BVDecide");
  emit("");
  emit("set_option maxHeartbeats 0");
  emit("");
  for (Theorem *t : theorems) {
    std::string doc = "/-- " + t->kind;
    if (t->addr)
      doc += formatv(" at {0:x}", t->addr).str();
    if (!t->claim.empty())
      doc += ": " + t->claim;
    // A doc comment must not close early.
    size_t p;
    while ((p = doc.find("-/", 4)) != std::string::npos)
      doc.replace(p, 2, "- /");
    emit(doc + " -/");
    t->firstLine = line;
    // The SAT solver's time limit goes with each proof (bv_decide's
    // config; there is no global option for it any more).
    std::string text;
    std::string limit = formatv(" (timeout := {0})", satTimeoutSec).str();
    StringRef rest = t->text;
    for (size_t p; (p = rest.find("bv_decide")) != StringRef::npos;) {
      text += rest.substr(0, p + 9).str();
      rest = rest.substr(p + 9);
      if (!rest.starts_with(" ("))
        text += limit;
    }
    text += rest.str();
    emit(text);
    t->lastLine = line - 1;
    emit("");
  }
  return out;
}

namespace {

/// "FILE:LINE:COL: error: MSG" (Lean 4), or "error: FILE:LINE:COL: MSG".
struct Message {
  unsigned line = 0;
  bool error = false;
  std::string text;
};

std::vector<Message> parseMessages(StringRef output, StringRef file) {
  std::vector<Message> msgs;
  StringRef base = sys::path::filename(file);
  SmallVector<StringRef, 0> lines;
  output.split(lines, '\n');
  for (StringRef l : lines) {
    StringRef rest = l;
    bool lead = rest.consume_front("error: ") || rest.consume_front("warning: ") ||
                rest.consume_front("info: ");
    bool leadError = lead && l.starts_with("error: ");
    size_t at = rest.find(base);
    std::optional<Message> m;
    if (at != StringRef::npos && (at == 0 || rest[at - 1] == '/' ||
                                  rest[at - 1] == '\\')) {
      StringRef tail = rest.substr(at + base.size());
      unsigned ln = 0;
      if (tail.consume_front(":") && !tail.consumeInteger(10, ln) &&
          tail.consume_front(":")) {
        unsigned col;
        tail.consumeInteger(10, col);
        tail.consume_front(":");
        tail = tail.ltrim();
        Message x;
        x.line = ln;
        x.error = leadError || tail.starts_with("error");
        if (tail.consume_front("error:") || tail.consume_front("warning:") ||
            tail.consume_front("info:"))
          tail = tail.ltrim();
        x.text = tail.str();
        m = x;
      }
    }
    if (m) {
      msgs.push_back(*m);
    } else if (!msgs.empty() && !l.trim().empty() &&
               msgs.back().text.size() < 4000) {
      msgs.back().text += "\n" + l.str();
    }
  }
  return msgs;
}

Status classify(StringRef msg) {
  std::string m = msg.lower();
  if (StringRef(m).contains("counterexample") ||
      StringRef(m).contains("counter example"))
    return Status::Failed;
  if (StringRef(m).contains("timed out") || StringRef(m).contains("timeout") ||
      StringRef(m).contains("heartbeats"))
    return Status::Timeout;
  return Status::Error;
}

} // namespace

void applyMessages(StringRef output, StringRef file,
                   std::vector<Theorem *> &theorems, bool timedOut) {
  std::vector<Message> msgs = parseMessages(output, file);
  unsigned firstTheorem = theorems.empty() ? ~0u : theorems.front()->firstLine;
  std::string header;
  for (const Message &m : msgs)
    if (m.error && m.line < firstTheorem)
      header += (header.empty() ? "" : "\n") + m.text;
  for (Theorem *t : theorems) {
    if (!header.empty()) {
      t->status = Status::Error;
      t->message = "the file did not load: " + header;
      continue;
    }
    std::string err;
    for (const Message &m : msgs)
      if (m.error && m.line >= t->firstLine && m.line <= t->lastLine)
        err += (err.empty() ? "" : "\n") + m.text;
    if (!err.empty()) {
      t->status = classify(err);
      t->message = err;
    } else if (timedOut) {
      t->status = Status::Timeout;
      t->message = "Lean did not finish this file in time";
    } else {
      t->status = Status::Proven;
      t->message.clear();
    }
  }
}

RunResult run(Recording &r, const RunOptions &o) {
  RunResult res;
  auto t0 = std::chrono::steady_clock::now();
  res.lean = findLean(o.lean);
  if (!o.workDir.empty()) {
    res.workDir = o.workDir;
    sys::fs::create_directories(o.workDir);
  } else {
    SmallString<256> dir;
    if (sys::fs::createUniqueDirectory("kraftwerk-lean", dir)) {
      res.error = "cannot create a temporary directory";
      return res;
    }
    res.workDir = std::string(dir);
  }
  // Files of up to perFile theorems.
  std::vector<std::vector<Theorem *>> groups;
  for (Theorem &t : r.theorems) {
    if (groups.empty() || groups.back().size() >= std::max(1u, o.perFile))
      groups.emplace_back();
    groups.back().push_back(&t);
  }
  for (size_t g = 0; g < groups.size(); ++g) {
    SmallString<256> path(res.workDir);
    sys::path::append(path, formatv("obligations_{0}.lean", g + 1).str());
    std::string text = fileText(groups[g], o.title, o.satTimeoutSec);
    std::error_code ec;
    raw_fd_ostream f(path, ec);
    if (ec) {
      res.error = "cannot write " + std::string(path) + ": " + ec.message();
      return res;
    }
    f << text;
    for (Theorem *t : groups[g])
      t->file = std::string(path);
    res.files.push_back(std::string(path));
  }
  if (res.lean.empty()) {
    res.error = "Lean 4 was not found (install it with elan, put `lean` on "
                "PATH, or set KRAFTWERK_LEAN); the obligations are in " +
                res.workDir;
    return res;
  }
  {
    SmallString<256> out(res.workDir);
    sys::path::append(out, "version.txt");
    std::optional<StringRef> redirects[] = {std::nullopt, StringRef(out),
                                            StringRef(out)};
    std::string err;
    int rc = sys::ExecuteAndWait(res.lean, {res.lean, "--version"}, std::nullopt,
                                 redirects, 30, 0, &err);
    if (rc != 0) {
      // elan without a toolchain says so on stderr; show its last line.
      std::string said;
      if (auto b = MemoryBuffer::getFile(out)) {
        SmallVector<StringRef, 8> lines;
        (*b)->getBuffer().trim().split(lines, '\n');
        if (!lines.empty())
          said = lines.back().trim().str();
      }
      res.error = "`" + res.lean + " --version` failed" +
                  (said.empty() ? (err.empty() ? "" : ": " + err)
                                : ": " + said) +
                  "; the obligations are in " + res.workDir;
      return res;
    }
    if (auto b = MemoryBuffer::getFile(out))
      res.version = (*b)->getBuffer().trim().str();
  }
  res.ran = true;
  unsigned jobs = o.jobs ? o.jobs
                         : std::max(1u, std::thread::hardware_concurrency() / 2);
  std::atomic<size_t> next{0};
  std::mutex mu;
  auto worker = [&] {
    for (size_t g; (g = next++) < groups.size();) {
      const std::string &file = res.files[g];
      std::string out = file + ".out";
      std::optional<StringRef> redirects[] = {std::nullopt, StringRef(out),
                                              StringRef(out)};
      std::string err;
      bool failed = false;
      unsigned limit = std::max<unsigned>(
          o.timeoutSec, unsigned(groups[g].size()) * o.satTimeoutSec + 120);
      // A stale .out of an earlier run must never be read as this one's.
      sys::fs::remove(out);
      int rc = sys::ExecuteAndWait(res.lean, {res.lean, file}, std::nullopt,
                                   redirects, limit, 0, &err, &failed);
      if (failed) {
        std::lock_guard<std::mutex> g2(mu);
        for (Theorem *t : groups[g]) {
          t->status = Status::Error;
          t->message = "cannot run " + res.lean + (err.empty() ? "" : ": " + err);
        }
        continue;
      }
      std::string text;
      if (auto b = MemoryBuffer::getFile(out))
        text = (*b)->getBuffer().str();
      // ExecuteAndWait returns -2 when the timeout killed the process.
      bool timedOut = rc == -2;
      std::lock_guard<std::mutex> g2(mu);
      applyMessages(text, file, groups[g], timedOut);
      // Lean exits with 1 when any theorem fails; a nonzero exit with no
      // error message at all (a crash, a missing toolchain) proves nothing.
      bool anyError = std::any_of(groups[g].begin(), groups[g].end(),
                                  [](Theorem *t) {
                                    return t->status != Status::Proven;
                                  });
      if (rc != 0 && !timedOut && !anyError)
        for (Theorem *t : groups[g]) {
            t->status = Status::Error;
            t->message = "lean exited with " + std::to_string(rc) +
                         (err.empty() ? "" : ": " + err) +
                         (text.empty() ? "" : "\n" + text.substr(0, 2000));
          }
    }
  };
  std::vector<std::thread> pool;
  for (unsigned k = 0; k < std::min<size_t>(jobs, groups.size()); ++k)
    pool.emplace_back(worker);
  for (std::thread &t : pool)
    t.join();
  for (const Theorem &t : r.theorems) {
    res.proven += t.status == Status::Proven;
    res.failed += t.status == Status::Failed;
    res.timeout += t.status == Status::Timeout;
    res.errors += t.status == Status::Error;
  }
  if (o.removeIfAllProven && res.proven == r.theorems.size()) {
    for (const std::string &f : res.files) {
      sys::fs::remove(f);
      sys::fs::remove(f + ".out");
    }
    SmallString<256> v(res.workDir);
    sys::path::append(v, "version.txt");
    sys::fs::remove(v);
    if (o.workDir.empty())
      sys::fs::remove(res.workDir); // only if empty
    res.files.clear();
    res.workDir.clear();
    for (Theorem &t : r.theorems)
      t.file.clear();
  }
  res.seconds = std::chrono::duration<double>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
  return res;
}

void printReport(const Recording &r, const RunResult &res, raw_ostream &os,
                 bool listProven) {
  os << "lean: " << r.theorems.size() << " theorem"
     << (r.theorems.size() == 1 ? "" : "s");
  if (r.dropped)
    os << " (+" << r.dropped << " over the limit, not checked)";
  if (!r.skipped.empty())
    os << ", " << r.skipped.size() << " step"
       << (r.skipped.size() == 1 ? "" : "s") << " not stated";
  os << "\n";
  if (!res.ran) {
    os << "lean: not run: " << res.error << "\n";
  } else {
    os << formatv("lean: {0} proven, {1} failed, {2} timed out, {3} errors "
                  "({4:f1} s, {5})\n",
                  res.proven, res.failed, res.timeout, res.errors, res.seconds,
                  res.version);
  }
  if (!res.workDir.empty())
    os << "lean: files in " << res.workDir << "\n";
  for (const Theorem &t : r.theorems) {
    if (t.status == Status::Proven && !listProven)
      continue;
    os << formatv("  {0,-8} {1} {2}", statusName(t.status), t.name, t.kind);
    if (t.addr)
      os << formatv(" at {0:x}", t.addr);
    os << ": " << t.claim << "\n";
    if (!t.message.empty()) {
      SmallVector<StringRef, 8> lines;
      StringRef(t.message).split(lines, '\n');
      for (size_t k = 0; k < lines.size() && k < 12; ++k)
        os << "           " << lines[k] << "\n";
    }
  }
  for (const std::string &s : r.skipped)
    os << "  skipped  " << s << "\n";
}

} // namespace kraftwerk::lean
