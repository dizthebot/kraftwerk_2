//===- Session.cpp - A loaded binary for the UI and the agent -------------===//

#include "kraftwerk/Service/ProjectPaths.h"
#include "kraftwerk/Service/Session.h"
#include "kraftwerk/Service/ConstRegsA64.h"
#include "kraftwerk/Service/GPEntryA64.h"
#include "kraftwerk/Support/MiniDump.h"
#include "kraftwerk/Support/Copyright.h"
#include <atomic>
#include <thread>
#include "llvm/Support/FileSystem.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Target/BPF/BTF.h"
#include "kraftwerk/Target/X86/Lifter.h"
#include "kraftwerk/Service/JNI.h"
#include "kraftwerk/Service/DexSession.h"
#include "llvm/Support/FileSystem.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/xxhash.h"

#include <sqlite3.h>

#include <algorithm>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {
/// i386 import pop counts from the Windows prototypes: WINAPI functions
/// are stdcall (they pop their arguments), the C runtime and variadic
/// functions cdecl.
unsigned win32ImportPops(llvm::StringRef import) {
  // (A StringRef to lower()'s temporary would dangle.)
  std::string d = import.split('!').first.lower();
  if (llvm::StringRef(d).starts_with("msvcr") ||
      llvm::StringRef(d).starts_with("ucrtbase") ||
      llvm::StringRef(d).starts_with("api-ms-win-crt") ||
      llvm::StringRef(d).starts_with("vcruntime") || !import.contains('!'))
    return 0;
  auto p = PrototypeDB::forLibrary("windows-x86").function(import);
  if (!p || p->variadic)
    return 0;
  unsigned bytes = 0;
  for (auto &[n, t] : p->params) {
    unsigned size = t.pointer ? 4 : t.size;
    if (!size)
      return 0; // unknown: better none than a wrong count
    bytes += (size + 3) / 4 * 4;
  }
  return bytes;
}
} // namespace

static std::atomic<bool> openAsSnapshot{false};
void Session::setOpenAsSnapshot(bool v) { openAsSnapshot = v; }

llvm::Expected<std::unique_ptr<Session>>
Session::open(const std::string &path) {
  static std::once_flag popsOnce;
  std::call_once(popsOnce,
                 [] { x86::setImportPopsHook(win32ImportPops); });
  auto img = BinaryImage::load(path);
  if (!img)
    return img.takeError();
  if (auto a = common::archOfImage(img->arch());
      !a || !common::archSupported(*a))
    return llvm::createStringError(
        "only x86-64, i386, ARM, AArch64, eBPF and (with an LLVM that has "
        "the RISCV target) RISC-V binaries are supported");
  std::unique_ptr<Session> s(new Session());
  s->filePath = path;
  s->snapshotOpen = openAsSnapshot;
  // A dumper's output is a snapshot of the running program by nature.
  img->setSnapshot(openAsSnapshot || img->isMemoryLayoutDump() || img->memoryDump());
  if (auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false,
                                             /*RequiresNullTerminator=*/false))
    s->pe = ((*buf)->getBufferSize() > 2 && (*buf)->getBuffer().starts_with("MZ")) ||
            img->memoryDump(); // a .dmp: its module
  s->original = std::move(*img);
  if (!s->original.btfSection().empty()) {
    bpf::BtfInfo btf = bpf::parseBTF(s->original.btfSection());
    service::registerBtfTypes(btf);
  }
  // Android native libraries: functions registered with RegisterNatives
  // get names and JNI prototypes; a library extracted from an APK
  // (Studio's Native libs) also gets its Java_* exports typed
  // from the app's native method declarations.
  service::addJNIEntryPoints(s->original);
  if (std::string apk = service::apkOfLibrary(path); !apk.empty()) {
    if (llvm::sys::fs::exists(apk)) {
      if (auto d = DexSession::open(apk))
        service::registerDexNatives(**d);
      else
        llvm::consumeError(d.takeError());
    }
  }
  s->current = std::make_shared<const BinaryImage>(s->original);
  s->openDatabase();
  // The dump attached in an earlier session.
  if (std::string d = s->extra("memoryDump"); d.size() > 2 && !s->original.memoryDump()) {
    llvm::Expected<llvm::json::Value> v = llvm::json::parse(d);
    if (v && v->getAsString() && !v->getAsString()->empty()) {
      if (llvm::Error e = s->attachMemoryDump(v->getAsString()->str()))
        s->original.addNote("the memory dump attached before (" + v->getAsString()->str() +
                            ") does not load: " + llvm::toString(std::move(e)));
    } else if (!v) {
      llvm::consumeError(v.takeError());
    }
  }
  s->rebuildUserTypes();
  s->locateDebug();
  s->autoLoadDebug();
  return s;
}

std::shared_ptr<const BinaryImage> Session::image() const {
  std::lock_guard<std::mutex> g(mu);
  return current;
}

std::optional<LoaderRun> Session::loaderRun() const {
  std::lock_guard<std::mutex> g(mu);
  return loader;
}

uint64_t Session::imageBase() const { return image()->loadBase(); }

uint64_t Session::moduleBase(uint64_t addr) const {
  return image()->programBase(addr);
}

/// A positive number for Session::imageState.
static int64_t stateNumber(uint64_t hash, unsigned kind) {
  return int64_t((hash << 3 | kind) & uint64_t(INT64_MAX));
}

llvm::Error Session::attachMemoryDump(const std::string &path) {
  BinaryImage img = beforeDump ? *beforeDump : original;
  if (!path.empty()) {
    auto d = MiniDump::open(path);
    if (!d)
      return d.takeError();
    if (llvm::Error e = img.attachMemoryDump(std::shared_ptr<const MiniDump>(std::move(*d))))
      return e;
    img.setSnapshot(true);
  }
  {
    std::lock_guard<std::mutex> g(mu);
    if (!path.empty() && !beforeDump)
      beforeDump = original;
    if (path.empty())
      beforeDump.reset();
    original = std::move(img);
    current = std::make_shared<const BinaryImage>(original);
    if (!userLibrary.empty())
      setTypeLibraryFor(current.get(), userLibrary);
    loader.reset();
    // (Another dump, or the same file written again: another state.)
    imageState = path.empty() ? 0 : stateNumber(llvm::xxh3_64bits(path + "|" + fileStamp(path)), 0);
    dumpPath = path;
  }
  setExtra("memoryDump", llvm::formatv("{0}", llvm::json::Value(path)).str());
  std::lock_guard<std::mutex> g(indexMu);
  functionsBuilt = xrefsBuilt = stringsBuilt = stringsScanning = false;
  return llvm::Error::success();
}

llvm::Expected<EmulateOptions>
Session::loaderOptions(const std::string &args, const std::string &stopAt,
                       const std::vector<std::string> &calls,
                       uint64_t maxInstructions) const {
  EmulateOptions eo;
  if (!args.empty())
    eo.commandLine += " " + args;
  if (maxInstructions)
    eo.maxInstructions = maxInstructions;
  if (!llvm::StringRef(stopAt).trim().empty()) {
    auto at = addressOf(llvm::StringRef(stopAt).trim().str());
    if (!at)
      return llvm::createStringError("unknown address or name '" + stopAt + "'");
    eo.stopAt = *at;
  }
  for (const std::string &text : calls) {
    if (llvm::StringRef(text).trim().empty())
      continue;
    auto call = parseEmulateCall(
        llvm::StringRef(text).trim(),
        [&](llvm::StringRef name) { return addressOf(name.str()); });
    if (!call)
      return call.takeError();
    eo.calls.push_back(std::move(*call));
  }
  return eo;
}

llvm::Expected<LoaderRun> Session::runLoader(const EmulateOptions &opts,
                                             bool anyway) {
  auto run = emulateLoader(original, opts);
  if (!run)
    return run.takeError();
  if (run->handedOver || anyway) {
    auto img = std::make_shared<BinaryImage>(original);
    applyLoaderRun(*img, *run);
    std::lock_guard<std::mutex> g(mu);
    current = std::move(img);
    if (!userLibrary.empty())
      setTypeLibraryFor(current.get(), userLibrary);
    loader = *run;
    // Another stop address, other calls: another state, with lifts and
    // summaries of its own.
    imageState = stateNumber(fingerprint(*run), 1);
  }
  std::lock_guard<std::mutex> g(indexMu);
  functionsBuilt = xrefsBuilt = stringsBuilt = stringsScanning = false;
  return run;
}

//===----------------------------------------------------------------------===//
// Annotations
//===----------------------------------------------------------------------===//

std::string Session::nameAt(uint64_t addr) const {
  {
    std::lock_guard<std::mutex> g(mu);
    auto it = userNames.find(addr);
    if (it != userNames.end())
      return it->second;
  }
  if (auto layer = debugLayer()) {
    auto it = layer->byAddr.find(addr);
    if (it != layer->byAddr.end())
      return layer->imp->symbols[it->second].name;
  }
  auto img = image();
  if (auto s = img->symbolAt(addr))
    return *s;
  if (auto imp = img->importAt(addr))
    return "__imp_" + *imp;
  // (not while another thread parses it: no label then)
  if (auto r = rttiFor(false))
    if (auto it = r->labels.find(addr); it != r->labels.end())
      return it->second;
  return "";
}

std::shared_ptr<const service::RttiInfo> Session::rtti() { return rttiFor(true); }

std::optional<std::pair<std::string, bool>> Session::thisClass(uint64_t method,
                                                               const std::vector<uint64_t> &stored) {
  auto r = rtti();
  if (r->classes.empty())
    return std::nullopt;
  // Constructors and destructors: the primary vftables they store.
  const service::RttiClass *best = nullptr;
  for (uint64_t v : stored)
    for (const service::RttiClass &c : r->classes)
      for (const service::RttiVtable &t : c.vtables)
        if (t.addr == v && t.offset == 0 && (!best || r->ancestors[&c - r->classes.data()].size() >
                                                         r->ancestors[best - r->classes.data()].size()))
          best = &c;
  if (best)
    return std::make_pair(best->name, true);
  // Constructors that leave the store to others, methods that are not
  // virtual: the class in the mangled name.
  if (auto sym = image()->symbolAt(method))
    if (auto p = service::prototypeFromMangledName(*sym); p && p->hasThis && !p->params.empty())
      if (auto c = r->find(llvm::StringRef(p->params[0].second.spelling).drop_back(2)))
        return std::make_pair(r->classes[*c].name, r->polymorphic(*c));
  // Methods: the vtables holding them.
  auto it = r->slotsOf.find(method);
  if (it == r->slotsOf.end())
    return std::nullopt;
  std::optional<std::string> name;
  size_t fewest = ~size_t(0);
  for (const service::RttiInfo::Slot &sl : it->second) {
    const service::RttiClass &c = r->classes[sl.cls];
    const service::RttiVtable &t = c.vtables[sl.vtable];
    std::string n = t.offset == 0 ? c.name : t.forBase;
    if (n.empty())
      return std::nullopt; // a subobject of an unknown base
    size_t bases = r->ancestors[sl.cls].size();
    if (t.offset)
      if (auto b = r->find(n))
        bases = r->ancestors[*b].size();
    if (bases < fewest) {
      fewest = bases;
      name = n;
    }
  }
  if (!name)
    return std::nullopt;
  return std::make_pair(*name, true);
}

std::optional<std::pair<uint64_t, std::string>> Session::virtualTarget(uint64_t method,
                                                                         int64_t offset) {
  auto r = rtti();
  auto img = image();
  const unsigned pb =
      img->pointerBytes();
  auto it = r->slotsOf.find(method);
  if (offset < 0 || offset % pb || it == r->slotsOf.end())
    return std::nullopt;
  size_t slot = size_t(offset) / pb;
  if (r->pureStubs.count(method))
    return std::nullopt;
  std::optional<uint64_t> target;
  std::string label;
  size_t labelBases = ~size_t(0); // the label names the most basic class
  std::set<uint64_t> seen; // vtables (a class may hold the method twice)
  for (const service::RttiInfo::Slot &sl : it->second) {
    const service::RttiClass &c = r->classes[sl.cls];
    const service::RttiVtable &v = c.vtables[sl.vtable];
    if (!seen.insert(v.addr).second)
      continue;
    if (slot >= v.slots.size())
      return std::nullopt;
    if (target && *target != v.slots[slot])
      return std::nullopt; // the classes disagree: an override
    target = v.slots[slot];
    if (r->ancestors[sl.cls].size() < labelBases) {
      labelBases = r->ancestors[sl.cls].size();
      label = c.name + "[" + std::to_string(slot) + "]";
    }
  }
  if (!target || !*target || r->pureStubs.count(*target))
    return std::nullopt;
  return std::make_pair(*target, label);
}

std::shared_ptr<const service::RttiInfo> Session::rttiFor(bool wait) const {
  auto img = image();
  std::unique_lock<std::mutex> g(rttiMu, std::defer_lock);
  if (wait)
    g.lock();
  else if (!g.try_lock())
    return nullptr;
  if (!rttiCache || rttiImage != img) {
    rttiCache = service::rttiInfo(*img);
    rttiImage = img;
  }
  return rttiCache;
}

std::string Session::autoName(uint64_t addr) const {
  auto r = rttiFor(true);
  auto it = r->methodNames.find(addr);
  return it == r->methodNames.end() ? "" : it->second;
}

std::string Session::shownNameAt(uint64_t addr) const {
  std::string n = nameAt(addr);
  return n.empty() ? autoName(addr) : n;
}

std::string Session::liftNameAt(uint64_t addr) const {
  std::string n = nameAt(addr);
  if (n.empty())
    if (std::string a = autoName(addr); !a.empty())
      return service::rttiIdentifier(a);
  return n;
}

std::string Session::xrefPlace(const Xref &x) const {
  if (x.function)
    return displayName(x.function);
  if (std::string n = shownNameAt(x.from); !n.empty())
    return n;
  auto img = image();
  for (const BinaryImage::Segment &sg : img->segments())
    if (x.from >= sg.addr && x.from < sg.addr + sg.bytes.size())
      return (sg.executable ? "no known function, " : "data in ") +
             (sg.name.empty() ? std::string("data") : sg.name);
  return "data";
}

std::string Session::liftName(uint64_t addr) const {
  std::string n = liftNameAt(addr);
  return n.empty() ? "sub_" + llvm::utohexstr(addr, /*LowerCase=*/true) : n;
}

std::string Session::displayName(uint64_t addr) const {
  std::string n = shownNameAt(addr);
  return n.empty() ? "sub_" + llvm::utohexstr(addr, /*LowerCase=*/true) : n;
}

std::optional<uint64_t> Session::addressOf(const std::string &s) const {
  llvm::StringRef r = llvm::StringRef(s).trim();
  uint64_t a = 0;
  llvm::StringRef hex = r;
  if (hex.consume_front("0x") || hex.consume_front("0X")) {
    if (!hex.getAsInteger(16, a))
      return a;
    return std::nullopt;
  }
  if (r.consume_front("sub_") || r.consume_front("loc_")) {
    if (!r.getAsInteger(16, a))
      return a;
    return std::nullopt;
  }
  {
    std::lock_guard<std::mutex> g(mu);
    for (auto &[addr, name] : userNames)
      if (name == s)
        return addr;
  }
  if (auto layer = debugLayer()) {
    auto it = layer->byName.find(s);
    if (it != layer->byName.end())
      return it->second;
  }
  if (auto a2 = image()->symbolAddress(s))
    return *a2;
  // Win32 decorations: _name (cdecl), _name@N (stdcall), @name@N
  // (fastcall).
  {
    auto img = image();
    for (uint64_t f : img->functions())
      if (auto sym = img->symbolAt(f)) {
        llvm::StringRef n = *sym;
        if (!n.consume_front("_") && !n.consume_front("@"))
          continue;
        size_t at = n.rfind('@');
        unsigned bytes;
        if (at != llvm::StringRef::npos &&
            !n.drop_front(at + 1).getAsInteger(10, bytes))
          n = n.take_front(at);
        if (n == s)
          return f;
      }
  }
  // Bare hex without a prefix.
  if (!llvm::StringRef(s).getAsInteger(16, a))
    return a;
  return std::nullopt;
}

void Session::setName(uint64_t addr, const std::string &name) {
  std::string oldName = displayName(addr);
  {
    std::lock_guard<std::mutex> g(mu);
    if (name.empty())
      userNames.erase(addr);
    else
      userNames[addr] = name;
  }
  {
    std::lock_guard<std::mutex> g(indexMu);
    bool found = false;
    for (FunctionInfo &f : funcs)
      if (f.addr == addr) {
        f.name = displayName(addr);
        found = true;
      }
    // A newly named address in code becomes a function (rebuilt lazily).
    if (!found && !name.empty() && image()->isExecutable(addr))
      functionsBuilt = xrefsBuilt = false;
  }
  {
    std::lock_guard<std::mutex> g(dbMu);
    if (!db)
      return;
    sqlite3_stmt *st = nullptr;
    if (name.empty()) {
      sqlite3_prepare_v2(db, "DELETE FROM names WHERE addr=?", -1, &st, nullptr);
      sqlite3_bind_int64(st, 1, int64_t(addr));
    } else {
      sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO names VALUES(?,?)", -1,
                         &st, nullptr);
      sqlite3_bind_int64(st, 1, int64_t(addr));
      sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_step(st);
    sqlite3_finalize(st);
  }
  renameInLifts(addr, oldName, name.empty() ? displayName(addr) : name);
}

// Provenance of auto-applied names is kept in the `extra` store, one JSON
// array of hex addresses per source (key "autoname:<source>").
void Session::tagAutoNames(const std::vector<uint64_t> &addrs,
                           const std::string &source) {
  if (addrs.empty())
    return;
  std::string key = "autoname:" + source;
  std::set<uint64_t> all;
  for (uint64_t a : autoNamed(source))
    all.insert(a);
  for (uint64_t a : addrs)
    all.insert(a);
  llvm::json::Array arr;
  for (uint64_t a : all)
    arr.push_back("0x" + llvm::utohexstr(a, true));
  std::string t;
  llvm::raw_string_ostream os(t);
  os << llvm::json::Value(std::move(arr));
  setExtra(key, os.str());
}

std::vector<uint64_t> Session::autoNamed(const std::string &source) const {
  std::vector<uint64_t> out;
  std::string cur = extra("autoname:" + source);
  if (cur.empty())
    return out;
  auto v = llvm::json::parse(cur);
  if (!v) {
    llvm::consumeError(v.takeError());
    return out;
  }
  if (const llvm::json::Array *arr = v->getAsArray())
    for (const llvm::json::Value &e : *arr)
      if (auto s = e.getAsString()) {
        llvm::StringRef r = *s;
        r.consume_front("0x");
        uint64_t a;
        if (!r.getAsInteger(16, a))
          out.push_back(a);
      }
  return out;
}

unsigned Session::resetAutoNames(const std::string &source) {
  unsigned cleared = 0;
  for (uint64_t a : autoNamed(source)) {
    if (!shownNameAt(a).empty()) {
      setName(a, "");
      ++cleared;
    }
  }
  setExtra("autoname:" + source, "");
  return cleared;
}

std::map<std::string, std::string> Session::varNames(uint64_t func) const {
  std::lock_guard<std::mutex> g(mu);
  auto it = userVarNames.find(func);
  return it == userVarNames.end() ? std::map<std::string, std::string>() : it->second;
}

void Session::setVarName(uint64_t func, const std::string &var, const std::string &name) {
  {
    std::lock_guard<std::mutex> g(mu);
    if (name.empty()) {
      auto it = userVarNames.find(func);
      if (it != userVarNames.end()) {
        it->second.erase(var);
        if (it->second.empty())
          userVarNames.erase(it);
      }
    } else {
      userVarNames[func][var] = name;
    }
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  if (name.empty()) {
    sqlite3_prepare_v2(db, "DELETE FROM var_names WHERE func=? AND var=?", -1, &st, nullptr);
  } else {
    sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO var_names VALUES(?,?,?)", -1, &st, nullptr);
    sqlite3_bind_text(st, 3, name.c_str(), -1, SQLITE_TRANSIENT);
  }
  sqlite3_bind_int64(st, 1, int64_t(func));
  sqlite3_bind_text(st, 2, var.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

namespace {
bool identChar(char c) {
  return std::isalnum((unsigned char)c) || c == '_' || c == '$' || c == '.' ||
         c == '@' || c == ':';
}
/// Replaces whole identifiers `from` by `to`; the number replaced.
unsigned replaceIdent(std::string &text, const std::string &from,
                      const std::string &to) {
  if (from.empty() || from == to)
    return 0;
  unsigned n = 0;
  size_t pos = 0;
  while ((pos = text.find(from, pos)) != std::string::npos) {
    bool left = pos == 0 || !identChar(text[pos - 1]);
    size_t end = pos + from.size();
    bool right = end >= text.size() || !identChar(text[end]);
    if (left && right) {
      text.replace(pos, from.size(), to);
      pos += to.size();
      ++n;
    } else {
      pos = end;
    }
  }
  return n;
}
} // namespace

void Session::renameInLifts(uint64_t addr, const std::string &from,
                            const std::string &to) {
  if (from == to)
    return;
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  std::vector<std::tuple<std::string, std::string, std::string>> rows;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "SELECT key, deps, json FROM lifts", -1, &st, nullptr);
  std::string want = "," + std::to_string(addr) + ",";
  auto col = [&](int i) {
    const unsigned char *t = sqlite3_column_text(st, i);
    return t ? std::string(reinterpret_cast<const char *>(t)) : std::string();
  };
  while (sqlite3_step(st) == SQLITE_ROW) {
    std::string deps = col(1);
    if (deps.find(want) != std::string::npos)
      rows.push_back({col(0), deps, col(2)});
  }
  sqlite3_finalize(st);
  for (auto &[key, deps, json] : rows) {
    if (replaceIdent(json, from, to)) {
      sqlite3_prepare_v2(db, "UPDATE lifts SET json=? WHERE key=?", -1, &st,
                         nullptr);
      sqlite3_bind_text(st, 1, json.c_str(), -1, SQLITE_TRANSIENT);
    } else {
      // The old name is not in the text as such (printed transformed):
      // lift again next time.
      sqlite3_prepare_v2(db, "DELETE FROM lifts WHERE key=?", -1, &st, nullptr);
      sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
      sqlite3_step(st);
      sqlite3_finalize(st);
      continue;
    }
    sqlite3_bind_text(st, 2, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
  }
}

std::optional<std::string> Session::cachedLift(const std::string &key) const {
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return std::nullopt;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "SELECT json FROM lifts WHERE key=?", -1, &st, nullptr);
  sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
  std::optional<std::string> out;
  if (sqlite3_step(st) == SQLITE_ROW)
    if (const unsigned char *t = sqlite3_column_text(st, 0))
      out = std::string(reinterpret_cast<const char *>(t));
  sqlite3_finalize(st);
  return out;
}

std::set<uint64_t> Session::liftedFunctions() const {
  std::set<uint64_t> out;
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return out;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "SELECT DISTINCT addr FROM lifts", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    out.insert(uint64_t(sqlite3_column_int64(st, 0)));
  sqlite3_finalize(st);
  return out;
}

int Session::mbaFlagsOf(const std::string &liftJson) {
  auto v = llvm::json::parse(liftJson);
  if (!v) {
    llvm::consumeError(v.takeError());
    return 0;
  }
  const llvm::json::Object *o = v->getAsObject();
  const llvm::json::Object *m = o ? o->getObject("mba") : nullptr;
  if (!m)
    return 0;
  auto n = [&](const char *k) { return m->getInteger(k).value_or(0); };
  int64_t done = n("simplified") + n("llvmSimplified") + n("llvmOpaque");
  int flags = 0;
  if (n("candidates") > 0 || done > 0)
    flags |= MbaFound;
  if (done > 0)
    flags |= MbaDeobfuscated;
  return flags;
}

std::map<uint64_t, int> Session::liftMbaFlags() const {
  std::map<uint64_t, int> out;
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return out;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db,
                     "SELECT addr, MAX(mba & 1), MAX(mba & 2) FROM lifts"
                     " WHERE mba > 0 GROUP BY addr",
                     -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    out[uint64_t(sqlite3_column_int64(st, 0))] =
        sqlite3_column_int(st, 1) | sqlite3_column_int(st, 2);
  sqlite3_finalize(st);
  return out;
}

void Session::storeLift(const std::string &key, uint64_t addr,
                        const std::set<uint64_t> &deps,
                        const std::string &json) {
  std::string d = ",";
  for (uint64_t a : deps)
    d += std::to_string(a) + ",";
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db,
                     "INSERT OR REPLACE INTO lifts(key, addr, deps, json, mba)"
                     " VALUES(?,?,?,?,?)",
                     -1, &st, nullptr);
  sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(st, 2, int64_t(addr));
  sqlite3_bind_text(st, 3, d.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(st, 4, json.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(st, 5, mbaFlagsOf(json));
  sqlite3_step(st);
  sqlite3_finalize(st);
}

std::string Session::fileStamp(const std::string &path) { return service::fileStamp(path); }

std::optional<std::string> Session::cachedDebugImport(const std::string &identity,
                                                      const std::string &key) const {
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return std::nullopt;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "SELECT key, json FROM debug_import WHERE identity=?", -1, &st, nullptr);
  sqlite3_bind_text(st, 1, identity.c_str(), -1, SQLITE_TRANSIENT);
  std::optional<std::string> out;
  if (sqlite3_step(st) == SQLITE_ROW) {
    const char *k = reinterpret_cast<const char *>(sqlite3_column_text(st, 0));
    if (k && key == k) {
      const void *b = sqlite3_column_blob(st, 1);
      int n = sqlite3_column_bytes(st, 1);
      out = std::string(static_cast<const char *>(b ? b : ""), size_t(n));
    }
  }
  sqlite3_finalize(st);
  return out;
}

void Session::storeDebugImport(const std::string &identity, const std::string &key,
                               const std::string &json) {
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO debug_import VALUES(?,?,?)", -1, &st, nullptr);
  sqlite3_bind_text(st, 1, identity.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(st, 2, key.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_blob(st, 3, json.data(), int(json.size()), SQLITE_TRANSIENT);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

void Session::clearLifts() {
  std::lock_guard<std::mutex> g(dbMu);
  if (db)
    dbExec("DELETE FROM lifts;");
}

void Session::setDataType(uint64_t addr, unsigned size) {
  if (size == kStringType) {
    // UTF-16 when it starts like one ("a\0b\0").
    auto img = image();
    for (const auto &sg : img->segments())
      if (addr >= sg.addr && addr + 4 <= sg.addr + sg.bytes.size()) {
        const uint8_t *p = sg.bytes.data() + (addr - sg.addr);
        if (p[0] >= 0x20 && p[0] < 0x7f && p[1] == 0 && p[2] >= 0x20 &&
            p[2] < 0x7f && p[3] == 0)
          size = kWideStringType;
      }
  }
  if (size != 0 && size != 1 && size != 2 && size != 4 && size != 8 &&
      size != kStringType && size != kWideStringType && size != kCodeType)
    return;
  setDataTypes({{addr, size}});
}

void Session::setDataTypes(const std::vector<std::pair<uint64_t, unsigned>> &items) {
  {
    std::lock_guard<std::mutex> g(mu);
    for (auto [addr, size] : items)
      if (!size)
        userDataTypes.erase(addr);
      else
        userDataTypes[addr] = size;
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  dbExec("BEGIN;");
  for (auto [addr, size] : items) {
    sqlite3_stmt *st = nullptr;
    if (!size) {
      sqlite3_prepare_v2(db, "DELETE FROM data_types WHERE addr=?", -1, &st, nullptr);
      sqlite3_bind_int64(st, 1, int64_t(addr));
    } else {
      sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO data_types VALUES(?,?)", -1, &st, nullptr);
      sqlite3_bind_int64(st, 1, int64_t(addr));
      sqlite3_bind_int64(st, 2, int64_t(size));
    }
    sqlite3_step(st);
    sqlite3_finalize(st);
  }
  dbExec("COMMIT;");
}

void Session::undefineCode(uint64_t addr, unsigned length) {
  std::vector<std::pair<uint64_t, unsigned>> items;
  for (unsigned k = 0; k < std::min(length, 16u); ++k)
    items.push_back({addr + k, 1});
  setDataTypes(items);
}

void Session::makeCode(uint64_t addr) {
  auto img = image();
  std::vector<std::pair<uint64_t, unsigned>> items{{addr, kCodeType}};
  // Along the fallthrough: user items the instructions cover go (the
  // first instruction's always; later ones while they lie on user bytes).
  uint64_t a = addr;
  for (unsigned n = 0; n < 256; ++n) {
    Insn in = disasm.decode(*img, a);
    if (!in.length || in.kind == Insn::Kind::Invalid)
      break;
    bool covered = false;
    {
      std::lock_guard<std::mutex> g(mu);
      for (auto it = userDataTypes.lower_bound(a); it != userDataTypes.end() && it->first < a + in.length; ++it)
        if (it->first != addr) {
          items.push_back({it->first, 0});
          covered = true;
        }
    }
    if (n && !covered)
      break;
    if (in.endsFlow())
      break;
    a += in.length;
  }
  setDataTypes(items);
}

std::optional<unsigned> Session::dataTypeAt(uint64_t addr) const {
  std::lock_guard<std::mutex> g(mu);
  auto it = userDataTypes.find(addr);
  if (it == userDataTypes.end())
    return std::nullopt;
  return it->second;
}

void Session::setComment(uint64_t addr, const std::string &text) {
  {
    std::lock_guard<std::mutex> g(mu);
    if (text.empty())
      userComments.erase(addr);
    else
      userComments[addr] = text;
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  if (text.empty()) {
    sqlite3_prepare_v2(db, "DELETE FROM comments WHERE addr=?", -1, &st,
                       nullptr);
    sqlite3_bind_int64(st, 1, int64_t(addr));
  } else {
    sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO comments VALUES(?,?)", -1,
                       &st, nullptr);
    sqlite3_bind_int64(st, 1, int64_t(addr));
    sqlite3_bind_text(st, 2, text.c_str(), -1, SQLITE_TRANSIENT);
  }
  sqlite3_step(st);
  sqlite3_finalize(st);
}

std::map<uint64_t, std::string> Session::names() const {
  std::lock_guard<std::mutex> g(mu);
  return userNames;
}

std::map<uint64_t, std::string> Session::comments() const {
  std::lock_guard<std::mutex> g(mu);
  return userComments;
}

std::string Session::extra(const std::string &key) const {
  std::lock_guard<std::mutex> g(mu);
  auto it = extras.find(key);
  return it == extras.end() ? "" : it->second;
}

void Session::setExtra(const std::string &key, const std::string &json) {
  {
    std::lock_guard<std::mutex> g(mu);
    extras[key] = json;
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO extra VALUES(?,?)", -1, &st,
                     nullptr);
  sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(st, 2, json.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_step(st);
  sqlite3_finalize(st);
}

//===----------------------------------------------------------------------===//
// Project database
//===----------------------------------------------------------------------===//

Session::~Session() {
  setTypeLibraryFor(&original, "");
  if (current)
    setTypeLibraryFor(current.get(), "");
  std::lock_guard<std::mutex> g(dbMu);
  if (db)
    sqlite3_close(db);
}

bool Session::dbExec(const char *sql) const {
  char *err = nullptr;
  if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    llvm::errs() << "database: " << (err ? err : "error") << "\n";
    sqlite3_free(err);
    return false;
  }
  return true;
}

void Session::openDatabase() {
  // The binary's content hash keys its annotations: the same bytes opened
  // under another path (an upload's temporary file, a re-dump) adopt them.
  std::string contentHash;
  if (auto buf = llvm::MemoryBuffer::getFile(filePath, /*IsText=*/false)) {
    auto h = llvm::SHA256::hash(
        llvm::arrayRefFromStringRef((*buf)->getBuffer()));
    contentHash = llvm::toHex(h, /*LowerCase=*/true);
  }
  dbPath = projectDatabasePath(filePath, contentHash);
  bool fresh = !llvm::sys::fs::exists(dbPath);
  if (sqlite3_open(dbPath.c_str(), &db) != SQLITE_OK) {
    llvm::errs() << dbPath << ": " << sqlite3_errmsg(db) << "\n";
    sqlite3_close(db);
    db = nullptr;
    return;
  }
  sqlite3_busy_timeout(db, 5000);
  dbExec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
         "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);"
         "CREATE TABLE IF NOT EXISTS names(addr INTEGER PRIMARY KEY, name TEXT);"
         "CREATE TABLE IF NOT EXISTS comments(addr INTEGER PRIMARY KEY, text TEXT);"
         "CREATE TABLE IF NOT EXISTS var_names(func INTEGER, var TEXT, name TEXT,"
         " PRIMARY KEY(func, var));"
         "CREATE TABLE IF NOT EXISTS data_types(addr INTEGER PRIMARY KEY, size INTEGER);"
         "CREATE TABLE IF NOT EXISTS user_functions(addr INTEGER PRIMARY KEY);"
         "CREATE TABLE IF NOT EXISTS discovered_functions(addr INTEGER PRIMARY KEY,"
         " end INTEGER, insns INTEGER, source TEXT, noreturn INTEGER);"
         "CREATE TABLE IF NOT EXISTS lifts(key TEXT PRIMARY KEY, addr INTEGER,"
         " deps TEXT, json TEXT);"
         "CREATE TABLE IF NOT EXISTS extra(key TEXT PRIMARY KEY, json TEXT);"
         "CREATE TABLE IF NOT EXISTS debug_import(identity TEXT PRIMARY KEY,"
         " key TEXT, json BLOB);"
         "CREATE TABLE IF NOT EXISTS summaries(conv INTEGER, state INTEGER,"
         " addr INTEGER, int_args INTEGER, fp_args INTEGER, stack_args INTEGER,"
         " returns_rax INTEGER, complete INTEGER, source TEXT,"
         " PRIMARY KEY(conv, state, addr));");
  if (!contentHash.empty()) {
    setExtra("content_sha256", contentHash);
    service::recordContentHash(dbPath, contentHash);
  }
  // MBA flags of each stored lift (mbaFlagsOf), for the function tags;
  // filled from the stored JSON for databases of earlier versions.
  {
    bool hasMba = false;
    sqlite3_stmt *ci = nullptr;
    sqlite3_prepare_v2(db, "PRAGMA table_info(lifts)", -1, &ci, nullptr);
    while (sqlite3_step(ci) == SQLITE_ROW)
      if (const unsigned char *n = sqlite3_column_text(ci, 1))
        hasMba |= std::string(reinterpret_cast<const char *>(n)) == "mba";
    sqlite3_finalize(ci);
    if (!hasMba)
      dbExec("ALTER TABLE lifts ADD COLUMN mba INTEGER;");
  }
  {
    std::vector<std::pair<std::string, int>> fill;
    sqlite3_stmt *st = nullptr;
    sqlite3_prepare_v2(db, "SELECT key, json FROM lifts WHERE mba IS NULL", -1,
                       &st, nullptr);
    while (sqlite3_step(st) == SQLITE_ROW) {
      const char *k = reinterpret_cast<const char *>(sqlite3_column_text(st, 0));
      const char *j = reinterpret_cast<const char *>(sqlite3_column_text(st, 1));
      fill.push_back({k ? k : "", mbaFlagsOf(j ? j : "")});
    }
    sqlite3_finalize(st);
    for (auto &[k, f] : fill) {
      sqlite3_prepare_v2(db, "UPDATE lifts SET mba=? WHERE key=?", -1, &st,
                         nullptr);
      sqlite3_bind_int(st, 1, f);
      sqlite3_bind_text(st, 2, k.c_str(), -1, SQLITE_TRANSIENT);
      sqlite3_step(st);
      sqlite3_finalize(st);
    }
  }
  // Derived data (summaries, stored lifts) belongs to the exact bytes and
  // to the Kraftwerk build that computed it: drop it when either changed.
  // User annotations (names, comments, types, functions) stay.
  auto stampOf = [](const std::string &path) { return fileStamp(path); };
  // Stored lifts and summaries stay valid while the binary, the Kraftwerk
  // version and the format of stored lifts stay the same (not tied to the
  // executable: a rebuild must not throw away every stored lift; F5 lifts
  // again). Bump kLiftFormat when lifter output changes in a way stored
  // results must not survive.
  constexpr int kLiftFormat = 68; // 2: platform type libraries; 3: PLT aliases, mangling sizes; 4: record objects at variable indexes; 5: user types, declared stack objects; 6: debug info (names, types, prototypes); 7: debug variables, PLT callee summaries, overwritten stores, wide vectors; 9: types of temporaries, parameter and return types from library calls; 10: the optimized IR names values after the C variables; 11: copy-only variable keys, own parameters passed on, variadic -mno-sse, Win64, Apple arm64; 12: variadic import arguments from formats, Win64 positions, call stack reads include the return address; 13: KUSER_SHARED_DATA (SharedUserData->Field), union members by access width; 14: loops computed at lift time, registers read after calls as opaque values, TEB/PEB fields; 15: code addresses chosen as call targets print as functions; 16: returning blocks copied per call target (direct calls); 17: sums whose stack-pointer terms cancel fold (table loads); 18: switch defaults are exits when nothing else exits; 19: calls through a choice of two code addresses split into an if, field-named variables are identifiers; 20: lane-wise selects and int/float conversions of vectors; 21: typed indirect calls, half, literal structs, reductions, wider intrinsics, lane-truncated narrow arithmetic; 22: named data (RTTI vftables) stored, returned or passed as values; 23: virtual calls RTTI resolves, `this` of C++ classes with fields; 24: code addresses stored, passed or returned print as functions; 25: zero writable globals dereferenced as pointers are not folded in snapshots; 26: strings at named data addresses print as literals; 27: calls with a pushed return address, unflattening, image base from the PEB; 28: devirtualization through calls that never return, unused rdtsc dropped; 29: devirtualization through virtual branches on merged flags, bits of stack addresses; 30: virtual loops and recursion, virtual flags kept in memory, pop to an address based on rsp; 31: returns shared by jumps and calls, registers read after a call keep their value before it; 32: virtual machines with their context in a global, overwritten context stores dropped; 33: callee-saved registers a local callee changes are not carried across its calls; 34: devirtualization: stack addresses exact by the alignment at entry, stores to one of a few image addresses; 35: devirtualization: branches the path decides, junk under the branches taken; 36: devirtualization: store addresses with many inputs proven before globals are forgotten; 37: devirtualization: overlapping branches joined, known bits of a part read at its own offset, values by two conditions; 38: devirtualization: virtual loops that go on at one of two merged addresses; 39: devirtualization: limits that grow, bytecode told apart by its whole address; 40: devirtualization: flags of the stack pointer; 41: devirtualization: store addresses that many nested decisions choose; 42: registers a callee reads against its convention are passed to it; 43: devirtualization: stores into arrays on the stack, indexed by a counter; 44: devirtualization: machines that read their code with wide loads, stack addresses as control values, calls that keep the caller's stack; 45: devirtualization: ways told apart until they are needed, stack addresses by a condition in memory; 46: AArch64 literal pools and jump tables in writable code, privileged system registers; 47: AArch64 strings kept with the code print as literals, unaligned addresses are no functions; 48: ELF files packed in firmware mapped at addresses of their own; 49: the optimized IR's own stack cut to what is used, its slots named; 50: registers an unknown callee leaves behind are no arguments of the next call; 51: results in two registers (rax:rdx, x0:x1); 52: tail calls get no registers an earlier call left behind; 53: floating-point results from the machine code, structs in several registers, arguments passed on, classes of objects; 54: classes of objects in fields and returned by calls; 55: classes returned through memory where the name does not tell (System V); 56: a lift does not depend on lifts before it or on threads (provisional summaries, registers callees use against the convention); 57: calls through GOT slots of the image's own functions (-fno-plt) are in the call graph, those of imports that do not return end the path; 58: the same on AArch64 and in PE files; 59: AArch64 variadic functions and what their calls pass, formats of functions of the image; 60: arguments handed on through more than two calls; 61: arguments handed on through function pointers; 62: registers that hold junk on some way are no arguments of a call; 63: vector registers that clear or copy structures on x86-64 neither; 64: merged stack addresses named, so a tail call through a merged stack pointer is recognised; 65: the lift footer names the image base; 66: a jump table over a proven index range is complete, so it keeps no unresolved default; 67: the partial-lift warning counts only the function's own code; 68: the footer's image base is that of the embedded ELF file that holds the function
  std::string stamp = stampOf(filePath) + "|" + kraftwerk::kVersion + "|lift-format " + std::to_string(kLiftFormat);
  std::string old;
  {
    sqlite3_stmt *st = nullptr;
    sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key='file'", -1, &st,
                       nullptr);
    if (sqlite3_step(st) == SQLITE_ROW)
      old = reinterpret_cast<const char *>(sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
  }
  if (!old.empty() && old != stamp)
    dbExec("DELETE FROM summaries; DELETE FROM lifts;");
  {
    sqlite3_stmt *st = nullptr;
    sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO meta VALUES('file', ?)", -1,
                       &st, nullptr);
    sqlite3_bind_text(st, 1, stamp.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
  }

  auto text = [](sqlite3_stmt *st, int i) {
    const unsigned char *t = sqlite3_column_text(st, i);
    return t ? std::string(reinterpret_cast<const char *>(t)) : std::string();
  };
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db, "SELECT addr, name FROM names", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    userNames[uint64_t(sqlite3_column_int64(st, 0))] = text(st, 1);
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT addr, text FROM comments", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    userComments[uint64_t(sqlite3_column_int64(st, 0))] = text(st, 1);
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT func, var, name FROM var_names", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    userVarNames[uint64_t(sqlite3_column_int64(st, 0))][text(st, 1)] = text(st, 2);
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT addr FROM user_functions", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    userFunctions.insert(uint64_t(sqlite3_column_int64(st, 0)));
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT addr, end, insns, source, noreturn FROM discovered_functions", -1, &st,
                     nullptr);
  while (sqlite3_step(st) == SQLITE_ROW) {
    DiscoveredFunction f;
    f.addr = uint64_t(sqlite3_column_int64(st, 0));
    f.end = uint64_t(sqlite3_column_int64(st, 1));
    f.instructions = unsigned(sqlite3_column_int64(st, 2));
    std::string src = text(st, 3);
    for (FunctionSource k : {FunctionSource::Seed, FunctionSource::EhFrame, FunctionSource::Guard, FunctionSource::Call,
                             FunctionSource::Pointer, FunctionSource::Prologue, FunctionSource::Jump})
      if (src == functionSourceName(k))
        f.source = k;
    f.noReturn = sqlite3_column_int64(st, 4) != 0;
    discovered[f.addr] = f;
  }
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT addr, size FROM data_types", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    userDataTypes[uint64_t(sqlite3_column_int64(st, 0))] =
        unsigned(sqlite3_column_int64(st, 1));
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db, "SELECT key, json FROM extra", -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW)
    extras[text(st, 0)] = text(st, 1);
  sqlite3_finalize(st);
  sqlite3_prepare_v2(db,
                     "SELECT conv, state, addr, int_args, fp_args, stack_args,"
                     " returns_rax, complete, source FROM summaries",
                     -1, &st, nullptr);
  while (sqlite3_step(st) == SQLITE_ROW) {
    CallSummary c;
    c.intArgs = unsigned(sqlite3_column_int(st, 3));
    c.fpArgs = unsigned(sqlite3_column_int(st, 4));
    c.stackArgs = unsigned(sqlite3_column_int(st, 5));
    // returns_rax: 0 nothing, 1 rax, 2 a 64-bit pair (r0:r1, eax:edx),
    // 32/64/128 float/double/vector in xmm0, + 1 with rax as well, + 2 per
    // further vector register.
    int ret = sqlite3_column_int(st, 6);
    c.returnsRax = ret == 1 || ret == 2;
    c.returnsPair = ret == 2;
    if (ret >= 32) {
      c.returnsRax = ret & 1;
      c.fpRegs = 1 + unsigned(ret >> 1 & 3);
      c.returnsFP = unsigned(ret) & ~7u;
    }
    int flags = sqlite3_column_int(st, 7); // 1 complete, 2 variadic, 4 provisional, bits 8-11 Win64 float positions, 12-27 alsoReads
    c.complete = flags & 1;
    c.variadic = flags & 2;
    c.provisional = flags & 4;
    c.winFloatPositions = unsigned(flags >> 8) & 0xf;
    c.alsoReads = unsigned(flags >> 12) & 0xffff;
    c.source = text(st, 8);
    sums[{sqlite3_column_int(st, 0), int64_t(sqlite3_column_int64(st, 1))}]
        [uint64_t(sqlite3_column_int64(st, 2))] = c;
  }
  sqlite3_finalize(st);
  if (fresh)
    importLegacyJson();
}

/// Names and comments from the JSON sidecar of earlier versions.
void Session::importLegacyJson() {
  auto buf = llvm::MemoryBuffer::getFile(filePath + ".kraftwerk.json");
  if (!buf)
    return;
  auto v = llvm::json::parse((*buf)->getBuffer());
  if (!v) {
    llvm::consumeError(v.takeError());
    return;
  }
  const llvm::json::Object *root = v->getAsObject();
  if (!root)
    return;
  auto readMap = [&](llvm::StringRef key, bool names) {
    if (const llvm::json::Object *o = root->getObject(key))
      for (auto &[k, val] : *o) {
        uint64_t a;
        llvm::StringRef ks = k;
        ks.consume_front("0x");
        if (!ks.getAsInteger(16, a))
          if (auto str = val.getAsString()) {
            if (names)
              setName(a, str->str());
            else
              setComment(a, str->str());
          }
      }
  };
  readMap("names", true);
  readMap("comments", false);
  if (const llvm::json::Object *o = root->getObject("extra"))
    for (auto &[k, val] : *o) {
      std::string t;
      llvm::raw_string_ostream os(t);
      os << val;
      setExtra(k.str(), t);
    }
}

std::optional<CallSummary> Session::summary(x86::Convention conv,
                                            uint64_t addr) const {
  std::lock_guard<std::mutex> g(mu);
  auto it = sums.find({int(conv), imageState});
  if (it == sums.end())
    return std::nullopt;
  auto s = it->second.find(addr);
  if (s == it->second.end() || s->second.provisional)
    return std::nullopt;
  return s->second;
}

std::map<uint64_t, CallSummary> Session::summaries(x86::Convention conv) const {
  std::lock_guard<std::mutex> g(mu);
  auto it = sums.find({int(conv), imageState});
  return it == sums.end() ? std::map<uint64_t, CallSummary>{} : it->second;
}

void Session::setSummaries(
    x86::Convention conv,
    const std::vector<std::pair<uint64_t, CallSummary>> &given) {
  std::vector<std::pair<uint64_t, CallSummary>> list;
  int64_t state;
  {
    std::lock_guard<std::mutex> g(mu);
    state = imageState;
    auto &m = sums[{int(conv), state}];
    for (auto &[a, c] : given) {
      auto old = m.find(a);
      if (c.provisional && old != m.end() && (!old->second.provisional || old->second == c))
        continue;
      m[a] = c;
      list.push_back({a, c});
    }
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (!db || list.empty())
    return;
  dbExec("BEGIN;");
  sqlite3_stmt *st = nullptr;
  sqlite3_prepare_v2(db,
                     "INSERT OR REPLACE INTO summaries VALUES(?,?,?,?,?,?,?,?,?)",
                     -1, &st, nullptr);
  for (auto &[a, c] : list) {
    sqlite3_bind_int(st, 1, int(conv));
    sqlite3_bind_int64(st, 2, state);
    sqlite3_bind_int64(st, 3, int64_t(a));
    sqlite3_bind_int(st, 4, int(c.intArgs));
    sqlite3_bind_int(st, 5, int(c.fpArgs));
    sqlite3_bind_int(st, 6, int(c.stackArgs));
    sqlite3_bind_int(st, 7, c.returnsFP    ? int(c.returnsFP | (c.returnsRax ? 1 : 0) | (c.fpRegs - 1) << 1)
                            : c.returnsRax ? (c.returnsPair ? 2 : 1)
                                           : 0);
    sqlite3_bind_int(st, 8, (c.complete ? 1 : 0) | (c.variadic ? 2 : 0) | (c.provisional ? 4 : 0) |
                                int((c.winFloatPositions & 0xf) << 8) |
                                int((c.alsoReads & 0xffff) << 12));
    sqlite3_bind_text(st, 9, c.source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_reset(st);
  }
  sqlite3_finalize(st);
  dbExec("COMMIT;");
}

std::optional<CallSummary> Session::rememberedSummary(const SummaryKey &key,
                                                      const SummaryLookup &lookup) const {
  std::vector<SummaryTrace> traces;
  {
    std::lock_guard<std::mutex> g(mu);
    auto it = summaryTraces.find({imageState, key});
    if (it == summaryTraces.end())
      return std::nullopt;
    traces = it->second;
  }
  for (const SummaryTrace &t : traces)
    if (llvm::all_of(t.seen, [&](auto &s) { return lookup(s.first) == s.second; }))
      return t.result;
  return std::nullopt;
}

void Session::rememberSummary(const SummaryKey &key, SummaryTrace trace, uint64_t generation) {
  std::lock_guard<std::mutex> g(mu);
  if (generation != summaryGen)
    return; // types changed meanwhile
  constexpr size_t kMaxTraces = 4;
  auto &v = summaryTraces[{imageState, key}];
  if (v.size() >= kMaxTraces)
    v.erase(v.begin());
  v.push_back(std::move(trace));
}

uint64_t Session::summaryGeneration() const {
  std::lock_guard<std::mutex> g(mu);
  return summaryGen;
}

void Session::clearSummaries() {
  {
    std::lock_guard<std::mutex> g(mu);
    sums.erase({0, imageState});
    sums.erase({1, imageState});
    sums.erase({2, imageState});
    summaryTraces.clear();
    ++summaryGen;
  }
  std::lock_guard<std::mutex> g(dbMu);
  if (db)
    dbExec("DELETE FROM summaries;");
}

//===----------------------------------------------------------------------===//
// Indexes
//===----------------------------------------------------------------------===//

void Session::buildFunctions() {
  if (functionsBuilt)
    return;
  auto img = image();
  funcs.clear();
  auto starts = std::make_shared<std::unordered_set<uint64_t>>(
      img->functions().begin(), img->functions().end());
  // Walks in parallel waves: the known starts, then the direct call
  // targets the previous wave found (stripped binaries know only their
  // entry point), closed over the call graph.
  std::set<uint64_t> known;
  std::vector<uint64_t> wave;
  auto want = [&](uint64_t a) {
    if (known.insert(a).second)
      wave.push_back(a);
  };
  for (uint64_t a : img->functions())
    want(a);
  // Function starts from debug info (their extents are exact).
  auto layer = debugLayer();
  if (layer)
    for (const DebugImport::Symbol &sym : layer->imp->symbols)
      if (sym.isFunction && img->isExecutable(sym.addr))
        want(sym.addr);
  // User-named addresses and functions the user defined (p) that are not
  // known starts count as functions.
  std::set<uint64_t> extra;
  for (auto &[a, n] : names())
    extra.insert(a);
  {
    std::lock_guard<std::mutex> g(mu);
    extra.insert(userFunctions.begin(), userFunctions.end());
  }
  for (uint64_t a : extra)
    if (img->isExecutable(a))
      want(a);
  // Function discovery's starts (exact extents set below).
  std::map<uint64_t, DiscoveredFunction> disc;
  {
    std::lock_guard<std::mutex> g(mu);
    disc = discovered;
  }
  for (auto &[a, f] : disc)
    if (img->isExecutable(a))
      want(a);
  unsigned nt = std::max(1u, std::min(16u, std::thread::hardware_concurrency()));
  while (!wave.empty() && funcs.size() < 500000) {
    std::vector<FunctionInfo> got(wave.size());
    std::vector<std::vector<uint64_t>> calls(wave.size());
    std::atomic<size_t> next{0};
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < std::min<size_t>(nt, wave.size()); ++t)
      ts.emplace_back([&] {
        for (size_t i; (i = next.fetch_add(1)) < wave.size();) {
          FunctionExtent ext = disasm.walk(*img, wave[i], 5000, /*detectTags=*/true);
          FunctionInfo &f = got[i];
          f.addr = wave[i];
          f.size = ext.end - wave[i];
          f.instructions = unsigned(ext.instructions.size());
          f.name = displayName(wave[i]);
          f.tags = std::move(ext.tags);
          calls[i].assign(ext.calls.begin(), ext.calls.end());
        }
      });
    for (auto &t : ts)
      t.join();
    wave.clear();
    for (size_t i = 0; i < got.size(); ++i) {
      funcs.push_back(std::move(got[i]));
      for (uint64_t c : calls[i])
        if (img->isExecutable(c)) {
          want(c);
          starts->insert(c);
        }
    }
  }
  llvm::sort(funcs, [](auto &x, auto &y) { return x.addr < y.addr; });
  // Discovery's extents know noreturn calls and jump tables.
  for (FunctionInfo &f : funcs)
    if (auto it = disc.find(f.addr); it != disc.end() && it->second.end > f.addr) {
      f.size = it->second.end - f.addr;
      f.instructions = it->second.instructions;
    }
  if (layer)
    for (FunctionInfo &f : funcs)
      if (auto it = layer->byAddr.find(f.addr); it != layer->byAddr.end()) {
        const DebugImport::Symbol &sym = layer->imp->symbols[it->second];
        if (sym.isFunction && sym.size)
          f.size = sym.size;
      }
  walks = {nullptr, std::move(starts)};
  if (!disc.empty()) {
    std::vector<DiscoveredFunction> found;
    for (auto &[a, f] : disc)
      found.push_back(f);
    walks.walker = std::make_shared<FunctionWalker>(*img, found);
  }
  functionsBuilt = true;
}

FunctionExtent Session::extentOf(uint64_t start, unsigned maxInstructions) {
  Walks w;
  {
    std::lock_guard<std::mutex> g(indexMu);
    buildFunctions();
    w = walks;
  }
  return walkWith(w, start, maxInstructions);
}

FunctionExtent Session::walkWith(const Walks &w, uint64_t start, unsigned maxInstructions) {
  auto img = image();
  if (w.walker)
    return w.walker->walk(*img, disasm, start, maxInstructions);
  return disasm.walk(*img, start, maxInstructions, /*detectTags=*/false, w.callStarts.get());
}

std::vector<DiscoveredFunction> Session::discoverFunctions(const DiscoveryOptions &opts,
                                                           DiscoveryProgress *progress) {
  auto img = image();
  std::vector<std::pair<uint64_t, FunctionSource>> seeds;
  if (opts.entryOnly) {
    if (img->entryPoint())
      seeds.push_back({img->entryPoint(), FunctionSource::Seed});
    for (const BinaryImage::Export &e : img->exports())
      if (e.addr)
        seeds.push_back({e.addr, FunctionSource::Seed});
    DiscoveryOptions o = opts;
    o.ehFrame = false;
    return kraftwerk::service::discoverFunctions(*img, disasm, seeds, o, progress); // not stored
  }
  for (uint64_t a : img->functions())
    seeds.push_back({a, FunctionSource::Seed});
  if (auto layer = debugLayer())
    for (const DebugImport::Symbol &sym : layer->imp->symbols)
      if (sym.isFunction)
        seeds.push_back({sym.addr, FunctionSource::Seed});
  {
    std::lock_guard<std::mutex> g(mu);
    for (uint64_t a : userFunctions)
      seeds.push_back({a, FunctionSource::Seed});
  }
  for (auto &[a, n] : names())
    if (img->isExecutable(a))
      seeds.push_back({a, FunctionSource::Seed});
  std::vector<DiscoveredFunction> found = kraftwerk::service::discoverFunctions(*img, disasm, seeds, opts, progress);
  if (progress && progress->cancel)
    return found;
  {
    std::lock_guard<std::mutex> g(mu);
    discovered.clear();
    for (const DiscoveredFunction &f : found)
      discovered[f.addr] = f;
  }
  {
    std::lock_guard<std::mutex> g(dbMu);
    if (db) {
      dbExec("BEGIN; DELETE FROM discovered_functions;");
      sqlite3_stmt *st = nullptr;
      sqlite3_prepare_v2(db, "INSERT INTO discovered_functions VALUES(?,?,?,?,?)", -1, &st, nullptr);
      for (const DiscoveredFunction &f : found) {
        sqlite3_bind_int64(st, 1, int64_t(f.addr));
        sqlite3_bind_int64(st, 2, int64_t(f.end));
        sqlite3_bind_int64(st, 3, int64_t(f.instructions));
        sqlite3_bind_text(st, 4, functionSourceName(f.source), -1, SQLITE_STATIC);
        sqlite3_bind_int64(st, 5, f.noReturn ? 1 : 0);
        sqlite3_step(st);
        sqlite3_reset(st);
      }
      sqlite3_finalize(st);
      dbExec("COMMIT;");
    }
  }
  std::lock_guard<std::mutex> g(indexMu);
  functionsBuilt = xrefsBuilt = false;
  return found;
}

std::vector<DiscoveredFunction> Session::discoveredFunctions() {
  std::lock_guard<std::mutex> g(mu);
  std::vector<DiscoveredFunction> out;
  for (auto &[a, f] : discovered)
    out.push_back(f);
  return out;
}

std::optional<FunctionInfo> Session::createFunction(uint64_t addr) {
  auto img = image();
  if (!img->isExecutable(addr))
    return std::nullopt;
  {
    std::lock_guard<std::mutex> g(mu);
    userFunctions.insert(addr);
  }
  {
    std::lock_guard<std::mutex> g(dbMu);
    if (db) {
      sqlite3_stmt *st = nullptr;
      sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO user_functions VALUES(?)",
                         -1, &st, nullptr);
      sqlite3_bind_int64(st, 1, int64_t(addr));
      sqlite3_step(st);
      sqlite3_finalize(st);
    }
  }
  std::lock_guard<std::mutex> g(indexMu);
  auto find = [&](uint64_t a) -> FunctionInfo * {
    auto it = std::lower_bound(funcs.begin(), funcs.end(), a,
                               [](const FunctionInfo &f, uint64_t x) { return f.addr < x; });
    return it != funcs.end() && it->addr == a ? &*it : nullptr;
  };
  if (!functionsBuilt) {
    buildFunctions(); // includes userFunctions
    if (FunctionInfo *f = find(addr))
      return *f;
    return std::nullopt;
  }
  if (FunctionInfo *f = find(addr))
    return *f;
  // Only what is new (a full rebuild walks every function of the image:
  // seconds on a large dump, with every index request waiting): the new
  // function and the direct call targets it reaches that are not known.
  std::vector<FunctionInfo> added;
  std::set<uint64_t> seen{addr};
  std::vector<uint64_t> work{addr};
  while (!work.empty() && added.size() < 10000) {
    uint64_t a = work.back();
    work.pop_back();
    FunctionExtent ext = disasm.walk(*img, a, 5000, /*detectTags=*/true);
    FunctionInfo f;
    f.addr = a;
    f.size = ext.end - a;
    f.instructions = unsigned(ext.instructions.size());
    f.name = displayName(a);
    f.tags = std::move(ext.tags);
    added.push_back(std::move(f));
    for (uint64_t c : ext.calls)
      if (img->isExecutable(c) && !find(c) && seen.insert(c).second)
        work.push_back(c);
  }
  if (auto layer = debugLayer())
    for (FunctionInfo &f : added)
      if (auto it = layer->byAddr.find(f.addr); it != layer->byAddr.end()) {
        const DebugImport::Symbol &sym = layer->imp->symbols[it->second];
        if (sym.isFunction && sym.size)
          f.size = sym.size;
      }
  llvm::sort(added, [](auto &x, auto &y) { return x.addr < y.addr; });
  size_t old = funcs.size();
  funcs.insert(funcs.end(), added.begin(), added.end());
  std::inplace_merge(funcs.begin(), funcs.begin() + old, funcs.end(),
                     [](auto &x, auto &y) { return x.addr < y.addr; });
  if (xrefsBuilt) {
    std::set<uint64_t> touched;
    for (const FunctionInfo &f : added)
      addXrefsOf(f, walks, &touched);
    for (uint64_t t : touched)
      sortXrefs(xrefs[t]);
  }
  if (FunctionInfo *f = find(addr))
    return *f;
  return std::nullopt;
}

std::vector<FunctionInfo> Session::functions() {
  std::lock_guard<std::mutex> g(indexMu);
  buildFunctions();
  return funcs;
}

std::optional<uint64_t> Session::functionContaining(uint64_t addr) {
  std::lock_guard<std::mutex> g(indexMu);
  buildFunctions();
  auto it = std::upper_bound(
      funcs.begin(), funcs.end(), addr,
      [](uint64_t a, const FunctionInfo &f) { return a < f.addr; });
  // Walk back a few entries: extents can overlap (shared tails).
  auto img = image();
  for (int i = 0; i < 8 && it != funcs.begin(); ++i) {
    --it;
    if (addr < it->addr || addr >= it->addr + std::max<uint64_t>(it->size, 1))
      continue;
    // A sparse extent (a tail jump far away: obfuscated thunks span
    // megabytes with a few dozen instructions) holds only what its walk
    // reaches.
    if (it->size > uint64_t(it->instructions) * 16 + 64) {
      FunctionExtent ext = walkWith(walks, it->addr, 5000);
      auto at = ext.instructions.upper_bound(addr);
      if (at == ext.instructions.begin())
        continue;
      --at;
      if (addr - *at >= std::max(1u, disasm.decode(*img, *at).length))
        continue;
    }
    return it->addr;
  }
  return std::nullopt;
}

/// The references from one function's code into `xrefs` (unsorted; the
/// targets it touched in `touched`). Caller holds indexMu.
void Session::addXrefsOf(const FunctionInfo &f, const Walks &w, std::set<uint64_t> *touched,
                         std::map<uint64_t, std::vector<Xref>> *into,
                         std::map<uint64_t, std::vector<StoreXref>> *storesInto) {
  auto img = image();
  bool a64 = img->arch() == BinaryImage::Arch::AArch64;
  auto mapped = [&](uint64_t t) { return !img->bytesAt(t).empty(); };
  std::map<uint64_t, std::vector<Xref>> &dst = into ? *into : xrefs;
  std::map<uint64_t, std::vector<StoreXref>> &sdst = storesInto ? *storesInto : stores;
  auto add = [&](uint64_t to, Xref x) {
    dst[to].push_back(x);
    if (touched)
      touched->insert(to);
  };
  {
    FunctionExtent ext = walkWith(w, f.addr, 20000);
    // What a walk that runs on past the function's end reaches (code no
    // function is known for) refers too, but is not this function's.
    std::set<uint64_t> code = disasm.walk(*img, f.addr, 5000).instructions;
    code.insert(ext.instructions.begin(), ext.instructions.end());
    for (auto &[from, to] : ext.tableEdges)
      add(to, {from, f.addr, XrefKind::Jump, true});
    // AArch64: adrp gives a page; the add / ldr / str with an offset on the
    // same register that follows gives the address (string and global
    // references). Per function, in address order: an index for xrefs, not
    // a data-flow analysis.
    // What each register holds: a page (adrp) and, after an add or an adr, a
    // full address.
    std::map<std::string, uint64_t> pages, regAddr;
    std::vector<Insn> insns;
    insns.reserve(code.size());
    for (uint64_t a : code)
      insns.push_back(disasm.decode(*img, a));
    // Stores to a constant slot or into a table at one, and whether they store a code address (a
    // registered callback). Here every path has to agree (ConstRegsA64): a
    // wrong slot would name a wrong target for a call through it.
    if (a64)
      ConstRegsA64::run(insns, ext, [&](const Insn &in, const ConstRegsA64::State &st) {
        llvm::StringRef mn = in.mnemonic;
        if (!mn.starts_with("str"))
          return;
        auto slot = ConstRegsA64::accessed(in, st);
        if (!slot)
          return;
        llvm::StringRef src = llvm::StringRef(in.text).split(' ').second.split(',').first.trim();
        std::vector<uint64_t> values;
        if (auto v = st.get(src); mn == "str" && v.kind == ConstRegsA64::Value::Kind::Address && !v.indexed)
          for (unsigned i = 0; i < v.n; ++i)
            if (v.at[i] % 4 == 0 && img->isExecutable(v.at[i]))
              values.push_back(v.at[i]);
        unsigned width = mn == "strb" ? 1 : mn == "strh" ? 2 : src.starts_with("w") ? 4 : 8;
        sdst[slot->at].push_back({in.addr, ext.instructions.count(in.addr) ? f.addr : 0, std::move(values),
                                  width, slot->indexed});
      });
    for (const Insn &in : insns) {
      const uint64_t a = in.addr;
      const uint64_t owner = ext.instructions.count(a) ? f.addr : 0;
      if (in.target) {
        // An AArch64 adr has a target too: an address taken, not a jump.
        XrefKind k = a64 && llvm::StringRef(in.text).starts_with("adr") ? XrefKind::Data
                     : in.kind == Insn::Kind::Call                      ? XrefKind::Call
                                                                        : XrefKind::Jump;
        add(*in.target, {a, owner, k});
      }
      // Through a GOT slot that holds a function of the image (-fno-plt).
      if ((in.kind == Insn::Kind::IndirectCall || in.kind == Insn::Kind::IndirectJump) && in.memRef)
        if (auto own = img->pltSlotTarget(*in.memRef))
          add(*own, {a, owner, in.kind == Insn::Kind::IndirectCall ? XrefKind::Call : XrefKind::Jump});
      if (a64) {
        llvm::StringRef t = in.text;
        llvm::StringRef mn = t.split(' ').first;
        llvm::SmallVector<llvm::StringRef, 4> ops;
        t.split(' ').second.split(ops, ',');
        for (llvm::StringRef &o : ops)
          o = o.trim();
        auto num = [](llvm::StringRef x, uint64_t &v) {
          x = x.trim().ltrim('#').rtrim(']');
          return !x.getAsInteger(0, v);
        };
        auto def = [&](llvm::StringRef r) { // r is overwritten: forget it
          pages.erase(r.str());
          regAddr.erase(r.str());
        };
        if (mn == "adrp" && in.memRef && !ops.empty()) {
          def(ops[0]);
          pages[ops[0].str()] = *in.memRef;
          continue;
        }
        if (mn == "adr" && in.target && !ops.empty()) {
          uint64_t v = *in.target;
          def(ops[0]);
          regAddr[ops[0].str()] = v;
          continue;
        }
        uint64_t off;
        if (mn == "add" && ops.size() == 3) {
          if (auto it = pages.find(ops[1].str()); it != pages.end() && num(ops[2], off)) {
            uint64_t r = it->second + off;
            if (mapped(r))
              add(r, {a, owner, XrefKind::Data});
            def(ops[0]);
            regAddr[ops[0].str()] = r;
            continue;
          }
          def(ops[0]);
          continue;
        }
        if ((mn.starts_with("ldr") || mn.starts_with("str")) && ops.size() >= 2 &&
            ops[1].starts_with("[")) {
          llvm::StringRef base = ops[1].drop_front().rtrim(']');
          uint64_t baseAddr;
          bool haveBase = false;
          if (auto it = regAddr.find(base.str()); it != regAddr.end())
            baseAddr = it->second, haveBase = true;
          else if (auto it = pages.find(base.str()); it != pages.end())
            baseAddr = it->second, haveBase = true;
          if (haveBase) {
            uint64_t slot = baseAddr + (ops.size() >= 3 && num(ops[2], off) ? off : 0);
            if (mapped(slot))
              add(slot, {a, owner, XrefKind::Data});
          }
          if (mn.starts_with("ldr"))
            def(ops[0]);
          continue;
        }
        if (in.memRef)
          add(*in.memRef, {a, owner, XrefKind::Data});
        if (!ops.empty() && !mn.starts_with("st") && !mn.starts_with("b") &&
            !mn.starts_with("cb") && !mn.starts_with("tb") &&
            !mn.starts_with("cmp") && !mn.starts_with("tst"))
          def(ops[0]); // the register was overwritten (cbz/tbz read it)
        continue;
      }
      if (in.memRef)
        add(*in.memRef, {a, owner, XrefKind::Data});
      if (in.absRef && mapped(*in.absRef))
        add(*in.absRef, {a, owner, XrefKind::Data});
    }
  }
}

/// By address, each store once: the one that knows its function, then the
/// one that knows what it writes.
static void sortStores(std::vector<StoreXref> &v) {
  llvm::sort(v, [](const StoreXref &x, const StoreXref &y) {
    return std::make_tuple(x.from, x.function == 0, x.values.empty()) <
           std::make_tuple(y.from, y.function == 0, y.values.empty());
  });
  v.erase(std::unique(v.begin(), v.end(),
                      [](const StoreXref &x, const StoreXref &y) { return x.from == y.from; }),
          v.end());
}

void Session::sortXrefs(std::vector<Xref> &v) {
  // Of two from one instruction, the one that knows its function; of two
  // functions (shared code), the one that starts closest before it (one
  // behind it wraps around: last).
  llvm::sort(v, [](auto &x, auto &y) {
    return std::make_tuple(x.from, !x.function, x.kind, x.from - x.function) <
           std::make_tuple(y.from, !y.function, y.kind, y.from - y.function);
  });
  v.erase(std::unique(v.begin(), v.end(),
                      [](auto &x, auto &y) { return x.from == y.from; }),
          v.end());
}

void Session::buildXrefs() {
  if (xrefsBuilt)
    return;
  buildFunctions();
  buildStrings();
  std::vector<std::pair<uint64_t, uint64_t>> sa;
  sa.reserve(strs.size());
  for (const StringRefInfo &s : strs)
    sa.push_back({s.addr, s.addr + s.size()});
  xrefs = computeXrefs(funcs, walks, sa, &stores);
  xrefsBuilt = true;
  addIndirectEdges();
}

/// References of the AArch64 instructions in [from, to) of `sg`, whether a
/// function is known there or not (`function` 0; sortXrefs prefers the ones
/// that know theirs): adr, adrp + add, b and bl to one of `targets`
/// (sorted). Words inside `strings` (sorted ranges) are text: "...0" and
/// "...p" read as adr.
static void addWordXrefs(const BinaryImage::Segment &sg, size_t from, size_t to,
                         const std::vector<uint64_t> &targets,
                         const std::vector<std::pair<uint64_t, uint64_t>> &strings,
                         std::map<uint64_t, std::vector<Xref>> &out) {
  struct Page {
    uint64_t value = 0, at = 0;
    bool known = false;
  } pages[32];
  size_t o = from + (4 - (sg.addr + from) % 4) % 4;
  auto str = llvm::partition_point(
      strings, [&](const auto &s) { return s.second <= sg.addr + o; });
  for (; o + 4 <= to; o += 4) {
    const uint64_t a = sg.addr + o;
    while (str != strings.end() && str->second <= a)
      ++str;
    if (str != strings.end() && str->first < a + 4)
      continue;
    const uint32_t w = llvm::support::endian::read32le(sg.bytes.data() + o);
    const unsigned rd = w & 31, rn = w >> 5 & 31;
    uint64_t target = 0;
    XrefKind kind = XrefKind::Data;
    Page page; // what rd holds after this instruction
    if ((w & 0x1f000000) == 0x10000000) { // adr, adrp
      const int64_t imm =
          llvm::SignExtend64<21>((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3));
      if (w >> 31)
        page = {(a & ~uint64_t(0xfff)) + uint64_t(imm) * 4096, a, true};
      else
        target = a + uint64_t(imm);
    } else if ((w & 0xffc00000) == 0x91000000) { // add xd, xn, #imm
      if (pages[rn].known && a - pages[rn].at <= 64)
        target = pages[rn].value + (w >> 10 & 0xfff);
    } else if ((w & 0x7c000000) == 0x14000000) { // b, bl
      target = a + uint64_t(llvm::SignExtend64<26>(w & 0x3ffffff) * 4);
      kind = w >> 31 ? XrefKind::Call : XrefKind::Jump;
    }
    pages[rd] = page; // (a store does not write it: a reference less)
    if (target && llvm::binary_search(targets, target))
      out[target].push_back({a, 0, kind});
  }
}

std::map<uint64_t, std::vector<Xref>> Session::computeXrefs(const std::vector<FunctionInfo> &fs, const Walks &w,
                                                            const std::vector<std::pair<uint64_t, uint64_t>> &strings,
                                                            std::map<uint64_t, std::vector<StoreXref>> *storesOut) {
  unsigned n = std::max(1u, std::min(16u, std::thread::hardware_concurrency()));
  std::vector<std::map<uint64_t, std::vector<Xref>>> parts(n);
  std::vector<std::map<uint64_t, std::vector<StoreXref>>> storeParts(n);
  std::atomic<size_t> next{0};
  std::vector<std::thread> ts;
  for (unsigned t = 0; t < n; ++t)
    ts.emplace_back([&, t] {
      for (size_t i; (i = next.fetch_add(64)) < fs.size();)
        for (size_t j = i; j < std::min(fs.size(), i + 64); ++j)
          addXrefsOf(fs[j], w, nullptr, &parts[t], &storeParts[t]);
    });
  for (auto &t : ts)
    t.join();
  if (storesOut) {
    *storesOut = std::move(storeParts[0]);
    for (unsigned t = 1; t < n; ++t)
      for (auto &[slot, v] : storeParts[t]) {
        auto &d = (*storesOut)[slot];
        d.insert(d.end(), v.begin(), v.end());
      }
    // One store is reached by every walk that runs over it: keep it once,
    // crediting the function whose own code it is (nonzero), with a value if
    // any walk resolved one.
    for (auto &[slot, v] : *storesOut)
      sortStores(v);
  }
  // Pointers in data (aligned, pointer-sized) to a string or a function
  // start, in chunks of 1 MiB per thread.
  {
    auto img = image();
    const unsigned pb =
        img->pointerBytes();
    // AArch64 firmware mixes data with the code, and has code no function is
    // known for (exception vectors): executable segments are read too.
    const bool a64 = img->arch() == BinaryImage::Arch::AArch64;
    std::vector<uint64_t> targets;
    targets.reserve(strings.size() + fs.size());
    for (const auto &s : strings)
      targets.push_back(s.first);
    for (const FunctionInfo &f : fs)
      targets.push_back(f.addr);
    llvm::sort(targets);
    struct Chunk { const BinaryImage::Segment *sg; size_t from, to; };
    std::vector<Chunk> chunks;
    for (const BinaryImage::Segment &sg : img->segments())
      if (!sg.executable || a64)
        for (size_t o = 0; o < sg.bytes.size(); o += 1 << 20)
          chunks.push_back({&sg, o, std::min(sg.bytes.size(), o + (1 << 20))});
    std::atomic<size_t> nc{0};
    std::vector<std::thread> ds;
    for (unsigned t = 0; t < n; ++t)
      ds.emplace_back([&, t] {
        for (size_t c; (c = nc.fetch_add(1)) < chunks.size();) {
          const Chunk &k = chunks[c];
          const uint8_t *b = k.sg->bytes.data();
          uint64_t a0 = k.sg->addr;
          size_t start = (k.from + (pb - (a0 + k.from) % pb) % pb);
          for (size_t o = start; o + pb <= k.to; o += pb) {
            uint64_t v = 0;
            for (unsigned i = 0; i < pb; ++i)
              v |= uint64_t(b[o + i]) << (8 * i);
            if (v < 0x1000 || !std::binary_search(targets.begin(), targets.end(), v))
              continue;
            parts[t][v].push_back({a0 + o, 0, XrefKind::Data});
          }
          if (a64 && k.sg->executable)
            addWordXrefs(*k.sg, k.from, k.to, targets, strings, parts[t]);
        }
      });
    for (auto &t : ds)
      t.join();
  }
  std::map<uint64_t, std::vector<Xref>> out = std::move(parts[0]);
  for (unsigned t = 1; t < n; ++t)
    for (auto &[to, v] : parts[t]) {
      auto &d = out[to];
      d.insert(d.end(), v.begin(), v.end());
    }
  for (auto &[t, v] : out)
    sortXrefs(v);
  return out;
}

void Session::prepareXrefs() {
  prepareStrings();
  std::vector<FunctionInfo> fs;
  Walks w;
  std::vector<std::pair<uint64_t, uint64_t>> sa;
  {
    std::lock_guard<std::mutex> g(indexMu);
    if (xrefsBuilt)
      return;
    buildFunctions();
    buildStrings();
    fs = funcs;
    w = walks;
    sa.reserve(strs.size());
    for (const StringRefInfo &s : strs)
      sa.push_back({s.addr, s.addr + s.size()});
  }
  std::map<uint64_t, std::vector<StoreXref>> foundStores;
  auto found = computeXrefs(fs, w, sa, &foundStores);
  std::lock_guard<std::mutex> g(indexMu);
  if (xrefsBuilt || !functionsBuilt)
    return; // built meanwhile, or the functions changed: the next use builds
  xrefs = std::move(found);
  stores = std::move(foundStores);
  xrefsBuilt = true;
  addIndirectEdges();
}

std::vector<Xref> Session::xrefsTo(uint64_t addr) {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  auto it = xrefs.find(addr);
  return it == xrefs.end() ? std::vector<Xref>{} : it->second;
}

std::map<uint64_t, std::vector<IndirectTarget>> Session::indirectTargets(const FunctionExtent &ext) {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  return indirectTargetsLocked(ext);
}

std::map<uint64_t, std::vector<IndirectTarget>> Session::indirectTargetsLocked(const FunctionExtent &ext) {
  std::map<uint64_t, std::vector<IndirectTarget>> out;
  auto img = image();
  if (img->arch() != BinaryImage::Arch::AArch64)
    return out;
  std::vector<Insn> insns;
  insns.reserve(ext.instructions.size());
  bool any = false;
  for (uint64_t a : ext.instructions) {
    insns.push_back(disasm.decode(*img, a));
    any |= insns.back().kind == Insn::Kind::IndirectCall || insns.back().kind == Insn::Kind::IndirectJump;
  }
  if (!any)
    return out;
  std::map<uint64_t, ConstRegsA64::Access> slots; // call -> what its register is loaded from
  ConstRegsA64::run(insns, ext, [&](const Insn &in, const ConstRegsA64::State &st) {
    if (in.kind != Insn::Kind::IndirectCall && in.kind != Insn::Kind::IndirectJump)
      return;
    auto v = st.get(llvm::StringRef(in.text).split(' ').second.split(',').first.trim());
    if (v.kind == ConstRegsA64::Value::Kind::Loaded)
      slots[in.addr] = {v.at[0], v.indexed};
  });
  for (auto &[call, slot] : slots) {
    std::map<uint64_t, bool> targets; // -> only through an unknown element
    for (const StoreXref &x : writesToLocked(slot.at, 1))
      for (uint64_t v : x.values) {
        const bool indexed = slot.indexed || x.indexed;
        auto [it, fresh] = targets.try_emplace(v, indexed);
        it->second &= indexed;
      }
    for (auto &[v, indexed] : targets)
      out[call].push_back({v, indexed});
  }
  return out;
}

std::vector<StoreXref> Session::writesTo(uint64_t addr, uint64_t size) {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  return writesToLocked(addr, size);
}

std::vector<StoreXref> Session::writesToLocked(uint64_t addr, uint64_t size) {
  std::vector<StoreXref> out;
  for (auto it = stores.lower_bound(addr);
       it != stores.end() && it->first < addr + std::max<uint64_t>(size, 1); ++it)
    out.insert(out.end(), it->second.begin(), it->second.end());
  sortStores(out);
  // Firmware keeps its strings with the code: one is no code address.
  for (StoreXref &x : out)
    llvm::erase_if(x.values, [&](uint64_t v) {
      auto s = llvm::partition_point(strs, [&](const StringRefInfo &r) { return r.addr + r.size() <= v; });
      if (s == strs.end() || s->addr > v)
        return false;
      auto f = llvm::partition_point(funcs, [&](const FunctionInfo &r) { return r.addr < v; });
      return f == funcs.end() || f->addr != v;
    });
  return out;
}

void Session::addIndirectEdges() {
  if (image()->arch() != BinaryImage::Arch::AArch64)
    return;
  std::set<uint64_t> touched;
  for (const FunctionInfo &f : funcs) {
    FunctionExtent ext = walkWith(walks, f.addr, 20000);
    for (auto &[call, cands] : indirectTargetsLocked(ext)) {
      Insn in = disasm.decode(*image(), call);
      XrefKind k = in.kind == Insn::Kind::IndirectCall ? XrefKind::Call : XrefKind::Jump;
      for (const IndirectTarget &c : cands) {
        xrefs[c.addr].push_back({call, f.addr, k, /*table=*/false, /*indirect=*/true});
        touched.insert(c.addr);
      }
    }
  }
  for (uint64_t t : touched)
    sortXrefs(xrefs[t]);
}

std::vector<GPEntry> Session::findGPEntries() {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  std::vector<GPEntry> out;
  auto img = image();
  if (img->arch() != BinaryImage::Arch::AArch64)
    return out;
  // Candidate starts: every known function, plus the targets of resolved
  // indirect dispatch. The GP framework reaches the invoke handler through an
  // indirect call, so the handler may not be a discovered function at all;
  // seeding the scan with those targets is how we still reach it.
  std::set<uint64_t> known, cands;
  for (const FunctionInfo &f : funcs)
    known.insert(f.addr), cands.insert(f.addr);
  for (const FunctionInfo &f : funcs) {
    FunctionExtent ext = walkWith(walks, f.addr, 20000);
    for (auto &[call, targets] : indirectTargetsLocked(ext))
      for (const IndirectTarget &t : targets)
        if (!t.indexed && img->isExecutable(t.addr))
          cands.insert(t.addr);
  }
  for (uint64_t a : cands) {
    FunctionExtent ext = walkWith(walks, a, 20000);
    std::vector<Insn> insns;
    insns.reserve(ext.instructions.size());
    for (uint64_t ia : ext.instructions)
      insns.push_back(disasm.decode(*img, ia));
    GPEntryA64::Match m = GPEntryA64::classify(insns, ext);
    if (m.role == GPEntryA64::Role::None)
      continue;
    // A widely-called function is a shared helper -- an unrolled memmove whose
    // aligned strided loads and alignment mask mimic the params walk, say --
    // not a GP entry. The framework reaches a real entry point through indirect
    // dispatch, so it has at most a handful of direct callers; drop anything
    // above a low ceiling.
    constexpr size_t kGPMaxCallers = 8;
    std::set<uint64_t> callerFns;
    if (auto it = xrefs.find(a); it != xrefs.end())
      for (const Xref &x : it->second)
        if (x.kind == XrefKind::Call && x.function)
          callerFns.insert(x.function);
    if (callerFns.size() > kGPMaxCallers)
      continue;
    out.push_back({a, GPEntryA64::roleName(m.role), m.score, known.count(a) > 0});
  }
  llvm::sort(out, [](const GPEntry &x, const GPEntry &y) {
    return x.score != y.score ? x.score > y.score : x.addr < y.addr;
  });
  return out;
}

std::vector<std::pair<uint64_t, std::vector<Xref>>> Session::dataXrefTargets() {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  std::vector<std::pair<uint64_t, std::vector<Xref>>> out;
  out.reserve(xrefs.size());
  for (const auto &[addr, vec] : xrefs)
    out.emplace_back(addr, vec);
  return out;
}

std::vector<StringRefInfo> Session::strings() {
  std::lock_guard<std::mutex> g(indexMu);
  buildStrings();
  return strs;
}

void Session::prepareStrings() {
  {
    std::lock_guard<std::mutex> g(indexMu);
    if (stringsBuilt || stringsScanning)
      return;
    stringsScanning = true;
  }
  std::vector<StringRefInfo> found = scanStrings();
  std::lock_guard<std::mutex> g(indexMu);
  stringsScanning = false;
  if (stringsBuilt)
    return;
  strs = std::move(found);
  strIndex.clear();
  for (size_t i = 0; i < strs.size(); ++i)
    strIndex.emplace(strs[i].addr, i);
  stringsBuilt = true;
}

void Session::buildStrings() {
  if (stringsBuilt)
    return;
  strs = scanStrings();
  strIndex.clear();
  for (size_t i = 0; i < strs.size(); ++i)
    strIndex.emplace(strs[i].addr, i);
  stringsBuilt = true;
}

std::vector<StringRefInfo> Session::scanStrings() {
  std::vector<StringRefInfo> strs;
  auto img = image();
  auto printable = [](uint32_t c) {
    return (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r';
  };
  // Letters of other scripts a UTF-16 string may hold: Latin-1 and Latin
  // Extended, Greek and Cyrillic, general punctuation and the euro sign,
  // CJK punctuation and kana, CJK ideographs, Hangul.
  // Its script (1 Latin, 2 Greek/Cyrillic, 3 CJK and kana, 4 Hangul, 5
  // punctuation that goes with any), 0 if none of these. A string mixes
  // ASCII with at most one script (random bytes mix them).
  auto script = [](uint32_t c) -> unsigned {
    if (c >= 0xa0 && c <= 0xbf) // Latin-1 signs (« ° ´): with any script
      return 5;
    if (c >= 0xc0 && c <= 0x17f) // Latin-1 letters, Latin Extended-A
      return 1;
    if (c >= 0x370 && c <= 0x52f)
      return 2;
    if ((c >= 0x3000 && c <= 0x30ff) || (c >= 0x4e00 && c <= 0x9fff))
      return 3;
    if (c >= 0xac00 && c <= 0xd7a3)
      return 4;
    if ((c >= 0x2010 && c <= 0x2027) || c == 0x20ac)
      return 5;
    return 0;
  };
  auto oneScript = [&](unsigned &seen, uint32_t c) {
    unsigned sc = script(c);
    if (!sc)
      return false;
    if (sc == 5)
      return true;
    if (seen && seen != sc)
      return false;
    seen = sc;
    return true;
  };
  auto utf8 = [](std::string &out, uint32_t c) {
    if (c < 0x80) {
      out += char(c);
    } else if (c < 0x800) {
      out += char(0xc0 | c >> 6);
      out += char(0x80 | (c & 0x3f));
    } else {
      out += char(0xe0 | c >> 12);
      out += char(0x80 | (c >> 6 & 0x3f));
      out += char(0x80 | (c & 0x3f));
    }
  };
  // A valid UTF-8 sequence of 2 or 3 bytes at b[i] (not overlong, no
  // surrogates): its length and code point, else 0.
  auto seq8 = [](const std::vector<uint8_t> &b, size_t i, uint32_t &cp) -> unsigned {
    uint8_t c = b[i];
    unsigned n = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : 0;
    if (!n || i + n > b.size())
      return 0;
    for (unsigned k = 1; k < n; ++k)
      if ((b[i + k] & 0xc0) != 0x80)
        return 0;
    if ((c == 0xe0 && b[i + 1] < 0xa0) || (c == 0xed && b[i + 1] >= 0xa0))
      return 0;
    cp = n == 2 ? (c & 0x1f) << 6 | (b[i + 1] & 0x3f)
                : (c & 0x0f) << 12 | (b[i + 1] & 0x3f) << 6 | (b[i + 2] & 0x3f);
    return n;
  };
  // A string with characters beyond ASCII reads as text: Latin accents
  // among mostly ASCII letters; other scripts with at least `minOther`
  // characters of theirs; not a table (rising code points) or a pattern
  // repeated over and over.
  auto plausible = [&](const std::vector<uint32_t> &cps, unsigned minOther) {
    unsigned ascii = 0, other = 0, sc = 0, rising = 0, up = 0;
    std::map<uint32_t, unsigned> counts;
    for (size_t k = 0; k < cps.size(); ++k) {
      uint32_t c = cps[k];
      ++counts[c];
      if (c < 0x80) {
        ascii += std::isalpha(int(c)) != 0;
        continue;
      }
      unsigned s1 = script(c);
      if (s1 == 5)
        continue;
      ++other;
      sc = s1;
      if (k && cps[k - 1] >= 0x80 && c > cps[k - 1]) {
        ++up;
        // the same step as before: a table's stride
        rising += k >= 2 && cps[k - 2] >= 0x80 && c - cps[k - 1] == cps[k - 1] - cps[k - 2];
      }
    }
    if (!other)
      return true;
    if (sc == 1 ? ascii < 3 || ascii < other * 2 : other < minOther)
      return false;
    // a table: code points rising by one stride, or nearly always rising
    if (rising * 2 >= other || (other >= 6 && up * 10 >= other * 9))
      return false;
    // a pattern repeated: one character a third of it (spaces aside)
    for (auto &[c, n] : counts)
      if (c != ' ' && n * 3 > cps.size() && cps.size() >= 6)
        return false;
    return true;
  };
  for (const auto &seg : img->segments()) {
    const auto &b = seg.bytes;
    // Tables of the format: relocations (0xA000 | offset reads as Hangul)
    // and unwind entries hold no strings.
    if (seg.name == ".reloc" || seg.name == ".pdata")
      continue;
    // In code only ASCII (other scripts there are instruction bytes).
    const bool unicode = !seg.executable;
    // ASCII and UTF-8 (one with other characters must end in a NUL)
    for (size_t i = 0; i < b.size();) {
      size_t j = i;
      unsigned chars = 0, other = 0, seen = 0, letters = 0;
      std::vector<uint32_t> cps;
      while (j < b.size()) {
        uint32_t cp = 0;
        if (printable(b[j])) {
          letters += std::isalpha(b[j]) != 0;
          if (unicode)
            cps.push_back(b[j]);
          ++j;
        } else if (unsigned n = unicode ? seq8(b, j, cp) : 0; n && oneScript(seen, cp)) {
          j += n;
          ++other;
          letters += script(cp) != 5;
          cps.push_back(cp);
        } else {
          break;
        }
        ++chars;
      }
      bool nul = j < b.size() && b[j] == 0;
      // with other scripts: mostly letters (not bytes that decode)
      if (chars >= 5 && (nul || (!other && j == b.size())) &&
          (!other || (letters * 10 >= chars * 6 && plausible(cps, 3))))
        strs.push_back({seg.addr + i, std::string(b.begin() + i, b.begin() + j), false});
      i = j + 1;
    }
    // UTF-16LE (one with characters beyond ASCII must end in a NUL)
    for (size_t i = 0; i + 1 < b.size();) {
      size_t j = i;
      unsigned other = 0, seen = 0, letters = 0, asciiPairs = 0;
      std::string t;
      std::vector<uint32_t> cps;
      while (j + 1 < b.size()) {
        uint32_t c = b[j] | uint32_t(b[j + 1]) << 8;
        if (unicode)
          cps.push_back(c);
        if (printable(c)) {
          t += char(c);
          letters += std::isalpha(int(c)) != 0;
        } else if (unicode && oneScript(seen, c)) {
          utf8(t, c);
          ++other;
          letters += script(c) != 5;
          asciiPairs += printable(b[j]) && printable(b[j + 1]);
        } else {
          break;
        }
        j += 2;
      }
      size_t n = (j - i) / 2;
      bool nul = j + 1 < b.size() && b[j] == 0 && b[j + 1] == 0;
      // ASCII text read as UTF-16 ("Unit" as two CJK characters): units of
      // two printable bytes (half or more); real CJK has about one in five.
      // Other scripts: mostly letters.
      if (!cps.empty() && !(printable(cps.back()) || oneScript(seen, cps.back())))
        cps.pop_back(); // the unit that ended the run
      if (other && (asciiPairs * 2 >= other || letters * 10 < n * 6 || !plausible(cps, 6))) {
        i = j > i ? j : i + 2;
        continue;
      }
      // mostly letters of other scripts: at least 4 and a terminator;
      // with ASCII among them: 5 characters
      if (n >= 5 || (other && n >= 4)) {
        if (!other || nul) {
          strs.push_back({seg.addr + i, std::move(t), true, uint32_t(j - i)});
          i = j;
          continue;
        }
      }
      i = j > i ? j : i + 2;
    }
  }
  llvm::sort(strs, [](auto &x, auto &y) { return x.addr < y.addr; });
  return strs;
}

std::optional<StringRefInfo> Session::stringAt(uint64_t addr, bool wait) {
  // Not strings(): that copies every string (a dump has millions).
  std::unique_lock<std::mutex> g(indexMu, std::defer_lock);
  if (wait)
    g.lock();
  else if (!g.try_lock() || !stringsBuilt) // an index being built: not now
    return std::nullopt;
  buildStrings();
  auto it = strIndex.find(addr);
  if (it == strIndex.end())
    return std::nullopt;
  return strs[it->second];
}

bool Session::hasDataRef(uint64_t addr) {
  std::lock_guard<std::mutex> g(indexMu);
  buildXrefs();
  auto it = xrefs.find(addr);
  if (it == xrefs.end())
    return false;
  for (const Xref &x : it->second)
    if (x.kind == XrefKind::Data)
      return true;
  return false;
}

namespace {
std::string quoteForListing(llvm::StringRef s) {
  std::string out = "\"";
  for (char c : s) {
    if (c == '\n')
      out += "\\n";
    else if (c == '\r')
      out += "\\r";
    else if (c == '\t')
      out += "\\t";
    else if (c == '"')
      out += "\\\"";
    else
      out += c;
  }
  return out + "\"";
}
} // namespace

std::vector<Insn> Session::listingBefore(uint64_t addr, unsigned count) {
  auto img = image();
  const auto &segs = img->segments();
  // The segment the items end in: the one holding addr - 1.
  const BinaryImage::Segment *seg = nullptr;
  for (const auto &sg : segs)
    if (addr > sg.addr && addr <= sg.addr + sg.bytes.size())
      seg = &sg;
  if (!seg) {
    // addr starts a segment (or lies in a gap): the end of the segment
    // before it.
    for (const auto &sg : segs)
      if (sg.addr + sg.bytes.size() <= addr &&
          (!seg || sg.addr > seg->addr))
        seg = &sg;
    if (!seg)
      return {};
    addr = seg->addr + seg->bytes.size();
  }
  // Anchor at the enclosing function start when there is one: decoding
  // forward from it is correctly aligned, so `before` works at a branch-table
  // / BTI landing pad where linear back-decode cannot resynchronize.
  if (seg->executable)
    if (auto fs = functionContaining(addr); fs && *fs < addr && *fs >= seg->addr) {
      auto items = listing(*fs, 1u << 20, addr);
      if (!items.empty()) {
        const Insn &last = items.back();
        if (last.addr + last.length == addr) {
          if (items.size() > count)
            items.erase(items.begin(), items.end() - count);
          return items;
        }
      }
    }
  uint64_t span = std::max<uint64_t>(64, uint64_t(count) * (seg->executable ? 6 : 8));
  // The first decode tried, for when none ends exactly at addr (bytes
  // before a function that decode across its start: filler, an XFG hash).
  std::vector<Insn> fallback;
  bool exact = false; // fallback ends at addr
  for (unsigned grow = 0; grow < 4; ++grow, span *= 4) {
    uint64_t base = addr - std::min<uint64_t>(span, addr - seg->addr);
    // Variable-length code: some start lines up (x86 resynchronizes within
    // a few instructions); 4-byte code and data need one try.
    unsigned tries = base == seg->addr ? 1 : 16;
    bool lined = false; // some decode ended at addr (but had too few items)
    for (unsigned t = 0; t < tries && base + t < addr; ++t) {
      auto items = listing(base + t, 1u << 20, addr);
      if (items.empty())
        continue;
      const Insn &last = items.back();
      if (last.addr + last.length != addr) {
        if (!exact && (fallback.empty() || items.size() > fallback.size()))
          fallback = std::move(items);
        continue;
      }
      if (items.size() > count)
        items.erase(items.begin(), items.end() - count);
      if (items.size() >= count || base == seg->addr)
        return items;
      lined = exact = true;
      fallback = std::move(items); // the best so far if further back fails
      break; // too few items: look further back
    }
    if (base == seg->addr)
      break;
    if (!lined && !fallback.empty())
      break; // no alignment ends at addr: looking further back will not help
  }
  // The fallback without the items that cross addr, the bytes up to addr
  // as db items.
  while (!fallback.empty() && fallback.back().addr + fallback.back().length > addr)
    fallback.pop_back();
  if (fallback.empty())
    return {};
  uint64_t end = fallback.back().addr + fallback.back().length;
  for (uint64_t a = end; a < addr; ++a) {
    llvm::ArrayRef<uint8_t> b = img->bytesAt(a);
    if (b.empty())
      break;
    Insn d;
    d.addr = a;
    d.kind = Insn::Kind::Data;
    d.length = 1;
    d.mnemonic = "db";
    d.text = llvm::formatv("db 0x{0:x-2}", b[0]).str();
    d.bytes = {b[0]};
    fallback.push_back(std::move(d));
  }
  if (fallback.size() > count)
    fallback.erase(fallback.begin(), fallback.end() - count);
  return fallback;
}

std::vector<Insn> Session::listing(uint64_t addr, unsigned count,
                                   uint64_t stop) {
  auto img = image();
  // The string index: not waited for while opening builds it in the
  // background (or another index holds the lock), built here otherwise.
  {
    std::unique_lock<std::mutex> g(indexMu, std::try_to_lock);
    if (g.owns_lock() && !stringsScanning)
      buildStrings();
  }
  std::vector<Insn> out;
  const BinaryImage::Segment *seg = nullptr;
  auto segFor = [&](uint64_t a) -> const BinaryImage::Segment * {
    for (const auto &s : img->segments())
      if (a >= s.addr && a < s.addr + s.bytes.size())
        return &s;
    return nullptr;
  };
  // Next string start or user-defined data item at or after `a` (to stop
  // folding runs before it).
  auto nextString = [&](uint64_t a) -> uint64_t {
    uint64_t next = ~0ull;
    {
      // not while an index is being built (the function index at open
      // holds the lock for seconds): no strings then
      std::unique_lock<std::mutex> g(indexMu, std::try_to_lock);
      if (g.owns_lock()) {
        auto it = strIndex.lower_bound(a);
        if (it != strIndex.end())
          next = it->first;
      }
    }
    std::lock_guard<std::mutex> g(mu);
    auto it = userDataTypes.lower_bound(a);
    if (it != userDataTypes.end())
      next = std::min(next, it->first);
    return next;
  };
  // A user-defined item starts in (lo, hi): automatic items give way.
  auto userItemIn = [&](uint64_t lo, uint64_t hi) {
    std::lock_guard<std::mutex> g(mu);
    auto it = userDataTypes.upper_bound(lo);
    return it != userDataTypes.end() && it->first < hi;
  };
  uint64_t a = addr;
  // AArch64 literal pools: address a load in this listing pointed at -> the
  // slot's width, shown as data rather than decoded.
  std::map<uint64_t, unsigned> litPool;
  // In a data section: decoding from a code mark (c) to the end of its flow.
  bool codeRun = false;
  while (out.size() < count && a < stop) {
    if (!seg || a < seg->addr || a >= seg->addr + seg->bytes.size()) {
      seg = segFor(a);
      codeRun = false;
    }
    if (!seg) {
      // An unmapped gap: go on with the next segment.
      const BinaryImage::Segment *next = nullptr;
      for (const auto &sg : img->segments())
        if (sg.addr > a && !sg.bytes.empty() && (!next || sg.addr < next->addr))
          next = &sg;
      if (!next || next->addr >= stop)
        break;
      a = next->addr;
      seg = next;
    }
    uint64_t segEnd = std::min(seg->addr + seg->bytes.size(), stop);
    const uint8_t *p = seg->bytes.data() + (a - seg->addr);
    uint64_t avail = segEnd - a;

    std::optional<unsigned> userTy = dataTypeAt(a);
    if (userTy == kCodeType)
      codeRun = true;
    else if (userTy)
      codeRun = false;
    // A string the user defined (a), up to its terminator.
    if (auto ty = userTy; ty && (*ty == kStringType || *ty == kWideStringType)) {
      bool wide = *ty == kWideStringType;
      unsigned unit = wide ? 2 : 1;
      std::string text;
      uint64_t len = 0;
      bool term = false;
      while (len + unit <= avail && len < 0x10000) {
        uint32_t ch = p[len] | (wide ? uint32_t(p[len + 1]) << 8 : 0);
        len += unit;
        if (!ch) {
          term = true;
          break;
        }
        text += ch < 0x80 ? char(ch) : '?';
      }
      Insn d;
      d.addr = a;
      d.kind = Insn::Kind::Data;
      d.length = unsigned(len);
      d.mnemonic = wide ? "du" : "db";
      d.text = d.mnemonic + " " + quoteForListing(text) + (term ? ", 0" : "");
      d.bytes.assign(p, p + std::min<uint64_t>(len, 16));
      out.push_back(std::move(d));
      a += len;
      continue;
    }
    // A data item the user defined (d cycles db/dw/dd/dq, u undefines).
    if (auto size = userTy; size && *size <= 8 && *size <= avail) {
      Insn d;
      d.addr = a;
      d.kind = Insn::Kind::Data;
      d.length = *size;
      uint64_t v = 0;
      for (unsigned j = 0; j < *size; ++j)
        v |= uint64_t(p[j]) << (8 * j);
      static const char *const kNames[] = {"", "db", "dw", "", "dd",
                                           "", "",   "", "dq"};
      d.mnemonic = kNames[*size];
      d.text = llvm::formatv("{0} {1:x}", d.mnemonic, v).str();
      if (*size == 8 && v && segFor(v))
        d.memRef = v;
      else if (*size == 1 && p[0] >= 0x20 && p[0] < 0x7f)
        d.text += std::string("    ; '") + char(p[0]) + "'";
      d.bytes.assign(p, p + *size);
      out.push_back(std::move(d));
      a += *size;
      continue;
    }
    // A detected string (in code only where referenced or asked for).
    if (auto str = stringAt(a, false);
        str && (!seg->executable || a == addr || hasDataRef(a)) &&
        str->size() <= avail &&
        !userItemIn(a, a + str->size() + (str->wide ? 2 : 1))) {
      Insn d;
      d.addr = a;
      d.kind = Insn::Kind::Data;
      uint64_t len = str->size();
      bool term = len + (str->wide ? 2 : 1) <= avail &&
                  p[len] == 0 && (!str->wide || p[len + 1] == 0);
      if (term)
        len += str->wide ? 2 : 1;
      d.length = unsigned(len);
      d.mnemonic = str->wide ? "du" : "db";
      d.text = d.mnemonic + " " + quoteForListing(str->text) + (term ? ", 0" : "");
      d.bytes.assign(p, p + std::min<uint64_t>(len, 16));
      out.push_back(std::move(d));
      a += len;
      continue;
    }
    if (seg->executable || codeRun) {
      // An AArch64 literal pool a load earlier in this listing pointed at:
      // its bytes are data, not instructions (read as 8-byte pointers, so
      // the names they reference show; a 4-byte slot as a word).
      if (auto it = litPool.find(a); it != litPool.end() && avail >= 4 &&
                                     !userItemIn(a, a + it->second)) {
        unsigned w = it->second;
        bool emitted = false;
        while (w >= 4 && avail >= 4 && out.size() < count) {
          emitted = true;
          unsigned unit = w >= 8 && avail >= 8 && a % 8 == 0 ? 8 : 4;
          Insn d;
          d.addr = a;
          d.kind = Insn::Kind::Data;
          d.length = unit;
          uint64_t v = 0;
          for (unsigned j = 0; j < unit; ++j)
            v |= uint64_t(p[j]) << (8 * j);
          d.mnemonic = unit == 8 ? "dq" : "dd";
          d.text = llvm::formatv("{0} {1:x}", d.mnemonic, v).str();
          if (unit == 8 && v && segFor(v))
            d.memRef = v;
          d.bytes.assign(p, p + unit);
          out.push_back(std::move(d));
          a += unit;
          p += unit;
          avail -= unit;
          w -= unit;
        }
        if (emitted)
          continue;
        // Could not emit (slot cut off by the segment end or `stop`): fall
        // through and let the normal decode advance past `a`.
      }
      Insn in = disasm.decode(*img, a);
      if (img->arch() == BinaryImage::Arch::AArch64)
        if (unsigned w = Disassembler::literalPoolWidth(in);
            w && *in.memRef > a && seg->executable)
          litPool[*in.memRef] = std::max(litPool[*in.memRef], w);
      // A user item starts inside: it wins (the sweep lines up there).
      if (in.length > 1 && userItemIn(a, a + in.length)) {
        Insn d;
        d.addr = a;
        d.kind = Insn::Kind::Data;
        d.length = 1;
        d.mnemonic = "db";
        d.text = llvm::formatv("db 0x{0:x-2}", p[0]).str();
        d.bytes = {p[0]};
        out.push_back(std::move(d));
        a += 1;
        continue;
      }
      if (!seg->executable && in.endsFlow())
        codeRun = false;
      a += in.length;
      out.push_back(std::move(in));
      continue;
    }
    Insn d;
    d.addr = a;
    d.kind = Insn::Kind::Data;
    // Pointer into the image.
    if (a % 8 == 0 && avail >= 8 && !userItemIn(a, a + 8)) {
      uint64_t v = 0;
      for (int j = 0; j < 8; ++j)
        v |= uint64_t(p[j]) << (8 * j);
      if (v && segFor(v)) {
        d.length = 8;
        d.mnemonic = "dq";
        d.text = llvm::formatv("dq {0:x}", v).str();
        d.memRef = v;
        d.bytes.assign(p, p + 8);
        out.push_back(std::move(d));
        a += 8;
        continue;
      }
    }
    // Aligned 32-bit value: an RVA into the image (PE tables), or a small
    // integer (upper byte zero).
    if (a % 4 == 0 && avail >= 4 && (p[0] | p[1] | p[2] | p[3]) &&
        !userItemIn(a, a + 4)) {
      uint32_t v = uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 |
                   uint32_t(p[3]) << 24;
      uint64_t base = imageBase();
      bool rva = pe && base && v >= 0x1000 && segFor(base + v);
      if (rva || p[3] == 0) {
        d.length = 4;
        d.mnemonic = "dd";
        if (rva) {
          d.text = llvm::formatv("dd rva {0:x}", base + v).str();
          d.memRef = base + v;
        } else {
          d.text = llvm::formatv("dd {0:x}", v).str();
        }
        d.bytes.assign(p, p + 4);
        out.push_back(std::move(d));
        a += 4;
        continue;
      }
    }
    // Run of zeros, folded up to the next string or the end of the segment.
    if (p[0] == 0) {
      uint64_t stop = std::min(segEnd, nextString(a + 1));
      uint64_t n = 1;
      while (a + n < stop && p[n] == 0 && n < 0x100000)
        ++n;
      if (n >= 4) {
        // Keep pointers visible: end the run at an 8-aligned non-zero qword.
        d.length = unsigned(n);
        d.mnemonic = "db";
        d.text = llvm::formatv("db {0:x} dup(0)", n).str();
        d.bytes.assign(p, p + std::min<uint64_t>(n, 8));
        out.push_back(std::move(d));
        a += n;
        continue;
      }
    }
    d.length = 1;
    d.mnemonic = "db";
    d.text = llvm::formatv("db 0x{0:x-2}", p[0]).str();
    if (p[0] >= 0x20 && p[0] < 0x7f)
      d.text += std::string("    ; '") + char(p[0]) + "'";
    d.bytes = {p[0]};
    out.push_back(std::move(d));
    a += 1;
  }
  return out;
}
