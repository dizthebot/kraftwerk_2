//===- SessionDebug.cpp - The session's debug info -------------------------===//
//
// Session's debug info state (docs/debuginfo-design.md): where it is
// (DebugInfo.h) and what the user decided, kept in the project database as
// extra "debug_info": {"state": "declined" | "loaded", "path": ...}.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/Session.h"
#include "kraftwerk/Support/Copyright.h"

#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

using namespace kraftwerk;
using namespace kraftwerk::service;
namespace json = llvm::json;

namespace {
std::mutex optionsMu;
Session::DebugOptions &options() {
  static Session::DebugOptions o;
  return o;
}

struct Stored {
  std::string state, path;
  bool force = false;
};
Stored stored(const Session &s) {
  Stored r;
  auto v = json::parse(s.extra("debug_info"));
  if (!v) {
    llvm::consumeError(v.takeError());
    return r;
  }
  if (const json::Object *o = v->getAsObject()) {
    r.state = o->getString("state").value_or("").str();
    r.path = o->getString("path").value_or("").str();
    r.force = o->getBoolean("force").value_or(false);
  }
  return r;
}

void store(Session &s, json::Object o) {
  std::string t;
  llvm::raw_string_ostream os(t);
  os << json::Value(std::move(o));
  s.setExtra("debug_info", os.str());
}
} // namespace

std::string Session::debugServerName(const std::string &url) {
  llvm::StringRef u(url);
  if (u.starts_with(kMicrosoftSymbolServer))
    return "Microsoft symbol server";
  llvm::StringRef rest = u;
  if (size_t at = rest.find("://"); at != llvm::StringRef::npos)
    rest = rest.drop_front(at + 3);
  return rest.take_until([](char c) { return c == '/'; }).str();
}

void Session::setDebugOptions(const DebugOptions &o) {
  std::lock_guard<std::mutex> g(optionsMu);
  options() = o;
}

Session::DebugOptions Session::debugOptions() {
  std::lock_guard<std::mutex> g(optionsMu);
  return options();
}

void Session::locateDebug() {
  DebugOptions o = debugOptions();
  DebugLocation loc = o.mode == DebugMode::Off && o.locate.explicitFile.empty()
                          ? DebugLocation()
                          : locateDebugInfo(filePath, o.locate);
  std::lock_guard<std::mutex> g(debugMu);
  debugLoc = std::move(loc);
}

DebugLocation Session::debugLocation() const {
  std::lock_guard<std::mutex> g(debugMu);
  return debugLoc;
}

DebugLocation Session::relocateDebugInfo(const std::string &file) {
  DebugOptions o = debugOptions();
  o.locate.explicitFile = file;
  DebugLocation loc = locateDebugInfo(filePath, o.locate);
  std::lock_guard<std::mutex> g(debugMu);
  debugLoc = loc;
  return loc;
}

std::string Session::debugState() const {
  DebugLocation loc = debugLocation();
  if (debugOptions().mode == DebugMode::Off && debugOptions().locate.explicitFile.empty())
    return "off";
  if (loc.kind == DebugLocation::Kind::None)
    return "none";
  if (debugLayer())
    return "loaded";
  if (stored(*this).state == "declined")
    return "declined";
  return loc.found ? "available" : "missing";
}

void Session::declineDebugInfo() { store(*this, json::Object{{"state", "declined"}}); }

std::shared_ptr<const Session::DebugLayer> Session::debugLayer() const {
  std::lock_guard<std::mutex> g(debugMu);
  return debugLay;
}

std::shared_ptr<const DebugImport> Session::debugImport() const {
  auto l = debugLayer();
  return l ? l->imp : nullptr;
}

std::optional<DebugImport::Symbol> Session::debugSymbolAt(uint64_t addr) const {
  auto l = debugLayer();
  if (!l)
    return std::nullopt;
  auto it = l->byAddr.find(addr);
  if (it == l->byAddr.end())
    return std::nullopt;
  return l->imp->symbols[it->second];
}

std::optional<Session::SourceLine> Session::sourceLineAt(uint64_t addr) const {
  auto imp = debugImport();
  if (!imp)
    return std::nullopt;
  auto l = imp->lineAt(addr);
  if (!l)
    return std::nullopt;
  return SourceLine{imp->files[l->file], l->line};
}

std::string Session::registerVarsAt(uint64_t addr) const {
  auto imp = debugImport();
  if (!imp)
    return "";
  auto it = std::lower_bound(imp->varLocs.begin(), imp->varLocs.end(), addr,
                             [](const DebugImport::VarLoc &v, uint64_t a) { return v.lo < a; });
  std::string out;
  for (; it != imp->varLocs.end() && it->lo == addr; ++it)
    out += (out.empty() ? "" : ", ") + it->name + " in " + it->where;
  return out;
}

std::vector<std::string> Session::registerVarNamesAt(uint64_t addr) const {
  std::vector<std::string> out;
  auto imp = debugImport();
  if (!imp)
    return out;
  auto it = std::lower_bound(imp->varLocs.begin(), imp->varLocs.end(), addr,
                             [](const DebugImport::VarLoc &v, uint64_t a) { return v.lo < a; });
  for (; it != imp->varLocs.end() && it->lo == addr; ++it)
    out.push_back(it->name);
  return out;
}

std::string Session::SourceLine::text() const {
  llvm::StringRef p(path);
  size_t slash = p.find_last_of("/\\");
  return (slash == llvm::StringRef::npos ? p : p.substr(slash + 1)).str() + ":" +
         std::to_string(line);
}

std::vector<DebugDownload> Session::debugDownloads() const {
  DebugOptions o = debugOptions();
  DebugLocation loc = debugLocation();
  if (loc.found || o.downloadDir.empty())
    return {};
  return service::debugDownloads(loc, o.symbolServers, o.debuginfodServers, o.downloadDir);
}

std::string Session::downloadDebugInfo(DebugProgress *progress) {
  DebugOptions o = debugOptions();
  if (debugLocation().found)
    return loadDebugInfo("", false, true, progress);
  std::vector<DebugDownload> from = debugDownloads();
  if (from.empty())
    return debugLocation().kind == DebugLocation::Kind::None
               ? "the binary names no debug info"
               : "nothing to download from: start the server with --symbol-server (PDB) or "
                 "--debuginfod (DWARF by build id)";
  if (!o.fetch)
    return "downloads are not available here";
  std::string errors;
  for (const DebugDownload &d : from) {
    if (progress)
      progress->setPhase("downloading " + d.url, 0);
    if (llvm::sys::fs::create_directories(llvm::sys::path::parent_path(d.path))) {
      errors += "cannot create " + llvm::sys::path::parent_path(d.path).str() + "; ";
      continue;
    }
    std::string part = d.path + ".part", err;
    if (!o.fetch(d.url, part, progress, err)) {
      llvm::sys::fs::remove(part);
      if (progress && progress->cancelled())
        return "cancelled";
      errors += d.url + ": " + err + "; ";
      continue;
    }
    if (d.compressed) {
      if (progress)
        progress->setPhase("unpacking", 0);
      std::string unpacked = d.path + ".unpacked", cabErr;
      bool ok = extractCab(part, unpacked, cabErr);
      llvm::sys::fs::remove(part);
      if (!ok || llvm::sys::fs::rename(unpacked, part)) {
        llvm::sys::fs::remove(unpacked);
        errors += d.url + ": " + (cabErr.empty() ? std::string("cannot unpack") : cabErr) + "; ";
        continue;
      }
    }
    // Keep only a file that belongs to the binary.
    DebugCandidate c = checkDebugFile(debugLocation(), filePath, part);
    if (!c.matches) {
      llvm::sys::fs::remove(part);
      errors += d.url + ": the file does not belong to the binary (" + c.note + "); ";
      continue;
    }
    if (std::error_code ec = llvm::sys::fs::rename(part, d.path)) {
      errors += "cannot store " + d.path + ": " + ec.message() + "; ";
      continue;
    }
    // Found from now on when the cache is searched; loaded by its path
    // otherwise (--no-system-debug-paths with the default cache).
    locateDebug();
    return loadDebugInfo(debugLocation().found ? "" : d.path, false, true, progress);
  }
  if (errors.size() >= 2)
    errors.resize(errors.size() - 2);
  return "download failed: " + errors;
}

std::string Session::debugError() const {
  std::lock_guard<std::mutex> g(debugMu);
  return debugErr;
}

std::string Session::loadDebugInfo(const std::string &path, bool force, bool remember,
                                   DebugProgress *progress) {
  std::string err = loadDebugInfoImpl(path, force, remember, progress);
  std::lock_guard<std::mutex> g(debugMu);
  debugErr = err;
  return err;
}

void Session::debugLiftsFor(const std::string &key) {
  json::Value k(key);
  std::string text;
  llvm::raw_string_ostream(text) << k;
  std::string old = extra("debug_lifts");
  if (old == text || (old.empty() && key.empty()))
    return;
  clearLifts();
  clearSummaries();
  setExtra("debug_lifts", text);
}

std::string Session::loadDebugInfoImpl(const std::string &path, bool force, bool remember,
                                       DebugProgress *progress) {
  DebugLocation loc = path.empty() ? debugLocation() : relocateDebugInfo(path);
  if (loc.kind == DebugLocation::Kind::None)
    return "the binary names no debug info";
  std::string file;
  if (loc.found) {
    file = *loc.found;
  } else if (!path.empty() && force) {
    file = path; // another build's file, loaded anyway
  } else if (!path.empty()) {
    const DebugCandidate *c = loc.candidate(path);
    return path + " does not belong to the binary (" + (c ? c->note : std::string("not checked")) +
           "); load it anyway with force";
  } else {
    return "no matching debug file found";
  }
  // The converted import from the project's cache while the debug file,
  // the binary and the converter stay the same.
  constexpr int kDebugImportFormat = 9; // 9: thunks have no prototype
  std::string key = file + "|" + fileStamp(file) + "|" + fileStamp(filePath) + "|" +
                    kraftwerk::kVersion + "|debug-format " + std::to_string(kDebugImportFormat) +
                    (loc.found ? "" : "|force");
  std::optional<DebugImport> imp;
  if (progress)
    progress->setPhase("reading", 0);
  if (auto cached = cachedDebugImport(loc.identity(), key)) {
    imp = DebugImport::fromJson(*cached);
    // Stale when a .dwo or .dwp it read (or did not find) changed.
    if (imp)
      for (const auto &[p, st] : imp->inputs)
        if (fileStamp(p) != st) {
          imp.reset();
          break;
        }
    if (imp)
      imp->cached = true;
  }
  if (!imp) {
    std::string error;
    auto img = image();
    imp = importDebugInfo(loc, file, *img, error, filePath, progress);
    if (!imp)
      return error;
    if (!loc.found)
      imp->warnings.insert(imp->warnings.begin(),
                           "loaded with force: the file belongs to another build");
    if (progress)
      progress->setPhase("caching", 0);
    storeDebugImport(loc.identity(), key, imp->toJson());
  }
  if (progress)
    progress->setPhase("indexing", 0);
  auto layer = std::make_shared<DebugLayer>();
  for (size_t i = 0; i < imp->symbols.size(); ++i) {
    layer->byAddr.emplace(imp->symbols[i].addr, i);
    layer->byName.emplace(imp->symbols[i].name, imp->symbols[i].addr);
  }
  layer->imp = std::make_shared<const DebugImport>(std::move(*imp));
  std::string entries = layer->imp->entries;
  {
    std::lock_guard<std::mutex> g(debugMu);
    debugLay = std::move(layer);
  }
  setDebugLibrary(entries);
  if (remember) {
    json::Object o{{"state", "loaded"}};
    if (!path.empty())
      o["path"] = path;
    if (force)
      o["force"] = true;
    store(*this, std::move(o));
  }
  debugLiftsFor(key);
  std::lock_guard<std::mutex> g(indexMu);
  functionsBuilt = xrefsBuilt = false;
  return "";
}

void Session::unloadDebugInfo(bool remember) {
  {
    std::lock_guard<std::mutex> g(debugMu);
    debugLay.reset();
  }
  setDebugLibrary("");
  if (remember)
    declineDebugInfo();
  debugLiftsFor("");
  std::lock_guard<std::mutex> g(indexMu);
  functionsBuilt = xrefsBuilt = false;
}

void Session::autoLoadDebug() {
  DebugOptions o = debugOptions();
  DebugLocation loc = debugLocation();
  Stored st = stored(*this);
  std::string error;
  if (loc.kind == DebugLocation::Kind::None) {
  } else if (!o.locate.explicitFile.empty()) {
    // --pdb / --debug-file: what the user named on the command line.
    error = loadDebugInfo("", false, /*remember=*/false);
  } else if (o.mode == DebugMode::Off || st.state == "declined") {
  } else if (st.state == "loaded") {
    error = loadDebugInfo(st.path, st.force, /*remember=*/false);
  } else if (loc.found && (o.mode == DebugMode::Auto || loc.kind == DebugLocation::Kind::Dwarf)) {
    // DWARF that provably belongs to the binary loads without asking; a PDB
    // only with --debug-info=auto (Studio asks).
    error = loadDebugInfo("", false, /*remember=*/false);
  }
  (void)error; // the status (debugState, the dialog) shows what happened
  // Nothing loaded: lifts stored with debug info no longer apply.
  if (!debugImport())
    debugLiftsFor("");
}
