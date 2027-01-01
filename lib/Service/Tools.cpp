//===- Tools.cpp - Tools the agent can call on a session ------------------===//

#include "kraftwerk/Service/Tools.h"
#include "kraftwerk/Support/MiniDump.h"
#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Service/VarNames.h"
#include "kraftwerk/Service/CVE.h"
#include "kraftwerk/Service/OssIndex.h"
#include "kraftwerk/Service/UserSignatures.h"
#include "kraftwerk/Service/DebugInfo.h"
#include "kraftwerk/Service/SourceLayout.h"
#include <set>
#include "kraftwerk/Service/ArgNotes.h"
#include "kraftwerk/Service/CryptoTables.h"
#include "kraftwerk/Service/Guids.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/TypeLibrary.h"

#include "kraftwerk/Service/Analysis.h"
#include "kraftwerk/Service/FunctionEmulator.h"
#include "kraftwerk/Service/FunctionFuzzer.h"
#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Service/VMHandlers.h"
#include "kraftwerk/Service/LLVMMBA.h"

#ifdef KRAFTWERK_HAVE_SIMBA
#include "simba/Core.h"
#endif

#include "llvm/Demangle/Demangle.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Regex.h"
#include "llvm/Support/raw_ostream.h"

#include <cctype>
#include <thread>
#include <map>
#include <mutex>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::formatv;
namespace json = llvm::json;

namespace {

struct ToolError {
  std::string message;
};

std::string hex(uint64_t v) { return formatv("{0:x}", v).str(); }

std::string escapeText(llvm::StringRef s) {
  std::string out;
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
  return out;
}

/// An address argument: a number, "0x..." or a name.
uint64_t argAddr(ToolContext &ctx, const json::Object &a, llvm::StringRef key,
                 std::optional<uint64_t> def = std::nullopt) {
  const json::Value *v = a.get(key);
  // Many tools take the target under `addr`, but `lift` also accepts `name`,
  // and `address` reads more naturally; callers reach for all three. Resolve
  // whichever is present rather than fail with a terse "missing argument".
  if (!v && key == "addr") {
    v = a.get("name");
    if (!v)
      v = a.get("address");
  }
  if (!v) {
    if (def)
      return *def;
    throw ToolError{"missing argument '" + key.str() +
                    "' (an address, 0x-hex, or a function/symbol name)"};
  }
  if (auto n = v->getAsUINT64())
    return *n;
  if (auto n = v->getAsInteger())
    return uint64_t(*n);
  if (auto s = v->getAsString()) {
    if (auto addr = ctx.session.addressOf(s->str()))
      return *addr;
    throw ToolError{"unknown address or name '" + s->str() + "'"};
  }
  throw ToolError{"argument '" + key.str() + "' must be an address"};
}

// A JSON integer, or a string holding one (0x hex, else decimal): true and
// sets `out` when read, false when the value is neither.
bool parseInt(const json::Value &v, int64_t &out) {
  if (auto n = v.getAsInteger()) {
    out = *n;
    return true;
  }
  if (auto s = v.getAsString()) {
    llvm::StringRef t = *s;
    return t.consume_front("0x") ? !t.getAsInteger(16, out) : !t.getAsInteger(10, out);
  }
  return false;
}

int64_t argInt(const json::Object &a, llvm::StringRef key, int64_t def) {
  const json::Value *v = a.get(key);
  int64_t out;
  return v && parseInt(*v, out) ? out : def;
}

uint64_t argU64(const json::Value &v) {
  if (auto n = v.getAsUINT64())
    return *n;
  if (auto n = v.getAsInteger())
    return uint64_t(*n);
  if (auto s = v.getAsString()) {
    uint64_t n;
    llvm::StringRef t = *s;
    bool neg = t.consume_front("-");
    if (t.consume_front("0x") ? !t.getAsInteger(16, n) : !t.getAsInteger(10, n))
      return neg ? uint64_t(-int64_t(n)) : n;
  }
  throw ToolError{"expected an integer"};
}

std::string argStr(const json::Object &a, llvm::StringRef key,
                   std::string def = "") {
  if (auto s = a.getString(key))
    return s->str();
  return def;
}

bool argBool(const json::Object &a, llvm::StringRef key, bool def) {
  if (auto b = a.getBoolean(key))
    return *b;
  return def;
}

std::vector<uint8_t> parseHexBytes(llvm::StringRef s) {
  std::string digits;
  for (char c : s)
    if (llvm::isHexDigit(c))
      digits += c;
  if (digits.size() % 2)
    throw ToolError{"odd number of hex digits"};
  std::vector<uint8_t> out;
  for (size_t i = 0; i < digits.size(); i += 2)
    out.push_back(llvm::hexFromNibbles(digits[i], digits[i + 1]));
  return out;
}

json::Object schema(std::initializer_list<std::pair<const char *, json::Value>> props,
                    std::vector<std::string> required = {}) {
  json::Object p;
  for (auto &[k, v] : props)
    p[k] = v;
  json::Array req;
  for (auto &r : required)
    req.push_back(r);
  return json::Object{
      {"type", "object"}, {"properties", std::move(p)}, {"required", std::move(req)}};
}

json::Value prop(const char *type, const char *desc) {
  return json::Object{{"type", type}, {"description", desc}};
}

const char *kAddrDesc = "address as \"0x...\" or a function name";

std::string defaultAbi(ToolContext &ctx, const json::Object &a) {
  std::string abi = argStr(a, "abi", ctx.defaultAbi);
  if (abi.empty())
    abi = ctx.session.defaultAbi();
  if (abi == "none")
    abi = "";
  return abi;
}

// Snapshot serialization: a flat little-endian blob (magic, pc, regs, memory).
std::string serializeSnapshot(const EmuSnapshot &s) {
  std::string out;
  auto u64 = [&](uint64_t v) { for (int i = 0; i < 8; i++) out.push_back(char(v >> (8 * i))); };
  auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; i++) out.push_back(char(v >> (8 * i))); };
  out.append("KWSNAP1", 7);
  u64(s.pc);
  u32(uint32_t(s.regs.size()));
  for (auto &[n, v] : s.regs) { u32(uint32_t(n.size())); out += n; u64(v); }
  u32(uint32_t(s.memory.size()));
  for (auto &[a, b] : s.memory) {
    u64(a);
    u64(b.size());
    out.append(reinterpret_cast<const char *>(b.data()), b.size());
  }
  return out;
}

std::optional<EmuSnapshot> deserializeSnapshot(llvm::StringRef d) {
  size_t p = 0;
  auto need = [&](size_t n) { return p + n <= d.size(); };
  auto u64 = [&](uint64_t &v) {
    if (!need(8)) return false;
    v = 0; for (int i = 0; i < 8; i++) v |= uint64_t(uint8_t(d[p++])) << (8 * i);
    return true;
  };
  auto u32 = [&](uint32_t &v) {
    if (!need(4)) return false;
    v = 0; for (int i = 0; i < 4; i++) v |= uint32_t(uint8_t(d[p++])) << (8 * i);
    return true;
  };
  if (d.size() < 7 || d.substr(0, 7) != "KWSNAP1")
    return std::nullopt;
  p = 7;
  EmuSnapshot s;
  if (!u64(s.pc)) return std::nullopt;
  uint32_t nr;
  if (!u32(nr)) return std::nullopt;
  for (uint32_t i = 0; i < nr; i++) {
    uint32_t nl;
    if (!u32(nl) || !need(nl)) return std::nullopt;
    std::string n = d.substr(p, nl).str(); p += nl;
    uint64_t v;
    if (!u64(v)) return std::nullopt;
    s.regs.push_back({n, v});
  }
  uint32_t nm;
  if (!u32(nm)) return std::nullopt;
  for (uint32_t i = 0; i < nm; i++) {
    uint64_t a, len;
    if (!u64(a) || !u64(len) || !need(len)) return std::nullopt;
    std::vector<uint8_t> b(d.bytes_begin() + p, d.bytes_begin() + p + len);
    p += len;
    s.memory.push_back({a, std::move(b)});
  }
  return s;
}

std::string disasmLines(ToolContext &ctx, uint64_t addr, unsigned count,
                        bool before = false) {
  auto img = ctx.session.image();
  auto comments = ctx.session.comments();
  std::string out;
  llvm::raw_string_ostream os(out);
  std::vector<Insn> listing = before ? ctx.session.listingBefore(addr, count)
                                     : ctx.session.listing(addr, count);
  std::vector<const Insn *> seq;
  for (const Insn &in : listing)
    seq.push_back(&in);
  std::map<uint64_t, std::string> args = callArgumentNotes(ctx.session, seq);
  std::string lastSource;
  for (const Insn &in : listing) {
    std::string label = ctx.session.shownNameAt(in.addr);
    if (!label.empty())
      os << label << ":\n";
    // Debug info source lines, where the line changes.
    if (auto src = ctx.session.sourceLineAt(in.addr)) {
      std::string t = src->text();
      if (t != lastSource)
        os << "  ; " << t << "\n";
      lastSource = t;
    } else {
      lastSource.clear();
    }
    if (std::string v = ctx.session.registerVarsAt(in.addr); !v.empty())
      os << "  ; " << v << "\n";
    os << "  " << hex(in.addr) << "  " << in.text;
    std::string note;
    if (in.target) {
      std::string n = ctx.session.shownNameAt(*in.target);
      if (!n.empty())
        note = n;
    } else if (in.memRef) {
      std::string n = ctx.session.nameAt(*in.memRef);
      if (!n.empty())
        note = n;
    }
    auto c = comments.find(in.addr);
    if (c != comments.end())
      note += (note.empty() ? "" : "; ") + c->second;
    if (auto an = args.find(in.addr); an != args.end())
      note += (note.empty() ? "" : "; ") + an->second;
    if (!note.empty())
      os << "    ; " << note;
    os << "\n";
  }
  return out;
}

const TextView &viewOf(const LiftResult &r, llvm::StringRef view) {
  if (view == "mach")
    return r.mach;
  if (view == "llvm")
    return r.llvm;
  if (view == "asm")
    return r.assembly;
  if (view == "c" && !r.pseudoC.text.empty())
    return r.pseudoC;
  return r.llvmOpt;
}

std::string liftSummary(const LiftResult &r) {
  unsigned unresolved = 0, stubs = 0, imports = 0;
  for (auto &d : r.diagnostics) {
    unresolved += d.kind == "unresolved";
    stubs += d.kind == "stub";
    imports += d.kind == "import";
  }
  // Human-readable line, then a machine-readable one a harness can parse to
  // gate trust automatically (e.g. skip functions with unresolved>0/opaque>0).
  std::string human =
      formatv("; image base = {11:x}\n"
              "; {0} instructions lifted, {1} ops, {2} unresolved jumps, "
              "{3} stubs, {4} jumps to imports; resolution: {5} "
              "iterations, {6} tables, {7} constant targets, {8} constant "
              "branches ({10} proven opaque predicates); {9:f2}s\n",
              r.instructions, r.ops, unresolved, stubs, imports,
              r.stats.iterations, r.stats.tables, r.stats.constantTargets,
              r.stats.foldedBranches, r.seconds, r.stats.provenBranches,
              r.imageBase)
          .str();
  json::Object stats{
      {"instructions", int64_t(r.instructions)},
      {"ops", int64_t(r.ops)},
      {"unresolved", int64_t(unresolved)},
      {"stubs", int64_t(stubs)},
      {"imports", int64_t(imports)},
      {"iterations", int64_t(r.stats.iterations)},
      {"tables", int64_t(r.stats.tables)},
      {"constant_targets", int64_t(r.stats.constantTargets)},
      {"constant_branches", int64_t(r.stats.foldedBranches)},
      {"opaque_predicates", int64_t(r.stats.provenBranches)},
      {"image_base", int64_t(r.imageBase)}};
  // Deliberately no timing here: the human line above carries it, and this
  // line is meant to diff identically across runs so a harness can gate on it.
  std::string machine;
  llvm::raw_string_ostream ms(machine);
  ms << "; kraftwerk-stats: " << llvm::formatv("{0}", json::Value(std::move(stats)))
     << "\n";
  return human + machine;
}

LiftResult liftFor(ToolContext &ctx, const json::Object &a, bool wantText,
                   std::set<uint64_t> *deps = nullptr);

/// The `lift` tool's text, before variable names are applied (stored lifts
/// keep the printer's names; see VarNames.h).
/// The lift options a pseudo C depends on (besides abi).
const char *const kLiftOptionKeys[] = {"resolve", "mba", "devirtualize", "snapshot",
                                       "callee_arity", "returns", "eval_loops"};

/// `a` with the UI's lift options where it gives none.
json::Object withLiftDefaults(const ToolContext &ctx, const json::Object &a) {
  json::Object o = a;
  for (const auto &[k, v] : ctx.defaultLift)
    if (!o.get(k))
      o[k] = v;
  return o;
}

std::string liftToolTextImpl(ToolContext &ctx, const json::Object &a);
static std::string applyTypeTarget(ToolContext &ctx, llvm::StringRef target,
                                   llvm::StringRef decl, llvm::StringRef var);

std::string liftToolText(ToolContext &ctx, const json::Object &given) {
  json::Object a = withLiftDefaults(ctx, given);
  if (argStr(a, "view", "llvm_o2") == "c") {
    // Remember what this pseudo C was lifted with (rename_variables).
    json::Object opts;
    for (const char *k : kLiftOptionKeys)
      if (const json::Value *v = a.get(k))
        opts[k] = *v;
    if (const json::Value *v = a.get("abi"))
      opts["abi"] = *v;
    ctx.cLifts[argAddr(ctx, a, "addr")] = std::move(opts);
  }
  return liftToolTextImpl(ctx, a);
}

std::string liftToolTextImpl(ToolContext &ctx, const json::Object &a) {
                 // One-shot typing: apply_type + lift in one call. Each entry
                 // maps an apply_type-style target to a decl; applied before
                 // the lift (which changes the image state the cache key uses,
                 // so the typed result is not served from an untyped cache).
                 if (const json::Object *types = a.getObject("types"))
                   for (const auto &kv : *types) {
                     llvm::StringRef decl;
                     if (auto s = kv.second.getAsString())
                       decl = *s;
                     std::string r = applyTypeTarget(ctx, kv.first.str(), decl, "");
                     if (llvm::StringRef(r).starts_with("error") ||
                         llvm::StringRef(r).starts_with("unknown"))
                       throw ToolError{"types[" + kv.first.str() + "]: " + r};
                   }
                 // Stored lifts (the project database): the same request
                 // on the same image state is not lifted again; renames
                 // update the stored text.
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string view = argStr(a, "view", "llvm_o2");
                 std::optional<bool> snapOpt = a.getBoolean("snapshot");
                 std::string key = llvm::formatv(
                     "tool:lift:{0}:{1}:{2}:{3}:{4}:{5}:{6}:{7}",
                     ctx.session.stateOfImage(), addr, view, defaultAbi(ctx, a),
                     argBool(a, "resolve", true), argBool(a, "mba", false),
                     argBool(a, "callee_arity", true),
                     argStr(a, "returns", "rax")).str() +
                     (argBool(a, "devirtualize", false) ? ":devirt" : "") +
                     (snapOpt.has_value() ? (*snapOpt ? ":snap" : ":nosnap") : "") +
                     (argBool(a, "eval_loops", true) ? "" : ":noloops") +
                     (argBool(a, "with_asm", false) ? ":asm" : "") +
                     (argBool(a, "decls", true) ? "" : ":nodecls") +
                     (argAddr(ctx, a, "end", 0) > addr
                          ? ":end" + hex(argAddr(ctx, a, "end", 0))
                          : "");
                 if (auto stored = ctx.session.cachedLift(key))
                   return *stored;
                 std::set<uint64_t> deps{addr};
                 LiftResult r = liftFor(ctx, a, true, &deps);
                 if (!r.ok)
                   throw ToolError{"lift failed: " + r.error};
                 std::string sig;
                 for (auto &d : r.diagnostics)
                   if (llvm::StringRef(d.message).starts_with("C signature") ||
                       llvm::StringRef(d.message).contains("devirtualized"))
                     sig += "; " + d.message + "\n";
                 std::string text = sig + viewOf(r, view).text;
                 // The C view's stable variable keys (VarNames.h), for the
                 // user's names; removed before the text is shown.
                 if (view == "c")
                   text += varKeysLine(stableVarKeys(r.pseudoC.text, r.pseudoC.lineAddrs));
                 text += liftSummary(r);
                 // Trust guard: a large function whose body did not recover
                 // (an unresolved dispatch cut it short) can still look
                 // complete and end in `ret`. Warn when far fewer instructions
                 // were lifted than the discovered extent holds. Only for a
                 // whole-function lift from its start (a region or mid-function
                 // lift is expected to be partial).
                 if (argAddr(ctx, a, "end", 0) <= addr) {
                   uint64_t start = ctx.session.functionContaining(addr).value_or(addr);
                   if (start == addr) {
                     FunctionExtent ext = ctx.session.extentOf(start);
                     unsigned extent = unsigned(ext.instructions.size());
                     if (extent >= 40 && r.instructions * 2 < extent) {
                       std::string where;
                       for (auto &d : r.diagnostics)
                         if (d.kind == "unresolved" && d.addr) {
                           where = " (unresolved dispatch at " + hex(d.addr) + ")";
                           break;
                         }
                       text += formatv("; WARNING: lifted {0} of ~{1} instructions "
                                       "in the extent; body not fully recovered{2}\n",
                                       r.instructions, extent, where).str();
                       // Without discovery the walk may have run into the next
                       // function (behind a call that never returns).
                       if (!ext.exact)
                         text += "; (the extent is an estimate: discover_functions "
                                 "finds where functions end)\n";
                     }
                   }
                 }
                 if (!(ctx.cancel && ctx.cancel->load()))
                   ctx.session.storeLift(key, addr, deps, text);
                 return text;
               }


LiftResult liftFor(ToolContext &ctx, const json::Object &a, bool wantText,
                   std::set<uint64_t> *deps) {
  uint64_t addr = argAddr(ctx, a, "addr");
  LiftRequest req;
  req.addr = addr;
  req.name = ctx.session.liftName(addr);
  req.abi = defaultAbi(ctx, a);
  req.resolve = argBool(a, "resolve", true);
  req.devirtualize = argBool(a, "devirtualize", false);
  req.snapshot = a.getBoolean("snapshot");
  req.mba = argBool(a, "mba", false);
  req.withAsm = argBool(a, "with_asm", false);
  req.evalLoops = argBool(a, "eval_loops", true);
  req.elideTempDecls = !argBool(a, "decls", true);
  // Region lift: lift only [addr, end). A slice is not a real function, so
  // its state is the machine state in and out (no C signature).
  if (uint64_t end = argAddr(ctx, a, "end", 0); end > addr)
    req.regionEnd = end;
  req.returnRax = !req.regionEnd &&
                  argStr(a, "returns", "rax") == "rax" && !req.abi.empty();
  req.lean = argBool(a, "lean", false);
  req.cancel = ctx.cancel;
  {
    // The names the result contains (deps: kept with a stored lift, so
    // renames update it).
    Session *sp = &ctx.session;
    auto mu = std::make_shared<std::mutex>();
    req.nameOf = [sp, deps, mu](uint64_t t) {
      if (deps) {
        std::lock_guard<std::mutex> g(*mu);
        deps->insert(t);
      }
      return sp->liftNameAt(t);
    };
    req.registerVarsFrom = [sp](uint64_t t) { return sp->registerVarNamesAt(t); };
    req.virtualTarget = [sp](uint64_t m, int64_t o) { return sp->virtualTarget(m, o); };
    req.thisClass = [sp](uint64_t m, const std::vector<uint64_t> &v) { return sp->thisClass(m, v); };
  }
  std::string view = argStr(a, "view", "llvm_o2");
  req.wantLLVM = wantText && view == "llvm";
  req.wantLLVMOpt = wantText && (view == "llvm_o2" || view == "" || view == "c");
  req.wantAsm = wantText && view == "asm";
  auto conv = common::parseConvention(req.abi);
  if (req.returnRax && conv && *conv != x86::Convention::None &&
      argBool(a, "callee_arity", true)) {
    // Summaries of the callees (two levels) give calls their real
    // argument counts.
    AnalysisOptions ao;
    ao.convention = *conv;
    ao.roots = {addr};
    ao.depth = 2;
    ao.lift = std::make_shared<LiftSummaries>(ctx.session, *conv);
    ao.skipRoots = true;
    ao.snapshot = req.snapshot;
    AnalysisProgress prog;
    std::atomic<bool> done{false};
    std::thread watch([&] {
      while (!done) {
        if (ctx.cancel && ctx.cancel->load())
          prog.cancel = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    });
    runAnalysis(ctx.session, ao, prog);
    done = true;
    watch.join();
    Session *sp = &ctx.session;
    x86::Convention c = *conv;
    auto known = ao.lift;
    req.callees = [known](uint64_t t) { return (*known)(t); };
    req.summarize = [sp, c, known, snap = req.snapshot, cancel = ctx.cancel](const std::vector<uint64_t> &fns) {
      if (cancel && cancel->load())
        return;
      AnalysisOptions ao;
      ao.convention = c;
      ao.roots = fns;
      ao.depth = 1;
      ao.lift = known;
      ao.snapshot = snap;
      AnalysisProgress prog;
      runAnalysis(*sp, ao, prog);
    };
  }
  LiftResult r = runLift(*ctx.session.image(), req);
  if (r.ok && !r.resolvedGlobals.empty())
    ctx.session.recordResolvedGlobals(r.resolvedGlobals);
  return r;
}

//===----------------------------------------------------------------------===//
// The tools
//===----------------------------------------------------------------------===//

// The GlobalPlatform TEE_Param layout (64-bit): a union of a {buffer,size}
// memref and a {a,b} value, 16 bytes, four of them in the params array. Ships
// as a built-in so a recognised GP entry handler gets named param fields
// without the user typing it out. See gp_entries.
static const char *kGPParamTypes =
    "typedef struct { void *buffer; uint32_t size; } TEE_MemRef;\n"
    "typedef struct { uint32_t a; uint32_t b; } TEE_Value;\n"
    "typedef union { TEE_MemRef memref; TEE_Value value; } TEE_Param;\n";

// The GP entry prototype for `role`, naming the function `nm` (so a suffixed
// duplicate keeps its unique name). params is typed TEE_Param[4].
static std::string gpPrototype(llvm::StringRef role, const std::string &nm) {
  if (role == "TA_OpenSessionEntryPoint")
    return "uint32_t " + nm +
           "(uint32_t paramTypes, TEE_Param params[4], void **sessionContext)";
  return "uint32_t " + nm +
         "(void *sessionContext, uint32_t commandID, uint32_t paramTypes, "
         "TEE_Param params[4])";
}

// Resolve an apply_type-style `target` (a function name/address, global:,
// local:FUNC:OFF, func: or var:FUNC:NAME) to its stored key, then apply `decl`
// (empty removes it) and the variable name `var`. Returns the tool's result
// message (so apply_type and lift's one-shot `types` share one code path).
static std::string applyTypeTarget(ToolContext &ctx, llvm::StringRef target,
                                   llvm::StringRef decl, llvm::StringRef var) {
  std::string key = target.str();
  llvm::StringRef tr(target);
  if (!tr.starts_with("global:") && !tr.starts_with("local:") &&
      !tr.starts_with("func:") && !tr.starts_with("var:")) {
    auto addr = ctx.session.addressOf(target.str());
    if (!addr)
      return "unknown function '" + target.str() + "'\n";
    key = "func:" + llvm::utohexstr(*addr, true);
  } else if (tr.starts_with("global:")) {
    uint64_t v = 0;
    llvm::StringRef g = tr.drop_front(7);
    if (g.consume_front("0x"), g.getAsInteger(16, v))
      if (auto addr = ctx.session.addressOf(tr.drop_front(7).str()))
        key = "global:" + llvm::utohexstr(*addr, true);
  } else if (tr.starts_with("local:")) {
    auto [f, off] = tr.drop_front(6).split(':');
    if (auto addr = ctx.session.addressOf(f.str()))
      key = "local:" + llvm::utohexstr(*addr, true) + ":" + off.str();
  } else if (tr.starts_with("var:")) {
    auto [f, varName] = tr.drop_front(4).split(':');
    auto addr = ctx.session.addressOf(f.str());
    if (!addr)
      return "unknown function '" + f.str() + "'\n";
    if (!varName.starts_with("@")) {
      std::string text =
          liftToolText(ctx, json::Object{{"addr", hex(*addr)}, {"view", "c"}});
      auto keys = parseVarKeys(text);
      std::string printer = varName.str();
      for (const auto &[p, n] : resolveVarNames(ctx.session.varNames(*addr), keys))
        if (n == varName)
          printer = p;
      auto k = keys.find(printer);
      if (k == keys.end())
        return "error: " + varName.str() + " is not a temporary of " +
               ctx.session.displayName(*addr) +
               " (parameters: apply a prototype to the function; stack slots: "
               "local:FUNC:OFFSET)\n";
      key = "var:" + llvm::utohexstr(*addr, true) + ":" + k->second;
    } else {
      key = "var:" + llvm::utohexstr(*addr, true) + ":" + varName.str();
    }
  }
  std::string err = ctx.session.applyType(key, decl.str(), var.str());
  if (!err.empty())
    return "error: " + err + "\n";
  return std::string(decl.empty() ? "removed " : "applied ") + key + "\n";
}

std::vector<Tool> makeTools() {
  std::vector<Tool> t;

  t.push_back(
      {"info",
       "Status of the loaded image: file format, architecture, entry point, "
       "image base, segment and function counts. Reports explicitly when no "
       "image is loaded / the analysis is empty.",
       schema({}),
       [](ToolContext &ctx, const json::Object &a) {
         auto img = ctx.session.image();
         if (!img)
           return std::string("no image loaded; the analysis is empty (open a "
                              "binary first)\n");
         const char *archName = "unknown";
         switch (img->arch()) {
         case BinaryImage::Arch::X86_64: archName = "x86-64"; break;
         case BinaryImage::Arch::X86_32: archName = "i386"; break;
         case BinaryImage::Arch::AArch64: archName = "aarch64"; break;
         case BinaryImage::Arch::ARM: archName = "arm"; break;
         case BinaryImage::Arch::BPF: archName = "bpf"; break;
         case BinaryImage::Arch::RISCV64: archName = "riscv64"; break;
         case BinaryImage::Arch::RISCV32: archName = "riscv32"; break;
         case BinaryImage::Arch::Unknown: archName = "unknown"; break;
         }
         const char *fmt = img->isPE()      ? "PE"
                           : img->isMachO() ? "Mach-O"
                                            : "ELF/other";
         size_t nfuncs = ctx.session.functions().size();
         std::string out;
         llvm::raw_string_ostream os(out);
         os << "path:      " << ctx.session.path() << "\n"
            << "format:    " << fmt << "\n"
            << "arch:      " << archName << "\n"
            << "entry:     " << hex(img->entryPoint()) << "\n"
            << "base:      " << hex(img->imageBase()) << "\n"
            << "segments:  " << img->segments().size() << "\n"
            << "functions: " << nfuncs << "\n";
         if (nfuncs == 0)
           os << "note:      no functions discovered yet (run analyze_all, or "
                 "the image may contain no code)\n";
         return out;
       }});

  t.push_back({"list_functions",
               "List known functions (address, name, size in bytes, "
               "instruction count, and any detected feature tags such as "
               "aes, sha256, rc4, vm, obf, simd, syscall). Optional "
               "case-insensitive regex (LLVM/POSIX extended, e.g. a|b) matched "
               "against the name or tags, under `pattern` (or `filter`); an "
               "invalid regex is matched as a plain substring. Scope to an "
               "address range with min_addr/max_addr. Page with offset and "
               "limit (the trailer reports how many matched in total).",
               schema({{"pattern", prop("string", "name/tag regex (alias: filter)")},
                       {"filter", prop("string", "name/tag regex (alias: pattern)")},
                       {"min_addr", prop("string", "only functions at or above this address")},
                       {"max_addr", prop("string", "only functions below this address")},
                       {"offset", prop("integer", "skip this many")},
                       {"limit", prop("integer", "at most this many (default 50)")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string pattern = argStr(a, "pattern");
                 if (pattern.empty())
                   pattern = argStr(a, "filter");
                 std::string filter = llvm::StringRef(pattern).lower();
                 std::optional<llvm::Regex> re;
                 if (!pattern.empty()) {
                   llvm::Regex r(pattern, llvm::Regex::IgnoreCase);
                   if (r.isValid())
                     re.emplace(std::move(r));
                 }
                 uint64_t minAddr = 0, maxAddr = ~uint64_t(0);
                 if (const json::Value *v = a.get("min_addr"))
                   minAddr = argU64(*v);
                 if (const json::Value *v = a.get("max_addr"))
                   maxAddr = argU64(*v);
                 int64_t off = argInt(a, "offset", 0), lim = argInt(a, "limit", 50);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 int64_t seen = 0, shown = 0;
                 auto fs = ctx.session.functions();
                 // Tags from stored lifts: "mba" (MBA found), "deobf"
                 // (simplified), as in Studio's function list.
                 std::map<uint64_t, int> mbaFlags = ctx.session.liftMbaFlags();
                 for (FunctionInfo &f : fs) {
                   auto it = mbaFlags.find(f.addr);
                   if (it == mbaFlags.end())
                     continue;
                   if ((it->second & Session::MbaFound) &&
                       std::find(f.tags.begin(), f.tags.end(), "mba") ==
                           f.tags.end())
                     f.tags.push_back("mba");
                   if (it->second & Session::MbaDeobfuscated)
                     f.tags.push_back("deobf");
                 }
                 x86::Convention conv = ctx.session.defaultConvention();
                 auto sums = ctx.session.summaries(conv);
                 auto hit = [&](llvm::StringRef s) {
                   return re ? re->match(s)
                             : s.lower().find(filter) != std::string::npos;
                 };
                 auto matchesFilter = [&](const FunctionInfo &f) {
                   if (pattern.empty())
                     return true;
                   if (hit(f.name))
                     return true;
                   for (const std::string &tag : f.tags) {
                     if (hit(tag))
                       return true;
                     if (filter == "crypto" &&
                         (tag == "aes" || tag == "sha256" || tag == "sha512" ||
                          tag == "sha1" || tag == "sha3" || tag == "md5" ||
                          tag == "chacha" || tag == "rc4" || tag == "tea" ||
                          tag == "crc32"))
                       return true;
                   }
                   return false;
                 };
                 for (const FunctionInfo &f : fs) {
                   if (f.addr < minAddr || f.addr >= maxAddr)
                     continue;
                   if (!matchesFilter(f))
                     continue;
                   if (seen++ < off || shown >= lim)
                     continue;
                   ++shown;
                   os << hex(f.addr) << "  " << f.name << "  size=" << f.size
                      << " insns=" << f.instructions;
                   auto it = sums.find(f.addr);
                   if (it != sums.end())
                     os << "  " << it->second.prototype(conv)
                        << (it->second.complete ? "" : " ?");
                   if (!f.tags.empty()) {
                     os << "  [";
                     for (size_t i = 0; i < f.tags.size(); ++i) {
                       if (i)
                         os << ",";
                       os << f.tags[i];
                     }
                     os << "]";
                   }
                   os << "\n";
                 }
                 os << "; " << shown << " shown of " << seen << " matching ("
                    << fs.size() << " functions)\n";
                 return out;
               }});

  t.push_back({"function_signature",
               "C-level signature of a function: how many argument registers "
               "and stack arguments it reads and whether it returns rax, "
               "found by lifting it and its callees. 'incomplete' means "
               "callers cannot rely on it (and why).",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"abi", json::Object{{"type", "string"},
                                            {"enum", json::Array{"win64", "sysv", "aapcs64", "cdecl", "aapcs", "aapcs-vfp", "ebpf", "lp64d", "lp64", "ilp32d", "ilp32"}}}}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string abi = defaultAbi(ctx, a);
                 auto conv = common::parseConvention(abi.empty() ? "win64" : abi);
                 if (!conv || *conv == x86::Convention::None)
                   throw ToolError{"needs a calling convention"};
                 auto s = ctx.session.summary(*conv, addr);
                 if (!s) {
                   AnalysisOptions ao;
                   ao.convention = *conv;
                   ao.roots = {addr};
                   ao.depth = 3;
                   ao.lift = std::make_shared<LiftSummaries>(ctx.session, *conv);
                   AnalysisProgress prog;
                   runAnalysis(ctx.session, ao, prog);
                   s = (*ao.lift)(addr);
                 }
                 if (!s)
                   throw ToolError{"no summary"};
                 return ctx.session.displayName(addr) + ": " +
                        s->prototype(*conv) +
                        (s->complete ? "" : "  (incomplete: " + s->source + ")") +
                        (s->passedOnTo.empty()
                             ? ""
                             : "  (uncertain: " +
                                   passedOnNote(s->passedOnTo) + ")") +
                        "\n";
               }});

  t.push_back({"analyze_all",
               "Lift every known function bottom-up over the call graph (in "
               "parallel) and record their signatures (argument counts, "
               "return value). Afterwards list_functions shows prototypes "
               "and lifts use exact call arguments. Can take a while on big "
               "binaries.",
               schema({{"abi", json::Object{{"type", "string"},
                                            {"enum", json::Array{"win64", "sysv", "aapcs64", "cdecl", "aapcs", "aapcs-vfp", "ebpf", "lp64d", "lp64", "ilp32d", "ilp32"}}}}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string abi = defaultAbi(ctx, a);
                 auto conv = common::parseConvention(abi.empty() ? "win64" : abi);
                 if (!conv || *conv == x86::Convention::None)
                   throw ToolError{"needs a calling convention"};
                 AnalysisOptions ao;
                 ao.convention = *conv;
                 AnalysisProgress prog;
                 std::atomic<bool> done{false};
                 std::thread watch([&] {
                   while (!done) {
                     if (ctx.cancel && ctx.cancel->load())
                       prog.cancel = true;
                     std::this_thread::sleep_for(std::chrono::milliseconds(50));
                   }
                 });
                 runAnalysis(ctx.session, ao, prog);
                 done = true;
                 watch.join();
                 if (ctx.emit)
                   ctx.emit("summaries", json::Object{});
                 return formatv("analyzed {0} functions in {1:f1}s; {2} "
                                "incomplete, {3} failed\n",
                                prog.done.load(), prog.seconds,
                                prog.incomplete.load(), prog.failed.load())
                     .str();
               }});

  t.push_back({"function_info",
               "Summary of the function containing an address: start, name, "
               "extent, instruction count, direct callees, callers, comments.",
               schema({{"addr", prop("string", kAddrDesc)}}, {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 uint64_t start = ctx.session.functionContaining(addr).value_or(addr);
                 auto img = ctx.session.image();
                 FunctionExtent ext = ctx.session.extentOf(start);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 // The base of the module this function is in -- the core
                 // image, or an ELF embedded in it (firmware packs several,
                 // each at its own base). Addresses are only portable between
                 // results at the same base; naming it anchors them.
                 os << "image base: " << hex(ctx.session.moduleBase(start)) << "\n";
                 os << "function " << ctx.session.displayName(start) << " at "
                    << hex(start) << ", extent " << hex(start) << ".." << hex(ext.end)
                    << ", " << ext.instructions.size() << " instructions"
                    << (ext.truncated ? " (truncated)" : "") << "\n";
                 os << "callees:";
                 for (uint64_t c : ext.calls)
                   os << " " << ctx.session.displayName(c) << "(" << hex(c) << ")";
                 os << "\ncallers:";
                 unsigned n = 0;
                 for (const Xref &x : ctx.session.xrefsTo(start))
                   if (x.kind == XrefKind::Call && n++ < 30)
                     os << " " << hex(x.from) << " in " << ctx.session.xrefPlace(x);
                 os << "\n";
                 // Indirect calls/jumps whose pointer comes from a constant
                 // slot or table: the candidate targets stored there
                 // (writes_to).
                 for (auto &[ca, cands] : ctx.session.indirectTargets(ext)) {
                   Insn in = ctx.session.disassembler().decode(*img, ca);
                   os << "indirect " << (in.kind == Insn::Kind::IndirectCall ? "call" : "jump")
                      << " " << hex(ca) << " -> candidates:";
                   for (const IndirectTarget &c : cands)
                     os << " " << ctx.session.displayName(c.addr) << "(" << hex(c.addr) << ")"
                        << (c.indexed ? " [indexed]" : "");
                   os << "\n";
                 }
                 for (auto &[ca, text] : ctx.session.comments())
                   if (ext.instructions.count(ca))
                     os << "comment " << hex(ca) << ": " << text << "\n";
                 return out;
               }});

  t.push_back({"callgraph",
               "The transitive call graph around a function, as an indented "
               "tree up to a depth: `up` follows callers (to trace a handler "
               "back to an entry point), `down` follows callees. A function "
               "already shown is marked `(seen)` and not expanded again.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"direction",
                        json::Object{{"type", "string"},
                                     {"enum", json::Array{"up", "down"}},
                                     {"description", "up = callers (default), down = callees"}}},
                       {"depth", prop("integer", "levels to expand, default 3, at most 8")},
                       {"limit", prop("integer", "most nodes to print, default 200")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 uint64_t start = ctx.session.functionContaining(addr).value_or(addr);
                 bool up = argStr(a, "direction", "up") != "down";
                 unsigned depth = unsigned(std::clamp<int64_t>(argInt(a, "depth", 3), 1, 8));
                 unsigned limit = unsigned(std::clamp<int64_t>(argInt(a, "limit", 200), 1, 5000));
                 auto img = ctx.session.image();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned printed = 0;
                 bool capped = false;
                 std::set<uint64_t> expanded;
                 auto neighbors = [&](uint64_t fn) {
                   std::set<uint64_t> u;
                   if (up) {
                     for (const Xref &x : ctx.session.xrefsTo(fn))
                       if (x.kind == XrefKind::Call && x.function)
                         u.insert(x.function);
                   } else {
                     FunctionExtent ext = ctx.session.extentOf(fn);
                     for (uint64_t c : ext.calls)
                       u.insert(c);
                     // Resolved indirect calls/jumps (through a dispatch
                     // table or a callback slot) are callees too.
                     for (auto &[ca, cands] : ctx.session.indirectTargets(ext))
                       for (const IndirectTarget &c : cands)
                         u.insert(c.addr);
                   }
                   return u;
                 };
                 std::function<void(uint64_t, unsigned)> walk = [&](uint64_t fn, unsigned d) {
                   if (printed >= limit) {
                     capped = true;
                     return;
                   }
                   for (unsigned i = 0; i < d; ++i)
                     os << "  ";
                   os << ctx.session.displayName(fn) << " (" << hex(fn) << ")";
                   ++printed;
                   if (!expanded.insert(fn).second) {
                     os << " (seen)\n";
                     return;
                   }
                   os << "\n";
                   if (d < depth)
                     for (uint64_t n : neighbors(fn))
                       walk(n, d + 1);
                 };
                 walk(start, 0);
                 if (capped)
                   os << "; stopped at " << limit
                      << " nodes (raise limit or lower depth)\n";
                 return out;
               }});

  t.push_back({"grep_ir",
               "Lift every function reachable from `root` (following callees "
               "up to `depth`) and report lines of the decompiled output that "
               "match `pattern`. Answers \"is field X / offset +N ever "
               "touched anywhere under this entry point?\" without a hand-rolled "
               "walk. Lifts are cached, so a repeated grep is cheap.",
               schema({{"root", prop("string", kAddrDesc)},
                       {"pattern", prop("string", "regular expression (LLVM/POSIX extended), matched per line")},
                       {"depth", prop("integer", "callee levels to follow, default 3, at most 6")},
                       {"view", prop("string", "which lift to search: c (default if abi known) or llvm_o2")},
                       {"abi", prop("string", "calling convention for the c view")},
                       {"max_functions", prop("integer", "most functions to lift, default 80, at most 400")},
                       {"case_sensitive", prop("boolean", "match case exactly (default false)")}},
                      {"root", "pattern"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t root = argAddr(ctx, a, "root");
                 std::string pattern = argStr(a, "pattern");
                 if (pattern.empty())
                   throw ToolError{"a regular expression is required (arg 'pattern')"};
                 llvm::Regex re(pattern, argBool(a, "case_sensitive", false)
                                             ? llvm::Regex::NoFlags
                                             : llvm::Regex::IgnoreCase);
                 std::string err;
                 if (!re.isValid(err))
                   throw ToolError{"bad pattern: " + err +
                                   " (LLVM/POSIX-extended regex, no look-around "
                                   "or inline flags)"};
                 unsigned depth = unsigned(std::clamp<int64_t>(argInt(a, "depth", 3), 1, 6));
                 unsigned maxFns = unsigned(std::clamp<int64_t>(argInt(a, "max_functions", 80), 1, 400));
                 std::string abi = defaultAbi(ctx, a);
                 std::string view = argStr(a, "view", abi.empty() ? "llvm_o2" : "c");
                 auto img = ctx.session.image();
                 uint64_t start = ctx.session.functionContaining(root).value_or(root);

                 // Breadth-first over callees, so the nearest functions are
                 // searched first when the cap is hit.
                 std::vector<uint64_t> order;
                 std::set<uint64_t> seen{start};
                 std::vector<std::pair<uint64_t, unsigned>> q{{start, 0}};
                 bool capped = false;
                 for (size_t head = 0; head < q.size(); ++head) {
                   auto [fn, d] = q[head];
                   order.push_back(fn);
                   if (order.size() >= maxFns) {
                     capped = head + 1 < q.size() || d < depth;
                     break;
                   }
                   if (d >= depth)
                     continue;
                   FunctionExtent ext = ctx.session.extentOf(fn);
                   for (uint64_t c : ext.calls)
                     if (img->isExecutable(c) && seen.insert(c).second)
                       q.push_back({c, d + 1});
                 }

                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned hitFns = 0, hitLines = 0;
                 for (uint64_t fn : order) {
                   if (ctx.cancel && ctx.cancel->load())
                     break;
                   json::Object la{{"addr", hex(fn)}, {"view", view},
                                   {"callee_arity", false}};
                   if (!abi.empty())
                     la["abi"] = abi;
                   std::string text;
                   try {
                     text = liftToolTextImpl(ctx, withLiftDefaults(ctx, la));
                   } catch (const ToolError &) {
                     continue; // a function that does not lift: skip it
                   }
                   bool named = false;
                   llvm::StringRef rest = text;
                   while (!rest.empty()) {
                     auto [line, tail] = rest.split('\n');
                     rest = tail;
                     if (line.starts_with(";") || line.empty())
                       continue; // lift footer / signature lines
                     if (re.match(line)) {
                       if (!named) {
                         os << ctx.session.displayName(fn) << " (" << hex(fn) << "):\n";
                         named = true;
                         ++hitFns;
                       }
                       os << "    " << line.trim() << "\n";
                       if (++hitLines >= 400) {
                         os << "; stopped at 400 matching lines\n";
                         rest = "";
                         q.clear();
                         capped = true;
                         goto done;
                       }
                     }
                   }
                 }
               done:
                 os << formatv("; {0} match{1} in {2} of {3} function{4} reachable "
                               "from {5} (depth {6}){7}\n",
                               hitLines, hitLines == 1 ? "" : "es", hitFns,
                               order.size(), order.size() == 1 ? "" : "s",
                               ctx.session.displayName(start), depth,
                               capped ? "; raise max_functions/depth for more" : "")
                           .str();
                 return out;
               }});

  t.push_back({"xrefs_to",
               "Instructions that call, jump to or reference (RIP-relative) "
               "an address, and pointers to it in data (for strings and function "
               "starts: string tables, vtables, callback tables). For a switch "
               "case, the jump of its jump table is listed `(jump table)`; a "
               "call or jump through a resolved dispatch table or callback "
               "slot is listed `(indirect)` (a candidate target). `kind` filters "
               "to one edge type -- call, jump, data, or code (call and jump) -- "
               "to cut the noise when only callers are wanted.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"kind", prop("string", "call, jump, data or code; default all")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string kind = llvm::StringRef(argStr(a, "kind")).lower();
                 if (!kind.empty() && kind != "call" && kind != "jump" &&
                     kind != "data" && kind != "code")
                   throw ToolError{"kind must be call, jump, data or code"};
                 auto xs = ctx.session.xrefsTo(addr);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned n = 0, total = 0;
                 for (const Xref &x : xs) {
                   const char *k = x.kind == XrefKind::Call   ? "call"
                                   : x.kind == XrefKind::Jump ? "jump"
                                                              : "data";
                   if (!kind.empty() && kind != k &&
                       !(kind == "code" && x.kind != XrefKind::Data))
                     continue;
                   ++total;
                   if (n++ >= 100)
                     continue;
                   os << hex(x.from) << "  " << k << "  in " << ctx.session.xrefPlace(x)
                      << (x.table ? "  (jump table)" : "")
                      << (x.indirect ? "  (indirect)" : "") << "\n";
                 }
                 os << "; " << total << " references"
                    << (kind.empty() ? "" : " (" + kind + ")") << "\n";
                 return out;
               }});

  t.push_back({"writes_to",
               "Instructions that store to a statically-known address, with "
               "the code address written when the stored register holds one "
               "(a function). The dual of xrefs_to, for a callback / ops "
               "pointer whose slot is filled at run time (BSS, zero in the "
               "file): it finds the registration site and the candidate "
               "target. `size` makes it a range [addr, addr+size), to cover a "
               "whole ops table (default 1). `[indexed]` marks a store to an "
               "unknown element of the table at an address: it is listed at "
               "the table's first element only, so ask for the table's start. "
               "A store may write one of several addresses. AArch64 only.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"size", prop("integer", "range in bytes from addr (a number, or a hex/decimal string); default 1")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 int64_t n = 1;
                 if (const json::Value *v = a.get("size"))
                   if (!parseInt(*v, n))
                     throw ToolError{"'size' must be an integer or a hex/decimal string"};
                 uint64_t size = n > 0 ? uint64_t(n) : 1;
                 auto ws = ctx.session.writesTo(addr, size);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned candidates = 0;
                 for (const StoreXref &x : ws) {
                   os << hex(x.from) << "  in " << ctx.session.displayName(x.function)
                      << "  stores " << x.width << "B";
                   for (size_t i = 0; i < x.values.size(); ++i)
                     os << (i ? " or " : " -> ") << ctx.session.displayName(x.values[i]) << "("
                        << hex(x.values[i]) << ")";
                   candidates += !x.values.empty();
                   if (x.indexed)
                     os << " [indexed]";
                   os << "\n";
                 }
                 os << "; " << ws.size() << " stores, " << candidates
                    << " of a code address\n";
                 return out;
               }});

  t.push_back({"search_strings",
               "Search printable strings (ASCII and UTF-16) in the image by "
               "regular expression. The dialect is LLVM's (POSIX extended): "
               "alternation a|b, groups, classes [..], quantifiers * + ? {m,n} "
               "(all greedy), anchors ^ $. No inline flags like (?i), no "
               "look-around, no non-greedy *?. Case-insensitive by default "
               "(pass case_sensitive true for exact case); a leading (?i) is "
               "accepted and ignored. min_addr/max_addr restrict the search to "
               "an address range (e.g. one of several copies of an image).",
               schema({{"pattern", prop("string", "regular expression (LLVM/POSIX extended); 'query' is accepted as an alias")},
                       {"query", prop("string", "alias for 'pattern'")},
                       {"case_sensitive", prop("boolean", "match case exactly (default false)")},
                       {"min_addr", prop("string", "only strings at or above this address")},
                       {"max_addr", prop("string", "only strings below this address")},
                       {"limit", prop("integer", "default 50")}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string pattern = argStr(a, "pattern");
                 if (pattern.empty())
                   pattern = argStr(a, "query"); // 'query' alias
                 if (pattern.empty())
                   throw ToolError{"a regular expression is required (got empty); "
                                   "the arg key is 'pattern' (or its alias "
                                   "'query'), an LLVM/POSIX-extended regex"};
                 // A leading inline-flag group (e.g. (?i)) is not supported by
                 // LLVM's regex and is redundant here (case-insensitive by
                 // default); accept and drop it rather than reject the search.
                 {
                   llvm::StringRef p = pattern;
                   if (p.consume_front("(?")) {
                     size_t close = p.find(')');
                     if (close != llvm::StringRef::npos &&
                         p.take_front(close).find_first_not_of("imsxU") == llvm::StringRef::npos)
                       pattern = p.drop_front(close + 1).str();
                   }
                 }
                 bool cs = argBool(a, "case_sensitive", false);
                 llvm::Regex re(pattern, cs ? llvm::Regex::NoFlags
                                            : llvm::Regex::IgnoreCase);
                 std::string err;
                 if (!re.isValid(err))
                   throw ToolError{"bad pattern: " + err +
                                   " (LLVM/POSIX-extended regex: no (?i) inline "
                                   "flags, look-around, or non-greedy *?)"};
                 int64_t lim = argInt(a, "limit", 50);
                 uint64_t lo = a.get("min_addr") ? argAddr(ctx, a, "min_addr") : 0;
                 uint64_t hi = a.get("max_addr") ? argAddr(ctx, a, "max_addr") : ~0ull;
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 int64_t n = 0, total = 0;
                 for (const StringRefInfo &s : ctx.session.strings()) {
                   if (s.addr < lo || s.addr >= hi)
                     continue;
                   if (!re.match(s.text))
                     continue;
                   ++total;
                   if (n++ >= lim)
                     continue;
                   std::string text = utf8Prefix(s.text, 200);
                   os << hex(s.addr) << (s.wide ? "  W " : "    ") << '"'
                      << escapeText(text) << '"' << "\n";
                 }
                 os << "; " << total << " matches\n";
                 return out;
               }});

  t.push_back({"search_bytes",
               "Search the image for a byte pattern in hex; \"??\" matches "
               "any byte, e.g. \"48 8b 05 ?? ?? ?? ??\".",
               schema({{"pattern", prop("string", "hex bytes with ?? wildcards")},
                       {"limit", prop("integer", "default 20")}},
                      {"pattern"}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::vector<int> pat;
                 llvm::SmallVector<llvm::StringRef> toks;
                 // Keep the string alive: splitting into StringRefs that point
                 // into a temporary would read freed memory.
                 std::string pattern = argStr(a, "pattern");
                 if (pattern.empty())
                   throw ToolError{"pattern is required (got empty); the arg "
                                   "key is 'pattern', hex bytes with ?? "
                                   "wildcards, e.g. \"48 8b 05 ?? ?? ?? ??\""};
                 llvm::StringRef(pattern).split(toks, ' ', -1, false);
                 for (llvm::StringRef tk : toks) {
                   if (tk == "??" || tk == "?")
                     pat.push_back(-1);
                   else
                     for (uint8_t b : parseHexBytes(tk))
                       pat.push_back(b);
                 }
                 if (pat.empty())
                   throw ToolError{"empty pattern"};
                 int64_t lim = argInt(a, "limit", 20);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 int64_t n = 0;
                 for (const auto &seg : ctx.session.image()->segments())
                   for (size_t i = 0; i + pat.size() <= seg.bytes.size() && n < lim; ++i) {
                     bool ok = true;
                     for (size_t j = 0; j < pat.size() && ok; ++j)
                       ok = pat[j] < 0 || seg.bytes[i + j] == pat[j];
                     if (ok) {
                       ++n;
                       uint64_t at = seg.addr + i;
                       os << hex(at);
                       if (auto f = ctx.session.functionContaining(at))
                         os << "  in " << ctx.session.displayName(*f);
                       os << "\n";
                     }
                   }
                 os << "; " << n << " matches (limit " << lim << ")\n";
                 return out;
               }});

  t.push_back({"list_imports",
               "Imported functions with the address of their pointer slot "
               "(import table, or slots filled by the loader emulation).",
               schema({{"filter", prop("string", "substring of the name")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string filter = llvm::StringRef(argStr(a, "filter")).lower();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned n = 0;
                 const PrototypeDB &db = PrototypeDB::forLibrary(ctx.session.typeLibraryName());
                 for (auto &[slot, name] : ctx.session.image()->importSlots()) {
                   if (!filter.empty() &&
                       llvm::StringRef(name).lower().find(filter) == std::string::npos)
                     continue;
                   if (n++ < 300) {
                     os << hex(slot) << "  " << name;
                     if (auto p = db.function(name))
                       os << "  ; " << p->text();
                     os << "\n";
                   }
                 }
                 os << "; " << n << " imports\n";
                 return out;
               }});

  t.push_back({"find_guids",
               "Scan the binary for Windows/RFC-4122 GUIDs (both 16-byte binary "
               "GUID structs referenced by code and textual GUID strings), "
               "resolving well-known Windows COM/Shell/DirectX/WMI GUID names "
               "and listing their cross-references.",
               schema({{"filter", prop("string", "substring of GUID, label, or known name")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string filter = llvm::StringRef(argStr(a, "filter")).lower();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned count = 0;
                 for (const auto &g : service::detectGuids(ctx.session)) {
                   if (!filter.empty()) {
                     std::string hay = llvm::StringRef(g.guid + " " + g.label + " " + g.knownName).lower();
                     if (hay.find(filter) == std::string::npos)
                       continue;
                   }
                   os << g.label << ": " << g.guid << "  @ " << hex(g.addr)
                      << " (" << g.kind << ", " << g.xrefs.size() << " xrefs)\n";
                   for (const auto &x : g.xrefs) {
                     os << "  xref " << hex(x.from) << " (" << x.kind << ")";
                     if (x.funcAddr)
                       os << " in " << (x.funcName.empty() ? hex(x.funcAddr) : x.funcName)
                          << " (" << hex(x.funcAddr) << ")";
                     os << "\n";
                   }
                   ++count;
                 }
                 if (count == 0)
                   return std::string("No Windows GUIDs found.\n");
                 return out;
               }});

  t.push_back({"find_crypto",
               "Scan the binary for standard cryptographic S-boxes/lookup "
               "tables (AES, SHA-256/SHA-512, MD5, CRC32) and crypto libraries "
               "(OpenSSL, mbedTLS, LibTomMath, wolfSSL, Crypto++). With "
               "apply_types=true, loads detected library struct definitions "
               "(BIGNUM, AES_KEY, SHA256_CTX, mbedtls_mpi, mp_int, ...) into "
               "user types so apply_type can use them.",
               schema({{"filter", prop("string", "substring of the table name")},
                       {"apply_types", prop("boolean", "load detected crypto library structs into user types")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string filter = llvm::StringRef(argStr(a, "filter")).lower();
                 bool applyTypes = a.getBoolean("apply_types").value_or(false);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 unsigned n = 0;
                 auto tables = scanCryptoTables(*ctx.session.image());
                 std::map<uint64_t, std::set<std::string>> fnTables;
                 for (auto &[addr, name] : tables) {
                   if (!filter.empty() &&
                       llvm::StringRef(name).lower().find(filter) == std::string::npos)
                     continue;
                   os << hex(addr) << "  " << name << "\n";
                   ++n;
                   for (const Xref &x : ctx.session.xrefsTo(addr))
                     if (x.function)
                       fnTables[x.function].insert(name);
                 }
                 os << "; " << n << " crypto tables\n";
                 if (!fnTables.empty()) {
                   os << "\n; crypto functions (by table xrefs):\n";
                   for (auto &[fn, tnames] : fnTables) {
                     std::string fname = ctx.session.shownNameAt(fn);
                     if (fname.empty())
                       fname = "sub_" + llvm::utohexstr(fn, true);
                     os << hex(fn) << "  " << fname << "  [";
                     bool first = true;
                     for (const std::string &tn : tnames) {
                       os << (first ? "" : ", ") << tn;
                       first = false;
                     }
                     os << "]\n";
                   }
                 }
                 auto libs = detectCryptoLibraries(*ctx.session.image());
                 if (!libs.empty()) {
                   os << "\n; detected crypto libraries:\n";
                   std::string toAdd;
                   std::string cur = ctx.session.userTypes();
                   for (const CryptoLibraryHit &hit : libs) {
                     os << hit.library << "  structs=[";
                     for (size_t i = 0; i < hit.structs.size(); ++i)
                       os << (i ? ", " : "") << hit.structs[i];
                     os << "]  evidence=[";
                     for (size_t i = 0; i < hit.evidence.size(); ++i)
                       os << (i ? ", " : "") << hit.evidence[i];
                     os << "]\n";
                     if (applyTypes && !hit.structs.empty() &&
                         cur.find("} " + hit.structs[0] + ";") == std::string::npos) {
                       if (!toAdd.empty())
                         toAdd += "\n";
                       toAdd += "// " + hit.library + " (auto-detected)\n" + hit.cDecls;
                     }
                   }
                   if (applyTypes && !toAdd.empty()) {
                     std::string next = cur.empty() ? toAdd : cur + "\n" + toAdd;
                     CDeclResult r = ctx.session.setUserTypes(next);
                     if (!r.errors.empty())
                       os << "; apply_types error: " << r.errors[0].message << "\n";
                     else
                       os << "; loaded " << r.declared.size() << " struct definitions into user types\n";
                   }
                 }
                 return out;
               }});

  t.push_back({"debug_info",
               "Status of the binary's debug info: the PDB a PE file names "
               "(path, GUID, age) or the DWARF of an ELF / Mach-O file (in the "
               "file, or a separate file found by build id, debuglink or dSYM "
               "UUID), every file looked at and whether it matches, and the "
               "state (available, missing, declined, loaded, none). With "
               "'path', checks that file against the binary instead.",
               schema({{"path", prop("string", "a debug file to check")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 DebugLocation loc = ctx.session.debugLocation();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 if (std::string path = argStr(a, "path"); !path.empty()) {
                   if (loc.kind == DebugLocation::Kind::None)
                     return std::string("the binary names no debug info to check against\n");
                   DebugCandidate c = checkDebugFile(loc, ctx.session.path(), path);
                   os << c.path << ": " << (c.matches ? "matches" : c.note) << "\n";
                   return out;
                 }
                 std::string st = ctx.session.debugState();
                 if (loc.kind == DebugLocation::Kind::None) {
                   os << "debug info: none (" << (st == "off" ? "off by option" : "the binary names none") << ")\n";
                   return out;
                 }
                 os << "debug info: " << (loc.kind == DebugLocation::Kind::Pdb ? "PDB" : "DWARF")
                    << " (" << st << ")\n";
                 if (loc.kind == DebugLocation::Kind::Pdb)
                   os << "  record: " << loc.pdbPath << "\n  GUID " << loc.guid << " age " << loc.age << "\n";
                 if (!loc.buildId.empty())
                   os << "  build id: " << loc.buildId << "\n";
                 if (!loc.debugLink.empty())
                   os << "  debuglink: " << loc.debugLink << formatv(" (CRC {0:x8})", loc.debugLinkCrc) << "\n";
                 if (!loc.uuid.empty())
                   os << "  UUID: " << loc.uuid << "\n";
                 if (loc.kind == DebugLocation::Kind::Dwarf)
                   os << "  in the binary: " << (loc.inBinary ? "yes" : "no") << "\n";
                 os << "  looked at:\n";
                 for (const DebugCandidate &c : loc.candidates)
                   os << "    " << c.path << "  " << (c.matches ? "matches" : c.note) << "\n";
                 os << "  found: " << (loc.found ? *loc.found : std::string("nothing")) << "\n";
                 if (std::string e = ctx.session.debugError(); !e.empty())
                   os << "  load failed: " << e << "\n";
                 if (ctx.session.debugState() != "loaded")
                   for (const DebugDownload &d : ctx.session.debugDownloads())
                     os << "  can download: " << d.url << "\n";
                 if (auto imp = ctx.session.debugImport()) {
                   os << "  loaded: " << imp->source << ": " << imp->functions() << " functions, "
                      << imp->globals() << " globals"
                      << (imp->cached ? " (from the project's cache)" : "") << "\n";
                   if (!imp->lines.empty())
                     os << "  source lines: " << imp->lines.size() << " rows in "
                        << imp->files.size() << " files\n";
                   for (const std::string &w : imp->warnings)
                     os << "  warning: " << w << "\n";
                 }
                 return out;
               }});

  t.push_back({"load_debug_info",
               "Load the binary's debug info (the file debug_info found, or "
               "'path'): function names, starts and extents, globals. A file "
               "of another build is refused unless 'force'. If the user "
               "declined debug info for this project, load only when the user "
               "asks for it now ('user_asked').",
               schema({{"path", prop("string", "a PDB or DWARF file (default: the one found)")},
                       {"force", prop("boolean", "load a file that does not match the binary")},
                       {"user_asked", prop("boolean", "the user asked for it in this conversation")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string path = argStr(a, "path");
                 if (ctx.session.debugState() == "declined" && path.empty() &&
                     !a.getBoolean("user_asked").value_or(false))
                   return std::string("the user declined debug info for this project; it can be "
                                      "loaded from Studio (Debug info…) or when the user asks for it\n");
                 std::string err = ctx.session.loadDebugInfo(path, a.getBoolean("force").value_or(false));
                 if (!err.empty())
                   return "error: " + err + "\n";
                 auto imp = ctx.session.debugImport();
                 std::string out = "loaded " + imp->source + ": " + std::to_string(imp->functions()) +
                                   " functions, " + std::to_string(imp->globals()) + " globals\n";
                 for (const std::string &w : imp->warnings)
                   out += "warning: " + w + "\n";
                 return out;
               }});

  t.push_back({"download_debug_info",
               "Download the binary's missing debug file from the symbol or "
               "debuginfod servers the user configured (debug_info lists "
               "them as 'can download'), then load it. A network fetch: only "
               "when the user asked for it in this conversation ('user_asked').",
               schema({{"user_asked", prop("boolean", "the user asked for the download")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 if (!a.getBoolean("user_asked").value_or(false))
                   return std::string("downloading fetches from the network: ask the user first, "
                                      "then call with user_asked\n");
                 std::string err = ctx.session.downloadDebugInfo();
                 if (!err.empty())
                   return "error: " + err + "\n";
                 auto imp = ctx.session.debugImport();
                 return "downloaded and loaded " + imp->source + ": " +
                        std::to_string(imp->functions()) + " functions, " +
                        std::to_string(imp->globals()) + " globals\n";
               }});

  t.push_back({"unload_debug_info",
               "Unload the debug info (names and function starts from it go "
               "away; the project remembers not to load it again).",
               schema({}),
               [](ToolContext &ctx, const json::Object &) {
                 if (!ctx.session.debugImport())
                   return std::string("no debug info loaded\n");
                 ctx.session.unloadDebugInfo();
                 return std::string("unloaded\n");
               }});

  t.push_back({"define_types",
               "Set the project's own C declarations (struct, union, enum, "
               "typedef, function prototypes, #define NAME <integer>, #pragma "
               "pack), replacing the previous ones. They overlay the platform "
               "types: lifts, the pseudo C and the type lookups use them, and "
               "apply_type can name them. Without 'text', shows the current "
               "declarations. Declarations with errors are skipped and reported.",
               schema({{"text", prop("string", "C declarations (the whole set)")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 if (!a.get("text"))
                   {
                     std::string cur = ctx.session.userTypes();
                     return cur.empty() ? std::string("no user types\n") : cur + "\n";
                   }
                 CDeclResult r = ctx.session.setUserTypes(argStr(a, "text"));
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << "declared " << r.declared.size() << ":";
                 for (const std::string &d : r.declared)
                   os << " " << d;
                 os << "\n";
                 for (const CDeclError &e : r.errors)
                   os << "line " << e.line << ": error: " << e.message << "\n";
                 return out;
               }});

  t.push_back({"apply_type",
               "Apply a type: a prototype to a function ('target' its address "
               "or name, 'decl' e.g. 'int check(const char *key, unsigned n)'; "
               "a name in it renames the function), a type to a global "
               "('target' global:ADDR or global:NAME, 'decl' a type name such as 'struct "
               "config', 'var' its name) or to a stack variable ('target' "
               "local:FUNC:OFFSET, OFFSET from the stack pointer on entry as in "
               "local_68 -> -68) or to a pseudo C temporary ('target' var:FUNC:NAME, NAME as "
               "shown, e.g. var:main:t3 with 'decl' 'struct item *'). Record types name the object's fields in the "
               "pseudo C. An empty 'decl' removes the type. Without arguments, "
               "lists the applied types.",
               schema({{"target", prop("string", "function address or name, global:ADDR, local:FUNC:OFFSET or var:FUNC:NAME")},
                       {"decl", prop("string", "prototype or type name; empty removes")},
                       {"var", prop("string", "the variable's name (globals, locals)")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string target = argStr(a, "target");
                 if (target.empty()) {
                   std::string out;
                   for (const auto &[k, v] : ctx.session.appliedTypes())
                     out += k + "  " + v.decl + (v.var.empty() ? "" : "  " + v.var) + "\n";
                   return out.empty() ? std::string("no applied types\n") : out;
                 }
                 return applyTypeTarget(ctx, target, argStr(a, "decl"),
                                        argStr(a, "var"));
               }});

  t.push_back({"lookup_prototype",
               "C prototype of a function from the platform headers (Windows "
               "API and CRT for PE files, glibc for ELF) or from a C++ mangled "
               "name: return type, parameter types, variadic. Also accepts "
               "'dll!name'. With a trailing '*', lists names with that prefix.",
               schema({{"name", prop("string", "function name")}}, {"name"}),
               [](ToolContext &ctx, const json::Object &a) {
                 const PrototypeDB &db = PrototypeDB::forLibrary(ctx.session.typeLibraryName());
                 std::string name = argStr(a, "name");
                 if (llvm::StringRef(name).ends_with("*")) {
                   std::string out;
                   for (const std::string &n : db.search(llvm::StringRef(name).drop_back(), 80))
                     out += n + "\n";
                   return out.empty() ? std::string("no match\n") : out;
                 }
                 auto p = db.function(name);
                 if (!p)
                   return "no prototype for " + name + "\n";
                 std::string out = p->text() + "\n; from " + p->source + "\n";
                 for (size_t i = 0; i < p->params.size(); ++i) {
                   const CType &t = p->params[i].second;
                   if (const RecordType *r = db.recordForType(t.spelling, true))
                     out += "; parameter " + std::to_string(i + 1) + " (" +
                            t.spelling + ") points to struct " + r->name + " (" +
                            std::to_string(r->size) + " bytes, see lookup_type)\n";
                 }
                 return out;
               }});

  t.push_back({"type_library",
               "The binary's platform type library (generated from the system "
               "headers: Windows SDK with win32metadata annotations, glibc, "
               "OpenSSL, zlib, libcurl). kind 'func' gives a declaration with "
               "header, DLL and per-parameter direction and constant set; "
               "'type' a definition with field offsets; 'consts' a constant "
               "set, or with value the name of that value in the set. A "
               "trailing '*' on name lists names with that prefix, a leading "
               "'*' names containing the rest. library overrides the choice "
               "(windows-x64, linux-x86, ...).",
               schema({{"name", prop("string", "function, type or constant set name")},
                       {"kind", prop("string", "func (default), type or consts")},
                       {"value", prop("integer", "with kind consts: a value to name")},
                       {"library", prop("string", "library name")}},
                      {"name"}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 std::string libName = argStr(a, "library");
                 if (libName.empty())
                   libName = ctx.session.typeLibraryName();
                 const TypeLibrary *lib = TypeLibrary::get(libName);
                 if (!lib) {
                   std::string have;
                   for (const std::string &n : TypeLibrary::available())
                     have += " " + n;
                   return "no type library " + libName + " (have:" + have + ")\n";
                 }
                 std::string kindName = argStr(a, "kind");
                 TypeLibrary::Kind kind = kindName == "type"     ? TypeLibrary::Type
                                          : kindName == "consts" ? TypeLibrary::Consts
                                                                 : TypeLibrary::Func;
                 std::string nameArg = argStr(a, "name");
                 llvm::StringRef name = nameArg;
                 bool prefix = name.ends_with("*"), sub = name.starts_with("*");
                 if (prefix || sub) {
                   llvm::StringRef f = name.drop_front(sub ? 1 : 0).drop_back(prefix && !sub ? 1 : 0);
                   if (sub && f.ends_with("*"))
                     f = f.drop_back();
                   std::string out;
                   for (const std::string &n : lib->names(kind, f, 100, sub))
                     out += n + "\n";
                   return out.empty() ? std::string("no match\n") : out;
                 }
                 std::string out;
                 if (kind == TypeLibrary::Type) {
                   out = lib->definitionText(name);
                   return out.empty() ? "no type " + name.str() + " in " + libName + "\n" : out;
                 }
                 if (kind == TypeLibrary::Consts) {
                   const json::Object *c = lib->entry(kind, name);
                   if (!c)
                     return "no constant set " + name.str() + " in " + libName + "\n";
                   if (auto v = a.getInteger("value")) {
                     std::string n = lib->constantName(name, *v);
                     return (n.empty() ? "no name" : n) + "\n";
                   }
                   out = name.str() + (c->getBoolean("flags").value_or(false) ? " (flags)" : "") + ":\n";
                   if (const json::Array *vs = c->getArray("values"))
                     for (const json::Value &vv : *vs)
                       if (const json::Array *v = vv.getAsArray(); v && v->size() == 2)
                         out += "  " + (*v)[0].getAsString().value_or("").str() + " = 0x" +
                                llvm::utohexstr(uint64_t((*v)[1].getAsInteger().value_or(0)), true) + "\n";
                   return out;
                 }
                 const json::Object *f = lib->entry(kind, name);
                 if (!f)
                   return "no function " + name.str() + " in " + libName + "\n";
                 out = lib->declarationText(name) + ";\n";
                 if (auto h = f->getString("header"))
                   out += "; #include <" + lib->includeFor(*h) + ">  (declared in " + h->str() + ")\n";
                 if (auto l = f->getString("lib"))
                   out += "; exported by " + l->str() + "\n";
                 if (f->getBoolean("noreturn").value_or(false))
                   out += "; does not return\n";
                 if (f->getBoolean("lasterror").value_or(false))
                   out += "; sets the last error (GetLastError)\n";
                 if (auto rc = f->getString("ret_consts"))
                   out += "; returns " + rc->str() + "\n";
                 if (const json::Array *ps = f->getArray("params"))
                   for (size_t i = 0; i < ps->size(); ++i) {
                     const json::Object *p = (*ps)[i].getAsObject();
                     if (!p)
                       continue;
                     std::string notes;
                     if (auto d = p->getString("dir"))
                       notes += " " + d->str();
                     if (p->getBoolean("opt").value_or(false))
                       notes += " optional";
                     if (auto c = p->getString("consts"))
                       notes += " values from " + c->str();
                     if (!notes.empty())
                       out += "; " + std::to_string(i + 1) + " " +
                              p->getString("name").value_or("").str() + ":" + notes + "\n";
                   }
                 return out;
               }});

  t.push_back({"attach_memory_dump",
               "Attach a Windows minidump (.dmp) of the running program as its memory "
               "state: the binary's sections take the dumped bytes, reads elsewhere (heap, "
               "stacks, other modules, KUSER_SHARED_DATA) come from the dump, and lifts fold "
               "loads as from a memory snapshot. The dump must have the binary loaded at its "
               "image base (else open the .dmp itself). Kept in the project. An empty path "
               "detaches. Without a path argument: what is attached, with the dump's modules.",
               schema({{"path", prop("string", "path of the .dmp file; empty to detach")}}, {}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 if (a.get("path")) {
                   if (llvm::Error e = ctx.session.attachMemoryDump(argStr(a, "path")))
                     return "error: " + llvm::toString(std::move(e));
                 }
                 auto img = ctx.session.image();
                 const MiniDump *d = img->memoryDump();
                 if (!d)
                   return "no memory dump attached\n";
                 std::string out = "memory dump " + d->path() + ": " +
                                   std::to_string(d->ranges().size()) + " ranges, " +
                                   std::to_string(d->memoryBytes() >> 10) + " KiB, " +
                                   std::to_string(d->threads().size()) + " threads\n";
                 for (const MiniDump::Module &m : d->modules())
                   out += "  0x" + llvm::utohexstr(m.base, true) + " +0x" +
                          llvm::utohexstr(m.size, true) + " " + m.name().str() +
                          (m.base == img->imageBase() ? "  (this binary)" : "") + "\n";
                 return out;
               }});

  t.push_back({"lookup_type",
               "Layout of a struct/union from the platform headers (field "
               "names, types and byte offsets for this target), the meaning of "
               "a typedef, or the constants of an enum. Pointer typedefs "
               "(LPSTARTUPINFOW) give the struct they point to.",
               schema({{"name", prop("string", "type name")}}, {"name"}),
               [](ToolContext &ctx, const json::Object &a) {
                 const PrototypeDB &db = PrototypeDB::forLibrary(ctx.session.typeLibraryName());
                 std::string name = argStr(a, "name");
                 std::string out;
                 if (auto t = db.typedefOf(name))
                   out += "typedef " + t->spelling + " " + name + "; // " +
                          std::to_string(t->size) + " bytes\n";
                 if (const RecordType *r = db.recordForType(name, true)) {
                   // Through a typedef: the record under its own tag.
                   RecordType rc = *r;
                   for (auto t = db.typedefOf(name); t;) {
                     llvm::StringRef sp = llvm::StringRef(t->spelling).trim();
                     sp.consume_front("const ");
                     sp = sp.rtrim(" *");
                     if (!sp.consume_front("struct ") && !sp.consume_front("union ")) {
                       if (sp == name)
                         break;
                       t = db.typedefOf(sp);
                       continue;
                     }
                     rc.name = sp.trim().str();
                     break;
                   }
                   out += rc.text() + "\n";
                 }
                 if (auto *e = db.enumConstants(name)) {
                   out += (llvm::StringRef(name).starts_with("enum ") ? "" : "enum ") + name + " {\n";
                   for (auto &[c, v] : *e)
                     out += "  " + c + " = " + std::to_string(v) + ",\n";
                   out += "};\n";
                 }
                 return out.empty() ? "no type named " + name + "\n" : out;
               }});

  t.push_back({"list_segments", "Mapped segments with permissions.",
               schema({}),
               [](ToolContext &ctx, const json::Object &) {
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 auto img = ctx.session.image();
                 for (const auto &s : img->segments())
                   os << (s.name.empty() ? std::string("?") : s.name) << "  "
                      << hex(s.addr) << ".." << hex(s.addr + s.bytes.size()) << "  r"
                      << (s.writable ? "w" : "-") << (s.executable ? "x" : "-")
                      << "\n";
                 os << "entry " << hex(img->entryPoint()) << ", "
                    << (ctx.session.isPE() ? "PE" : "ELF/other")
                    << (ctx.session.loaderRun() ? ", loader emulation applied" : "")
                    << "\n";
                 return out;
               }});

  t.push_back({"modules",
               "Logical modules in the image -- the core image and any ELFs "
               "embedded in it (as in firmware) -- each with its address range "
               "and how many functions are discovered inside it, so the live "
               "copy (where the functions are) is told apart from an inert "
               "duplicate image (data). Run discover_functions first for the "
               "counts. Any loader notes (how the image was recognised, e.g. a "
               "merged split MBN) are listed first.",
               schema({}),
               [](ToolContext &ctx, const json::Object &) {
                 struct M {
                   uint64_t lo = ~0ull, hi = 0;
                   bool exec = false;
                   unsigned funcs = 0;
                 };
                 std::map<std::string, M> mods;
                 auto keyOf = [](llvm::StringRef n) -> std::string {
                   // Group ".seg2.elfN.segM" under the embedded ELF ".seg2.elfN";
                   // keep each top-level segment (".seg0", the inert ".seg2"
                   // image copy, ...) as its own module.
                   if (n.empty())
                     return "?";
                   size_t dot = n.rfind('.');
                   if (dot != llvm::StringRef::npos &&
                       n.substr(dot + 1).starts_with("seg")) {
                     llvm::StringRef base = n.substr(0, dot);
                     if (base.contains(".elf"))
                       return base.str();
                   }
                   return n.str();
                 };
                 auto img = ctx.session.image();
                 for (const auto &s : img->segments()) {
                   M &m = mods[keyOf(s.name)];
                   m.lo = std::min(m.lo, s.addr);
                   m.hi = std::max(m.hi, s.addr + s.bytes.size());
                   m.exec |= s.executable;
                 }
                 for (const auto &f : ctx.session.discoveredFunctions())
                   for (auto &[k, m] : mods)
                     if (f.addr >= m.lo && f.addr < m.hi) {
                       ++m.funcs;
                       break;
                     }
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 for (const std::string &n : img->loadNotes())
                   os << "note: " << n << "\n";
                 for (auto &[k, m] : mods)
                   os << k << "  " << hex(m.lo) << ".." << hex(m.hi)
                      << (m.exec ? "  code" : "  data") << "  " << m.funcs
                      << " functions" << (m.funcs ? "  (live)" : "") << "\n";
                 return out;
               }});

  t.push_back({"disassemble",
               "Listing of `count` lines from an address: instructions in code "
               "sections (Intel syntax), data elsewhere (strings, pointers, "
               "bytes), with names and comments.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"count", prop("integer", "default 40, at most 400")},
                       {"before", prop("boolean", "the lines that end at addr "
                                                  "(what comes before it)")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 unsigned count = unsigned(std::clamp<int64_t>(argInt(a, "count", 40), 1, 400));
                 return disasmLines(ctx, addr, count, argBool(a, "before", false));
               }});

  t.push_back({"define_data",
               "Define an item of the listing (d / a / u / c): "
               "\"db\", \"dw\", \"dd\", \"dq\", \"string\" (to its "
               "terminator; UTF-16 when it looks like one), \"undefine\" "
               "(an instruction becomes bytes: junk after a jump; a data "
               "item goes back to the automatic view) or \"code\" (an "
               "instruction starts here, also in a data section). Shown in "
               "the user's listing; the lifter follows flow and ignores it.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"type", prop("string", "db, dw, dd, dq, string, undefine or code")}},
                      {"addr", "type"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string ty = argStr(a, "type");
                 unsigned code = ty == "db"       ? 1
                                 : ty == "dw"     ? 2
                                 : ty == "dd"     ? 4
                                 : ty == "dq"     ? 8
                                 : ty == "string" ? Session::kStringType
                                 : ty == "code"   ? Session::kCodeType
                                 : ty == "undefine"
                                     ? 0
                                     : ~0u;
                 if (code == ~0u)
                   throw ToolError{"type is one of db, dw, dd, dq, string, undefine, code"};
                 auto img = ctx.session.image();
                 bool mapped = false;
                 for (const auto &sg : img->segments())
                   if (addr >= sg.addr && addr < sg.addr + sg.bytes.size())
                     mapped = true;
                 if (!mapped)
                   throw ToolError{hex(addr) + " is not in the image"};
                 std::vector<Insn> at = ctx.session.listing(addr, 1);
                 if (code == Session::kCodeType)
                   ctx.session.makeCode(addr);
                 else if (code == 0 && !at.empty() && at[0].addr == addr && at[0].kind != Insn::Kind::Data)
                   ctx.session.undefineCode(addr, at[0].length);
                 else
                   ctx.session.setDataType(addr, code);
                 if (ctx.emit)
                   ctx.emit("annotate", json::Object{{"addr", hex(addr)}});
                 return disasmLines(ctx, addr, 1);
               }});

  t.push_back({"read_bytes", "Hex dump of memory in the image.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"len", prop("integer", "default 128, at most 4096 "
                                               "(aliases: size, count)")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 constexpr int64_t kMax = 4096;
                 uint64_t addr = argAddr(ctx, a, "addr");
                 int64_t want =
                     argInt(a, "len", argInt(a, "size", argInt(a, "count", 128)));
                 size_t len = size_t(std::clamp<int64_t>(want, 1, kMax));
                 auto bytes = ctx.session.image()->bytesAt(addr);
                 if (bytes.empty())
                   throw ToolError{"unmapped address " + hex(addr)};
                 bool more = bytes.size() > len; // the segment holds more
                 bytes = bytes.take_front(len);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 for (size_t i = 0; i < bytes.size(); i += 16) {
                   os << hex(addr + i) << "  ";
                   std::string ascii;
                   for (size_t j = i; j < i + 16; ++j) {
                     if (j < bytes.size()) {
                       os << formatv("{0:x-2} ", bytes[j]);
                       ascii += std::isprint(bytes[j]) ? char(bytes[j]) : '.';
                     } else {
                       os << "   ";
                     }
                   }
                   os << " " << ascii << "\n";
                 }
                 // Say when the read was cut short, and where to resume, so
                 // the caller need not guess at a silent cap.
                 if (want > kMax)
                   os << "; capped at " << kMax << " bytes (asked for " << want
                      << "); continue at read_bytes addr=" << hex(addr + len)
                      << "\n";
                 else if (more)
                   os << "; segment has more; continue at read_bytes addr="
                      << hex(addr + len) << "\n";
                 return out;
               }});

  t.push_back({"read_qwords",
               "Read 64-bit little-endian values (pointer tables), with the "
               "names of the addresses they point to.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"count", prop("integer", "default 16, at most 256")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 unsigned count = unsigned(std::clamp<int64_t>(argInt(a, "count", 16), 1, 256));
                 auto img = ctx.session.image();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 for (unsigned i = 0; i < count; ++i) {
                   auto b = img->bytesAt(addr + 8 * i);
                   if (b.size() < 8)
                     break;
                   uint64_t v = 0;
                   for (int j = 0; j < 8; ++j)
                     v |= uint64_t(b[j]) << (8 * j);
                   os << hex(addr + 8 * i) << "  " << hex(v);
                   std::string n = ctx.session.nameAt(v);
                   if (!n.empty())
                     os << "  " << n;
                   else if (img->isExecutable(v))
                     os << "  (code)";
                   os << "\n";
                 }
                 return out;
               }});

  t.push_back({"read_struct",
               "Decode an array of fixed-layout records in one call (a dispatch "
               "table, a vtable, a config array) instead of paging raw bytes. "
               "Each field has a name, a type and an offset (offset defaults to "
               "the end of the previous field). Types: u8/u16/u32/u64 and "
               "i8/i16/i32/i64 (little-endian integers), ptr (an 8-byte pointer, "
               "with the name of what it points to), cstr (an 8-byte pointer to "
               "a C string, shown). stride defaults to the packed end of the "
               "last field.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"fields",
                        json::Object{{"type", "array"},
                                     {"description",
                                      "[{name, type, off}]; off is optional"},
                                     {"items", json::Object{{"type", "object"}}}}},
                       {"count", prop("integer", "records, default 1, at most 1024")},
                       {"stride", prop("integer", "bytes per record (default: packed field end)")}},
                      {"addr", "fields"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 const json::Array *fs = a.getArray("fields");
                 if (!fs || fs->empty())
                   throw ToolError{"fields is required: a list of {name, type, off}"};
                 struct Field {
                   std::string name, type;
                   unsigned off, size;
                 };
                 auto sizeOf = [](llvm::StringRef t) -> unsigned {
                   if (t == "u8" || t == "i8")
                     return 1;
                   if (t == "u16" || t == "i16")
                     return 2;
                   if (t == "u32" || t == "i32")
                     return 4;
                   if (t == "u64" || t == "i64" || t == "ptr" || t == "cstr")
                     return 8;
                   return 0;
                 };
                 std::vector<Field> fields;
                 unsigned cursor = 0;
                 for (const json::Value &v : *fs) {
                   const json::Object *o = v.getAsObject();
                   if (!o)
                     throw ToolError{"each field is an object {name, type, off}"};
                   std::string ty = o->getString("type").value_or("u64").str();
                   unsigned sz = sizeOf(ty);
                   if (!sz)
                     throw ToolError{"unknown field type '" + ty +
                                     "' (u8/u16/u32/u64, i8/i16/i32/i64, ptr, cstr)"};
                   unsigned off = unsigned(o->getInteger("off").value_or(int64_t(cursor)));
                   std::string nm =
                       o->getString("name").value_or("f" + std::to_string(fields.size())).str();
                   fields.push_back({nm, ty, off, sz});
                   cursor = off + sz;
                 }
                 unsigned packed = 0;
                 for (const Field &f : fields)
                   packed = std::max(packed, f.off + f.size);
                 unsigned stride = unsigned(std::max<int64_t>(argInt(a, "stride", packed), 1));
                 unsigned count = unsigned(std::clamp<int64_t>(argInt(a, "count", 1), 1, 1024));
                 auto img = ctx.session.image();
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 for (unsigned i = 0; i < count; ++i) {
                   uint64_t base = addr + uint64_t(stride) * i;
                   os << hex(base) << "  [" << i << "]\n";
                   for (const Field &f : fields) {
                     auto b = img->bytesAt(base + f.off);
                     if (b.size() < f.size) {
                       os << "  " << f.name << " = <out of range>\n";
                       continue;
                     }
                     uint64_t val = 0;
                     for (unsigned j = 0; j < f.size; ++j)
                       val |= uint64_t(b[j]) << (8 * j);
                     os << "  " << f.name << " = " << hex(val);
                     if (f.type[0] == 'i') {
                       int64_t s = int64_t(val << (64 - 8 * f.size)) >> (64 - 8 * f.size);
                       if (s < 0)
                         os << " (" << s << ")";
                     } else if (f.type == "ptr") {
                       std::string n = ctx.session.nameAt(val);
                       if (!n.empty())
                         os << "  " << n;
                       else if (img->isExecutable(val))
                         os << "  (code)";
                     } else if (f.type == "cstr") {
                       if (auto s = argnotes::cString(*img, val, 1))
                         os << "  \"" << *s << '"';
                     }
                     os << "\n";
                   }
                 }
                 return out;
               }});

  t.push_back({"verify_lean",
               "Check every deobfuscation step of a lift (opaque predicates, "
               "constant values, stack offsets, path conditions, MBA "
               "rewrites) as a Lean 4 theorem over bit-vectors proven with "
               "bv_decide, independently of Z3 and SiMBA. Lifts with the "
               "given options (resolve and mba on by default) and reports "
               "proven / failed (a counterexample: the step is wrong) / timed "
               "out per step. Slow on big functions; needs Lean 4 (elan).",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"abi", json::Object{{"type", "string"},
                                            {"enum", json::Array{"win64", "sysv", "aapcs64", "cdecl", "aapcs", "aapcs-vfp", "ebpf", "lp64d", "lp64", "ilp32d", "ilp32", "none"}}}},
                       {"resolve", prop("boolean", "resolve control flow (default true)")},
                       {"mba", prop("boolean", "simplify MBA (default true)")},
                       {"devirtualize", prop("boolean", "VM devirtualization")},
                       {"snapshot", prop("boolean", "memory snapshot")},
                       {"list_proven", prop("boolean", "list the proven theorems too (default: only totals for them)")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 json::Object la = a;
                 la["lean"] = true;
                 if (!a.get("mba"))
                   la["mba"] = true;
                 la["callee_arity"] = false;
                 LiftResult r = liftFor(ctx, la, /*wantText=*/false, nullptr);
                 if (!r.ok)
                   throw ToolError{"lift failed: " + r.error};
                 if (!r.lean)
                   throw ToolError{"no Lean verification in the result"};
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 lean::printReport(r.lean->recording, r.lean->run, os,
                                   argBool(a, "list_proven", false));
                 return out;
               }});

  t.push_back({"vm_handlers",
               "Summaries of a virtual machine's handlers: reads the handler "
               "table, lifts each handler on its own (whole machine state in "
               "and out) and lists per exit the registers it changes, its "
               "stores in order and the next dispatch target, as expressions "
               "over the registers at the handler's entry. Handlers with the "
               "same summary hash are identical; with the same shape hash "
               "(constants masked) they are mutated copies of one handler.",
               schema({{"table", prop("string", "address of the handler table")},
                       {"kind", json::Object{{"type", "string"},
                                             {"enum", json::Array{"rel32", "abs64"}},
                                             {"description", "rel32 (default): int32 entries added to the table address; abs64: absolute addresses"}}},
                       {"offset", prop("integer", "first entry to summarize (default 0)")},
                       {"count", prop("integer", "entries to summarize (default 16, at most 8192)")},
                       {"snapshot", prop("boolean", "treat the binary as a memory snapshot (minidumps)")},
                       {"mba", prop("boolean", "simplify mixed boolean-arithmetic expressions (slower)")},
                       {"keep_stack", prop("boolean", "also list stores to the machine stack")},
                       {"name_operations", prop("boolean", "group handlers into operations (behaviour without the key update) and name each after one handler lifted with MBA (default true)")},
                       {"operations", prop("integer", "operations to list (default 60)")},
                       {"live_only", prop("boolean", "only registers carried between handlers (read by stores, dispatch targets, conditions, or by such registers in a handler); default true")},
                       {"summaries", prop("boolean", "print each handler's summary (default true; false: only the table and the groups)")}},
                      {"table"}),
               [](ToolContext &ctx, const json::Object &a) {
                 auto img = ctx.session.image();
                 uint64_t table = argAddr(ctx, a, "table");
                 HandlerTableKind kind = argStr(a, "kind", "rel32") == "abs64"
                                             ? HandlerTableKind::Abs64
                                             : HandlerTableKind::Rel32;
                 bool snapshot = argBool(a, "snapshot", img->isSnapshot());
                 std::vector<uint64_t> all = readHandlerTable(*img, table, kind);
                 size_t off = size_t(std::max<int64_t>(0, argInt(a, "offset", 0)));
                 size_t cnt = size_t(std::clamp<int64_t>(argInt(a, "count", 16), 0, 8192));
                 std::vector<uint64_t> pick;
                 for (size_t i = off; i < all.size() && pick.size() < cnt; ++i)
                   pick.push_back(all[i]);
                 size_t distinct = std::set<uint64_t>(all.begin(), all.end()).size();
                 std::string out = "handler table 0x" + llvm::utohexstr(table, true) + ": " +
                                   std::to_string(all.size()) + " entries (" +
                                   std::to_string(distinct) + " distinct handlers), summarizing " +
                                   std::to_string(pick.size()) + " from entry " + std::to_string(off) + "\n";
                 HandlerSummaryOptions o;
                 o.snapshot = snapshot;
                 o.mba = argBool(a, "mba", false);
                 o.keepStack = argBool(a, "keep_stack", false);
                 o.liveOnly = argBool(a, "live_only", true);
                 o.handlers.insert(all.begin(), all.end());
                 o.cancel = ctx.cancel;
                 auto t0 = std::chrono::steady_clock::now();
                 std::vector<std::string> live;
                 o.nameOperations = argBool(a, "name_operations", true);
                 VMShape shape;
                 std::vector<HandlerSummary> sums = summarizeHandlers(*img, pick, o, &live, &shape);
                 if (o.liveOnly) {
                   out += "registers carried between handlers:";
                   for (auto &r : live)
                     out += " " + r;
                   out += "\n";
                 }
                 double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                 bool each = argBool(a, "summaries", true);
                 std::map<uint64_t, std::vector<size_t>> byShape;
                 std::set<uint64_t> exact;
                 unsigned failed = 0;
                 for (size_t i = 0; i < sums.size(); ++i) {
                   if (each)
                     out += "entry " + std::to_string(off + i) + ": " + sums[i].text();
                   if (!sums[i].error.empty()) {
                     ++failed;
                     continue;
                   }
                   byShape[sums[i].shapeHash].push_back(i);
                   exact.insert(sums[i].hash);
                 }
                 out += "\n" + std::to_string(sums.size() - failed) + " summarized (" +
                        std::to_string(failed) + " failed) in " +
                        llvm::formatv("{0:f1}", sec).str() + " s: " + std::to_string(exact.size()) +
                        " distinct summaries, " + std::to_string(byShape.size()) + " shapes\n";
                 // Behaviour: equal effects on random states, however the code reads.
                 std::map<uint64_t, std::vector<size_t>> byBehaviour;
                 std::map<std::string, unsigned> notRun;
                 for (size_t i = 0; i < sums.size(); ++i) {
                   if (!sums[i].error.empty())
                     continue;
                   if (sums[i].behaviour)
                     byBehaviour[sums[i].behaviour].push_back(i);
                   else
                     ++notRun[sums[i].behaviourNote];
                 }
                 out += std::to_string(byBehaviour.size()) + " distinct behaviours";
                 if (!notRun.empty()) {
                   unsigned n = 0;
                   for (auto &[why, k] : notRun)
                     n += k;
                   out += " (" + std::to_string(n) + " handlers not run:";
                   std::vector<std::pair<unsigned, std::string>> why;
                   for (auto &[w, k] : notRun)
                     why.push_back({k, w});
                   std::sort(why.rbegin(), why.rend());
                   for (size_t k = 0; k < why.size() && k < 4; ++k)
                     out += (k ? "," : "") + std::string(" ") + std::to_string(why[k].first) + " " + why[k].second;
                   out += ")";
                 }
                 out += "\n";
                 {
                   std::vector<std::pair<uint64_t, std::vector<size_t>>> bg(byBehaviour.begin(), byBehaviour.end());
                   std::stable_sort(bg.begin(), bg.end(),
                                    [](auto &x, auto &y) { return x.second.size() > y.second.size(); });
                   for (size_t g = 0; g < bg.size() && g < 40; ++g) {
                     auto &idx = bg[g].second;
                     if (idx.size() < 2)
                       break;
                     out += "behaviour " + llvm::utohexstr(bg[g].first, true) + ": " +
                            std::to_string(idx.size()) + " handlers (entries";
                     for (size_t k = 0; k < idx.size() && k < 12; ++k)
                       out += " " + std::to_string(off + idx[k]);
                     out += idx.size() > 12 ? " ...)\n" : ")\n";
                   }
                 }
                 // The VM's layout and its operations (behaviour without the key
                 // schedule), each named after one of its handlers.
                 out += "VM: instruction pointer " + (shape.vip.empty() ? std::string("?") : shape.vip) +
                        ", context " + (shape.ctx.empty() ? std::string("?") : shape.ctx);
                 if (shape.hasKey)
                   out += ", key at ctx[0x" + llvm::utohexstr(uint64_t(shape.keyOffset), true) + "] (updated by " +
                          std::to_string(shape.keyStoredBy) + " handlers)";
                 out += "\n" + std::to_string(shape.operations.size()) + " operations";
                 if (shape.hasKey)
                   out += " (behaviour without the key update)";
                 out += "\n";
                 size_t maxOps = size_t(std::max<int64_t>(0, argInt(a, "operations", 60)));
                 for (size_t k = 0; k < shape.operations.size() && k < maxOps; ++k) {
                   const VMOperation &op = shape.operations[k];
                   out += "op " + std::to_string(k) + ": " + std::to_string(op.members.size()) + " handler" +
                          (op.members.size() == 1 ? "" : "s");
                   if (shape.hasKey)
                     out += ", " + std::to_string(op.keySchedules) + " key update" + (op.keySchedules == 1 ? "" : "s");
                   out += " (entries";
                   for (size_t m = 0; m < op.members.size() && m < 8; ++m)
                     out += " " + std::to_string(off + op.members[m]);
                   out += op.members.size() > 8 ? " ...)" : ")";
                   if (!op.name.empty())
                     out += ": " + op.name;
                   out += "\n";
                 }
                 std::vector<std::pair<uint64_t, std::vector<size_t>>> groups(byShape.begin(), byShape.end());
                 std::stable_sort(groups.begin(), groups.end(),
                                  [](auto &x, auto &y) { return x.second.size() > y.second.size(); });
                 for (auto &[h, idx] : groups) {
                   if (idx.size() < 2)
                     break;
                   out += "shape " + llvm::utohexstr(h, true) + ": " + std::to_string(idx.size()) + " handlers (entries";
                   for (size_t k = 0; k < idx.size() && k < 12; ++k)
                     out += " " + std::to_string(off + idx[k]);
                   out += idx.size() > 12 ? " ...)\n" : ")\n";
                 }
                 return out;
               }});
  t.push_back({"cpp_classes",
               "C++ classes from the binary's RTTI (MSVC complete object locators and type descriptors, "
               "found without symbols; Itanium typeinfo and vtable symbols): their bases with offsets and "
               "their vtables with the virtual function in each slot. With `function`: the classes and "
               "slots whose vtables hold that function (what a virtual function overrides).",
               schema({{"filter", prop("string", "only classes whose name contains this (case ignored)")},
                       {"function", prop("string", "address or name of a function: the vtable slots holding it")},
                       {"slots", prop("boolean", "list each vtable's functions (default true with a filter)")},
                       {"limit", prop("integer", "classes at most (default 100)")}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 auto r = ctx.session.rtti();
                 if (r->classes.empty())
                   return std::string("No RTTI in this binary.");
                 std::string out;
                 if (auto fn = a.getString("function")) {
                   auto addr = ctx.session.addressOf(fn->str());
                   if (!addr)
                     return "Unknown function: " + fn->str();
                   auto it = r->slotsOf.find(*addr);
                   if (it == r->slotsOf.end())
                     return ctx.session.displayName(*addr) + " is in no vtable.";
                   out = ctx.session.displayName(*addr) + " is virtual in:\n";
                   for (const service::RttiInfo::Slot &sl : it->second) {
                     const service::RttiClass &c = r->classes[sl.cls];
                     const service::RttiVtable &v = c.vtables[sl.vtable];
                     out += "  " + c.name + " slot " + std::to_string(sl.slot) + " of vtable " + hex(v.addr) +
                            (v.offset ? " at +" + std::to_string(v.offset) : "") +
                            (v.forBase.empty() ? "" : " for " + v.forBase) + "\n";
                   }
                   return out;
                 }
                 std::string filter = llvm::StringRef(argStr(a, "filter", "")).lower();
                 bool slots = argBool(a, "slots", !filter.empty());
                 int64_t limit = a.getInteger("limit").value_or(100);
                 size_t shown = 0, matched = 0;
                 for (const service::RttiClass &c : r->classes) {
                   if (!filter.empty() && llvm::StringRef(c.name).lower().find(filter) == std::string::npos)
                     continue;
                   if (int64_t(matched++) >= limit)
                     continue;
                   ++shown;
                   out += (c.isStruct ? "struct " : "class ") + c.name;
                   if (c.typeInfo)
                     out += " (type info " + hex(c.typeInfo) + ")";
                   if (!c.bases.empty()) {
                     out += " : ";
                     for (size_t i = 0; i < c.bases.size(); ++i)
                       out += (i ? ", " : "") + std::string(c.bases[i].isVirtual() ? "virtual " : "") +
                              c.bases[i].name + (c.bases[i].mdisp ? "@+" + std::to_string(c.bases[i].mdisp) : "");
                   }
                   out += "\n";
                   for (const service::RttiVtable &v : c.vtables) {
                     out += "  vtable " + hex(v.addr) + (v.offset ? " at +" + std::to_string(v.offset) : "") +
                            (v.forBase.empty() ? "" : " for " + v.forBase) + ", " +
                            std::to_string(v.slots.size()) + " slots\n";
                     if (slots)
                       for (size_t i = 0; i < v.slots.size(); ++i)
                         if (!v.slots[i]) { // pure virtual, or inherited from there
                           const auto &imps = ctx.session.image()->dataImports();
                           auto imp = imps.find(v.addr + i * ctx.session.image()->pointerBytes());
                           out += "    [" + std::to_string(i) + "] import " +
                                  (imp != imps.end() ? llvm::demangle(imp->second) : "?") + "\n";
                         } else
                         out += "    [" + std::to_string(i) + "] " + hex(v.slots[i]) + " " +
                                llvm::demangle(ctx.session.displayName(v.slots[i])) + "\n";
                   }
                 }
                 return llvm::formatv("{0} classes ({1} match, {2} shown)\n", r->classes.size(), matched, shown).str() + out;
               }});
  t.push_back({"discover_functions",
               "Find the binary's functions and their extents (also in stripped code): seeds from "
               "symbols, .pdata and .eh_frame, the call graph closed in parallel (jump tables followed, "
               "calls of noreturn functions end a path), then code addresses in data and validated "
               "prologues in the gaps between known code. The result is saved and joins the function list.",
               schema({{"pointers", prop("boolean", "candidates from code addresses in data and lea (default true)")},
                       {"gaps", prop("boolean", "candidates at the starts of gaps between known code (default true)")},
                       {"eh_frame", prop("boolean", "seed from .eh_frame (default true)")},
                       {"threads", prop("integer", "worker threads (default: all cores)")},
                       {"list", prop("boolean", "list every function found (default: a summary)")},
                       {"entry_only", prop("boolean", "seed only from the entry point and exports, not stored "
                                                      "(to measure the analysis; default false)")}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 DiscoveryOptions o;
                 o.pointers = argBool(a, "pointers", true);
                 o.gaps = argBool(a, "gaps", true);
                 o.ehFrame = argBool(a, "eh_frame", true);
                 o.entryOnly = argBool(a, "entry_only", false);
                 if (auto n = a.getInteger("threads"))
                   o.threads = unsigned(std::max<int64_t>(0, *n));
                 auto t0 = std::chrono::steady_clock::now();
                 std::vector<DiscoveredFunction> found = ctx.session.discoverFunctions(o);
                 double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                 std::map<std::string, unsigned> bySource;
                 unsigned noRet = 0;
                 for (const DiscoveredFunction &f : found) {
                   ++bySource[functionSourceName(f.source)];
                   noRet += f.noReturn;
                 }
                 std::string out = llvm::formatv("{0} functions in {1:f2}s:", found.size(), secs).str();
                 for (auto &[k, n] : bySource)
                   out += " " + std::to_string(n) + " " + k + ",";
                 out.pop_back();
                 out += "; " + std::to_string(noRet) + " never return\n";
                 if (argBool(a, "list", false))
                   for (const DiscoveredFunction &f : found)
                     out += hex(f.addr) + "-" + hex(f.end) + " " + functionSourceName(f.source) +
                            (f.noReturn ? " noreturn" : "") + " " + ctx.session.displayName(f.addr) + "\n";
                 if (ctx.emit)
                   ctx.emit("reload", json::Object{});
                 return out;
               }});

  t.push_back({"gp_entries",
               "Find GlobalPlatform / QSEE trusted-application entry handlers "
               "(TA_InvokeCommandEntryPoint, TA_OpenSessionEntryPoint) by the "
               "shape of their body -- the paramTypes 4-bit field decode plus "
               "the 16-byte-strided walk of the TEE_Param[4] array -- not by a "
               "name (these binaries are stripped). Reaches the invoke handler "
               "even when auto-discovery missed it, by also scanning the "
               "targets of resolved indirect dispatch. By default names each "
               "handler (provenance gp_entry, revert with reset_names), seeds "
               "it as a function, and reports the framework dispatcher that "
               "calls it and that dispatcher's other callees (the probable "
               "TA_Create/Close/Destroy siblings). With apply it also gives "
               "each handler the GP prototype and the built-in TEE_Param[4] "
               "type, so lift view=c shows named param fields. AArch64 only.",
               schema({{"apply", prop("boolean", "name, seed and type the handlers found (default true)")}}, {}),
               [](ToolContext &ctx, const json::Object &a) {
                 bool apply = argBool(a, "apply", true);
                 std::vector<GPEntry> entries = ctx.session.findGPEntries();
                 if (entries.empty())
                   return std::string("no GlobalPlatform TA entry points recognised "
                                      "(AArch64 GP TAs only; run discover_functions first)\n");
                 // Ship the GP param layout once so the applied prototypes can
                 // name its fields (the user's own types stay in place).
                 if (apply && ctx.session.userTypes().find("TEE_Param") == std::string::npos) {
                   std::string merged = ctx.session.userTypes();
                   if (!merged.empty() && merged.back() != '\n')
                     merged += '\n';
                   ctx.session.setUserTypes(merged + kGPParamTypes);
                 }
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 std::map<std::string, unsigned> seen; // role -> how many named
                 std::vector<uint64_t> named;
                 for (const GPEntry &e : entries) {
                   os << e.role << " at " << hex(e.addr) << "  (score " << e.score
                      << (e.known ? "" : ", newly seeded") << ")\n";
                   if (apply) {
                     std::string nm = e.role;
                     if (unsigned n = seen[e.role]++)
                       nm += "_" + std::to_string(n);
                     ctx.session.setName(e.addr, nm);
                     ctx.session.functionContaining(e.addr); // seed as a function
                     applyTypeTarget(ctx, hex(e.addr), gpPrototype(e.role, nm), "");
                     named.push_back(e.addr);
                   }
                   // The framework dispatcher(s) that reach this handler, and
                   // their other callees -- the probable entry-point quartet.
                   std::set<uint64_t> dispatchers;
                   for (const Xref &x : ctx.session.xrefsTo(e.addr))
                     if (x.kind == XrefKind::Call && x.function)
                       dispatchers.insert(x.function);
                   for (uint64_t d : dispatchers) {
                     os << "  via dispatcher " << ctx.session.displayName(d) << "(" << hex(d) << ")";
                     FunctionExtent dext = ctx.session.extentOf(d);
                     os << " also calls:";
                     unsigned n = 0;
                     for (uint64_t c : dext.calls)
                       if (c != e.addr && n++ < 8)
                         os << " " << ctx.session.displayName(c) << "(" << hex(c) << ")";
                     os << "\n";
                   }
                 }
                 if (apply) {
                   ctx.session.tagAutoNames(named, "gp_entry");
                   if (ctx.emit)
                     ctx.emit("reload", json::Object{});
                 }
                 return out;
               }});

  t.push_back({"lift",
               "Lift a function with Kraftwerk and return it in one view: "
               "c (pseudo C, what the user's Pseudo C window shows: the "
               "most readable, use it to understand a function), llvm_o2 "
               "(LLVM IR after -O2, the default), llvm (unoptimized LLVM "
               "IR), mach (Kraftwerk's MLIR dialect), asm (the lifted code "
               "recompiled to x86-64). "
               "Resolution of indirect jumps is on by default; abi defaults "
               "to the binary's convention (\"none\" disables it; aapcs64 for AArch64, lp64d for RV64, ilp32d for RV32).",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"view", json::Object{{"type", "string"},
                                             {"enum", json::Array{"llvm_o2", "llvm", "mach", "asm", "c"}},
                                             {"description", "c: pseudo C, as in the user's Pseudo C window (needs an abi; the binary's convention by default)"}}},
                       {"abi", json::Object{{"type", "string"},
                                            {"enum", json::Array{"win64", "sysv", "aapcs64", "cdecl", "aapcs", "aapcs-vfp", "ebpf", "lp64d", "lp64", "ilp32d", "ilp32", "none"}}}},
                       {"resolve", prop("boolean", "resolve jump tables and computed jumps (default true)")},
                       {"mba", prop("boolean", "simplify mixed boolean-arithmetic expressions")},
                       {"eval_loops", prop("boolean", "run loops whose state is known (anti-tamper checksums over the code, decryption over constant data) and keep only their result (default true; false shows them)")},
                       {"devirtualize", prop("boolean", "evaluate the function through an interpreter it runs over constant bytecode (VM devirtualization; the trace shows as vm.insn in the mach view)")},
                       {"snapshot", prop("boolean", "treat the binary as a memory snapshot: fold loads from writable data sections (.data) when unwritten by the function")},
                       {"callee_arity", prop("boolean", "lift callees (2 levels) to give calls their real argument count (default true)")},
                       {"with_asm", prop("boolean", "views llvm/llvm_o2: interleave the source disassembly as a comment above each IR block, and annotate loads/stores with their struct offset (`; +0x28`) and any resolved global (`; @sym+0x48`), so the IR can be eyeballed against a known layout without a separate disassemble (default false)")},
                       {"types", prop("object", "apply types then lift, in one call (apply_type + lift): an object mapping an apply_type-style target to a C decl, e.g. {\"check\":\"int check(const char *key, unsigned n)\", \"local:check:0x68\":\"struct ctx\", \"var:check:t3\":\"struct item *\"}. Record types name the object's fields in the pseudo C. Persists like apply_type")},
                       {"self_contained", prop("boolean", "view c: the platform types the code uses (definitions, constants, function declarations) instead of #include lines")},
                       {"decls", prop("boolean", "view c: declare the function's temporaries (default true); false drops the declaration block (thousands of lines in a huge function) for a count, so the text no longer compiles but starts at the logic")},
                       {"end", prop("string", "region lift: lift only the slice [addr, end) of a large function, stubbing targets outside it (a continue-at-address jump); not a real function, so the state ABI is used, not a C signature")},
                       {"returns", json::Object{{"type", "string"},
                                                {"enum", json::Array{"rax", "state"}},
                                                {"description", "rax (default): C-like function of the argument registers returning rax, or void if rax is never set; state: the full machine state in and out"}}}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string text = liftToolText(ctx, a);
                 if (argStr(a, "view", "llvm_o2") == "llvm_o2" && !ctx.session.varNames(argAddr(ctx, a, "addr")).empty()) {
                   // Renamed variables: the IR's values carry the C names.
                   json::Object ca = a;
                   ca["view"] = "c";
                   std::string c = liftToolText(ctx, ca);
                   text = applyVarNamesIR(
                       text, resolveVarNames(ctx.session.varNames(argAddr(ctx, a, "addr")), parseVarKeys(c)));
                 }
                 if (argStr(a, "view", "llvm_o2") == "c") {
                   auto keys = parseVarKeys(text);
                   text = applyVarNames(
                       text, resolveVarNames(ctx.session.varNames(argAddr(ctx, a, "addr")), keys));
                   if (argBool(a, "self_contained", false))
                     if (const TypeLibrary *lib = TypeLibrary::get(ctx.session.typeLibraryName())) {
                       std::vector<uint64_t> addrs;
                       makeSelfContained(text, addrs, *lib);
                     }
                 }
                 // Surface the user's own comments on the function at the top of
                 // the view, so earlier reasoning ("bounded here") shows up on
                 // the next pass without having to recall the address.
                 auto cmts = ctx.session.comments();
                 if (!cmts.empty()) {
                   uint64_t start =
                       ctx.session.functionContaining(argAddr(ctx, a, "addr"))
                           .value_or(argAddr(ctx, a, "addr"));
                   FunctionExtent ext =
                       ctx.session.extentOf(start);
                   std::string view = argStr(a, "view", "llvm_o2");
                   const char *pfx = (view == "c" || view == "asm") ? "// " : "; ";
                   std::string hdr;
                   llvm::raw_string_ostream hs(hdr);
                   for (auto &[ca, t] : cmts)
                     if (ext.instructions.count(ca))
                       hs << pfx << hex(ca) << ": " << t << "\n";
                   if (!hdr.empty())
                     text = hdr + "\n" + text;
                 }
                 return text;
               }});

  t.push_back({"lift_diagnostics",
               "Lift a function and list what is left: unresolved indirect "
               "jumps with the shape of their target, stubs (code not "
               "lifted), jumps to imports, errors, resolution statistics.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"abi", json::Object{{"type", "string"},
                                            {"enum", json::Array{"win64", "sysv", "aapcs64", "cdecl", "aapcs", "aapcs-vfp", "ebpf", "lp64d", "lp64", "ilp32d", "ilp32", "none"}}}},
                       {"resolve", prop("boolean", "default true")}},
                      {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 LiftResult r = liftFor(ctx, a, false);
                 if (!r.ok)
                   throw ToolError{"lift failed: " + r.error};
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 for (auto &d : r.diagnostics)
                   os << (d.addr ? hex(d.addr) : std::string("-")) << "  " << d.kind
                      << "  " << d.message << "\n";
                 os << liftSummary(r);
                 return out;
               }});

  t.push_back({"simplify_mba",
               "Simplify a mixed boolean-arithmetic expression with SiMBA, "
               "e.g. \"(x ^ y) + 2*(x & y)\" -> \"x + y\". Variables are "
               "identifiers; operators + - * & | ^ ~; constants decimal or 0x.",
               schema({{"expr", prop("string", "the expression")},
                       {"bits", prop("integer", "bit width, default 64")}},
                      {"expr"}),
               [](ToolContext &, const json::Object &a) {
                 return simplifyMBAText(argStr(a, "expr"),
                                        unsigned(argInt(a, "bits", 64)));
               }});

  t.push_back({"compile_llvm",
               "Optimize LLVM IR text and compile it to x86-64 assembly (to "
               "check a cleaned-up version of lifted code).",
               schema({{"ir", prop("string", "a complete LLVM IR module")},
                       {"opt", prop("integer", "optimization level 0-3, default 2")},
                       {"show_ir", prop("boolean", "also return the optimized IR")}},
                      {"ir"}),
               [](ToolContext &, const json::Object &a) {
                 std::string err, optIR;
                 bool showIR = argBool(a, "show_ir", false);
                 std::string asmText = compileLLVM(
                     argStr(a, "ir"), unsigned(std::clamp<int64_t>(argInt(a, "opt", 2), 0, 3)),
                     err, showIR ? &optIR : nullptr);
                 if (!err.empty())
                   throw ToolError{err};
                 return showIR ? optIR + "\n; assembly:\n" + asmText : asmText;
               }});

  t.push_back({"emulate",
               "Run a function in the emulator (Unicorn; x86-64 and AArch64; "
               "PE images get a minimal Windows environment with API calls "
               "logged). Arguments go to the calling convention's registers "
               "(x0.. on AArch64). On AArch64 the code runs at EL2 (reads of "
               "EL2/EL3 system registers return 0). A scratch buffer at "
               "0x600000000000 (1 MB, zeroed) can be used for pointer "
               "arguments; fill it with `memory`. Returns final registers "
               "(rax, or x0 on AArch64, = return value), API calls, memory "
               "writes and, with trace, the executed basic blocks. `snapshot` "
               "(a file from the snapshot tool) restores a captured state "
               "first, then runs from its PC (or from `addr`).",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"args", json::Object{{"type", "array"},
                                             {"items", json::Object{{"type", "string"}}},
                                             {"description", "integer arguments, decimal or 0x"}}},
                       {"regs", json::Object{{"type", "object"},
                                             {"description", "register overrides, e.g. {\"rbx\": \"0x10\"} or {\"x19\": \"0x10\"}"}}},
                       {"memory", json::Object{{"type", "array"},
                                               {"description", "[{\"addr\": \"0x...\", \"hex\": \"41 42 00\"}]"},
                                               {"items", json::Object{{"type", "object"}}}}},
                       {"snapshot", prop("string", "a snapshot file to restore before running")},
                       {"stop_at", prop("string", "stop when reaching this address")},
                       {"max_insns", prop("integer", "instruction limit, default 2000000")},
                       {"trace", prop("boolean", "return the executed basic blocks")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 EmulateRequest req;
                 EmuSnapshot snap;
                 if (auto sp = a.getString("snapshot")) {
                   auto buf = llvm::MemoryBuffer::getFile(*sp);
                   if (!buf)
                     throw ToolError{"cannot read snapshot " + sp->str()};
                   auto s = deserializeSnapshot((*buf)->getBuffer());
                   if (!s)
                     throw ToolError{"not a snapshot file: " + sp->str()};
                   snap = std::move(*s);
                   req.restore = &snap;
                 }
                 if (a.get("addr"))
                   req.addr = argAddr(ctx, a, "addr");
                 else if (!req.restore)
                   throw ToolError{"give addr (or a snapshot to restore)"};
                 if (const json::Array *args = a.getArray("args"))
                   for (const json::Value &v : *args)
                     req.args.push_back(argU64(v));
                 if (const json::Object *regs = a.getObject("regs"))
                   for (auto &[k, v] : *regs)
                     req.regs[llvm::StringRef(k).lower()] = argU64(v);
                 if (const json::Array *mem = a.getArray("memory"))
                   for (const json::Value &v : *mem)
                     if (const json::Object *o = v.getAsObject())
                       req.memory.push_back(
                           {argAddr(ctx, *o, "addr"), parseHexBytes(argStr(*o, "hex"))});
                 if (a.get("stop_at"))
                   req.stopAt = argAddr(ctx, a, "stop_at");
                 req.maxInstructions = uint64_t(argInt(a, "max_insns", 2000000));
                 req.trace = argBool(a, "trace", false);
                 req.windows = ctx.session.isPE();
                 auto loader = ctx.session.loaderRun();
                 req.loader = loader ? &*loader : nullptr;
                 req.cancel = ctx.cancel;
                 auto img = ctx.session.image();
                 auto r = emulateFunction(*img, req);
                 if (!r)
                   throw ToolError{llvm::toString(r.takeError())};
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << "stop: " << r->stopReason << " at " << hex(r->stoppedAt)
                    << (r->returned ? " (returned)" : "") << "\n";
                 for (auto &[n, v] : r->regs)
                   os << n << "=" << hex(v) << " ";
                 os << "\n";
                 if (!r->apiLog.empty()) {
                   os << "api calls (" << r->apiLog.size() << "):\n";
                   for (size_t i = 0; i < r->apiLog.size() && i < 100; ++i)
                     os << "  " << r->apiLog[i] << "\n";
                 }
                 os << "memory writes outside the stack (" << r->writes.size()
                    << " ranges, " << r->stackWrites << " stack writes):\n";
                 for (auto &w : r->writes) {
                   os << "  " << hex(w.addr) << " +" << w.size << ": ";
                   for (uint8_t b : w.bytes)
                     os << formatv("{0:x-2}", b);
                   os << (w.size > w.bytes.size() ? "..." : "") << "\n";
                 }
                 if (req.trace) {
                   os << "blocks (" << r->blocks.size()
                      << (r->traceTruncated ? ", truncated" : "") << "): ";
                   for (auto &[b, n] : r->blocks)
                     os << hex(b) << (n > 1 ? "x" + std::to_string(n) : "") << " ";
                   os << "\n";
                 }
                 return out;
               }});

  t.push_back({"fuzz",
               "Coverage-guided fuzzing of one function in the emulator: mutate "
               "an input region in memory and re-run in a loop, keeping inputs "
               "that reach new basic blocks, and report unique faults. Set the "
               "starting state like `emulate` (addr, args, regs, memory). "
               "`input` names the region mutated each run -- {\"addr\":\"0x..\", "
               "\"len\":N}; seed it by also passing it in `memory`, else it "
               "starts zeroed. Each crash gets a triage verdict: whether the "
               "faulting address moves with the input (attacker-controlled -> a "
               "possible read/write primitive) or is fixed (a denial of "
               "service). Stops after `iterations` runs or `max_seconds`.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"args", json::Object{{"type", "array"},
                                             {"items", json::Object{{"type", "string"}}},
                                             {"description", "integer arguments, decimal or 0x"}}},
                       {"regs", json::Object{{"type", "object"},
                                             {"description", "register overrides"}}},
                       {"memory", json::Object{{"type", "array"},
                                               {"description", "[{\"addr\": \"0x...\", \"hex\": \"41 42 00\"}] (seeds the input region too)"},
                                               {"items", json::Object{{"type", "object"}}}}},
                       {"input", json::Object{{"type", "object"},
                                              {"description", "the mutated region: {\"addr\": \"0x...\", \"len\": N}"}}},
                       {"snapshot", prop("string", "a snapshot file to restore before each run")},
                       {"iterations", prop("integer", "max runs, default 50000")},
                       {"max_seconds", prop("integer", "wall-clock budget, default 10")},
                       {"max_insns", prop("integer", "per-run instruction limit, default 200000")},
                       {"seed", prop("integer", "RNG seed, default 0")}},
                      {"input"}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 FuzzRequest fr;
                 EmuSnapshot snap;
                 if (auto sp = a.getString("snapshot")) {
                   auto buf = llvm::MemoryBuffer::getFile(*sp);
                   if (!buf)
                     throw ToolError{"cannot read snapshot " + sp->str()};
                   auto s = deserializeSnapshot((*buf)->getBuffer());
                   if (!s)
                     throw ToolError{"not a snapshot file: " + sp->str()};
                   snap = std::move(*s);
                   fr.base.restore = &snap;
                 }
                 if (a.get("addr"))
                   fr.base.addr = argAddr(ctx, a, "addr");
                 else if (!fr.base.restore)
                   throw ToolError{"give addr (or a snapshot to restore)"};
                 if (const json::Array *args = a.getArray("args"))
                   for (const json::Value &v : *args)
                     fr.base.args.push_back(argU64(v));
                 if (const json::Object *regs = a.getObject("regs"))
                   for (auto &[k, v] : *regs)
                     fr.base.regs[llvm::StringRef(k).lower()] = argU64(v);
                 if (const json::Array *mem = a.getArray("memory"))
                   for (const json::Value &v : *mem)
                     if (const json::Object *o = v.getAsObject())
                       fr.base.memory.push_back(
                           {argAddr(ctx, *o, "addr"), parseHexBytes(argStr(*o, "hex"))});
                 const json::Object *in = a.getObject("input");
                 if (!in)
                   throw ToolError{"input must be an object {addr, len}"};
                 fr.inputAddr = argAddr(ctx, *in, "addr");
                 if (!in->get("len"))
                   throw ToolError{"input needs a len"};
                 fr.inputLen = argU64(*in->get("len"));
                 fr.iterations = unsigned(argInt(a, "iterations", 50000));
                 fr.maxSeconds = unsigned(argInt(a, "max_seconds", 10));
                 fr.base.maxInstructions = uint64_t(argInt(a, "max_insns", 200000));
                 fr.seed = argU64(a.get("seed") ? *a.get("seed") : json::Value(int64_t(0)));
                 fr.base.windows = ctx.session.isPE();
                 auto loader = ctx.session.loaderRun();
                 fr.base.loader = loader ? &*loader : nullptr;
                 fr.base.cancel = ctx.cancel;
                 auto img = ctx.session.image();
                 FuzzResult r = fuzzFunction(*img, fr);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << r.iterations << " runs, " << r.coverageBlocks
                    << " blocks covered, " << r.corpusSize << " corpus, "
                    << r.crashes.size() << " unique faults\n";
                 if (!r.note.empty())
                   os << "note: " << r.note << "\n";
                 auto kindName = [](EmulateResult::FaultKind k) {
                   switch (k) {
                   case EmulateResult::FaultKind::Read: return "READ";
                   case EmulateResult::FaultKind::Write: return "WRITE";
                   case EmulateResult::FaultKind::Fetch: return "EXEC";
                   default: return "none";
                   }
                 };
                 for (const FuzzCrash &c : r.crashes) {
                   os << kindName(c.fault) << " fault at pc=" << hex(c.pc)
                      << ", fault addr=" << hex(c.faultAddr) << " ("
                      << (c.inputDerived ? "input-derived -> possible read/write primitive"
                                         : "fixed address -> denial of service")
                      << "), " << c.hits << " hits; input ";
                   size_t n = std::min<size_t>(c.input.size(), 32);
                   for (size_t i = 0; i < n; ++i)
                     os << formatv("{0:x-2}", c.input[i]);
                   if (c.input.size() > n)
                     os << "...";
                   os << "\n";
                 }
                 return out;
               }});

  t.push_back({"taint",
               "Dynamic taint: run the function with an input region marked "
               "tainted and track the taint through registers and memory, "
               "reporting every memory access whose address was computed from "
               "the input -- an attacker-controlled index or pointer, i.e. a "
               "read/write primitive -- and whether a comparison on tainted "
               "data ran first (bounded) or not (UNBOUNDED). This is the "
               "dynamic answer to 'does input reach an index/length without a "
               "bound?'. Also reports a double-fetch (the same shared-input "
               "address read twice with a check on tainted data between the "
               "reads -- a TOCTOU) and a buffer overflow (tainted data stored "
               "past the end of a buffer whose size was seen being filled). "
               "Set the starting state like `emulate` (addr, args, "
               "regs, memory) or restore a `snapshot`; `input` {addr,len} names "
               "the tainted bytes (seed their values via `memory`). One "
               "concrete path per run -- pair with `fuzz` to reach more. "
               "AArch64 only.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"input", json::Object{{"type", "object"},
                                              {"description", "the tainted region: {\"addr\": \"0x...\", \"len\": N}"}}},
                       {"args", json::Object{{"type", "array"},
                                             {"items", json::Object{{"type", "string"}}},
                                             {"description", "integer arguments, decimal or 0x"}}},
                       {"regs", json::Object{{"type", "object"}, {"description", "register overrides"}}},
                       {"memory", json::Object{{"type", "array"},
                                               {"description", "[{\"addr\": \"0x...\", \"hex\": \"41 42 00\"}]"},
                                               {"items", json::Object{{"type", "object"}}}}},
                       {"snapshot", prop("string", "a snapshot file to restore before the run")},
                       {"max_insns", prop("integer", "instruction limit, default 2000000")}},
                      {"input"}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 EmulateRequest req;
                 EmuSnapshot snap;
                 if (auto sp = a.getString("snapshot")) {
                   auto buf = llvm::MemoryBuffer::getFile(*sp);
                   if (!buf)
                     throw ToolError{"cannot read snapshot " + sp->str()};
                   auto s = deserializeSnapshot((*buf)->getBuffer());
                   if (!s)
                     throw ToolError{"not a snapshot file: " + sp->str()};
                   snap = std::move(*s);
                   req.restore = &snap;
                 }
                 if (a.get("addr"))
                   req.addr = argAddr(ctx, a, "addr");
                 else if (!req.restore)
                   throw ToolError{"give addr (or a snapshot to restore)"};
                 const json::Object *in = a.getObject("input");
                 if (!in)
                   throw ToolError{"give input {addr, len}"};
                 req.taintAddr = argAddr(ctx, *in, "addr");
                 req.taintLen = uint64_t(argInt(*in, "len", 0));
                 if (!req.taintLen)
                   throw ToolError{"input len must be > 0"};
                 if (const json::Array *args = a.getArray("args"))
                   for (const json::Value &v : *args)
                     req.args.push_back(argU64(v));
                 if (const json::Object *regs = a.getObject("regs"))
                   for (auto &[k, v] : *regs)
                     req.regs[llvm::StringRef(k).lower()] = argU64(v);
                 if (const json::Array *mem = a.getArray("memory"))
                   for (const json::Value &v : *mem)
                     if (const json::Object *o = v.getAsObject())
                       req.memory.push_back(
                           {argAddr(ctx, *o, "addr"), parseHexBytes(argStr(*o, "hex"))});
                 req.maxInstructions = uint64_t(argInt(a, "max_insns", 2000000));
                 req.windows = ctx.session.isPE();
                 auto loader = ctx.session.loaderRun();
                 req.loader = loader ? &*loader : nullptr;
                 req.cancel = ctx.cancel;
                 auto img = ctx.session.image();
                 auto r = emulateFunction(*img, req);
                 if (!r)
                   throw ToolError{llvm::toString(r.takeError())};
                 if (r->taintUnsupported)
                   throw ToolError{"dynamic taint is AArch64 only so far"};
                 unsigned unb = 0;
                 for (auto &s : r->taintSinks)
                   unb += !s.bounded;
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << r->taintSinks.size() << " tainted memory accesses ("
                    << unb << " unbounded); stopped: " << r->stopReason << "\n";
                 for (auto &s : r->taintSinks)
                   os << (s.bounded ? "  bounded    " : "  UNBOUNDED  ")
                      << (s.isWrite ? "write" : "read ") << " at pc="
                      << hex(s.pc) << ", addr=" << hex(s.accessAddr) << "\n";
                 if (!r->doubleFetches.empty())
                   os << r->doubleFetches.size()
                      << " double-fetch(es): a shared address re-read after a "
                         "check on tainted data (TOCTOU)\n";
                 for (auto &d : r->doubleFetches)
                   os << "  DOUBLE-FETCH addr=" << hex(d.addr) << " first read pc="
                      << hex(d.firstPc) << ", re-read pc=" << hex(d.secondPc) << "\n";
                 if (!r->overflows.empty())
                   os << r->overflows.size()
                      << " overflow(s): tainted data stored past a filled buffer's end\n";
                 for (auto &o : r->overflows)
                   os << "  OVERFLOW at pc=" << hex(o.pc) << ": buffer " << hex(o.base)
                      << " filled to " << o.capacity << " bytes, written to +"
                      << (o.wroteTo - o.base) << "\n";
                 return out;
               }});

  t.push_back({"snapshot",
               "Run a function and capture the emulator state (all registers, "
               "the stack, the scratch buffer and written memory) the first "
               "time execution reaches `at`, writing it to `path`. Replay or "
               "fuzz it later with the `snapshot` argument of emulate/fuzz, so "
               "a context-heavy handler runs with the real state a caller set "
               "up (a fat context struct it reads through a pointer). Set the "
               "starting state like emulate (addr, args, regs, memory).",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"at", prop("string", "capture when execution first reaches this address")},
                       {"path", prop("string", "file to write the snapshot to")},
                       {"args", json::Object{{"type", "array"},
                                             {"items", json::Object{{"type", "string"}}},
                                             {"description", "integer arguments, decimal or 0x"}}},
                       {"regs", json::Object{{"type", "object"}, {"description", "register overrides"}}},
                       {"memory", json::Object{{"type", "array"},
                                               {"description", "[{\"addr\": \"0x...\", \"hex\": \"41 42 00\"}]"},
                                               {"items", json::Object{{"type", "object"}}}}},
                       {"max_insns", prop("integer", "instruction limit, default 2000000")}},
                      {"addr", "at", "path"}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 EmulateRequest req;
                 req.addr = argAddr(ctx, a, "addr");
                 req.snapshotAt = argAddr(ctx, a, "at");
                 if (const json::Array *args = a.getArray("args"))
                   for (const json::Value &v : *args)
                     req.args.push_back(argU64(v));
                 if (const json::Object *regs = a.getObject("regs"))
                   for (auto &[k, v] : *regs)
                     req.regs[llvm::StringRef(k).lower()] = argU64(v);
                 if (const json::Array *mem = a.getArray("memory"))
                   for (const json::Value &v : *mem)
                     if (const json::Object *o = v.getAsObject())
                       req.memory.push_back(
                           {argAddr(ctx, *o, "addr"), parseHexBytes(argStr(*o, "hex"))});
                 req.maxInstructions = uint64_t(argInt(a, "max_insns", 2000000));
                 req.windows = ctx.session.isPE();
                 auto loader = ctx.session.loaderRun();
                 req.loader = loader ? &*loader : nullptr;
                 req.cancel = ctx.cancel;
                 auto img = ctx.session.image();
                 auto r = emulateFunction(*img, req);
                 if (!r)
                   throw ToolError{llvm::toString(r.takeError())};
                 if (!r->snapshot)
                   throw ToolError{"execution did not reach " +
                                   hex(req.snapshotAt) + " (stopped: " +
                                   r->stopReason + ")"};
                 std::string blob = serializeSnapshot(*r->snapshot);
                 std::string path = argStr(a, "path");
                 std::error_code ec;
                 llvm::raw_fd_ostream os(path, ec, llvm::sys::fs::OF_None);
                 if (ec)
                   throw ToolError{"cannot write " + path + ": " + ec.message()};
                 os.write(blob.data(), blob.size());
                 size_t mem = 0;
                 for (auto &m : r->snapshot->memory)
                   mem += m.second.size();
                 return llvm::formatv(
                     "snapshot at {0} saved to {1}: {2} registers, {3} bytes "
                     "of memory\n",
                     hex(req.snapshotAt), path, r->snapshot->regs.size(), mem);
               }});

  t.push_back({"run_loader",
               "PE only: run the image's loader stub from the entry point in "
               "the emulator until it hands over (or until stop_at), then "
               "use that state (decrypted memory, resolved import slots) for "
               "everything else. Returns the API log and resolved slots. "
               "Virtualized code that makes its handlers when it first needs "
               "them often devirtualizes only from a state in which the "
               "function has run: stop_at after a call of it, and `calls` for "
               "the ways through it that call did not take.",
               schema({{"args", prop("string", "command-line arguments")},
                       {"stop_at", prop("string", "stop at this address")},
                       {"calls", json::Object{{"type", "array"},
                                              {"items", json::Object{{"type", "string"}}},
                                              {"description", "functions to call where the program was stopped, before "
                                                              "its state is taken: \"FUNCTION\" or \"FUNCTION:ARG,ARG\", "
                                                              "an argument a number or a text (in double quotes if it "
                                                              "looks like a number or has a comma)"}}},
                       {"max_insns", prop("integer", "instruction limit, of the program and of each call")},
                       {"anyway", prop("boolean", "apply state even if the loader did not hand over")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 if (!ctx.session.isPE())
                   throw ToolError{"loader emulation needs a PE image"};
                 std::vector<std::string> calls;
                 if (const json::Array *list = a.getArray("calls"))
                   for (const json::Value &v : *list) {
                     auto text = v.getAsString();
                     if (!text)
                       throw ToolError{"`calls` must be texts, \"FUNCTION:ARG,ARG\""};
                     calls.push_back(text->str());
                   }
                 auto eo = ctx.session.loaderOptions(argStr(a, "args"), "", calls,
                                                     uint64_t(std::max<int64_t>(0, argInt(a, "max_insns", 0))));
                 if (!eo)
                   throw ToolError{llvm::toString(eo.takeError())};
                 if (a.get("stop_at"))
                   eo->stopAt = argAddr(ctx, a, "stop_at");
                 bool anyway = argBool(a, "anyway", eo->stopAt != 0);
                 auto run = ctx.session.runLoader(*eo, anyway);
                 if (!run)
                   throw ToolError{llvm::toString(run.takeError())};
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << "stop: " << run->stopReason << " at " << hex(run->stoppedAt)
                    << ((run->handedOver || anyway) ? " (state applied)" : " (state not applied)")
                    << "\n";
                 if (run->callsMade)
                   os << "calls made: " << run->callsMade << "\n";
                 for (size_t i = 0; i < run->apiLog.size() && i < 200; ++i)
                   os << "  api: " << run->apiLog[i] << "\n";
                 for (auto &[slot, name] : run->resolvedSlots)
                   os << "  slot " << hex(slot) << ": " << name << "\n";
                 if (ctx.emit)
                   ctx.emit("reload", json::Object{});
                 return out;
               }});

  // CVE matching (lib/Service/CVE.cpp). Network: only the advisory from
  // api.osv.dev and the fix commit's patch from GitHub / GitLab /
  // git.kernel.org; local files instead with advisory_file / patch_file.
  auto cveInputs = [](const json::Object &a, CveAdvisory &adv,
                      std::vector<PatchHunk> &hunks, std::string &notes) {
    if (llvm::Error e = loadCveInputs(argStr(a, "id"), argStr(a, "advisory_file"),
                                      argStr(a, "patch_file"), argBool(a, "fetch_patch", true),
                                      adv, hunks, notes))
      throw ToolError{llvm::toString(std::move(e))};
  };
  auto cveSchema = [] {
    return schema({{"id", prop("string", "CVE-YYYY-NNNN (or GHSA-/OSV- id)")},
                   {"advisory_file", prop("string", "a local OSV JSON instead of fetching")},
                   {"patch_file", prop("string", "a local unified diff of the fix instead of fetching")},
                   {"fetch_patch", prop("boolean", "fetch the fix commit's patch (default true)")},
                   {"package", prop("string", "the binary's package name, if not installed here")},
                   {"package_version", prop("string", "its distribution version (e.g. 1.1.1n-0+deb11u5)")},
                   {"ecosystem", prop("string", "its distribution as OSV names it (e.g. Debian:11)")},
                   {"source_dir", prop("string", "a local checkout of the project at the fix (struct layouts without debug info)")},
                   {"oss_index", prop("string", "optional path to local OSS sqlite index (oss-index.db) for stripped binaries")},
                   {"embedding_endpoint", prop("string", "optional OpenAI-compatible /v1/embeddings URL for Model B matching")}});
  };

  t.push_back({"source_field",
               "Where a struct field lives for this binary, computed from C "
               "source (no compiler): the struct's definition from a file and the "
               "headers it includes, laid out with the binary's data model "
               "(LP64 / LLP64 / ILP32). One line per candidate layout (#if blocks).",
               schema({{"source_dir", prop("string", "a local checkout of the project")},
                       {"file", prop("string", "the file to start from, relative to source_dir")},
                       {"param_type", prop("string", "the pointer type, e.g. 'struct buf *' or 'buf_t *'")},
                       {"path", prop("string", "the access, e.g. 'b->hdr.len' or 'ctx->out->len'")}},
                      {"source_dir", "file", "param_type", "path"}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string path = argStr(a, "path");
                 // name, then ->member / .member steps
                 std::vector<PathStep> steps;
                 llvm::StringRef rest = path;
                 rest = rest.drop_while([](char c) { return isalnum(c) || c == '_'; });
                 while (!rest.empty()) {
                   PathStep st;
                   if (rest.consume_front("->"))
                     st.arrow = true;
                   else if (rest.consume_front("."))
                     st.arrow = false;
                   else
                     throw ToolError{"cannot read the path '" + path + "'"};
                   size_t n = 0;
                   while (n < rest.size() && (isalnum(rest[n]) || rest[n] == '_'))
                     ++n;
                   st.name = rest.take_front(n).str();
                   rest = rest.drop_front(n);
                   steps.push_back(st);
                 }
                 if (steps.empty() || !steps.front().arrow)
                   throw ToolError{"the path must start with 'param->'"};
                 std::string why;
                 auto ls = sourceFieldLayouts(sourceProviderFor("", argStr(a, "source_dir")),
                                              argStr(a, "file"), argStr(a, "param_type"), steps,
                                              dataModelFor(*ctx.session.image()), why);
                 if (ls.empty())
                   throw ToolError{"no layout: " + why};
                 std::string out;
                 for (const FieldLayout &f : ls) {
                   std::string chain;
                   for (size_t k = 0; k < f.offsets.size(); ++k)
                     chain += (k ? " -> +" : "+") + ("0x" + llvm::utohexstr(f.offsets[k], true));
                   std::string what = f.bits ? f.type + ":" + std::to_string(f.bits) + " bitfield at bit " +
                                                   std::to_string(f.bitOffset)
                                     : f.bytes ? f.type + ", " + std::to_string(f.bytes) + " bytes"
                                               : f.type + ", " + std::to_string(f.totalBytes) + " bytes in all";
                   if (f.bytes && f.totalBytes > f.bytes)
                     what += " (" + std::to_string(f.totalBytes) + " bytes in all)";
                   out += path + " at " + chain + ": " + what + ", " + (f.isSigned ? "signed" : "unsigned") +
                          " (" + f.source + ")\n";
                 }
                 return out;
               }});

  t.push_back({"cve_lookup",
               "Fetch a CVE's advisory (OSV) and its fix commit: affected "
               "package and versions, the functions the fix changes, and the "
               "constants, strings and calls only the fixed or only the "
               "vulnerable code has.",
               cveSchema(),
               [cveInputs](ToolContext &, const json::Object &a) {
                 CveAdvisory adv;
                 std::vector<PatchHunk> hunks;
                 std::string notes;
                 cveInputs(a, adv, hunks, notes);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << adv.id << ": " << adv.summary << "\n";
                 for (const auto &aff : adv.affected)
                   os << "affected: " << aff.package << " (" << aff.ecosystem << ")"
                      << (aff.fixed.empty() ? "" : ", fixed in " + llvm::join(aff.fixed, ", ")) << "\n";
                 for (const auto &u : adv.fixUrls)
                   os << "fix: " << u << "\n";
                 for (const PatchHunk &h : hunks) {
                   Fingerprints f = fingerprints(h);
                   os << "\n" << h.file << ": " << h.function << "\n";
                   for (const auto &l : h.removed)
                     os << "  - " << l << "\n";
                   for (const auto &l : h.added)
                     os << "  + " << l << "\n";
                   for (const FixGuard &g : fixGuards(h)) {
                     os << "  guard: " << g.text << " -> exit";
                     for (const GuardExpr *e : {&g.lhs, &g.rhs})
                       for (const auto &[o, k] : e->terms)
                         if (o.kind == GuardOperand::Param || o.kind == GuardOperand::Field)
                           os << "; " << o.text << " (parameter " << o.param + 1 << ", " << o.paramType << ")";
                     os << "\n";
                   }
                   if (f.empty() && fixGuards(h).empty())
                     os << "  (no constant, string, call or guard only one side has)\n";
                 }
                 return out + notes;
               }});

  t.push_back({"cve_match",
               "Check whether the open binary contains the fix for a CVE: "
               "finds the library's version strings and the functions the fix "
               "changes (by symbol or by the strings they use), lifts them and "
               "looks for the fix's fingerprints. Verdict patched / vulnerable / "
               "unclear / unknown, with the evidence.",
               cveSchema(),
               [cveInputs](ToolContext &ctx, const json::Object &a) {
                 CveAdvisory adv;
                 std::vector<PatchHunk> hunks;
                 std::string notes;
                 cveInputs(a, adv, hunks, notes);
                 CvePackageHint hint{argStr(a, "package"), argStr(a, "package_version"),
                                     argStr(a, "ecosystem"), argStr(a, "source_dir"),
                                     argStr(a, "oss_index"), argStr(a, "embedding_endpoint")};
                 return matchCve(ctx.session, adv, hunks, ctx.cancel, nullptr, hint) + notes;
               }});

  t.push_back({"oss_identify",
               "Identify statically linked / stripped open-source libraries, "
               "estimated versions, and matching function names using a local "
               "OSS index (oss-index.db) and optional Model B embedding server.",
               schema({{"index_path", prop("string", "path to oss-index.db (default $KRAFTWERK_OSS_INDEX or ~/.cache/kraftwerk/oss-index.db)")},
                       {"projects", prop("string", "optional comma-separated project filter (e.g. zlib,libwebp)")},
                       {"min_score", prop("number", "minimum similarity score [0..1] (default 0.65)")},
                       {"max_functions", prop("integer", "maximum functions to scan (default 2000)")},
                       {"embedding_endpoint", prop("string", "optional /v1/embeddings endpoint URL for Model B")},
                       {"embedding_model", prop("string", "optional model name for /v1/embeddings")},
                       {"apply_names", prop("boolean", "if true, rename matched sub_* functions in the session (score >= 0.85) and apply the library prototype so args are typed; tagged for reset_names. Refused on an out-of-distribution match unless force is set")},
                       {"force", prop("boolean", "apply names even when the match looks out-of-distribution (default false)")}}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string path = resolveOssIndexPath(argStr(a, "index_path"));
                 if (path.empty())
                   throw ToolError{"no OSS index found (pass index_path or set KRAFTWERK_OSS_INDEX)"};
                 auto idx = OssIndex::open(path);
                 if (!idx)
                   throw ToolError{llvm::toString(idx.takeError())};
                 OssMatchOptions opts;
                 std::string projs = argStr(a, "projects");
                 llvm::StringRef pr(projs);
                 while (!pr.empty()) {
                   auto [h, r] = pr.split(',');
                   h = h.trim();
                   if (!h.empty())
                     opts.projectFilter.insert(h.lower());
                   pr = r;
                 }
                 if (auto ms = a.getNumber("min_score"))
                   opts.minScore = *ms;
                 if (auto mf = a.getInteger("max_functions"))
                   opts.maxFunctions = static_cast<unsigned>(std::max<int64_t>(0, *mf));
                 opts.embeddingEndpoint = argStr(a, "embedding_endpoint");
                 opts.embeddingModel = argStr(a, "embedding_model");

                 OssBinaryReport rep = (*idx)->matchBinary(ctx.session, opts, ctx.cancel);
                 std::string out = OssIndex::formatReport(rep);
                 if (a.getBoolean("apply_names").value_or(false)) {
                   OssApplyResult ar = OssIndex::applyNames(
                       ctx.session, rep, a.getBoolean("force").value_or(false));
                   if (ar.refused)
                     out += "\nnot applied: " + ar.reason +
                            " (pass force:true to apply anyway)\n";
                   else {
                     if (ctx.emit)
                       for (uint64_t addr : ar.addrs)
                         ctx.emit("annotate", json::Object{{"addr", hex(addr)}});
                     out += "\napplied " + std::to_string(ar.renamed) +
                            " high-confidence function names";
                     if (ar.typed)
                       out += ", " + std::to_string(ar.typed) +
                              " with library prototypes (typed args)";
                     out += " (reset names with reset_names "
                            "provenance:oss_identify; a prototype is removed "
                            "with an empty apply_type).\n";
                   }
                 }
                 return out;
               }});

  t.push_back({"save_signatures",
               "Capture function signatures from this binary's named functions "
               "into a user signature file, to recognise the same functions in "
               "another stripped binary (for proprietary libraries with no "
               "public source, e.g. a cmnlib/GPAppLib you have named here). A "
               "signature stores the canonical pseudo-C body features (the same "
               "OSS-index matching uses) plus the name and, if set, the applied "
               "prototype. With `addr`, captures one function; otherwise every "
               "function with a real name (not sub_*). AArch64 and others.",
               schema({{"file", prop("string", "signature file path (default $KRAFTWERK_USER_SIGS or ~/.cache/kraftwerk/user-signatures.json)")},
                       {"addr", prop("string", "a single function to capture (default: all named functions)")},
                       {"prototype", prop("string", "C prototype to store with it (default: the function's applied type, if any)")}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string path = UserSignatureSet::resolvePath(argStr(a, "file"));
                 if (path.empty())
                   throw ToolError{"no signature file path (pass file or set KRAFTWERK_USER_SIGS/HOME)"};
                 auto set = UserSignatureSet::load(path);
                 if (!set)
                   throw ToolError{llvm::toString(set.takeError())};
                 auto protoFor = [&](uint64_t addr, const std::string &given) -> std::string {
                   if (!given.empty())
                     return given;
                   auto types = ctx.session.appliedTypes();
                   auto it = types.find("func:" + llvm::utohexstr(addr, true));
                   return it == types.end() ? std::string() : it->second.decl;
                 };
                 unsigned before = unsigned(set->sigs.size()), captured = 0;
                 std::string out;
                 if (a.get("addr")) {
                   uint64_t addr = argAddr(ctx, a, "addr");
                   std::string name = ctx.session.displayName(addr);
                   std::string r = set->capture(ctx.session, addr, name,
                                                protoFor(addr, argStr(a, "prototype")));
                   if (r != name)
                     throw ToolError{r};
                   ++captured;
                 } else {
                   for (const FunctionInfo &f : ctx.session.functions()) {
                     if (f.instructions < 5 ||
                         llvm::StringRef(ctx.session.displayName(f.addr)).starts_with("sub_"))
                       continue;
                     if (set->capture(ctx.session, f.addr, ctx.session.displayName(f.addr),
                                      protoFor(f.addr, "")) == ctx.session.displayName(f.addr))
                       ++captured;
                   }
                 }
                 if (llvm::Error e = set->save(path))
                   throw ToolError{llvm::toString(std::move(e))};
                 return llvm::formatv("captured {0} signature(s); {1} total in {2}\n",
                                      captured, set->sigs.size(), path).str() + out;
               }});

  t.push_back({"match_signatures",
               "Recognise functions in this binary using a user signature file "
               "saved with save_signatures. Reports each stripped function that "
               "matches a stored signature; with apply it renames the matches "
               "(score >= 0.85) and applies their stored prototype, tagged for "
               "reset_names provenance:user_signature.",
               schema({{"file", prop("string", "signature file path (default $KRAFTWERK_USER_SIGS or ~/.cache/kraftwerk/user-signatures.json)")},
                       {"min_score", prop("number", "minimum score [0..1] to report (default 0.80)")},
                       {"apply", prop("boolean", "rename and type matches with score >= 0.85")}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 std::string path = UserSignatureSet::resolvePath(argStr(a, "file"));
                 auto set = UserSignatureSet::load(path);
                 if (!set)
                   throw ToolError{llvm::toString(set.takeError())};
                 if (set->sigs.empty())
                   return "no user signatures in " + path + " (save some with save_signatures)\n";
                 double minScore = a.getNumber("min_score").value_or(0.80);
                 auto matches = set->match(ctx.session, minScore, 5, ctx.cancel);
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 os << matches.size() << " match(es) against " << set->sigs.size()
                    << " signature(s):\n";
                 for (const UserSigMatch &m : matches)
                   os << "  " << hex(m.addr) << "  " << set->sigs[m.sig].name
                      << "  (score " << llvm::formatv("{0:f2}", m.score) << ", " << m.method << ")\n";
                 if (a.getBoolean("apply").value_or(false)) {
                   std::vector<uint64_t> named;
                   unsigned typed = 0;
                   for (const UserSigMatch &m : matches) {
                     if (m.score < 0.85)
                       continue;
                     if (!llvm::StringRef(ctx.session.displayName(m.addr)).starts_with("sub_"))
                       continue;
                     const UserSignature &s = set->sigs[m.sig];
                     ctx.session.setName(m.addr, s.name);
                     if (!s.prototype.empty() &&
                         ctx.session.applyType("func:" + llvm::utohexstr(m.addr, true),
                                               s.prototype, "").empty())
                       ++typed;
                     named.push_back(m.addr);
                     if (ctx.emit)
                       ctx.emit("annotate", json::Object{{"addr", hex(m.addr)}});
                   }
                   ctx.session.tagAutoNames(named, "user_signature");
                   os << "applied " << named.size() << " name(s)";
                   if (typed)
                     os << ", " << typed << " with prototypes (typed args)";
                   os << " (reset with reset_names provenance:user_signature)\n";
                 }
                 return out;
               }});

  t.push_back({"rename",
               "Give an address (usually a function) a name; it shows up in "
               "the user's views and in later tool output.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"name", prop("string", "new name (empty removes it)")}},
                      {"addr", "name"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string name = argStr(a, "name");
                 for (char c : name)
                   if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.' ||
                         c == ':' || c == '@' || c == '$'))
                     throw ToolError{"names may contain letters, digits and _ . : @ $"};
                 ctx.session.setName(addr, name);
                 if (ctx.emit)
                   ctx.emit("annotate", json::Object{{"addr", hex(addr)}, {"name", name}});
                 return name.empty() ? "reset " + hex(addr) + " to " + ctx.session.displayName(addr) + "\n"
                                     : "renamed " + hex(addr) + " to " + name + "\n";
               }});

  t.push_back({"reset_names",
               "Clear names back to the default sub_<addr>. Give `provenance` "
               "to undo a batch applied automatically (currently "
               "\"oss_identify\"), or `addrs` to reset specific addresses. "
               "With neither, nothing is cleared.",
               schema({{"provenance", prop("string", "undo auto-applied names from this source, e.g. oss_identify")},
                       {"addrs", json::Object{{"type", "array"},
                                              {"items", json::Object{{"type", "string"}}},
                                              {"description", "addresses to reset"}}}},
                      {}),
               [](ToolContext &ctx, const json::Object &a) {
                 unsigned cleared = 0;
                 if (std::string src = argStr(a, "provenance"); !src.empty())
                   cleared += ctx.session.resetAutoNames(src);
                 if (const json::Array *list = a.getArray("addrs"))
                   for (const json::Value &v : *list)
                     if (auto s = v.getAsString())
                       if (auto addr = ctx.session.addressOf(s->str())) {
                         if (!llvm::StringRef(ctx.session.displayName(*addr)).starts_with("sub_")) {
                           ctx.session.setName(*addr, "");
                           ++cleared;
                         }
                       }
                 if (cleared && ctx.emit)
                   ctx.emit("annotate", json::Object{});
                 return "reset " + std::to_string(cleared) + " name" +
                        (cleared == 1 ? "" : "s") + "\n";
               }});

  t.push_back({"rename_variables",
               "Name a function's parameters and local variables in its pseudo C (lift view c), "
               "e.g. {\"rdi\": \"buf\", \"rsi\": \"len\", \"t3\": \"remaining\", \"local_18\": \"tmp\"}. "
               "Keys are the names in the current pseudo C (the printer's names or names given "
               "before); an empty value restores the printer's name. Saved in the project; the "
               "user's pseudo C view and later lift output show them.",
               schema({{"addr", prop("string", "the function (the address its pseudo C was lifted at)")},
                       {"names", json::Object{{"type", "object"},
                                              {"description", "current name -> new name"},
                                              {"additionalProperties", json::Object{{"type", "string"}}}}},
                       {"abi", prop("string", "calling convention of the lift (default: the binary's)")},
                       {"mba", prop("boolean", "lift option of the pseudo C the names come from (default: as in your last lift view c of this function, else the user's)")},
                       {"resolve", prop("boolean", "lift option, as mba")},
                       {"snapshot", prop("boolean", "lift option, as mba")},
                       {"devirtualize", prop("boolean", "lift option, as mba")},
                       {"eval_loops", prop("boolean", "lift option, as mba")},
                       {"pseudo", prop("string", "the pseudo C as shown (Studio); default: lifted here")},
                       {"addrs", json::Object{{"type", "array"}, {"items", json::Object{{"type", "string"}}},
                                              {"description", "with pseudo: its line addresses (one per line, \"\" for none), so names survive other lift options"}}}},
                      {"addr", "names"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 const json::Object *req = a.getObject("names");
                 if (!req || req->empty())
                   throw ToolError{"names: give at least one current name -> new name"};
                 // The variables of the pseudo C as the printer names them.
                 // (the lift's options as the caller lifted it)
                 // Given options first, else those of the pseudo C read last
                 // for this function in this run (the names the caller
                 // saw), else the UI's.
                 json::Object la{{"addr", hex(addr)}, {"view", "c"}};
                 auto seen = ctx.cLifts.find(addr);
                 for (const char *k : kLiftOptionKeys)
                   if (const json::Value *v = a.get(k))
                     la[k] = *v;
                   else if (seen != ctx.cLifts.end())
                     if (const json::Value *sv = seen->second.get(k))
                       la[k] = *sv;
                 if (const json::Value *v = a.get("abi"))
                   la["abi"] = *v;
                 else if (seen != ctx.cLifts.end())
                   if (const json::Value *sv = seen->second.get("abi"))
                     la["abi"] = *sv;
                 std::map<std::string, std::string> stored = ctx.session.varNames(addr), cur;
                 std::map<std::string, std::string> keys;
                 std::string raw;
                 if (auto shown = a.getString("pseudo")) {
                   // The pseudo C the user sees (Studio's lift options):
                   // back to the printer's names. Its line addresses
                   // (`addrs`) give the variables' stable keys.
                   std::vector<uint64_t> addrs;
                   if (const json::Array *as = a.getArray("addrs"))
                     for (const json::Value &v : *as)
                     {
                       llvm::StringRef t = v.getAsString().value_or("");
                       uint64_t n = 0;
                       if (!t.consume_front("0x") || t.getAsInteger(16, n))
                         n = 0;
                       addrs.push_back(n);
                     }
                   // Parameters and stack slots back to the printer's
                   // names; temporaries keep the names shown: their lines
                   // (and so their keys) are the same, a stored key names
                   // the variable as shown.
                   std::map<std::string, std::string> inverse;
                   for (const auto &[k, v] : stored)
                     if (!llvm::StringRef(k).starts_with("@"))
                       inverse[v] = k;
                   raw = applyVarNames(*shown, inverse);
                   keys = stableVarKeys(raw, addrs);
                 } else {
                   raw = liftToolText(ctx, la);
                   keys = parseVarKeys(raw);
                 }
                 cur = resolveVarNames(stored, keys);
                 std::vector<std::string> vars = pseudoVariables(raw);
                 if (vars.empty())
                   throw ToolError{"no pseudo C variables at " + hex(addr) + " (is it a function? an abi is needed)"};
                 std::vector<std::pair<std::string, std::string>> request;
                 std::string out, errors;
                 for (const auto &[k, v] : *req) {
                   if (auto nv = v.getAsString())
                     request.push_back({k.str(), nv->str()});
                   else
                     errors += k.str() + ": the new name must be a string\n";
                 }
                 std::map<std::string, std::string> next = planVarRenames(raw, cur, request, out, errors);
                 // Stored under the stable keys (a temporary's survives
                 // other lift options).
                 for (const auto &[pk, pn] : cur)
                   if (!next.count(pk))
                     ctx.session.setVarName(addr, storedVarKey(pk, keys), "");
                 for (const auto &[pk, pn] : next)
                   if (!cur.count(pk) || cur[pk] != pn)
                     ctx.session.setVarName(addr, storedVarKey(pk, keys), pn);
                 if (ctx.emit && out.size())
                   ctx.emit("annotate", json::Object{{"addr", hex(addr)}, {"vars", true}});
                 if (!errors.empty() && out.empty())
                   throw ToolError{errors};
                 return "renamed in " + ctx.session.displayName(addr) + ":\n" + out +
                        (errors.empty() ? "" : "not renamed:\n" + errors);
               }});

  t.push_back({"comment", "Attach a comment to an instruction address.",
               schema({{"addr", prop("string", kAddrDesc)},
                       {"text", prop("string", "comment (empty removes it)")}},
                      {"addr", "text"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 std::string text = argStr(a, "text");
                 ctx.session.setComment(addr, text);
                 if (ctx.emit)
                   ctx.emit("annotate", json::Object{{"addr", hex(addr)}, {"comment", text}});
                 return "commented " + hex(addr) + "\n";
               }});

  t.push_back({"notepad",
               "A free-form note for this binary, kept in the project database: "
               "it survives server restarts and, keyed by the binary's content "
               "hash, follows the same bytes opened under another path. Without "
               "'text', shows the current note; with 'text', replaces it (empty "
               "clears). A good home for open questions, confirmed facts and "
               "dead-ends; addresses like 0x1234 stay clickable in the UI.",
               schema({{"text", prop("string", "the whole note; empty clears")}}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 if (!a.get("text")) {
                   std::string cur = ctx.session.extra("notepad");
                   return cur.empty() ? std::string("(empty notepad)\n")
                                      : cur + "\n";
                 }
                 ctx.session.setExtra("notepad", argStr(a, "text"));
                 return "notepad saved\n";
               }});

  t.push_back({"export_annotations",
               "Export this binary's annotations as JSON -- names, comments, the "
               "project's C types and the notepad -- to keep in the target's "
               "repository. It carries the binary's content hash so a later "
               "import can confirm it matches. With 'path', writes the JSON to "
               "that file; without, returns it. import_annotations reads it back.",
               schema({{"path", prop("string", "write the JSON to this file instead of returning it")}}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 json::Object names, comments;
                 for (auto &[addr, n] : ctx.session.names())
                   names[hex(addr)] = n;
                 for (auto &[addr, c] : ctx.session.comments())
                   comments[hex(addr)] = c;
                 size_t nn = names.size(), nc = comments.size();
                 json::Object out{{"sha256", ctx.session.extra("content_sha256")},
                                  {"names", std::move(names)},
                                  {"comments", std::move(comments)},
                                  {"types", ctx.session.userTypes()},
                                  {"notepad", ctx.session.extra("notepad")}};
                 std::string s = llvm::formatv("{0:2}", json::Value(std::move(out)));
                 if (auto p = a.getString("path")) {
                   std::error_code ec;
                   llvm::raw_fd_ostream os(*p, ec, llvm::sys::fs::OF_Text);
                   if (ec)
                     throw ToolError{"cannot write " + p->str() + ": " + ec.message()};
                   os << s << "\n";
                   return llvm::formatv("exported {0} names, {1} comments to {2}\n",
                                        nn, nc, *p);
                 }
                 return s + "\n";
               }});

  t.push_back({"import_annotations",
               "Apply annotations from export_annotations' JSON: names, "
               "comments, C types and the notepad. Give 'path' (a file) or "
               "'json' (the text). An annotation at an address that already has "
               "one is overwritten; the rest are kept. Warns if the JSON's "
               "content hash does not match this binary.",
               schema({{"path", prop("string", "a file written by export_annotations")},
                       {"json", prop("string", "the JSON from export_annotations")}}),
               [](ToolContext &ctx, const json::Object &a) -> std::string {
                 std::string text;
                 if (auto p = a.getString("path")) {
                   auto buf = llvm::MemoryBuffer::getFile(*p);
                   if (!buf)
                     throw ToolError{"cannot read " + p->str() + ": " +
                                     buf.getError().message()};
                   text = (*buf)->getBuffer().str();
                 } else if (a.get("json")) {
                   text = argStr(a, "json");
                 } else {
                   throw ToolError{"give 'path' or 'json'"};
                 }
                 llvm::Expected<json::Value> v = json::parse(text);
                 if (!v)
                   throw ToolError{"invalid JSON: " +
                                   llvm::toString(v.takeError())};
                 json::Object *o = v->getAsObject();
                 if (!o)
                   throw ToolError{"expected a JSON object"};
                 std::string out;
                 llvm::raw_string_ostream os(out);
                 if (auto sha = o->getString("sha256")) {
                   std::string mine = ctx.session.extra("content_sha256");
                   if (!mine.empty() && !sha->empty() && *sha != mine)
                     os << "warning: content hash mismatch (export " << *sha
                        << ", this binary " << mine << ")\n";
                 }
                 unsigned nn = 0, nc = 0;
                 if (json::Object *names = o->getObject("names"))
                   for (auto &[k, val] : *names) {
                     uint64_t addr;
                     if (llvm::StringRef(k).getAsInteger(0, addr))
                       continue;
                     if (auto s = val.getAsString()) {
                       ctx.session.setName(addr, s->str());
                       ++nn;
                     }
                   }
                 if (json::Object *comments = o->getObject("comments"))
                   for (auto &[k, val] : *comments) {
                     uint64_t addr;
                     if (llvm::StringRef(k).getAsInteger(0, addr))
                       continue;
                     if (auto s = val.getAsString()) {
                       ctx.session.setComment(addr, s->str());
                       ++nc;
                     }
                   }
                 if (auto ty = o->getString("types"); ty && !ty->empty())
                   ctx.session.setUserTypes(ty->str());
                 if (auto np = o->getString("notepad"); np && !np->empty())
                   ctx.session.setExtra("notepad", np->str());
                 os << "imported " << nn << " names, " << nc << " comments\n";
                 return out;
               }});

  t.push_back({"navigate",
               "Move the user's disassembly view to an address (to show them "
               "what you are talking about).",
               schema({{"addr", prop("string", kAddrDesc)}}, {"addr"}),
               [](ToolContext &ctx, const json::Object &a) {
                 uint64_t addr = argAddr(ctx, a, "addr");
                 if (ctx.emit)
                   ctx.emit("navigate", json::Object{{"addr", hex(addr)}});
                 return "navigated to " + hex(addr) + "\n";
               }});

  t.push_back({"read_result",
               "Read more of a long tool result that was cut off (results "
               "are numbered result#N).",
               schema({{"id", prop("integer", "N of result#N")},
                       {"offset", prop("integer", "character offset")},
                       {"length", prop("integer", "characters, default 6000")}},
                      {"id"}),
               [](ToolContext &ctx, const json::Object &a) {
                 unsigned id = unsigned(argInt(a, "id", 0));
                 auto it = ctx.store.results.find(id);
                 if (it == ctx.store.results.end())
                   throw ToolError{"no result#" + std::to_string(id)};
                 size_t off = size_t(std::max<int64_t>(argInt(a, "offset", 0), 0));
                 size_t len = size_t(std::clamp<int64_t>(argInt(a, "length", 6000), 100, 20000));
                 const std::string &s = it->second;
                 if (off >= s.size())
                   return std::string("; end of result (") + std::to_string(s.size()) + " characters)\n";
                 std::string part = s.substr(off, len);
                 part += formatv("\n; characters {0}..{1} of {2}\n", off,
                                 off + part.size(), s.size())
                             .str();
                 return part;
               }});
  return t;
}

} // namespace

const std::vector<Tool> &service::tools() {
  static std::vector<Tool> t = makeTools();
  return t;
}

std::string service::runTool(ToolContext &ctx, llvm::StringRef name,
                             llvm::StringRef argumentsJson) {
  const Tool *tool = nullptr;
  for (const Tool &t : tools())
    if (t.name == name)
      tool = &t;
  if (!tool)
    return "error: unknown tool '" + name.str() + "'";
  json::Object args;
  llvm::StringRef trimmed = argumentsJson.trim();
  if (!trimmed.empty()) {
    auto v = json::parse(trimmed);
    if (!v)
      return "error: arguments are not valid JSON: " +
             llvm::toString(v.takeError());
    if (json::Object *o = v->getAsObject())
      args = std::move(*o);
    else
      return "error: arguments must be a JSON object";
  }
  try {
    return tool->run(ctx, args);
  } catch (const ToolError &e) {
    return "error: " + e.message;
  }
}

json::Array service::toolSchemas() {
  json::Array out;
  for (const Tool &t : tools())
    out.push_back(json::Object{
        {"type", "function"},
        {"function", json::Object{{"name", t.name},
                                  {"description", t.description},
                                  {"parameters", t.parameters}}}});
  return out;
}

std::string service::agentSystemPrompt(Session &session) {
  auto img = session.image();
  // Register names in the guidance below follow the loaded binary's
  // architecture (the lifter names values after the machine's registers).
  const char *argRegs, *retReg, *stateRegs, *extraIn;
  switch (img->arch()) {
  case BinaryImage::Arch::AArch64:
    argRegs = "x0, x1, x2, ...";
    retReg = "x0";
    stateRegs = "x0, x1, ..., nzcv, v0..v31";
    extraIn = "sp or tpidr_el0";
    break;
  case BinaryImage::Arch::ARM:
    argRegs = "r0, r1, r2, r3";
    retReg = "r0";
    stateRegs = "r0, r1, ..., cpsr, d0..d15";
    extraIn = "sp";
    break;
  case BinaryImage::Arch::RISCV64:
  case BinaryImage::Arch::RISCV32:
    argRegs = "a0, a1, ..., a7";
    retReg = "a0";
    stateRegs = "a0, a1, ..., f0..f31";
    extraIn = "sp or gp";
    break;
  default: // x86-64 / x86
    argRegs = "rcx, rdx, r8, r9 or rdi, rsi, ...";
    retReg = "rax";
    stateRegs = "rax, rbx, ..., flags, xmm";
    extraIn = "rsp or gs_base";
    break;
  }
  std::string s = R"(You are a reverse-engineering assistant inside Kraftwerk Studio, a tool built on Kraftwerk, an MLIR-based lifter for x86-64, AArch64, ARM and RISC-V code (including obfuscated code: mixed boolean-arithmetic, virtualization, opaque predicates, computed jumps).

You work on one loaded binary through tools. Prefer facts from tools over guesses; say when something is a hypothesis, and test hypotheses with the emulator. Cite addresses as 0x... (they become links in the user's view). Keep answers short and concrete.

How to work:
- Start from the user's current function (given in the context) unless asked otherwise.
- To understand a function, read its pseudo C: `lift` with view "c" (the same text as the user's Pseudo C window; the context says which view the user has open and with which lift options: pass the same options, e.g. mba and snapshot, so you see what they see). The lifter turns obfuscated instruction sequences into simplified code; `mba: true` simplifies long chains mixing arithmetic and bitwise operations. Use view llvm_o2 when you need exact types or the C view is unclear.
- `disassemble` only for what lifted code does not show: exact instructions and bytes, data, or code that does not lift.
- `lift_diagnostics` shows where lifting is incomplete (unresolved indirect jumps, stubs).
- `emulate` runs a function on concrete inputs; use it to confirm what a function returns or which path it takes (trace).
- `rename` and `comment` record what you found; do it for functions you have understood. `rename_variables` names a function's parameters and locals in its pseudo C (lift view c): once you know what a parameter or variable holds, give it a meaningful name (buf, len, key, count), several at once.
- Tool results longer than a few thousand characters are cut; use `read_result` for more.
)";
  s += formatv(
           "\nReading lifted code: by default `lift` gives a C-like function: "
           "parameters are the calling convention's argument registers (named "
           "{0}; extra inputs such as {1} appear when the code reads them) and "
           "it returns {2} as i64, or void if no path sets {2}. With "
           "returns=state, a lifted function takes and returns the whole "
           "machine state. In LLVM IR it is `ptr` arguments/fields or a struct "
           "of registers ({3}). Memory accesses go through the state's memory "
           "pointer; with an ABI applied, stack slots are promoted to SSA "
           "values and only the convention's argument and return registers "
           "stay live. `mach.jump_indirect` (in mach) or a call/branch to an "
           "address value marks control flow that was not resolved. In the "
           "mach dialect, values named after registers come from "
           "`mach.get`/`mach.set`-style ops on the state; `mach.load`/"
           "`mach.store` are memory accesses; `cf.switch` over addresses are "
           "resolved jump tables.\n",
           argRegs, extraIn, retReg, stateRegs)
           .str();
  const char *format;
  if (session.isPE())
    format = "PE, win64";
  else
    switch (img->arch()) {
    case BinaryImage::Arch::AArch64: format = "ELF, aapcs64"; break;
    case BinaryImage::Arch::ARM: format = "ELF, aapcs"; break;
    case BinaryImage::Arch::RISCV64: format = "ELF, lp64d"; break;
    case BinaryImage::Arch::RISCV32: format = "ELF, ilp32d"; break;
    default: format = "ELF, sysv"; break;
    }
  s += formatv("\nThe binary: {0} ({1}), entry {2:x}, {3} known functions{4}.\n",
               session.path(), format, img->entryPoint(),
               img->functions().size(),
               session.loaderRun() ? ", loader emulation applied" : "")
           .str();
  return s;
}

//===----------------------------------------------------------------------===//
// MBA text
//===----------------------------------------------------------------------===//

#ifdef KRAFTWERK_HAVE_SIMBA
namespace {
struct MBAParser {
  llvm::StringRef s;
  size_t i = 0;
  simba::ExprBuilder &b;
  std::map<std::string, unsigned> &vars;
  std::vector<std::string> &names;

  void ws() {
    while (i < s.size() && std::isspace((unsigned char)s[i]))
      ++i;
  }
  bool eat(char c) {
    ws();
    if (i < s.size() && s[i] == c) {
      ++i;
      return true;
    }
    return false;
  }
  simba::Expr orExpr() {
    simba::Expr l = xorExpr();
    while (eat('|'))
      l = b.bitOr(l, xorExpr());
    return l;
  }
  simba::Expr xorExpr() {
    simba::Expr l = andExpr();
    while (eat('^'))
      l = b.bitXor(l, andExpr());
    return l;
  }
  simba::Expr andExpr() {
    simba::Expr l = addExpr();
    while (eat('&'))
      l = b.bitAnd(l, addExpr());
    return l;
  }
  simba::Expr addExpr() {
    simba::Expr l = mulExpr();
    for (;;) {
      if (eat('+'))
        l = b.add(l, mulExpr());
      else if (eat('-'))
        l = b.sub(l, mulExpr());
      else
        return l;
    }
  }
  simba::Expr mulExpr() {
    simba::Expr l = unary();
    while (eat('*'))
      l = b.mul(l, unary());
    return l;
  }
  simba::Expr unary() {
    if (eat('-'))
      return b.neg(unary());
    if (eat('~'))
      return b.bitNot(unary());
    return primary();
  }
  simba::Expr primary() {
    ws();
    if (eat('(')) {
      simba::Expr e = orExpr();
      if (!eat(')'))
        throw ToolError{"expected ')'"};
      return e;
    }
    if (i < s.size() && std::isdigit((unsigned char)s[i])) {
      size_t j = i;
      while (j < s.size() && std::isalnum((unsigned char)s[j]))
        ++j;
      llvm::StringRef tok = s.slice(i, j);
      i = j;
      llvm::APInt v;
      llvm::StringRef digits = tok;
      unsigned radix = 10;
      if (digits.consume_front("0x") || digits.consume_front("0X"))
        radix = 16;
      if (digits.getAsInteger(radix, v))
        throw ToolError{"bad constant " + tok.str()};
      return b.constant(v.zextOrTrunc(b.bitWidth()));
    }
    if (i < s.size() && (std::isalpha((unsigned char)s[i]) || s[i] == '_')) {
      size_t j = i;
      while (j < s.size() && (std::isalnum((unsigned char)s[j]) || s[j] == '_'))
        ++j;
      std::string name = s.slice(i, j).str();
      i = j;
      auto it = vars.find(name);
      if (it == vars.end()) {
        it = vars.emplace(name, names.size()).first;
        names.push_back(name);
      }
      return b.variable(it->second);
    }
    throw ToolError{"unexpected input at offset " + std::to_string(i)};
  }
};

std::string printExpr(const simba::Expr &e, const std::vector<std::string> &names) {
  std::string s = e.str();
  // SiMBA prints variables by its own naming; map common forms back.
  return s;
}
} // namespace
#endif

std::string service::simplifyMBAText(const std::string &expr, unsigned bits) {
#ifdef KRAFTWERK_HAVE_SIMBA
  if (bits == 0 || bits > 64)
    throw ToolError{"bits must be 1..64"};
  simba::ExprBuilder b(bits);
  std::map<std::string, unsigned> vars;
  std::vector<std::string> names;
  MBAParser p{expr, 0, b, vars, names};
  simba::Expr e = p.orExpr();
  p.ws();
  if (p.i != expr.size())
    throw ToolError{"unexpected input at offset " + std::to_string(p.i)};
  simba::Options o;
  o.prove = true;
  simba::Result r = simba::simplify(e, o);
  std::string out;
  llvm::raw_string_ostream os(out);
  os << "variables:";
  for (unsigned i = 0; i < names.size(); ++i)
    os << " x" << i << "=" << names[i];
  os << "\ninput:  " << e.str() << "\n";
  switch (r.status) {
  case simba::Status::Simplified:
    os << "result: " << printExpr(r.expr, names) << "\n";
    os << "guarantee: "
       << (r.guarantee == simba::Guarantee::Proven         ? "proven (Z3)"
           : r.guarantee == simba::Guarantee::Construction ? "exact (linear MBA)"
           : r.guarantee == simba::Guarantee::Sampled      ? "sampled only"
                                                           : "none")
       << "\n";
    break;
  case simba::Status::NotSimplified:
    os << "not simplified\n";
    break;
  case simba::Status::Skipped:
    os << "skipped (too many variables or too small)\n";
    break;
  case simba::Status::Invalid:
    os << "a result failed verification and was dropped\n";
    break;
  case simba::Status::Unsupported:
    os << "unsupported input\n";
    break;
  }
  return out;
#else
  (void)expr;
  (void)bits;
  throw ToolError{"this build has no SiMBA (configure with -DKRAFTWERK_SIMBA_DIR)"};
#endif
}
