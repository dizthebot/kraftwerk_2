//===- PickleVerdict.cpp - What an imported callable is allowed to be -----===//
//
// The lists that decide whether a global a pickle imports is something
// PyTorch, NumPy and scikit-learn checkpoints legitimately use (allowed),
// runs code or touches the system (dangerous), or neither (unknown). The
// allowed list is kept small and explicit; "unknown" is its own verdict.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FormatVariadic.h"

#include <algorithm>
#include <map>

using namespace llvm;

namespace kraftwerk::ml {

const char *verdictName(Verdict v) {
  switch (v) {
  case Verdict::Allowed:
    return "allowed";
  case Verdict::Unknown:
    return "unknown";
  case Verdict::Dangerous:
    return "dangerous";
  }
  return "?";
}

std::string normalizeModule(StringRef module) {
  // Python 3's _compat_pickle.IMPORT_MAPPING (the entries that matter).
  static const std::pair<const char *, const char *> map[] = {
      {"__builtin__", "builtins"},
      {"exceptions", "builtins"},
      {"copy_reg", "copyreg"},
      {"cPickle", "pickle"},
      {"commands", "subprocess"},
      {"urllib2", "urllib.request"},
      {"httplib", "http.client"},
      {"Queue", "queue"},
      {"cStringIO", "io"},
      {"StringIO", "io"},
      {"thread", "_thread"},
      {"UserDict", "collections"},
      {"UserList", "collections"},
      {"UserString", "collections"},
  };
  for (auto &[from, to] : map)
    if (module == from)
      return to;
  return module.str();
}

namespace {

const StringSet<> &weightsOnlySet() {
  static const StringSet<> s = [] {
    StringSet<> s;
    for (const char *n :
         {"collections.OrderedDict", "collections.Counter",
          "torch.nn.parameter.Parameter", "torch.serialization._get_layout",
          "torch.Size", "torch.Tensor", "torch.device", "_codecs.encode",
          "builtins.bytearray", "builtins.set", "builtins.complex",
          "torch._utils._rebuild_parameter",
          "torch._utils._rebuild_parameter_with_state",
          "torch._utils._rebuild_qtensor", "torch._utils._rebuild_tensor",
          "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_tensor_v3",
          "torch._utils._rebuild_sparse_tensor",
          "torch._utils._rebuild_meta_tensor_no_storage",
          "torch._utils._rebuild_nested_tensor",
          "torch._utils._rebuild_wrapper_subclass",
          "torch._utils._rebuild_device_tensor_from_cpu_tensor",
          "torch._tensor._rebuild_from_type_v2",
          "torch.storage.UntypedStorage", "torch.storage.TypedStorage",
          "torch.UntypedStorage"})
      s.insert(n);
    for (const char *t :
         {"Float", "Double", "Half", "BFloat16", "Long", "Int", "Short",
          "Char", "Byte", "Bool", "ComplexFloat", "ComplexDouble", "QUInt8",
          "QInt8", "QInt32", "QUInt4x2", "QUInt2x4"})
      s.insert((Twine("torch.") + t + "Storage").str());
    for (const char *d :
         {"float32", "float", "float64", "double", "float16", "half",
          "bfloat16", "int64", "long", "int32", "int", "int16", "short",
          "int8", "uint8", "uint16", "uint32", "uint64", "bool", "complex32",
          "complex64", "complex128", "cfloat", "cdouble", "chalf", "qint8",
          "quint8", "qint32", "quint4x2", "quint2x4", "float8_e4m3fn",
          "float8_e5m2", "float8_e4m3fnuz", "float8_e5m2fnuz", "strided",
          "sparse_coo", "sparse_csr", "sparse_csc", "sparse_bsr",
          "sparse_bsc", "_mkldnn", "contiguous_format", "channels_last",
          "channels_last_3d", "preserve_format"})
      s.insert((Twine("torch.") + d).str());
    return s;
  }();
  return s;
}

/// Exact names checkpoints use legitimately, beyond weights_only's set.
const StringSet<> &allowedSet() {
  static const StringSet<> s = [] {
    StringSet<> s;
    for (const auto &e : weightsOnlySet())
      s.insert(e.getKey());
    for (const char *n :
         {"collections.defaultdict", "collections.deque",
          "builtins.frozenset", "builtins.list", "builtins.dict",
          "builtins.tuple", "builtins.slice", "builtins.range",
          "builtins.bytes", "builtins.int", "builtins.float", "builtins.str",
          "builtins.bool", "builtins.object", "copyreg._reconstructor",
          "copyreg.__newobj__", "copyreg.__newobj_ex__",
          "numpy.core.multiarray._reconstruct",
          "numpy._core.multiarray._reconstruct", "numpy.ndarray",
          "numpy.dtype", "numpy.core.multiarray.scalar",
          "numpy._core.multiarray.scalar", "numpy.core.numeric._frombuffer",
          "numpy._core.numeric._frombuffer", "numpy.ma.core._mareconstruct",
          "joblib.numpy_pickle.NumpyArrayWrapper",
          "joblib.numpy_pickle.NDArrayWrapper",
          "sklearn.externals.joblib.numpy_pickle.NumpyArrayWrapper",
          "datetime.datetime", "datetime.date", "datetime.time",
          "datetime.timedelta", "datetime.timezone", "decimal.Decimal",
          "fractions.Fraction", "uuid.UUID", "pathlib.PosixPath",
          "pathlib.WindowsPath", "pathlib.PurePosixPath",
          "pathlib.PureWindowsPath", "pathlib.Path",
          "torch.nn.Parameter", "torch._tensor.Tensor"})
      s.insert(n);
    return s;
  }();
  return s;
}

bool inModule(StringRef module, StringRef m) {
  return module == m || (module.starts_with(m) && module.size() > m.size() &&
                         module[m.size()] == '.');
}

bool hasDunderPart(StringRef name) {
  SmallVector<StringRef, 4> parts;
  name.split(parts, '.');
  for (StringRef p : parts)
    if (p.size() > 4 && p.starts_with("__") && p.ends_with("__"))
      return true;
  return false;
}

bool isClassName(StringRef name) {
  return !name.empty() && !name.contains('.') && isUpper(name[0]);
}

} // namespace

bool weightsOnlyAllows(StringRef module, StringRef name) {
  return weightsOnlySet().contains((module + "." + name).str());
}

Verdict classifyGlobal(StringRef module, StringRef name, std::string *why) {
  auto say = [&](const Twine &t) {
    if (why)
      *why = t.str();
  };
  std::string full = (module + "." + name).str();
  if (allowedSet().contains(full)) {
    say(weightsOnlySet().contains(full) ? "torch weights_only set"
                                        : "used by checkpoints");
    return Verdict::Allowed;
  }

  static const std::pair<const char *, const char *> dangerousNames[] = {
      {"builtins.eval", "evaluates Python code"},
      {"builtins.exec", "runs Python code"},
      {"builtins.compile", "compiles Python code"},
      {"builtins.__import__", "imports modules"},
      {"builtins.getattr", "reaches arbitrary attributes"},
      {"builtins.setattr", "writes arbitrary attributes"},
      {"builtins.delattr", "deletes attributes"},
      {"builtins.open", "opens files"},
      {"builtins.input", "reads stdin"},
      {"builtins.breakpoint", "starts a debugger"},
      {"builtins.globals", "interpreter state"},
      {"builtins.locals", "interpreter state"},
      {"builtins.vars", "interpreter state"},
      {"builtins.help", "runs a pager"},
      {"builtins.exit", "exits"},
      {"builtins.quit", "exits"},
      {"builtins.type", "creates classes"},
      {"operator.attrgetter", "reaches arbitrary attributes"},
      {"operator.methodcaller", "calls arbitrary methods"},
      {"_operator.attrgetter", "reaches arbitrary attributes"},
      {"_operator.methodcaller", "calls arbitrary methods"},
      {"torch.load", "nested torch.load"},
      {"torch.serialization.load", "nested torch.load"},
      {"torch.storage._load_from_bytes", "nested torch.load"},
      {"numpy.load", "nested load (pickles with allow_pickle)"},
      {"numpy.lib.npyio.load", "nested load (pickles with allow_pickle)"},
      {"joblib.load", "nested unpickling"},
      {"joblib.numpy_pickle.load", "nested unpickling"},
      {"pandas.read_pickle", "nested unpickling"},
      {"codecs.open", "opens files"},
  };
  for (auto &[n, reason] : dangerousNames)
    if (full == n) {
      say(reason);
      return Verdict::Dangerous;
    }

  if (hasDunderPart(module) || hasDunderPart(name)) {
    // __main__ classes are the saving script's own: unknown, not walking.
    if (module == "__main__" && !hasDunderPart(name)) {
      say("class of the saving script");
      return Verdict::Unknown;
    }
    say("dunder attribute walk (reaches __globals__, __subclasses__, ...)");
    return Verdict::Dangerous;
  }

  static const std::pair<const char *, const char *> dangerousModules[] = {
      {"os", "runs commands / touches files"},
      {"posix", "os functions"},
      {"nt", "os functions"},
      {"subprocess", "runs commands"},
      {"pty", "runs commands"},
      {"sys", "interpreter state"},
      {"shutil", "file operations"},
      {"tempfile", "file operations"},
      {"pathlib", "file operations"},
      {"io", "file operations"},
      {"_io", "file operations"},
      {"fileinput", "file operations"},
      {"socket", "network"},
      {"socketserver", "network"},
      {"ssl", "network"},
      {"requests", "network"},
      {"urllib", "network"},
      {"urllib3", "network"},
      {"http", "network"},
      {"ftplib", "network"},
      {"smtplib", "network"},
      {"telnetlib", "network"},
      {"xmlrpc", "network"},
      {"asyncio", "network / subprocesses"},
      {"webbrowser", "opens URLs (runs a browser command)"},
      {"ctypes", "native code"},
      {"_ctypes", "native code"},
      {"cffi", "native code"},
      {"runpy", "runs Python code"},
      {"importlib", "imports modules"},
      {"imp", "imports modules"},
      {"zipimport", "imports modules"},
      {"pkgutil", "imports modules"},
      {"site", "imports modules"},
      {"code", "runs Python code"},
      {"codeop", "compiles Python code"},
      {"types", "builds functions and code objects"},
      {"marshal", "loads code objects"},
      {"pickle", "nested unpickling"},
      {"_pickle", "nested unpickling"},
      {"dill", "nested unpickling"},
      {"cloudpickle", "nested unpickling"},
      {"shelve", "nested unpickling"},
      {"multiprocessing", "processes"},
      {"threading", "threads"},
      {"_thread", "threads"},
      {"signal", "signals"},
      {"pdb", "runs Python code"},
      {"bdb", "runs Python code"},
      {"timeit", "runs Python code"},
      {"cProfile", "runs Python code"},
      {"profile", "runs Python code"},
      {"trace", "runs Python code"},
      {"pydoc", "runs a pager command"},
      {"platform", "runs commands"},
      {"logging.config", "listen() runs received config"},
      {"idlelib", "runs Python code"},
      {"tkinter", "GUI / runs Tcl"},
      {"_tkinter", "GUI / runs Tcl"},
      {"sqlite3", "writes files"},
      {"dbm", "writes files"},
      {"ensurepip", "installs packages"},
      {"pip", "installs packages"},
      {"setuptools", "builds and installs packages"},
      {"distutils", "builds packages"},
      {"venv", "creates environments"},
      {"gc", "interpreter internals"},
      {"inspect", "interpreter internals"},
      {"torch.hub", "downloads and runs code"},
      {"torch.package", "loads packaged code"},
      {"torch.utils.cpp_extension", "compiles native code"},
      {"torch._inductor", "compiles and runs code"},
      {"torch._dynamo", "compiles code"},
      {"torch.distributed", "network"},
      {"torch.jit", "loads TorchScript"},
      {"numpy.testing", "runstring() executes code"},
      {"numpy.f2py", "compiles native code"},
      {"numpy.distutils", "compiles native code"},
  };
  for (auto &[m, reason] : dangerousModules)
    if (inModule(module, m)) {
      say(Twine(m) + ": " + reason);
      return Verdict::Dangerous;
    }

  // Classes from libraries whose objects checkpoints carry (instantiated
  // with __new__ and a state, no code of their own beyond __setstate__).
  if ((inModule(module, "sklearn") || inModule(module, "torch.nn.modules")) &&
      isClassName(name)) {
    say("library class");
    return Verdict::Allowed;
  }
  if (inModule(module, "numpy.dtypes") && isClassName(name) &&
      StringRef(name).ends_with("DType")) {
    say("numpy dtype class");
    return Verdict::Allowed;
  }
  say("not in the allowed list");
  return Verdict::Unknown;
}

std::string globalName(const Value &g) {
  if (g.kind == Value::Kind::Ext)
    return formatv("<extension {0}>", g.i).str();
  if (!g.resolved || (g.kind != Value::Kind::Global &&
                      g.kind != Value::Kind::Module))
    return "<unresolved>";
  if (g.kind == Value::Kind::Module)
    return g.module;
  return g.module + "." + g.name;
}

const Value *calleeGlobal(const Value &call) {
  const Value *c = call.callee.get();
  if (c && c->kind == Value::Kind::Call && c->folded)
    c = c->folded.get();
  if (c && c->kind == Value::Kind::Global && c->resolved)
    return c;
  return nullptr;
}

PickleReport analyzePickle(const DecodedPickle &p, const Evaluation &e) {
  PickleReport r;
  std::map<std::string, size_t> index;
  auto entry = [&](const std::string &name, const Value *g) -> CalleeReport & {
    auto it = index.find(name);
    if (it != index.end())
      return r.callees[it->second];
    CalleeReport c;
    c.name = name;
    if (g && g->kind == Value::Kind::Global && g->resolved) {
      c.verdict = classifyGlobal(g->module, g->name, &c.why);
      c.weightsOnly = weightsOnlyAllows(g->module, g->name);
    } else if (g && g->kind == Value::Kind::Ext) {
      c.verdict = Verdict::Unknown;
      c.why = "copyreg extension code (the registry is empty unless the "
              "loading program registers codes)";
    } else {
      c.verdict = Verdict::Dangerous;
      c.why = "the imported name is computed at load time and not a "
              "constant: anything can be imported";
    }
    if (g && g->via) {
      Value call = *g->via; // the call itself, not what it folds to
      call.folded = nullptr;
      c.via = valueExpr(call, PrintOptions{80, 8, true, 2000});
    }
    index[name] = r.callees.size();
    r.callees.push_back(std::move(c));
    return r.callees.back();
  };

  for (const ImportSite &s : e.imports) {
    CalleeReport &c = entry(globalName(*s.global), s.global.get());
    ++c.imports;
    if (c.calls == 0 && c.offsets.size() < 16)
      c.offsets.push_back(s.offset);
  }

  for (const ValueRef &call : e.calls) {
    const Value *g = calleeGlobal(*call);
    std::string name;
    if (g) {
      name = globalName(*g);
    } else {
      const Value *c = call->callee.get();
      if (c && (c->kind == Value::Kind::Ext ||
                (c->kind == Value::Kind::Global && !c->resolved))) {
        g = c;
        name = globalName(*c);
      } else {
        // Calling something that is no import: the result of another call,
        // a constant, an unknown value.
        std::string what =
            c ? valueExpr(*c, PrintOptions{80, 8, true, 400}) : "<nothing>";
        r.reasons.push_back(
            {call->offset, Severity::Warning,
             "calls a value that is not an imported name: " + what});
        if (r.verdict < Verdict::Unknown)
          r.verdict = Verdict::Unknown;
        continue;
      }
    }
    CalleeReport &c = entry(name, g);
    if (c.calls == 0)
      c.offsets.clear();
    ++c.calls;
    if (c.offsets.size() < 16)
      c.offsets.push_back(call->offset);
    if (!call->reachable)
      c.resultDiscarded = true;
    if (c.argSamples.size() < 3) {
      std::string a;
      if (call->args)
        a = valueExpr(*call->args, PrintOptions{80, 8, true, 2000});
      if (call->kwargs)
        a += " **" + valueExpr(*call->kwargs, PrintOptions{80, 8, true, 2000});
      c.argSamples.push_back(a);
    }
  }

  for (uint64_t off : e.buildOnGlobal)
    r.reasons.push_back({off, Severity::Error,
                         "BUILD on an imported object: writes attributes of "
                         "a class or module (monkey-patching on load)"});
  if (!e.buildOnGlobal.empty())
    r.verdict = Verdict::Dangerous;

  for (const CalleeReport &c : r.callees)
    r.verdict = std::max(r.verdict, c.verdict);
  // What follows a decoding error is not seen: other parsers may read on.
  if (!p.complete) {
    r.reasons.push_back({p.end, Severity::Warning,
                         "decoding stopped early: the rest of the stream is "
                         "not analyzed"});
    r.verdict = std::max(r.verdict, Verdict::Unknown);
  }

  // weights_only: every global in its set; no INST/OBJ/EXT opcodes.
  for (const PickleOp &op : p.ops) {
    if (op.code == 'i' || op.code == 'o' || op.code == 0x82 ||
        op.code == 0x83 || op.code == 0x84) {
      r.weightsOnlyLoads = false;
      r.weightsOnlyReject =
          formatv("opcode {0} at 0x{1:x-}", opcodeName(op.code), op.offset)
              .str();
      break;
    }
  }
  if (r.weightsOnlyLoads) {
    for (const ImportSite &s : e.imports) {
      const Value &g = *s.global;
      if (g.kind == Value::Kind::Global && g.resolved && !g.via &&
          weightsOnlyAllows(g.module, g.name))
        continue;
      r.weightsOnlyLoads = false;
      r.weightsOnlyReject = formatv("{0} at 0x{1:x-}", globalName(g), s.offset);
      break;
    }
  }

  std::stable_sort(r.callees.begin(), r.callees.end(),
                   [](const CalleeReport &a, const CalleeReport &b) {
                     if (a.verdict != b.verdict)
                       return a.verdict > b.verdict;
                     uint64_t ao = a.offsets.empty() ? 0 : a.offsets[0];
                     uint64_t bo = b.offsets.empty() ? 0 : b.offsets[0];
                     return ao < bo;
                   });
  return r;
}

} // namespace kraftwerk::ml
