//===- Keras.cpp - Keras model configs: Lambda code, imports --------------===//

#include "kraftwerk/ML/Keras.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Base64.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"

#include <cstring>
#include <functional>
#include <map>

using namespace llvm;

namespace kraftwerk::ml::keras {

namespace {

/// Modules a Keras config names for its own classes.
bool kerasModule(StringRef m) {
  for (const char *p : {"keras", "tf_keras", "tensorflow", "keras_hub",
                        "keras_nlp", "keras_cv", "tf"})
    if (m == p || m.starts_with((Twine(p) + ".").str()))
      return true;
  return false;
}

class Walker {
public:
  Walker(Report &r, uint64_t offset) : r(r), offset(offset) {}
  void walk(const json::Value &v, const std::string &path, unsigned depth);

private:
  Report &r;
  uint64_t offset;
  std::string lambdaLayer; ///< Name of the Lambda layer being walked.

  void finding(Severity s, std::string msg) {
    r.findings.push_back({offset, s, std::move(msg)});
  }
  void lambda(const json::Value &code, const std::string &path,
              const std::string &layer);
  void ref(const std::string &path, StringRef module, StringRef name,
           StringRef kind);
};

void Walker::lambda(const json::Value &code, const std::string &path,
                    const std::string &layer) {
  Lambda l;
  l.path = path;
  l.layer = layer;
  auto text = code.getAsString();
  if (!text) {
    l.error = "the function is not a base64 string";
  } else {
    std::string clean;
    for (char c : *text)
      if (!isspace(uint8_t(c)))
        clean += c;
    std::vector<char> raw;
    if (Error e = decodeBase64(clean, raw)) {
      l.error = "not valid base64: " + toString(std::move(e));
    } else {
      l.codeBytes = raw.size();
      py::ObjRef o;
      std::string err;
      ArrayRef<uint8_t> bytes(reinterpret_cast<const uint8_t *>(raw.data()),
                              raw.size());
      if (!py::unmarshal(bytes, o, err))
        l.error = "marshal data does not decode: " + err;
      else if (o->kind != py::Obj::CodeObj)
        l.error = "marshal data is not a code object: " + py::repr(*o);
      else {
        l.code = o;
        l.report = py::judge(*o->code);
      }
    }
  }
  Verdict v = l.code ? l.report.verdict : Verdict::Unknown;
  std::string why =
      l.code ? (l.report.reasons.empty()
                    ? "Python code: runs when the model is called"
                    : "Python code that " + join(l.report.reasons, ", "))
             : l.error;
  finding(v == Verdict::Dangerous ? Severity::Error : Severity::Warning,
          "Lambda layer " + (layer.empty() ? "?" : "'" + layer + "'") +
              " (" + path + "): " + why +
              ". Keras 3 refuses to load it unless safe_mode=False; tf.keras "
              "and Keras 2 run it");
  r.verdict = std::max(r.verdict, v);
  r.lambdas.push_back(std::move(l));
}

void Walker::ref(const std::string &path, StringRef module, StringRef name,
                 StringRef kind) {
  Ref x;
  x.path = path;
  x.module = module.str();
  x.name = name.str();
  x.kind = kind.str();
  if (kind == "custom object") {
    x.verdict = Verdict::Unknown;
    x.why = "the loading program has to provide it (custom_objects or "
            "register_keras_serializable), or the load fails";
  } else if (kerasModule(module)) {
    x.verdict = Verdict::Allowed;
    x.why = "Keras' own";
  } else {
    x.verdict = classifyGlobal(module, name, &x.why);
    if (x.verdict == Verdict::Allowed && x.why.empty())
      x.why = "harmless";
    std::string msg = formatv("{0} {1}.{2} at {3}: Keras imports {1} and "
                              "takes {2} from it",
                              kind, module, name, path)
                          .str();
    if (!x.why.empty())
      msg += " (" + x.why + ")";
    msg += x.kind == "function"
               ? "; Keras before 3.9 does so even with safe_mode"
               : "";
    finding(x.verdict == Verdict::Dangerous ? Severity::Error
            : x.verdict == Verdict::Unknown ? Severity::Warning
                                            : Severity::Info,
            msg);
  }
  r.verdict = std::max(r.verdict, x.verdict);
  r.refs.push_back(std::move(x));
}

void Walker::walk(const json::Value &v, const std::string &path,
                  unsigned depth) {
  if (depth > 200) {
    finding(Severity::Error, "config nested more than 200 deep");
    return;
  }
  if (const json::Array *a = v.getAsArray()) {
    for (size_t k = 0; k < a->size(); ++k)
      walk((*a)[k], path + "[" + std::to_string(k) + "]", depth + 1);
    return;
  }
  const json::Object *o = v.getAsObject();
  if (!o)
    return;
  auto cls = o->getString("class_name");
  auto module = o->getString("module");
  const json::Value *config = o->get("config");
  const json::Object *cfg = config ? config->getAsObject() : nullptr;
  if (cls) {
    StringRef c = *cls;
    if (c == "__lambda__") {
      // Keras 3: {"class_name": "__lambda__", "config": {"code": ...}} or
      // {"config": {"value": [code, defaults, closure]}}.
      const json::Value *code = cfg ? cfg->get("code") : nullptr;
      if (!code && cfg)
        if (const json::Array *val = cfg->getArray("value"))
          if (!val->empty())
            code = &(*val)[0];
      if (code)
        lambda(*code, path, lambdaLayer);
    } else if (c == "function" && module && config && config->getAsString()) {
      ref(path, *module, *config->getAsString(), "function");
    } else if (module && !kerasModule(*module)) {
      ref(path, *module, c, "class");
    }
    if (auto reg = o->getString("registered_name"))
      if (reg->contains('>'))
        ref(path, reg->split('>').first, reg->split('>').second,
            "custom object");
    if (cfg && cfg->getString("name") && path.find("layers[") != std::string::npos &&
        c != "__lambda__" && c != "function")
      r.layers.push_back({path, cfg->getString("name")->str(), c.str(),
                          module ? module->str() : ""});
    if (c == "Lambda" && cfg) {
      std::string layer =
          cfg->getString("name") ? cfg->getString("name")->str() : "";
      const json::Value *fn = cfg->get("function");
      auto type = cfg->getString("function_type");
      // tf.keras 2: "function": [code, defaults, closure] with function_type
      // "lambda", or a name with function_type "function" and "module".
      // Keras 3: a __lambda__ object, found by the walk below.
      bool done = false;
      if (fn && fn->getAsArray() && !fn->getAsArray()->empty() &&
          (!type || *type == "lambda")) {
        lambda((*fn->getAsArray())[0], path + ".config.function", layer);
        done = true;
      } else if (fn && fn->getAsString() && type && *type == "function") {
        ref(path + ".config.function", cfg->getString("module").value_or(""),
            *fn->getAsString(), "function");
        done = true;
      }
      std::string outer = lambdaLayer;
      lambdaLayer = layer;
      for (const auto &kv : *o) {
        if (kv.first == "config" && done) {
          for (const auto &ckv : *cfg)
            if (ckv.first != "function")
              walk(ckv.second, path + ".config." + ckv.first.str(), depth + 1);
          continue;
        }
        walk(kv.second, path + "." + kv.first.str(), depth + 1);
      }
      lambdaLayer = outer;
      return;
    }
  }
  for (const auto &kv : *o)
    walk(kv.second, path + "." + kv.first.str(), depth + 1);
}

} // namespace

Report analyze(StringRef json, uint64_t offset, StringRef source) {
  Report r;
  r.source = source.str();
  auto parsed = json::parse(json);
  if (!parsed) {
    r.findings.push_back({offset, Severity::Error,
                          "config is not valid JSON: " +
                              toString(parsed.takeError())});
    r.verdict = Verdict::Unknown;
    return r;
  }
  if (const json::Object *o = parsed->getAsObject()) {
    if (auto v = o->getString("keras_version"))
      r.kerasVersion = v->str();
    if (auto v = o->getString("backend"))
      r.backend = v->str();
    if (auto v = o->getString("class_name"))
      r.modelClass = v->str();
  }
  Walker(r, offset).walk(*parsed, "$", 0);
  std::string pretty;
  raw_string_ostream os(pretty);
  os << formatv("{0:2}", *parsed);
  r.config = std::move(pretty);
  return r;
}

bool findHdf5Config(ArrayRef<uint8_t> d, uint64_t &offset, std::string &out) {
  StringRef s(reinterpret_cast<const char *>(d.data()), d.size());
  static const char *starts[] = {"{\"class_name\": \"", "{\"class_name\":\"",
                                 "{\"module\": \"keras"};
  size_t best = StringRef::npos;
  for (const char *p : starts)
    best = std::min(best, s.find(p));
  while (best != StringRef::npos) {
    // The balanced JSON object from here (strings respected).
    int depthCount = 0;
    bool inStr = false;
    size_t k = best;
    for (; k < s.size(); ++k) {
      char c = s[k];
      if (inStr) {
        if (c == '\\')
          ++k;
        else if (c == '"')
          inStr = false;
      } else if (c == '"') {
        inStr = true;
      } else if (c == '{') {
        ++depthCount;
      } else if (c == '}' && --depthCount == 0) {
        break;
      }
    }
    if (k < s.size()) {
      StringRef cand = s.slice(best, k + 1);
      if (auto v = json::parse(cand)) {
        const json::Object *o = v->getAsObject();
        // model_config, not training_config: it has a "config".
        if (o && o->get("config")) {
          offset = best;
          out = cand.str();
          return true;
        }
      } else {
        consumeError(v.takeError());
      }
    }
    size_t nextPos = StringRef::npos;
    for (const char *p : starts)
      nextPos = std::min(nextPos, s.find(p, best + 1));
    best = nextPos;
  }
  return false;
}

void printReport(const Report &r, raw_ostream &os) {
  os << "config: " << r.source;
  if (!r.modelClass.empty())
    os << ", model " << r.modelClass;
  if (!r.kerasVersion.empty())
    os << ", keras " << r.kerasVersion;
  if (!r.backend.empty())
    os << ", backend " << r.backend;
  os << "\n";
  std::map<std::string, unsigned> hist;
  for (const Layer &l : r.layers)
    ++hist[l.className];
  std::string mix;
  for (auto &[k, v] : hist)
    mix += formatv("{0}{1} x{2}", mix.empty() ? "" : ", ", k, v).str();
  os << "layers: " << r.layers.size() << (mix.empty() ? "" : " (" + mix + ")")
     << "\n";
  os << "lambda layers: " << r.lambdas.size() << "\n";
  for (const Lambda &l : r.lambdas) {
    os << "  " << (l.layer.empty() ? "?" : l.layer) << " at " << l.path
       << ": ";
    if (!l.code) {
      os << l.error << "\n";
      continue;
    }
    os << l.codeBytes << " bytes marshaled, Python "
       << py::guessVersion(*l.code->code) << ", "
       << verdictName(l.report.verdict) << "\n";
    os << "    names: " << join(l.report.names, ", ") << "\n";
    if (!l.report.reasons.empty())
      os << "    why: " << join(l.report.reasons, ", ") << "\n";
  }
  unsigned outside = 0;
  for (const Ref &x : r.refs)
    outside += x.verdict != Verdict::Allowed || !kerasModule(x.module);
  os << "imports outside Keras: " << outside << "\n";
  for (const Ref &x : r.refs)
    if (x.verdict != Verdict::Allowed || !kerasModule(x.module))
      os << formatv("  {0,-9} {1} {2}.{3} at {4}{5}\n", verdictName(x.verdict),
                    x.kind, x.module, x.name, x.path,
                    x.why.empty() ? "" : " (" + x.why + ")");
}

void printLambdas(const Report &r, raw_ostream &os) {
  if (r.lambdas.empty())
    os << "no Lambda layers\n";
  for (const Lambda &l : r.lambdas) {
    os << "# Lambda " << (l.layer.empty() ? "?" : l.layer) << " (" << l.path
       << ")\n";
    if (!l.code) {
      os << l.error << "\n\n";
      continue;
    }
    py::disassemble(*l.code->code, os);
    os << "verdict: " << verdictName(l.report.verdict);
    if (!l.report.reasons.empty())
      os << " (" << join(l.report.reasons, ", ") << ")";
    os << "\n\n";
  }
}

} // namespace kraftwerk::ml::keras
