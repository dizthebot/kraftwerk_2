//===- ModelTools.cpp - Agent tools for ML model sessions -----------------===//

#include "kraftwerk/Service/ModelTools.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/raw_ostream.h"

using namespace kraftwerk::service;
using namespace kraftwerk::ml;
namespace json = llvm::json;
using llvm::formatv;
using llvm::StringRef;

namespace {

json::Object prop(const char *type, const char *desc) {
  return json::Object{{"type", type}, {"description", desc}};
}

json::Object
schema(std::initializer_list<std::pair<const char *, json::Object>> props,
       std::initializer_list<const char *> req) {
  json::Object p;
  for (auto &[k, v] : props)
    p[k] = json::Object(v);
  json::Array r;
  for (const char *k : req)
    r.push_back(k);
  return json::Object{{"type", "object"},
                      {"properties", std::move(p)},
                      {"required", std::move(r)}};
}

std::string capture(llvm::function_ref<void(llvm::raw_ostream &)> f) {
  std::string s;
  llvm::raw_string_ostream os(s);
  f(os);
  return s;
}

/// Lines of `text` containing `filter` (case-insensitive); all if empty.
std::string filterLines(StringRef text, StringRef filter) {
  if (filter.empty())
    return text.str();
  std::string out, f = filter.lower();
  for (StringRef rest = text; !rest.empty();) {
    auto [line, tail] = rest.split('\n');
    rest = tail;
    if (StringRef(line.lower()).contains(f))
      out += line.str() + "\n";
  }
  return out.empty() ? "(no matching lines)\n" : out;
}

const ModelFile::ChatTemplate *findTemplate(const ModelFile &m,
                                            StringRef name) {
  for (const ModelFile::ChatTemplate &t : m.templates)
    if (name.empty() || t.name == name)
      return &t;
  return nullptr;
}

std::string templateNames(const ModelFile &m) {
  std::string s;
  for (const ModelFile::ChatTemplate &t : m.templates)
    s += (s.empty() ? "" : ", ") + t.name;
  return s;
}

std::string hexdump(llvm::ArrayRef<uint8_t> d, uint64_t offset, uint64_t len) {
  len = std::min<uint64_t>(len, 4096);
  if (offset >= d.size())
    return "error: offset past the end of the file";
  len = std::min<uint64_t>(len, d.size() - offset);
  std::string out;
  for (uint64_t p = offset; p < offset + len; p += 16) {
    out += formatv("{0:x-8}  ", p).str();
    std::string ascii;
    for (uint64_t k = 0; k < 16; ++k) {
      if (p + k < offset + len) {
        uint8_t b = d[p + k];
        out += formatv("{0:x-2} ", b).str();
        ascii.push_back(b >= 0x20 && b < 0x7f ? char(b) : '.');
      } else {
        out += "   ";
      }
    }
    out += " " + ascii + "\n";
  }
  return out;
}

} // namespace

json::Array kraftwerk::service::modelToolSchemas() {
  auto mk = [](const char *name, const char *desc, json::Object params) {
    return json::Object{{"type", "function"},
                        {"function", json::Object{{"name", name},
                                                  {"description", desc},
                                                  {"parameters",
                                                   std::move(params)}}}};
  };
  json::Array arr;
  arr.push_back(mk("model_info",
                   "Overview of the model file: format, container entries, "
                   "pickles, GGUF summary, verdict and all findings.",
                   schema({}, {})));
  arr.push_back(mk(
      "pickle_disasm",
      "Disassemble a pickle (file offset, stack depth, '!' on opcodes that "
      "import or call, the opcode and its argument).",
      schema({{"pickle", prop("string", "pickle name or 1-based index "
                                        "(default: the first)")},
              {"from_offset", prop("integer", "start at this file offset")},
              {"max_lines", prop("integer", "at most this many lines "
                                            "(default 400)")}},
             {})));
  arr.push_back(mk(
      "pickle_eval",
      "Static evaluation of a pickle as pseudo-Python: the imports, calls "
      "and the object the load returns. Nothing is executed.",
      schema({{"pickle", prop("string", "pickle name or 1-based index")}},
             {})));
  arr.push_back(mk(
      "pickle_calls",
      "Imports and calls of a pickle with verdicts (allowed, unknown, "
      "dangerous), offsets, sample arguments and the weights_only check.",
      schema({{"pickle", prop("string", "pickle name or 1-based index "
                                        "(default: all)")}},
             {})));
  arr.push_back(mk("gguf_validate",
                   "Every finding of the GGUF validator (header, metadata, "
                   "tensor layout as llama.cpp expects it, consistency, "
                   "tokens).",
                   schema({}, {})));
  arr.push_back(mk(
      "gguf_metadata", "GGUF metadata keys with offsets, types and values.",
      schema({{"filter", prop("string", "substring of the key")},
              {"max_items", prop("integer", "array elements shown (default 8)")},
              {"max_string", prop("integer", "characters per string "
                                             "(default 200)")}},
             {})));
  arr.push_back(mk("gguf_tensors",
                   "GGUF tensors: name, shape, ggml type, bytes, file "
                   "offset, bits per weight.",
                   schema({{"filter", prop("string", "substring of the name")}},
                          {})));
  arr.push_back(mk("gguf_structure",
                   "GGUF model structure: layers, tensors outside the "
                   "layers, quantization mix, per-layer type mix.",
                   schema({}, {})));
  arr.push_back(mk("gguf_tokenizer",
                   "GGUF tokenizer: model, token counts, special and added "
                   "tokens, suspicious tokens.",
                   schema({}, {})));
  arr.push_back(mk("template_text", "The text of a chat template.",
                   schema({{"name", prop("string", "template name (default: "
                                                   "the default template)")}},
                          {})));
  arr.push_back(mk(
      "template_lint",
      "Lint a chat template: sandbox escapes (dunder access, names built "
      "from pieces, attr filter), gadgets, loads, text it always emits, "
      "syntax errors, known-template hash.",
      schema({{"name", prop("string", "template name (default: all)")}}, {})));
  arr.push_back(mk(
      "template_ast", "The syntax tree of a chat template (Jinja parser).",
      schema({{"name", prop("string", "template name (default: the "
                                      "default template)")}},
             {})));
  arr.push_back(mk(
      "torchscript_code",
      "TorchScript archives: the code in code/ (it runs: __setstate__ while "
      "loading, forward when used). Without 'file': files, classes, "
      "__setstate__ methods and every operator, class and name the code "
      "uses with a verdict. With 'file': that file's text with line numbers.",
      schema({{"file", prop("string", "code file relative to code/, e.g. "
                                      "__torch__/a/b.py")},
              {"from_line", prop("integer", "first line (default 1)")},
              {"max_lines", prop("integer", "at most this many lines "
                                            "(default 400)")},
              {"grep", prop("string", "only lines containing this text")}},
             {})));
  arr.push_back(mk(
      "keras_config",
      "Keras models (.keras, legacy .h5): layers, Lambda layers with the "
      "names their code uses, and every module attribute the config makes "
      "Keras import, with verdicts. With 'grep': matching lines of the "
      "pretty-printed config instead.",
      schema({{"grep", prop("string", "only config lines containing this "
                                      "text")}},
             {})));
  arr.push_back(mk(
      "keras_lambdas",
      "Keras Lambda layers: each function's marshaled Python bytecode "
      "disassembled (Python 3.14; other versions: names, locals and "
      "constants), with a verdict.",
      schema({{"layer", prop("string", "only the Lambda layer with this "
                                       "name")}},
             {})));
  arr.push_back(mk(
      "onnx_graph",
      "ONNX models: the graph as text, one line per node (outputs = "
      "domain.OpType 'name'(inputs) {attributes} @file offset), subgraphs "
      "indented, local functions after it.",
      schema({{"grep", prop("string", "only lines containing this text")},
              {"from_line", prop("integer", "first line (default 1)")},
              {"max_lines", prop("integer", "at most this many lines "
                                            "(default 400)")}},
             {})));
  arr.push_back(mk(
      "tensor_list",
      "Tensors of any model file (safetensors, PyTorch state dicts by name, "
      "GGUF): name, dtype, shape, file offset and bytes.",
      schema({{"filter", prop("string", "substring of the name")}}, {})));
  arr.push_back(mk(
      "tensor_stats",
      "Value statistics of tensors read from the file: min, max, mean, "
      "standard deviation, zero/NaN/Inf counts (F64/F32/F16/BF16/FP8, "
      "integers, GGUF Q8_0).",
      schema({{"filter", prop("string", "substring of the name (default: "
                                        "all)")},
              {"max_tensors", prop("integer", "at most this many tensors "
                                              "(default 50)")}},
             {})));
  arr.push_back(mk("hexdump", "Hex dump of file bytes.",
                   schema({{"offset", prop("integer", "file offset")},
                           {"length", prop("integer", "bytes (default 256, "
                                                      "at most 4096)")}},
                          {"offset"})));
  return arr;
}

std::string kraftwerk::service::runModelTool(ModelToolContext &ctx,
                                             StringRef name,
                                             StringRef argumentsJson) {
  auto parsed = json::parse(argumentsJson.empty() ? "{}" : argumentsJson);
  if (!parsed) {
    llvm::consumeError(parsed.takeError());
    return "error: invalid JSON arguments";
  }
  const json::Object *a = parsed->getAsObject();
  if (!a)
    return "error: arguments must be a JSON object";
  const ModelSession &s = ctx.session;
  const ModelFile &m = s.file();
  auto str = [&](const char *k) {
    if (auto v = a->getString(k))
      return v->str();
    if (auto n = a->getInteger(k))
      return std::to_string(*n);
    return std::string();
  };
  auto num = [&](const char *k, int64_t def) {
    if (auto n = a->getInteger(k))
      return *n;
    if (auto v = a->getString(k)) {
      int64_t x;
      if (!StringRef(*v).getAsInteger(0, x))
        return x;
    }
    return def;
  };
  auto needGguf = [&]() -> std::string {
    return m.gguf ? "" : "error: not a GGUF file (format: " + m.format + ")";
  };

  if (name == "model_info")
    return capture([&](llvm::raw_ostream &os) { printModelSummary(m, os); });

  if (name == "pickle_disasm" || name == "pickle_eval") {
    if (m.pickles.empty())
      return "error: the file holds no pickle (format: " + m.format + ")";
    int idx = s.findPickle(str("pickle"));
    if (idx < 0)
      return "error: no pickle " + str("pickle");
    const PickleUnit &u = m.pickles[idx];
    std::string head = "# " + u.name +
                       (u.offsetNote.empty() ? "" : " (" + u.offsetNote + ")") +
                       "\n";
    if (name == "pickle_eval") {
      PrintOptions po;
      return head + capture([&](llvm::raw_ostream &os) {
               printPseudoPython(u.eval, os, po);
             });
    }
    std::string text = capture([&](llvm::raw_ostream &os) {
      printDisassembly(u.pickle, &u.eval, os);
    });
    int64_t from = num("from_offset", -1);
    int64_t maxLines = std::max<int64_t>(1, num("max_lines", 400));
    std::string out;
    int64_t shown = 0, total = 0;
    bool started = from < 0;
    for (StringRef rest = text; !rest.empty();) {
      auto [line, tail] = rest.split('\n');
      rest = tail;
      if (!started) {
        uint64_t off;
        StringRef hex = line.take_while(llvm::isHexDigit);
        if (hex.size() >= 8 && !hex.getAsInteger(16, off) &&
            int64_t(off) >= from)
          started = true;
        else
          continue;
      }
      ++total;
      if (shown < maxLines) {
        out += line.str() + "\n";
        ++shown;
      }
    }
    if (total > shown)
      out += formatv("[{0} more lines; continue with from_offset]\n",
                     total - shown)
                 .str();
    return head + out;
  }

  if (name == "pickle_calls") {
    if (m.pickles.empty())
      return "error: the file holds no pickle (format: " + m.format + ")";
    std::string which = str("pickle");
    if (which.empty())
      return capture([&](llvm::raw_ostream &os) { printModelCalls(m, os); });
    int idx = s.findPickle(which);
    if (idx < 0)
      return "error: no pickle " + which;
    return capture(
        [&](llvm::raw_ostream &os) { printPickleCalls(m.pickles[idx], os); });
  }

  if (name == "gguf_validate") {
    if (auto e = needGguf(); !e.empty())
      return e;
    const GgufFile &g = *m.gguf;
    if (g.findings.empty())
      return formatv("no findings: GGUF v{0}, {1} keys, {2} tensors, all "
                     "consistent\n",
                     g.version, g.kv.size(), g.tensors.size())
          .str();
    std::string out;
    for (const Finding &f : g.findings)
      out += formatv("0x{0:x-} {1}: {2}\n", f.offset,
                     severityName(f.severity), f.message)
                 .str();
    return out;
  }
  if (name == "gguf_metadata") {
    if (auto e = needGguf(); !e.empty())
      return e;
    size_t maxItems = std::max<int64_t>(0, num("max_items", 8));
    size_t maxString = std::max<int64_t>(8, num("max_string", 200));
    std::string f = StringRef(str("filter")).lower();
    std::string out;
    for (const GgufKV &e : m.gguf->kv) {
      if (!f.empty() && !StringRef(StringRef(e.key).lower()).contains(f))
        continue;
      const GgufValue &v = e.value;
      std::string type = ggufTypeName(v.type);
      if (v.type == uint32_t(GgufType::Array))
        type = formatv("[{0} x {1}]", v.count, ggufTypeName(v.elemType)).str();
      out += formatv("0x{0:x-} {1} ({2}) = {3}\n", e.offset, e.key, type,
                     ggufValueText(v, maxItems, maxString))
                 .str();
    }
    return out.empty() ? "(no matching keys)\n" : out;
  }
  if (name == "gguf_tensors") {
    if (auto e = needGguf(); !e.empty())
      return e;
    return filterLines(capture([&](llvm::raw_ostream &os) {
                         printGgufTensors(*m.gguf, os);
                       }),
                       str("filter"));
  }
  if (name == "gguf_structure" || name == "gguf_tokenizer") {
    if (auto e = needGguf(); !e.empty())
      return e;
    return capture([&](llvm::raw_ostream &os) {
      if (name == "gguf_structure")
        printGgufStructure(*m.gguf, os);
      else
        printGgufTokenizer(*m.gguf, os);
    });
  }

  if (name == "template_text" || name == "template_lint" ||
      name == "template_ast") {
    if (m.templates.empty())
      return m.gguf ? "the file has no chat template\n"
                    : "error: chat templates are in GGUF files only";
    std::string which = str("name");
    if (name == "template_lint" && which.empty()) {
      std::string out;
      for (const ModelFile::ChatTemplate &t : m.templates)
        out += "# template " + t.name + "\n" +
               capture([&](llvm::raw_ostream &os) {
                 jinja::printLint(t.lint, os);
               });
      return out;
    }
    const ModelFile::ChatTemplate *t = findTemplate(m, which);
    if (!t)
      return "error: no template " + which + " (templates: " +
             templateNames(m) + ")";
    if (name == "template_text")
      return t->text + (StringRef(t->text).ends_with("\n") ? "" : "\n");
    if (name == "template_lint")
      return capture(
          [&](llvm::raw_ostream &os) { jinja::printLint(t->lint, os); });
    return capture([&](llvm::raw_ostream &os) {
      jinja::dumpTemplate(jinja::parse(t->text), os);
    });
  }

  if (name == "torchscript_code") {
    if (!m.torchScript)
      return "error: not a TorchScript archive (format: " + m.format + ")";
    const ts::Report &r = *m.torchScript;
    std::string file = str("file");
    if (file.empty())
      return capture([&](llvm::raw_ostream &os) {
        ts::printReport(r, os, 200);
      });
    for (const ts::CodeFile &f : r.files) {
      if (f.name != file)
        continue;
      int64_t from = std::max<int64_t>(1, num("from_line", 1));
      int64_t max = std::max<int64_t>(1, num("max_lines", 400));
      std::string grep = str("grep"), out;
      llvm::SmallVector<StringRef, 0> lines;
      StringRef(f.text).split(lines, '\n');
      int64_t shown = 0;
      for (int64_t k = from - 1; k < int64_t(lines.size()) && shown < max; ++k) {
        if (!grep.empty() && !lines[k].contains(grep))
          continue;
        out += formatv("{0,6}  {1}\n", k + 1, lines[k]).str();
        ++shown;
      }
      return out.empty() ? "(no lines)\n"
                         : formatv("# code/{0}: {1} lines\n", f.name,
                                   lines.size())
                                   .str() +
                               out;
    }
    std::string names;
    for (size_t k = 0; k < r.files.size() && k < 40; ++k)
      names += (k ? ", " : "") + r.files[k].name;
    return "error: no code file " + file + " (files: " + names + ")";
  }
  if (name == "keras_config" || name == "keras_lambdas") {
    if (!m.keras)
      return "error: not a Keras model (format: " + m.format + ")";
    const keras::Report &r = *m.keras;
    if (name == "keras_config") {
      std::string grep = str("grep");
      if (grep.empty())
        return capture([&](llvm::raw_ostream &os) { keras::printReport(r, os); });
      std::string out;
      llvm::SmallVector<StringRef, 0> lines;
      StringRef(r.config).split(lines, '\n');
      for (size_t k = 0; k < lines.size(); ++k)
        if (lines[k].contains(grep))
          out += formatv("{0,6}  {1}\n", k + 1, lines[k]).str();
      return out.empty() ? "(no lines)\n" : out;
    }
    std::string layer = str("layer");
    keras::Report sub = r;
    if (!layer.empty()) {
      sub.lambdas.clear();
      for (const keras::Lambda &l : r.lambdas)
        if (l.layer == layer)
          sub.lambdas.push_back(l);
      if (sub.lambdas.empty())
        return "error: no Lambda layer " + layer;
    }
    return capture([&](llvm::raw_ostream &os) { keras::printLambdas(sub, os); });
  }
  if (name == "onnx_graph") {
    if (!m.onnx)
      return "error: not an ONNX model (format: " + m.format + ")";
    std::string text = capture(
        [&](llvm::raw_ostream &os) { onnx::printGraph(*m.onnx, os); });
    int64_t from = std::max<int64_t>(1, num("from_line", 1));
    int64_t max = std::max<int64_t>(1, num("max_lines", 400));
    std::string grep = str("grep"), out;
    llvm::SmallVector<StringRef, 0> lines;
    StringRef(text).split(lines, '\n');
    int64_t shown = 0;
    for (int64_t k = from - 1; k < int64_t(lines.size()) && shown < max; ++k) {
      if (lines[k].empty() || (!grep.empty() && !lines[k].contains(grep)))
        continue;
      out += formatv("{0,6}  {1}\n", k + 1, lines[k]).str();
      ++shown;
    }
    return out.empty() ? "(no lines)\n" : out;
  }
  if (name == "tensor_list" || name == "tensor_stats") {
    std::vector<TensorInfo> all = modelTensors(m), sel;
    std::string filter = str("filter");
    for (TensorInfo &t : all)
      if (filter.empty() || StringRef(t.name).contains(filter))
        sel.push_back(std::move(t));
    if (sel.empty())
      return all.empty() ? "the file has no tensors this tool reads (format: " +
                               m.format + ")\n"
                         : "(no tensor matches)\n";
    size_t total = sel.size();
    if (name == "tensor_stats") {
      size_t max = size_t(std::max<int64_t>(1, num("max_tensors", 50)));
      if (sel.size() > max)
        sel.resize(max);
    }
    std::string out = capture([&](llvm::raw_ostream &os) {
      printTensors(s.bytes(), sel, name == "tensor_stats", os);
    });
    if (sel.size() < total)
      out += formatv("({0} more tensors match; raise max_tensors or narrow "
                     "the filter)\n",
                     total - sel.size())
                 .str();
    return out;
  }

  if (name == "hexdump") {
    int64_t off = num("offset", -1);
    if (off < 0)
      return "error: missing offset";
    return hexdump(s.bytes(), uint64_t(off),
                   uint64_t(std::max<int64_t>(1, num("length", 256))));
  }
  return "error: unknown tool " + name.str();
}

std::string kraftwerk::service::modelAgentSystemPrompt(ModelSession &session) {
  const ModelFile &m = session.file();
  std::string what;
  if (m.gguf)
    what = formatv("GGUF v{0}, architecture {1}, {2} tensors, {3} metadata "
                   "keys, {4} chat templates",
                   m.gguf->version, m.gguf->architecture(),
                   m.gguf->tensors.size(), m.gguf->kv.size(),
                   m.templates.size())
               .str();
  else if (m.torchScript)
    what = formatv("{0}, {1} pickles, {2} code files ({3} lines)", m.format,
                   m.pickles.size(), m.torchScript->files.size(),
                   m.torchScript->lines)
               .str();
  else
    what = formatv("{0}, {1} pickles, {2} tensors", m.format,
                   m.pickles.size(), m.tensors.size())
               .str();
  return formatv(
             "You are a security analyst inside Kraftwerk Studio examining an "
             "ML model file ({0}: {1}; verdict {2}). Nothing in the file is "
             "ever executed: pickles are evaluated statically, chat templates "
             "are parsed, not rendered. Decide whether loading the file is "
             "safe and explain why, citing file offsets. Use model_info first, "
             "then pickle_calls, pickle_eval and pickle_disasm for pickles; "
             "gguf_validate, gguf_metadata, gguf_tensors, gguf_structure, "
             "gguf_tokenizer and template_lint/template_text/template_ast "
             "for GGUF files; torchscript_code for the code of TorchScript "
             "archives; onnx_graph for ONNX models; keras_config and "
             "keras_lambdas for Keras models; tensor_list and "
             "tensor_stats for tensors of any "
             "format; hexdump for raw bytes.",
             session.name(), what, verdictName(m.verdict))
      .str();
}
