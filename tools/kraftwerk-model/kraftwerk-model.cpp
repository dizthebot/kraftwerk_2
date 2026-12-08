//===- kraftwerk-model.cpp - ML model file analysis driver ----------------===//
//
// Opens pickles, PyTorch checkpoints, NumPy and joblib files and reports
// what loading them would import and call. Nothing is executed.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/ModelFile.h"
#include "kraftwerk/Support/Copyright.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;
using namespace kraftwerk::ml;

static cl::opt<std::string> inputFile(cl::Positional, cl::desc("<model file>"),
                                      cl::Required);
static cl::opt<std::string> emitOpt(
    "emit",
    cl::desc("summary | calls | python | disasm | ops (canonical opcode "
             "list, for cross-checks with pickletools) | metadata | tensors "
             "| structure | tokenizer | template | lint | ast (GGUF) | code "
             "(TorchScript code report; with --code-file the file's text) | "
             "tensors (any format) | stats (tensors with value statistics) | "
             "graph (ONNX) | lambdas | config (Keras)"),
    cl::init("summary"));
static cl::opt<std::string> pickleOpt(
    "pickle",
    cl::desc("only the pickle with this name or 1-based index (see summary)"));
static cl::opt<unsigned> maxString(
    "max-string", cl::desc("cut strings and bytes after this many characters"),
    cl::init(200));
static cl::opt<bool> noFoldTensors(
    "no-fold-tensors",
    cl::desc("print torch tensor rebuilds as calls, not tensor(...)"));
static cl::opt<std::string> templateOpt(
    "template", cl::desc("GGUF chat template name (default: all)"));
static cl::opt<std::string> knownTemplates(
    "known-templates",
    cl::desc("file of known chat template hashes: lines \"SHA256 NAME\""));
static cl::opt<bool> templateFile(
    "jinja", cl::desc("the input is a Jinja template file, not a model"));
static cl::opt<unsigned> maxItems(
    "max-items", cl::desc("array elements shown per metadata value"),
    cl::init(8));
static cl::opt<std::string> codeFile(
    "code-file",
    cl::desc("TorchScript: print this code/ file (path relative to code/)"));
static cl::opt<bool> pyCode(
    "pycode",
    cl::desc("the input is marshaled Python code (raw marshal data or a .pyc "
             "file): disassemble it"));
static cl::opt<std::string> failOn(
    "fail-on",
    cl::desc("exit with status 2 if the verdict is at least this: dangerous "
             "| unknown"));

int main(int argc, char **argv) {
  InitLLVM init(argc, argv);
  kraftwerk::installCopyrightVersion();
  cl::ParseCommandLineOptions(
      argc, argv,
      kraftwerk::withCopyright(
          "Kraftwerk model file analysis (pickle, PyTorch, NumPy, joblib, GGUF)\n")
          .c_str());

  if (!knownTemplates.empty()) {
    std::string err;
    if (!jinja::loadKnownTemplates(knownTemplates, err)) {
      errs() << knownTemplates << ": " << err << "\n";
      return 1;
    }
  }
  auto buf = MemoryBuffer::getFileOrSTDIN(inputFile, /*IsText=*/false,
                                          /*RequiresNullTerminator=*/false);
  if (!buf) {
    errs() << inputFile << ": " << buf.getError().message() << "\n";
    return 1;
  }
  ArrayRef<uint8_t> bytes(
      reinterpret_cast<const uint8_t *>((*buf)->getBufferStart()),
      (*buf)->getBufferSize());
  if (pyCode) {
    // Raw marshal data, or a .pyc: a 16-byte header (magic, flags, and
    // mtime/size or hash) before it.
    StringRef b = (*buf)->getBuffer();
    ArrayRef<uint8_t> data(reinterpret_cast<const uint8_t *>(b.data()),
                           b.size());
    if (data.size() > 16 && data[2] == '\r' && data[3] == '\n')
      data = data.drop_front(16);
    py::ObjRef o;
    std::string err;
    if (!py::unmarshal(data, o, err)) {
      errs() << inputFile << ": " << err << "\n";
      return 1;
    }
    if (!err.empty())
      errs() << inputFile << ": warning: " << err << "\n";
    if (o->kind != py::Obj::CodeObj) {
      outs() << py::repr(*o, 4000) << "\n";
      return 0;
    }
    py::disassemble(*o->code, outs());
    py::CodeReport r = py::judge(*o->code);
    outs() << "verdict: " << verdictName(r.verdict);
    if (!r.reasons.empty())
      outs() << " (" << join(r.reasons, ", ") << ")";
    outs() << "\n";
    return 0;
  }
  if (templateFile) {
    // A chat template on its own (lint, ast).
    StringRef text = (*buf)->getBuffer();
    if (emitOpt == "ast") {
      jinja::dumpTemplate(jinja::parse(text), outs());
      return 0;
    }
    jinja::LintReport r = jinja::lint(text);
    jinja::printLint(r, outs());
    if (!failOn.empty())
      return r.verdict >= (failOn == "unknown" ? Verdict::Unknown
                                               : Verdict::Dangerous)
                 ? 2
                 : 0;
    return 0;
  }
  ModelFile m = analyzeModelFile(bytes, inputFile);

  std::vector<const PickleUnit *> units;
  for (size_t k = 0; k < m.pickles.size(); ++k) {
    const PickleUnit &u = m.pickles[k];
    if (pickleOpt.empty() || pickleOpt == u.name ||
        pickleOpt == std::to_string(k + 1))
      units.push_back(&u);
  }
  if (!pickleOpt.empty() && units.empty()) {
    errs() << inputFile << ": no pickle named " << pickleOpt << "\n";
    return 1;
  }

  PrintOptions po;
  po.maxString = maxString;
  po.foldTensors = !noFoldTensors;
  raw_ostream &os = outs();
  bool many = units.size() > 1;
  if (emitOpt == "summary") {
    printModelSummary(m, os);
  } else if (emitOpt == "calls") {
    if (pickleOpt.empty()) {
      printModelCalls(m, os);
    } else {
      ModelFile sub;
      for (const PickleUnit *u : units)
        sub.pickles.push_back(*u);
      printModelCalls(sub, os);
    }
  } else if (emitOpt == "python" || emitOpt == "disasm" || emitOpt == "ops") {
    for (const PickleUnit *u : units) {
      if (many || emitOpt != "ops")
        os << "# " << u->name
           << (u->offsetNote.empty() ? "" : " (" + u->offsetNote + ")")
           << "\n";
      if (emitOpt == "python")
        printPseudoPython(u->eval, os, po);
      else if (emitOpt == "disasm")
        printDisassembly(u->pickle, &u->eval, os);
      else
        printCanonicalOps(u->pickle, os);
    }
  } else if ((emitOpt == "tensors" && !m.gguf) || emitOpt == "stats") {
    printTensors(bytes, modelTensors(m), emitOpt == "stats", os);
  } else if (emitOpt == "metadata" || emitOpt == "tensors" ||
             emitOpt == "structure" || emitOpt == "tokenizer" ||
             emitOpt == "template" || emitOpt == "lint" || emitOpt == "ast") {
    if (!m.gguf) {
      errs() << inputFile << ": not a GGUF file\n";
      return 1;
    }
    if (emitOpt == "metadata")
      printGgufMetadata(*m.gguf, os, maxItems);
    else if (emitOpt == "tensors")
      printGgufTensors(*m.gguf, os);
    else if (emitOpt == "structure")
      printGgufStructure(*m.gguf, os);
    else if (emitOpt == "tokenizer")
      printGgufTokenizer(*m.gguf, os);
    else {
      if (m.templates.empty())
        os << "no chat template\n";
      for (const ModelFile::ChatTemplate &t : m.templates) {
        if (!templateOpt.empty() && templateOpt != t.name)
          continue;
        if ((m.templates.size() > 1 && templateOpt.empty()) ||
            emitOpt != "template")
          os << "# template " << t.name << "\n";
        if (emitOpt == "template")
          os << t.text << (StringRef(t.text).ends_with("\n") ? "" : "\n");
        else if (emitOpt == "lint")
          jinja::printLint(t.lint, os);
        else
          jinja::dumpTemplate(jinja::parse(t.text), os);
      }
    }
  } else if (emitOpt == "lambdas" || emitOpt == "config") {
    if (!m.keras) {
      errs() << inputFile << ": not a Keras model\n";
      return 1;
    }
    if (emitOpt == "lambdas")
      keras::printLambdas(*m.keras, os);
    else
      os << m.keras->config << "\n";
  } else if (emitOpt == "graph") {
    if (!m.onnx) {
      errs() << inputFile << ": not an ONNX model\n";
      return 1;
    }
    onnx::printGraph(*m.onnx, os);
  } else if (emitOpt == "code") {
    if (!m.torchScript) {
      errs() << inputFile << ": not a TorchScript archive\n";
      return 1;
    }
    if (codeFile.empty()) {
      ts::printReport(*m.torchScript, os, maxItems == 8 ? 50 : maxItems);
    } else {
      bool found = false;
      for (const ts::CodeFile &f : m.torchScript->files)
        if (f.name == codeFile) {
          os << f.text;
          found = true;
        }
      if (!found) {
        errs() << inputFile << ": no code file " << codeFile << "\n";
        return 1;
      }
    }
  } else {
    errs() << "unknown --emit=" << emitOpt << "\n";
    return 1;
  }

  if (!failOn.empty() && m.gguf) {
    Verdict level = failOn == "unknown" ? Verdict::Unknown : Verdict::Dangerous;
    return m.verdict >= level ? 2 : 0;
  }
  if (!failOn.empty() &&
      (!m.noCode() || m.torchScript || m.onnx || m.keras)) {
    Verdict level = failOn == "unknown" ? Verdict::Unknown : Verdict::Dangerous;
    if (m.verdict >= level)
      return 2;
  }
  return 0;
}
