//===- LiftPipeline.cpp - Lift a function into all output views -----------===//

#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Service/ObjectFlow.h"
#include "kraftwerk/Service/ObjectTypes.h"
#include "kraftwerk/Service/Rtti.h"
#include "kraftwerk/Service/LoopEvaluation.h"
#include "kraftwerk/VM/Devirtualize.h"
#include "kraftwerk/Support/Copyright.h"
#include "kraftwerk/Service/ArgNotes.h"
#include "kraftwerk/Service/CryptoTables.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/JNI.h"
#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Service/CallSites.h"
#include "kraftwerk/Service/ReturnPair.h"
#include "kraftwerk/Service/StackFrame.h"
#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Service/VarNames.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Support/KnownBits.h"
#include "llvm/Support/Regex.h"
#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Service/LLVMMBA.h"

#include "kraftwerk/Conversion/Passes.h"
#include "kraftwerk/Dialect/Mach/MachDialect.h"
#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Target/X86/Lifter.h"
#include "kraftwerk/Target/AArch64/Lifter.h"
#include "kraftwerk/Target/BPF/Helpers.h"
#include "kraftwerk/Target/BPF/Lifter.h"
#include "kraftwerk/Target/Common/Convention.h"
#include "kraftwerk/Target/X86/MachineState.h"
#include "kraftwerk/Target/X86/Passes.h"
#include "kraftwerk/Target/X86/Resolve.h"
#ifdef KRAFTWERK_HAVE_SIMBA
#include "kraftwerk/MBA/MBA.h"
#endif

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlow.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "mlir/Dialect/LLVMIR/Transforms/Passes.h"
#include "mlir/Dialect/Math/IR/Math.h"
#include "mlir/IR/Diagnostics.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/Matchers.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/IR/OwningOpRef.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "mlir/Interfaces/SideEffectInterfaces.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Target/LLVMIR/Dialect/Builtin/BuiltinToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Dialect/LLVMIR/LLVMToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Export.h"
#include "mlir/Transforms/Passes.h"

#include "llvm/Support/CommandLine.h"
#include "llvm/Support/JSON.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/AsmParser/Parser.h"
#include "llvm/IR/ValueSymbolTable.h"
#include "llvm/IR/AssemblyAnnotationWriter.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IR/PatternMatch.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/FormattedStream.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/InstCombine/InstCombine.h"
#include "llvm/Transforms/Scalar/SimplifyCFG.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/ValueMapper.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/IR/CFG.h"

#include <chrono>
#include <functional>
#include <mutex>
#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;
using namespace mlir;
using kraftwerk::common::ConventionInfo;
using kraftwerk::common::conventionInfo;

namespace {

constexpr const char *kTriple = "x86_64-unknown-linux-gnu";
constexpr const char *kCpu = "x86-64-v3";
// x86-64-v3 includes SSE4.2/AVX2/BMI/FMA but not AES-NI/PCLMUL/SHA; enable
// them so lifted x86 intrinsics (llvm.x86.aesni.*, etc.) always select.
constexpr const char *kFeatures = "+aes,+pclmul,+sha";

std::optional<uint64_t> addrOfLoc(Location loc) {
  if (auto nl = dyn_cast<NameLoc>(loc)) {
    llvm::StringRef n = nl.getName().getValue();
    uint64_t a;
    if (n.consume_front("0x") && !n.getAsInteger(16, a))
      return a;
    return addrOfLoc(nl.getChildLoc());
  }
  if (auto fl = dyn_cast<FusedLoc>(loc)) {
    for (Location l : fl.getLocations())
      if (auto a = addrOfLoc(l))
        return a;
  }
  return std::nullopt;
}

/// Parses the first "0x..." inside a printed location, e.g.
/// loc("0x401000") or loc(fused["0x401000", "0x401004"]).
std::optional<uint64_t> addrInLocText(llvm::StringRef s) {
  size_t q = s.find("\"0x");
  if (q == llvm::StringRef::npos)
    return std::nullopt;
  llvm::StringRef h = s.drop_front(q + 3);
  h = h.take_while(llvm::isHexDigit);
  uint64_t a;
  if (h.getAsInteger(16, a))
    return std::nullopt;
  return a;
}

/// Removes every ` loc(...)` from a line printed with debug info; returns
/// the address in the last one (the op's own location).
std::string stripLocs(
    llvm::StringRef line, uint64_t &addr,
    const std::function<std::optional<uint64_t>(llvm::StringRef)> &resolve) {
  std::string out;
  addr = 0;
  size_t i = 0;
  while (i < line.size()) {
    size_t p = line.find("loc(", i);
    if (p == llvm::StringRef::npos) {
      out += line.substr(i).str();
      break;
    }
    // Only a location if preceded by a space or '(' (block args).
    if (p > 0 && line[p - 1] != ' ' && line[p - 1] != '(') {
      out += line.substr(i, p + 4 - i).str();
      i = p + 4;
      continue;
    }
    size_t j = p + 4;
    int depth = 1;
    bool inStr = false;
    for (; j < line.size() && depth; ++j) {
      char c = line[j];
      if (inStr) {
        if (c == '\\')
          ++j;
        else if (c == '"')
          inStr = false;
      } else if (c == '"') {
        inStr = true;
      } else if (c == '(' || c == '[') {
        ++depth;
      } else if (c == ')' || c == ']') {
        --depth;
      }
    }
    size_t start = p;
    if (start > i && line[start - 1] == ' ')
      --start;
    out += line.substr(i, start - i).str();
    if (auto a = resolve(line.substr(p, j - p)))
      addr = *a;
    i = j;
  }
  return out;
}

TextView printMach(ModuleOp module) {
  std::string text;
  llvm::raw_string_ostream os(text);
  OpPrintingFlags flags;
  flags.enableDebugInfo(/*enable=*/true, /*prettyForm=*/false);
  module->print(os, flags);
  llvm::SmallVector<llvm::StringRef> lines;
  llvm::StringRef(text).split(lines, '\n');
  // Location aliases (#loc12 = loc("0x401000"), #loc5 = loc(fused[#loc3,
  // #loc4])) are printed after the module.
  llvm::StringMap<std::string> aliases;
  for (llvm::StringRef l : lines)
    if (l.starts_with("#loc")) {
      auto [name, def] = l.split(" = ");
      aliases[name.trim()] = def.str();
    }
  std::function<std::optional<uint64_t>(llvm::StringRef, int)> resolve =
      [&](llvm::StringRef t, int depth) -> std::optional<uint64_t> {
    if (auto a = addrInLocText(t))
      return a;
    if (depth > 16)
      return std::nullopt;
    size_t p = t.find("#loc");
    while (p != llvm::StringRef::npos) {
      size_t e = p + 4;
      while (e < t.size() && (std::isalnum((unsigned char)t[e]) || t[e] == '_'))
        ++e;
      auto it = aliases.find(t.slice(p, e));
      if (it != aliases.end())
        if (auto a = resolve(it->second, depth + 1))
          return a;
      p = t.find("#loc", e);
    }
    return std::nullopt;
  };
  auto resolveTop = [&](llvm::StringRef t) { return resolve(t, 0); };
  TextView view;
  for (llvm::StringRef l : lines) {
    if (l.starts_with("#loc"))
      continue;
    uint64_t a = 0;
    std::string s = stripLocs(l, a, resolveTop);
    // Region-closing lines carry the location of their op; not useful.
    if (llvm::StringRef(s).trim().starts_with("}"))
      a = 0;
    view.text += s;
    view.text += '\n';
    view.lineAddrs.push_back(a);
  }
  while (!view.lineAddrs.empty() && llvm::StringRef(view.text).ends_with("\n\n")) {
    view.text.pop_back();
    view.lineAddrs.pop_back();
  }
  return view;
}

std::string shapeOf(Value v, int depth) {
  if (!v)
    return "?";
  Operation *def = v.getDefiningOp();
  if (!def)
    return "block-arg";
  if (matchPattern(v, m_Constant()))
    return "const";
  std::string s = def->getName().getStringRef().str();
  if (depth <= 0 || def->getNumOperands() == 0)
    return s;
  s += "(";
  for (unsigned i = 0; i < def->getNumOperands() && i < 3; ++i) {
    if (i)
      s += ", ";
    s += shapeOf(def->getOperand(i), depth - 1);
  }
  if (def->getNumOperands() > 3)
    s += ", ...";
  return s + ")";
}

//===--- LLVM side -----------------------------------------------------------===//

/// The x86-64 target machine every view is generated with; null with the
/// reason in `err` if the X86 backend is unavailable.
std::unique_ptr<llvm::TargetMachine> makeTargetMachine(std::string &err) {
  llvm::Triple triple(kTriple);
  const llvm::Target *target = llvm::TargetRegistry::lookupTarget(triple, err);
  if (!target)
    return nullptr;
  llvm::TargetOptions to;
  to.MCOptions.OutputAsmVariant = 1; // Intel syntax
  std::unique_ptr<llvm::TargetMachine> tm(target->createTargetMachine(
      triple, kCpu, kFeatures, to, llvm::Reloc::PIC_, std::nullopt,
      llvm::CodeGenOptLevel::Default));
  return tm;
}

/// `readable`: no loop/SLP vectorization, interleaving or unrolling. The
/// lift views show the program's own loops; vectors and unrolled copies the
/// binary does not have would only mislead (Kraftwerk's mach vectorizer,
/// which recognizes SIMD the binary does use, is separate).
/// SimplifyCFG's sinking of common instructions off: it merges the calls of
/// two branches into one through a phi of their targets (two imports become
/// one call no prototype matches) and leaves `_sink` temporaries in the
/// pseudo C. A process-wide LLVM option, set before the first lift.
static void disableCommonSinking() {
  static const bool done = [] {
    auto &opts = llvm::cl::getRegisteredOptions();
    auto it = opts.find("simplifycfg-sink-common");
    if (it != opts.end())
      static_cast<llvm::cl::opt<bool> *>(it->second)->setValue(false);
    return true;
  }();
  (void)done;
}

void optimizeModule(llvm::Module &m, llvm::TargetMachine &tm, unsigned level,
                    bool readable = true) {
  if (level == 0)
    return;
  disableCommonSinking();
  llvm::LoopAnalysisManager lam;
  llvm::FunctionAnalysisManager fam;
  llvm::CGSCCAnalysisManager cgam;
  llvm::ModuleAnalysisManager mam;
  llvm::PipelineTuningOptions pto;
  if (readable) {
    pto.LoopVectorization = false;
    pto.SLPVectorization = false;
    pto.LoopInterleaving = false;
    pto.LoopUnrolling = false;
  }
  llvm::PassBuilder pb(&tm, pto);
  pb.registerModuleAnalyses(mam);
  pb.registerCGSCCAnalyses(cgam);
  pb.registerFunctionAnalyses(fam);
  pb.registerLoopAnalyses(lam);
  pb.crossRegisterProxies(lam, fam, cgam, mam);
  llvm::OptimizationLevel ol = level == 1   ? llvm::OptimizationLevel::O1
                               : level == 2 ? llvm::OptimizationLevel::O2
                                            : llvm::OptimizationLevel::O3;
  llvm::ModulePassManager mpm = pb.buildPerModuleDefaultPipeline(ol);
  mpm.run(m, mam);
}

/// Appends \x01ADDR to instructions with a debug line, so the printed text
/// can be split into lines and addresses afterwards.
class LineMarker : public llvm::AssemblyAnnotationWriter {
public:
  LineMarker(const llvm::DenseMap<const llvm::Instruction *, uint64_t> &m,
             const BinaryImage *image, bool withAsm)
      : map(m), image(image), withAsm(withAsm && image) {}

  // `with_asm`: before the first IR op of each source address, print the
  // disassembled source instruction as a comment.
  void emitInstructionAnnot(const llvm::Instruction *i,
                            llvm::formatted_raw_ostream &os) override {
    if (!withAsm)
      return;
    auto it = map.find(i);
    if (it == map.end())
      return;
    if (it->second == lastAsm)
      return;
    lastAsm = it->second;
    Insn in = dis.decode(*image, it->second);
    os << "; " << llvm::utohexstr(it->second) << ": " << in.text << "\n";
  }

  void printInfoComment(const llvm::Value &v,
                        llvm::formatted_raw_ostream &os) override {
    auto *i = llvm::dyn_cast<llvm::Instruction>(&v);
    if (!i)
      return;
    // `with_asm`: a struct-offset / resolved-global hint on memory ops, so an
    // offset reads as `+0x28` and a global load as `@sym+0x48`.
    if (withAsm)
      if (std::string hint = memHint(i); !hint.empty())
        os << "  ; " << hint;
    // Address marker (always on); printLLVM strips it into lineAddrs.
    auto it = map.find(i);
    if (it != map.end())
      os << '\x01' << llvm::utohexstr(it->second);
  }

private:
  // For a load/store whose address is base+constant, describe it: `@sym+0xNN`
  // when it resolves to a symbol, else `+0xNN` (a struct-field offset).
  std::string memHint(const llvm::Instruction *i) const {
    const llvm::Value *ptr = nullptr;
    if (auto *l = llvm::dyn_cast<llvm::LoadInst>(i))
      ptr = l->getPointerOperand();
    else if (auto *s = llvm::dyn_cast<llvm::StoreInst>(i))
      ptr = s->getPointerOperand();
    else
      return {};
    // A resolved global the pipeline could only name after its address
    // (g_<addr>): recover the real symbol (@sym+0xNN) from the symbol table.
    if (auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr))
      if (gv->getName().starts_with("g_"))
        if (std::optional<uint64_t> a = globalAddr(gv))
          return symHint(*a);
    if (auto *i2p = llvm::dyn_cast<llvm::IntToPtrInst>(ptr))
      return addrHint(i2p->getOperand(0));
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(ptr))
      if (ce->getOpcode() == llvm::Instruction::IntToPtr)
        return addrHint(ce->getOperand(0));
    return {};
  }

  // The source address recorded on a resolved-global variable, if any.
  static std::optional<uint64_t> globalAddr(const llvm::GlobalVariable *gv) {
    if (auto *md = gv->getMetadata("kraftwerk.data_addr");
        md && md->getNumOperands() == 1)
      if (auto *cm = llvm::dyn_cast<llvm::ConstantAsMetadata>(md->getOperand(0)))
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(cm->getValue()))
          return k->getZExtValue();
    return std::nullopt;
  }

  std::string addrHint(const llvm::Value *addr) const {
    if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(addr))
      return symHint(c->getZExtValue());
    if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(addr))
      if (add->getOpcode() == llvm::Instruction::Add)
        if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
          uint64_t off = c->getZExtValue();
          if (auto *b = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(0)))
            if (std::string s = symHint(b->getZExtValue() + off); !s.empty())
              return s;
          return "+0x" + llvm::utohexstr(off);
        }
    return {};
  }

  std::string symHint(uint64_t a) const {
    if (!image)
      return {};
    if (auto s = image->symbolContaining(a))
      return s->second ? "@" + s->first + "+0x" + llvm::utohexstr(s->second)
                       : "@" + s->first;
    return {};
  }

  const llvm::DenseMap<const llvm::Instruction *, uint64_t> &map;
  const BinaryImage *image;
  bool withAsm;
  Disassembler dis;
  uint64_t lastAsm = ~0ull;
};

/// Prints `m` without debug info; lines carry the address the debug line
/// encoded (line = addr - base + 1). Strips the debug info from `m`.
TextView printLLVM(llvm::Module &m, uint64_t base,
                   const BinaryImage *image = nullptr, bool withAsm = false) {
  llvm::DenseMap<const llvm::Instruction *, uint64_t> map;
  for (llvm::Function &f : m)
    for (llvm::Instruction &i : llvm::instructions(f))
      if (const llvm::DebugLoc &dl = i.getDebugLoc())
        if (dl.getLine())
          map[&i] = base + dl.getLine() - 1;
  llvm::StripDebugInfo(m);
  // Debug metadata nodes and flags left behind make noise.
  if (auto *flags = m.getModuleFlagsMetadata())
    flags->eraseFromParent();
  std::string text;
  llvm::raw_string_ostream os(text);
  LineMarker marker(map, image, withAsm);
  m.print(os, &marker);
  // The module is always built for x86-64 (so the `asm` recompile view works),
  // but reading the IR for an AArch64/RISC-V/etc. binary, an x86_64 triple is
  // misleading. Rewrite the header triple/datalayout lines in this text view to
  // the source architecture (cosmetic; the module itself is untouched).
  llvm::StringRef srcTriple, srcDL;
  if (image)
    switch (image->arch()) {
    case BinaryImage::Arch::AArch64:
      srcTriple = "aarch64-unknown-linux-gnu";
      srcDL = "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128";
      break;
    case BinaryImage::Arch::ARM:
      srcTriple = "arm-unknown-linux-gnueabi";
      srcDL = "e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64";
      break;
    case BinaryImage::Arch::RISCV64:
      srcTriple = "riscv64-unknown-linux-gnu";
      srcDL = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128";
      break;
    case BinaryImage::Arch::RISCV32:
      srcTriple = "riscv32-unknown-linux-gnu";
      srcDL = "e-m:e-p:32:32-i64:64-n32-S128";
      break;
    case BinaryImage::Arch::X86_32:
      srcTriple = "i386-unknown-linux-gnu";
      break;
    case BinaryImage::Arch::BPF:
      srcTriple = "bpf";
      srcDL = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128";
      break;
    default:
      break;
    }
  TextView view;
  view.text = std::string("; ") + kraftwerk::kCopyright + "\n";
  view.lineAddrs.push_back(0);
  llvm::SmallVector<llvm::StringRef> lines;
  llvm::StringRef(text).split(lines, '\n');
  for (llvm::StringRef l : lines) {
    uint64_t a = 0;
    size_t p = l.find('\x01');
    std::string s;
    if (p != llvm::StringRef::npos) {
      l.substr(p + 1).getAsInteger(16, a);
      s = l.substr(0, p).rtrim().str();
    } else {
      s = l.str();
    }
    if (!srcTriple.empty() && llvm::StringRef(s).starts_with("target triple = "))
      s = ("target triple = \"" + srcTriple + "\"").str();
    else if (!srcDL.empty() &&
             llvm::StringRef(s).starts_with("target datalayout = "))
      s = ("target datalayout = \"" + srcDL + "\"").str();
    view.text += s;
    view.text += '\n';
    view.lineAddrs.push_back(a);
  }
  return view;
}

/// Assembly with .loc lines turned into addresses; debug sections, CFI and
/// temporary labels removed.
TextView assemble(llvm::Module &m, llvm::TargetMachine &tm, uint64_t base,
                  std::string &error) {
  llvm::SmallString<0> buf;
  llvm::raw_svector_ostream os(buf);
  llvm::legacy::PassManager pm;
  if (tm.addPassesToEmitFile(pm, os, nullptr,
                             llvm::CodeGenFileType::AssemblyFile)) {
    error = "the target cannot emit assembly";
    return {};
  }
  pm.run(m);
  TextView view;
  llvm::SmallVector<llvm::StringRef> lines;
  llvm::StringRef(buf).split(lines, '\n');
  uint64_t cur = 0;
  bool inDebug = false;
  for (llvm::StringRef l : lines) {
    llvm::StringRef t = l.trim();
    if (t.starts_with(".section")) {
      inDebug = t.contains(".debug_");
      if (inDebug || t.contains(".note.GNU-stack"))
        continue;
    }
    if (inDebug)
      continue;
    if (t.starts_with(".loc")) {
      llvm::SmallVector<llvm::StringRef> f;
      t.split(f, ' ', -1, false);
      // .loc FILE LINE COL ...  (tabs or spaces)
      llvm::SmallVector<llvm::StringRef> parts;
      for (llvm::StringRef x : f) {
        llvm::SmallVector<llvm::StringRef> sub;
        x.split(sub, '\t', -1, false);
        parts.append(sub.begin(), sub.end());
      }
      uint64_t line = 0;
      if (parts.size() >= 3 && !parts[2].getAsInteger(10, line) && line)
        cur = base + line - 1;
      else
        cur = 0;
      continue;
    }
    if (t.starts_with(".file") || t.starts_with(".cfi_") ||
        t.starts_with("#DEBUG_VALUE") || t.starts_with(".ident") ||
        t.starts_with(".addrsig") ||
        (t.starts_with(".Ltmp") && t.ends_with(":")) ||
        (t.starts_with(".Lfunc_begin") && t.ends_with(":")))
      continue;
    bool isInsn = !t.empty() && !t.starts_with(".") && !t.ends_with(":") &&
                  !t.starts_with("#");
    view.text += l.str();
    view.text += '\n';
    view.lineAddrs.push_back(isInsn ? cur : 0);
  }
  return view;
}

void prepareModule(llvm::Module &m, llvm::TargetMachine &tm) {
  m.setTargetTriple(llvm::Triple(kTriple));
  m.setDataLayout(tm.createDataLayout());
}

/// NameLoc("0xADDR") -> FileLineColLoc("lifted", ADDR - base + 1, 0), so
/// the LLVM translation turns addresses into debug lines.
void addressesToLines(ModuleOp module, uint64_t base) {
  MLIRContext *ctx = module.getContext();
  auto file = StringAttr::get(ctx, "lifted");
  module.walk([&](Operation *op) {
    if (auto a = addrOfLoc(op->getLoc()); a && *a >= base &&
                                          *a - base < 0xFFFFFFF0ull)
      op->setLoc(FileLineColLoc::get(file, unsigned(*a - base + 1), 0));
    else if (!isa<ModuleOp>(op))
      op->setLoc(FileLineColLoc::get(file, 0, 0));
  });
  module->setLoc(FileLineColLoc::get(file, 0, 0));
}

//===--- C signature -----------------------------------------------------===//

/// The constant low byte of a value (`mov al, N`: a constant, or a byte
/// inserted at 0).
std::optional<unsigned> lowByteConstant(mlir::Value v) {
  using namespace mlir;
  APInt c;
  if (matchPattern(v, m_ConstantInt(&c)))
    return unsigned(c.getZExtValue() & 0xff);
  if (auto ins = v.getDefiningOp<mach::InsertOp>())
    if (ins.getOffset() == 0 && matchPattern(ins.getValue(), m_ConstantInt(&c)))
      return unsigned(c.getZExtValue() & 0xff);
  return std::nullopt;
}

struct CSignature {
  std::vector<unsigned> params; // state indices, in parameter order
  /// Parallel to params: the register holding the high word of a 64-bit
  /// parameter passed in a pair (ARM r2:r3), else ~0u.
  std::vector<unsigned> paramHi;
  bool returnsRax = false;
  /// The result is twice as wide as a register: 64 bits in r0:r1 (eax:edx),
  /// 128 in rax:rdx (x0:x1).
  bool returnsPair = false;
  /// Only the low part of the second register is written (`mov dl, 1`).
  bool secondIsPart = false;
  /// The width of a floating-point result in xmm0 (v0, fa0); with returnsRax
  /// a struct of both. fpRegs: how many registers from there on it takes.
  unsigned returnsFP = 0, fpRegs = 1;
  /// Inputs the wrapper provides itself instead of taking them as
  /// parameters: a stack of its own (rsp), the segment bases from external
  /// globals (per-thread values in C terms).
  /// fsGlobal/gsGlobal: the architecture's special state values (x86 fs
  /// and gs bases, AArch64 tpidr_el0 as fsGlobal).
  bool ownStack = false, fsGlobal = false, gsGlobal = false;
  const common::ArchInfo *arch = nullptr;
  /// For callers (CallSummary).
  unsigned intCount = 0, fpCount = 0, stackArgs = 0;
  /// SysV variadic (a va_start register save area): intCount/fpCount are
  /// the named arguments; vaRegs the registers saved for va_arg (and rax,
  /// the vector count), which the C wrapper passes as opaque values.
  bool variadic = false;
  std::vector<unsigned> vaRegs;
  /// i386: the stack arguments are C parameters (after params), stored by
  /// the wrapper into a stack of its own (ownStack) at their slots.
  unsigned stackParams = 0;
  /// With a prototype: the stack parameters' names and types in order (a
  /// double or 64-bit integer takes two slots); else one untyped
  /// parameter per slot.
  std::vector<std::pair<std::string, CType>> stackParamTypes;
  bool complete = true;
  std::string reason;
  uint32_t alsoReads = 0; // see CallSummary
  std::set<std::pair<uint64_t, unsigned>> passedOnTo; // see CallSummary
  bool guessed = false; // see CallSummary
  /// By address, the argument registers (integer, vector) the calls of unknown
  /// functions may be given.
  std::map<uint64_t, std::pair<unsigned, unsigned>> given;
  /// The function's own prototype, if it has one (mangling, headers).
  std::string prototype;
  /// With a prototype: name and C type per parameter (parallel to params;
  /// an empty spelling means untyped, as a register).
  std::vector<std::pair<std::string, CType>> paramTypes;
  /// With a prototype: the declared return type (rax returns).
  CType retType;
  /// Callees seen: target address (or import slot) -> how it was treated.
  std::map<uint64_t, std::string> callees;
};

std::string stateValueName(unsigned i,
                           common::Arch arch = common::Arch::X86_64) {
  return common::archInfo(arch).valueName(i);
}

/// The convention's descriptor; None counts as SysV (what the helpers
/// below assumed for code without a convention).
ConventionInfo convInfo(x86::Convention conv) {
  return common::conventionInfo(conv == x86::Convention::None
                                    ? x86::Convention::SysV
                                    : conv);
}

void argRegs(x86::Convention conv, std::vector<unsigned> &intArgs,
             std::vector<unsigned> &fpArgs) {
  ConventionInfo ci = convInfo(conv);
  intArgs.assign(ci.intArgs.begin(), ci.intArgs.end());
  fpArgs.assign(ci.fpArgs.begin(), ci.fpArgs.end());
}

/// The special state values a C wrapper reads from globals (x86 fs/gs
/// bases, AArch64 tpidr_el0, RISC-V tp), in fsGlobal/gsGlobal order, and their names.
std::vector<std::pair<unsigned, const char *>>
specialValues(const common::ArchInfo &a) {
  if (a.arch == common::Arch::AArch64)
    return {{68, "__kraftwerk_tpidr_el0"}};
  if (a.arch == common::Arch::ARM)
    return {{61, "__kraftwerk_tpidruro"}};
  if (a.arch == common::Arch::BPF)
    return {};
  if (a.isRiscv())
    return {{3, "__kraftwerk_tp"}}; // x4
  return {{38, "__kraftwerk_fsbase"}, {39, "__kraftwerk_gsbase"}};
}

/// i386: the bytes an imported callee pops (stdcall Win32 APIs, from their
/// prototypes; see x86::setImportPopsHook), for a call target that loads
/// an import slot.
std::function<unsigned(Value)> importCallPops(const BinaryImage &image) {
  return [&image](Value target) -> unsigned {
    Value t = target;
    while (true) {
      if (auto e = t.getDefiningOp<arith::ExtUIOp>())
        t = e.getIn();
      else
        break;
    }
    auto ld = t.getDefiningOp<mach::LoadOp>();
    APInt c;
    if (!ld || !matchPattern(ld.getAddr(), m_ConstantInt(&c)))
      return 0;
    auto name = image.importAt(c.getZExtValue());
    return name ? x86::importPops(*name) : 0;
  };
}

/// `base + c` with base == `v0`: c, else nullopt. i386 addresses are the
/// low 32 bits (masked, or truncated and widened) of base + c, at every
/// step.
std::optional<int64_t> offsetFrom(Value addr, Value v0, unsigned depth = 0) {
  if (depth > 16)
    return std::nullopt;
  if (addr == v0)
    return 0;
  if (auto a = addr.getDefiningOp<arith::AndIOp>()) {
    APInt m;
    if (matchPattern(a.getRhs(), m_ConstantInt(&m)) && m == 0xffffffffull)
      return offsetFrom(a.getLhs(), v0, depth + 1);
  }
  if (auto e = addr.getDefiningOp<arith::ExtUIOp>()) {
    if (auto t = e.getIn().getDefiningOp<arith::TruncIOp>();
        t && t.getType().isInteger(32))
      return offsetFrom(t.getIn(), v0, depth + 1);
    if (auto sl = e.getIn().getDefiningOp<mach::SliceOp>();
        sl && sl.getOffset() == 0 && sl.getType().isInteger(32))
      return offsetFrom(sl.getInput(), v0, depth + 1);
  }
  if (auto sub = addr.getDefiningOp<arith::SubIOp>()) {
    APInt c;
    if (!matchPattern(sub.getRhs(), m_ConstantInt(&c)))
      return std::nullopt;
    auto b = offsetFrom(sub.getLhs(), v0, depth + 1);
    if (!b)
      return std::nullopt;
    return *b - c.getSExtValue();
  }
  auto add = addr.getDefiningOp<arith::AddIOp>();
  if (!add)
    return std::nullopt;
  Value base = add.getLhs(), off = add.getRhs();
  APInt c;
  if (!matchPattern(off, m_ConstantInt(&c))) {
    std::swap(base, off);
    if (!matchPattern(off, m_ConstantInt(&c)))
      return std::nullopt;
  }
  auto b = offsetFrom(base, v0, depth + 1);
  if (!b)
    return std::nullopt;
  return *b + c.getSExtValue();
}

/// Which inputs the simplified function really reads (beyond passing them
/// through to the same return slot) and whether some return sets rax.
/// Where a prototype's parameters arrive under `conv`: state index of the
/// register (in declaration order), or ~0u for a stack slot. A hidden
/// return pointer (by-value record returns) comes first.
struct ProtoParam {
  unsigned reg;
  std::string name;
  CType type;
};
/// 32-bit targets (ARMv7, i386): whether a C type from the (LP64) header
/// database is 64 bits wide there: double, long long and the explicit
/// 64-bit typedefs. long, size_t and pointers are 32-bit.
bool wideOn32(const CType &t) {
  if (t.pointer)
    return false;
  if (t.cls == CType::FP)
    return t.size == 8;
  if (t.cls != CType::Int || t.size != 8)
    return false;
  llvm::StringRef sp = t.spelling;
  return sp.contains("long long") || sp.contains("int64") ||
         sp.contains("off64") || sp.contains("loff_t") ||
         sp.contains("u64") || sp.contains("s64") || sp == "jlong" ||
         sp == "jdouble";
}
std::vector<ProtoParam> protoParams(const Prototype &p, x86::Convention conv) {
  bool win = conv == x86::Convention::Win64;
  bool a64 = conv == x86::Convention::AAPCS64;
  bool arm32 = common::isArm32(conv);
  std::vector<unsigned> intRegs, fpRegs;
  argRegs(conv, intRegs, fpRegs);
  if (arm32) {
    // AAPCS: integer arguments in r0-r3 (64-bit values in an even/odd
    // pair), then the stack. The VFP variant (not for variadic functions)
    // passes floats and doubles in s0-s15 / d0-d7, back-filling.
    bool vfp = conv == x86::Convention::AAPCSVFP && !p.variadic;
    std::vector<ProtoParam> out;
    unsigned ints = 0;
    unsigned sUsed = 0; // bit i: s_i taken
    // Records over 4 bytes come back through a pointer passed in r0.
    if (p.hiddenReturn || (p.ret.cls == CType::Record && p.ret.size > 4)) {
      out.push_back({intRegs[0], "__return", CType{"void *", CType::Int, 4, true}});
      ints = 1;
    }
    for (auto &[name, t] : p.params) {
      if (vfp && t.cls == CType::FP && !t.pointer &&
          (t.size == 4 || t.size == 8)) {
        unsigned reg = ~0u;
        unsigned need = t.size / 4;
        for (unsigned i = 0; i + need <= 16; i += need) {
          unsigned m = ((1u << need) - 1) << i;
          if (!(sUsed & m)) {
            sUsed |= m;
            reg = fpRegs[i / 2]; // the d register holding s_i
            break;
          }
        }
        if (reg == ~0u)
          sUsed = 0xffff; // no back-filling once on the stack
        out.push_back({reg, name, t});
        continue;
      }
      unsigned words = wideOn32(t) ? 2 : 1;
      if (words == 2 && (ints & 1))
        ++ints;
      unsigned reg = ~0u;
      if (ints + words <= intRegs.size()) {
        reg = intRegs[ints];
        ints += words;
      } else {
        ints = intRegs.size();
      }
      out.push_back({reg, name, t});
    }
    return out;
  }
  std::vector<std::pair<std::string, CType>> list;
  bool hidden = !p.hiddenReturn && p.ret.cls == CType::Record &&
                (win ? !(p.ret.size == 1 || p.ret.size == 2 ||
                         p.ret.size == 4 || p.ret.size == 8)
                     : p.ret.size > 16);
  std::vector<ProtoParam> out;
  // AAPCS64 passes the result address in x8, outside the argument list.
  if (hidden && a64)
    out.push_back({8, "__return", CType{"void *", CType::Int, 8, true}});
  else if (hidden)
    list.push_back({"__return", CType{"void *", CType::Int, 8, true}});
  for (auto &pp : p.params)
    list.push_back(pp);
  unsigned pos = 0, ints = 0, fps = 0;
  for (auto &[name, t] : list) {
    bool fp = t.cls == CType::FP && t.size <= 8;
    unsigned reg = ~0u;
    if (win) {
      if (pos < 4)
        reg = fp ? fpRegs[pos] : intRegs[pos];
      ++pos;
    } else if (fp) {
      if (fps < fpRegs.size())
        reg = fpRegs[fps++];
    } else if (t.cls != CType::Record || t.size <= 8) {
      if (ints < intRegs.size())
        reg = intRegs[ints++];
    }
    out.push_back({reg, name, t});
  }
  return out;
}

/// Puts the address a class is returned to in front of the parameters, if
/// the code says that there is one (an Itanium mangling does not).
std::optional<Prototype> withResultAddress(const BinaryImage &image, std::optional<Prototype> p,
                                           llvm::StringRef symbol, std::optional<uint64_t> addr,
                                           x86::Convention conv) {
  if (!p || conv != x86::Convention::SysV || !returnsClassByAddress(image, *p, symbol, addr))
    return p;
  p->params.insert(p->params.begin(), {"__return", CType{"void *", CType::Int, 8, true}});
  p->hiddenReturn = true;
  p->retUnknown = false;
  p->ret = CType{"void *", CType::Int, 8, true};
  return p;
}

/// The prototype of an import.
std::optional<Prototype> prototypeOfImport(const BinaryImage &image, llvm::StringRef name,
                                           x86::Convention conv) {
  return withResultAddress(image, PrototypeDB::forImage(image).function(name), name, std::nullopt,
                           conv);
}

/// Its summary.
std::optional<CallSummary> summaryOfImport(const BinaryImage &image, llvm::StringRef name,
                                           x86::Convention conv) {
  if (conv == x86::Convention::SysV && name.starts_with("_Z"))
    if (auto p = prototypeOfImport(image, name, conv); p && p->hiddenReturn)
      return summaryFromPrototype(*p, conv);
  return importSummary(name, conv, &PrototypeDB::forImage(image));
}

/// The prototype of the function at `addr` from its own symbol: a C++
/// mangling, or a C name the platform headers declare.
std::optional<Prototype> ownPrototype(const BinaryImage &image, uint64_t addr,
                                      x86::Convention conv) {
  if (conv == x86::Convention::None)
    return std::nullopt;
  // A prototype the user applied wins.
  if (auto user = PrototypeDB::forImage(image).functionAt(addr))
    return user;
  auto sym = image.symbolAt(addr);
  if (!sym || sym->empty())
    return std::nullopt;
  // A thunk that adjusts `this` (`_ZThn16_N3Box3tagEl`, `_ZTv0_n24_N...`)
  // takes what its method takes, with `this` at another place of the object.
  llvm::StringRef name = *sym;
  auto number = [&] {
    name.consume_front("n");
    size_t digits = name.find_first_not_of("0123456789");
    if (!digits || digits == llvm::StringRef::npos)
      return false;
    name = name.drop_front(digits);
    return name.consume_front("_");
  };
  if (name.starts_with("_ZTh") || name.starts_with("_ZTv")) {
    const bool twice = name[3] == 'v';
    name = name.drop_front(4);
    if (!number() || (twice && !number()))
      return std::nullopt;
    auto p = PrototypeDB::forImage(image).function(("_Z" + name).str());
    if (!p || !p->hasThis || p->params.empty())
      return std::nullopt;
    p->name = *sym;
    p->params[0].second.spelling = "void *";
    return withResultAddress(image, p, *sym, addr, conv);
  }
  return withResultAddress(image, PrototypeDB::forImage(image).function(*sym), *sym, addr, conv);
}

/// Apple arm64's variadic convention (arguments past the named ones on the
/// stack): set while analysing or rewriting a Mach-O arm64 function.
thread_local bool tlAppleVariadic = false;
/// The image being analysed or rewritten (constant format strings of
/// variadic imports); null outside.
thread_local const BinaryImage *tlImage = nullptr;
/// The lifted function's own declared argument registers (its prototype)
/// and its name: passed on as they came in, they are real arguments of a
/// variadic call (the signature walk's ownArgRegs).
thread_local std::set<unsigned> tlOwnArgRegs;
thread_local std::string tlOwnFunction;

/// The format parameter of a variadic C library function: the last named
/// parameter, a (wide) character pointer named like a format, or any
/// character pointer of a *printf/*scanf function.
static std::optional<unsigned> formatParam(const Prototype &p) {
  if (!p.variadic || p.params.empty())
    return std::nullopt;
  const auto &[n, t] = p.params.back();
  std::string sp = llvm::StringRef(t.spelling).lower();
  bool chars = t.pointer && (sp.find("char") != std::string::npos || sp.find("wstr") != std::string::npos ||
                             sp.find("lpcstr") != std::string::npos || sp.find("lpstr") != std::string::npos);
  std::string ln = llvm::StringRef(n).lower(), fn = llvm::StringRef(p.name).lower();
  bool named = ln.find("format") != std::string::npos || ln.find("fmt") != std::string::npos;
  bool family = fn.find("printf") != std::string::npos || fn.find("scanf") != std::string::npos;
  if (chars && (named || family))
    return unsigned(p.params.size() - 1);
  return std::nullopt;
}

std::optional<std::vector<bool>> formatArgs(llvm::StringRef f, bool scanf) {
  std::vector<bool> out;
  for (size_t i = 0; i < f.size(); ++i) {
    if (f[i] != '%')
      continue;
    if (++i >= f.size())
      return std::nullopt;
    if (f[i] == '%')
      continue;
    bool suppress = false;
    if (scanf && f[i] == '*') {
      suppress = true;
      ++i;
    }
    // positional arguments (%1$d): not counted here
    size_t j = i;
    while (j < f.size() && llvm::isDigit(f[j]))
      ++j;
    if (j < f.size() && f[j] == '$')
      return std::nullopt;
    while (i < f.size() && llvm::StringRef("-+ #0'").contains(f[i]))
      ++i;
    // width, precision ('*': an int argument)
    for (int part = 0; part < 2; ++part) {
      if (part == 1) {
        if (i >= f.size() || f[i] != '.')
          break;
        ++i;
      }
      if (i < f.size() && f[i] == '*') {
        if (scanf)
          return std::nullopt;
        out.push_back(false);
        ++i;
      } else {
        while (i < f.size() && llvm::isDigit(f[i]))
          ++i;
      }
    }
    bool longDouble = false;
    while (i < f.size() && llvm::StringRef("hlLqjztIw").contains(f[i])) {
      if (f[i] == 'L')
        longDouble = true;
      if (f[i] == 'I') { // MSVC I32 / I64
        while (i + 1 < f.size() && llvm::isDigit(f[i + 1]))
          ++i;
      }
      ++i;
    }
    if (i >= f.size())
      return std::nullopt;
    char c = f[i];
    if (scanf && c == '[') { // a scanset: up to its ]
      size_t e = f.find(']', i + (i + 1 < f.size() && f[i + 1] == ']' ? 2 : 1));
      if (e == llvm::StringRef::npos)
        return std::nullopt;
      i = e;
    } else if (!llvm::StringRef("diouxXcsCSpneEfFgGaA").contains(c)) {
      return std::nullopt;
    }
    if (suppress)
      continue;
    bool fp = !scanf && llvm::StringRef("eEfFgGaA").contains(c);
    if (fp && longDouble)
      return std::nullopt; // x87 long double: on the stack
    out.push_back(fp);
    if (out.size() > 64)
      return std::nullopt;
  }
  return out;
}

/// AAPCS64 but for Apple's: a variadic function's further arguments are in the
/// registers a function with a prototype gets them in, then on the stack.
/// Nothing says how many vector registers are used (System V's al).
static bool variadicInRegisters(x86::Convention conv) {
  return conv == x86::Convention::AAPCS64 && !tlAppleVariadic;
}

/// The further arguments a call of a variadic function passes (true: floating
/// point), as the constant format string says. `constant` gives the value of
/// a register at the call, if known. The format of a function of the image is
/// taken to be its last named argument, if the string there has conversions.
static std::optional<std::vector<bool>>
formatAtCall(const BinaryImage &image, const CallSummary &s, x86::Convention conv,
             const std::vector<unsigned> &intArgs,
             llvm::function_ref<std::optional<uint64_t>(unsigned)> constant) {
  if (!s.variadic)
    return std::nullopt;
  int at = s.formatArg;
  const bool guess = at < 0 && !llvm::StringRef(s.source).starts_with("import");
  if (guess)
    at = int(conv == x86::Convention::Win64 ? std::max(s.intArgs, s.fpArgs) : s.intArgs) - 1;
  if (at < 0 || unsigned(at) >= intArgs.size())
    return std::nullopt;
  auto address = constant(intArgs[at]);
  auto str = address ? argnotes::cString(image, *address, s.formatWide ? 2 : 1) : std::nullopt;
  auto seq = str ? formatArgs(*str, s.formatScanf) : std::nullopt;
  if (!seq || (guess && seq->empty()))
    return std::nullopt;
  // Windows on Arm passes them all like integers.
  if (conv == x86::Convention::AAPCS64 && image.isPE())
    seq->assign(seq->size(), false);
  return seq;
}

/// Whether a vector register holds a double (or less), as a variadic argument
/// does: the rest of it is zero. A whole vector is scratch of the caller (a
/// structure copied, zeroes stored).
static bool holdsDouble(llvm::Value *v, const llvm::DataLayout &dl) {
  if (!v->getType()->isIntegerTy() || v->getType()->getIntegerBitWidth() <= 64 ||
      llvm::isa<llvm::UndefValue>(v))
    return false;
  llvm::KnownBits known = llvm::computeKnownBits(v, dl);
  return !known.isZero() && known.countMinLeadingZeros() >= known.getBitWidth() - 64;
}

/// Virtual calls typed by the union of what some vtable has in their slot
/// (CallSummary.h, setVtableUnion); off in the first analysis pass.
thread_local bool tlVtableUnion = true;

/// `callees` gives the argument counts of called functions.
/// The registers a result is in.
struct ResultShape {
  bool rax = false, pair = false;
  unsigned fp = 0, fpRegs = 1; // see CallSummary
  /// Several values, printed as a struct.
  bool fields() const { return fp && (rax || fpRegs > 1); }
};

template <typename T> ResultShape shapeOf(const T &s) {
  return {s.returnsRax, s.returnsRax && s.returnsPair, s.returnsFP, s.fpRegs};
}
template <typename T> void setShape(T &s, const ResultShape &r) {
  s.returnsRax = r.rax;
  s.returnsPair = r.pair;
  s.returnsFP = r.fp;
  s.fpRegs = r.fpRegs;
}

/// Summarizes functions not looked at yet (LiftRequest::summarize); null
/// where that is done elsewhere.
thread_local const std::function<void(const std::vector<uint64_t> &)> *tlSummarize = nullptr;

/// The argument registers of the function at `addr` that hold objects of a
/// class of the image, from its mangled name or the vtables it is in.
std::map<unsigned, size_t> argumentClasses(const BinaryImage &image, uint64_t addr,
                                           x86::Convention conv) {
  std::map<unsigned, size_t> out;
  if (conv == x86::Convention::None)
    return out;
  std::shared_ptr<const RttiInfo> rtti = rttiInfo(image);
  if (rtti->classes.empty())
    return out;
  if (auto own = ownPrototype(image, addr, conv)) {
    for (const ProtoParam &pp : protoParams(*own, conv))
      if (pp.reg != ~0u)
        if (auto c = classOfType(*rtti, pp.type.spelling))
          out[pp.reg] = *c;
    // (`this` of a mangled name may have no type there.)
    ConventionInfo ci = conventionInfo(conv);
    if (!ci.intArgs.empty() && !out.count(ci.intArgs[0]) && !own->hiddenReturn)
      if (auto c = classOfThis(image, *rtti, addr, true))
        out[ci.intArgs[0]] = *c;
    return out;
  }
  ConventionInfo ci = conventionInfo(conv);
  if (!ci.intArgs.empty())
    if (auto c = rtti->classOfMethod(addr))
      out[ci.intArgs[0]] = *c;
  return out;
}

/// What a virtual call through slot `slot` reads and returns: the union over
/// the functions it can reach, of class `cls` and those derived from it (the
/// table of the subobject at `offset`), or without a class of every vtable of
/// the image. (A vtable of another module would escape this; the image's own
/// classes are what its code mostly calls.) `agree`: only if all of them
/// return alike. `declared` tells whether all of them have a prototype of their
/// own: they take what it says, used or not.
std::optional<CallSummary> slotSummary(const BinaryImage &image, x86::Convention conv,
                                       const SummaryLookup &callees, unsigned slot,
                                       std::optional<size_t> cls, uint32_t offset,
                                       bool agree = false, bool *declared = nullptr) {
  std::vector<uint64_t> fns;
  if (cls)
    fns = rttiInfo(image)->targets(*cls, offset, slot, false);
  const bool ofClass = !fns.empty();
  if (!ofClass) {
    const auto &slots = virtualSlots(image);
    if (slot >= slots.size())
      return std::nullopt;
    fns = slots[slot];
  }
  if (fns.empty() || fns.size() > 2048)
    return std::nullopt;
  auto summary = [&](uint64_t f) -> std::optional<CallSummary> {
    if (auto th = image.importThunks().find(f); th != image.importThunks().end())
      return summaryOfImport(image, th->second, conv);
    return callees ? callees(f) : std::nullopt;
  };
  if (declared)
    *declared = llvm::all_of(fns, [&](uint64_t f) { return ownPrototype(image, f, conv).has_value(); });
  constexpr size_t kMaxLookedAt = 16; // for one lift
  if (tlSummarize && fns.size() <= kMaxLookedAt) {
    std::vector<uint64_t> missing;
    for (uint64_t f : fns)
      if (!summary(f))
        missing.push_back(f);
    if (!missing.empty())
      (*tlSummarize)(missing);
  }
  CallSummary u;
  u.complete = true;
  bool anyRax = false, anyPair = false, fpMixed = false, fpSeen = false;
  std::optional<ResultShape> first;
  for (uint64_t f : fns) {
    std::optional<CallSummary> fs = summary(f);
    if (!fs || !fs->complete) {
      if (getenv("KRAFTWERK_SIG_DEBUG"))
        llvm::errs() << "vslot-fail " << slot << " " << llvm::utohexstr(f) << " "
                     << (fs ? fs->source : "no summary") << "\n";
      return std::nullopt;
    }
    ResultShape sh = shapeOf(*fs);
    if (!first)
      first = sh;
    else if (agree && (sh.rax != first->rax || sh.pair != first->pair || sh.fp != first->fp ||
                       sh.fpRegs != first->fpRegs))
      return std::nullopt;
    u.intArgs = std::max(u.intArgs, fs->intArgs);
    u.fpArgs = std::max(u.fpArgs, fs->fpArgs);
    u.stackArgs = std::max(u.stackArgs, fs->stackArgs);
    u.alsoReads |= fs->alsoReads;
    anyRax |= sh.rax;
    anyPair |= sh.pair;
    if (sh.fp) {
      fpMixed |= fpSeen && (u.returnsFP != sh.fp || u.fpRegs != sh.fpRegs);
      fpSeen = true;
      u.returnsFP = sh.fp;
      u.fpRegs = sh.fpRegs;
    }
  }
  u.returnsRax = anyRax || fpMixed;
  u.returnsPair = anyPair;
  // (With both, the struct only if every function returns it.)
  if (u.returnsRax && (fpMixed || !(first->rax && first->fp && !anyPair)))
    u.returnsFP = 0, u.fpRegs = 1;
  u.source = llvm::formatv("{0} {1}: {2} functions", ofClass ? "vtable slot" : "any vtable's slot",
                           slot, fns.size())
                 .str();
  return u;
}

/// A struct of an integer and a floating-point value is returned in a
/// register of each kind (AAPCS64 uses two general ones).
bool mixesResults(x86::Convention conv) {
  return conv == x86::Convention::SysV || common::isRiscVHardFloat(conv);
}

/// 64-bit targets: the registers the function at `addr` returns its result
/// in, from its machine code (ReturnPair.h). `blocks`: addresses of code
/// known to belong to it.
std::optional<ResultSources> resultSourcesOf(const BinaryImage &image, uint64_t addr,
                                             x86::Convention conv, const SummaryLookup &callees,
                                             llvm::ArrayRef<uint64_t> blocks = {}) {
  if (conv != x86::Convention::SysV && conv != x86::Convention::AAPCS64 &&
      conv != x86::Convention::LP64D && conv != x86::Convention::LP64 &&
      conv != x86::Convention::Win64)
    return std::nullopt;
  ConventionInfo ci = conventionInfo(conv);
  const bool win = conv == x86::Convention::Win64; // rax or xmm0, one register
  auto position = [&](unsigned reg) { // of a result register as an argument
    return unsigned(llvm::find(ci.intArgs, reg) - ci.intArgs.begin());
  };
  ResultSources out = resultSources(image, addr, blocks, [&](uint64_t a) {
    std::optional<CallSummary> s;
    // (AArch64: a variadic function's registers past the named ones hold what
    // the caller sets, not what an earlier call returned; only for imports,
    // often printf, the vector registers may.)
    const bool a64 = conv == x86::Convention::AAPCS64;
    bool imported = false;
    if (auto t = image.importThunks().find(a); t != image.importThunks().end()) {
      s = summaryOfImport(image, t->second, conv);
      imported = true;
    } else if (callees) {
      if (auto al = image.pltAliasMap().find(a); al != image.pltAliasMap().end())
        a = al->second;
      s = callees(a);
    }
    CalleeResults c;
    if (s && s->complete) {
      c.returns[kInt0] = s->returnsRax;
      c.returns[kInt1] = s->returnsRax && s->returnsPair;
      for (unsigned k = 0; k < 4; ++k) {
        c.returns[kFp0 + k] = s->returnsFP && k < s->fpRegs;
        c.reads[kFp0 + k] = (s->variadic && (!a64 || imported)) || s->fpArgs > k;
      }
      c.fpBits = s->returnsFP;
      for (unsigned k = 0; k < (win ? 1u : 2u); ++k)
        c.reads[kInt0 + k] = (s->variadic && !a64) || (position(ci.intRets[k]) < ci.intArgs.size() &&
                                                       s->intArgs > position(ci.intRets[k]));
    }
    return c;
  });
  // `return {n, d}` where n was the loop's index: only the callers tell that
  // from an index left in rax.
  if (out.written(kFp0) && !out.written(kInt0) && (out.from[kInt0] & kFromUsed) &&
      callersReadRax(image, addr, conv))
    out.from[kInt0] |= kFromResult;
  if (win)
    out.from[kInt1] = out.from[kFp1] = 0;
  if (ci.fpRets.empty()) // soft float
    std::fill(out.from + kFp0, out.from + kResultRegs, 0);
  return out;
}

/// The result those sources show; `guess` is what the lifted code shows
/// (`fpBits`: the width of what it leaves in the vector register, 0 if it
/// cannot tell).
ResultShape resultShape(x86::Convention conv, const ResultSources &src, ResultShape guess,
                        unsigned fpBits = 0) {
  const bool i0 = src.written(kInt0), f0 = src.written(kFp0);
  const bool handedOn = !f0 && !i0 && src.isResult(kFp0) && !(src.from[kInt0] & kFromCallee);
  ResultShape r = guess;
  if ((f0 && !i0) || handedOn)
    r = {false, false, 64, 1};
  // (Every return sets both: one that leaves xmm0 as it was returns rax.)
  else if (f0 && i0 && mixesResults(conv) && src.fpBits != 128 &&
           !(src.from[kFp0] & (kFromEntry | kFromCall | kFromStale | kFromUnknown)))
    r = {true, false, 64, 1};
  else if (!r.rax && r.fp)
    fpBits = r.fp;
  else {
    r.pair = r.rax && src.isResult(kInt1);
    if (!r.rax && src.isResult(kInt1)) // `return {s, strlen(s)}` leaves x0 alone
      r.rax = r.pair = true;
    return r;
  }
  r.fp = src.fpBits == 32 || src.fpBits == 64 ? src.fpBits
         : fpBits && !src.fpBits              ? fpBits
         : src.fpBits                         ? src.fpBits
                                              : 64;
  if (!r.rax && r.fp <= 64)
    while (r.fpRegs < 4 && src.isResult(ResultReg(kFp0 + r.fpRegs)))
      ++r.fpRegs;
  return r;
}

/// `__int128`, returned in two registers on 64-bit targets.
bool isInt128(const CType &t) { return !t.pointer && t.cls == CType::Int && t.size == 16; }

/// Whether only the code shows how many registers a result takes: the
/// mangling leaves it out or names a class without its size, and a record of
/// 9 to 16 bytes may be in general or in vector registers.
bool codeTellsResult(const Prototype &p) {
  if (p.hiddenReturn || p.ret.pointer)
    return false;
  if (p.retUnknown)
    return true;
  if (p.ret.cls == CType::Record)
    return p.ret.size == 0 || (p.ret.size > 8 && p.ret.size <= 16);
  // Itanium manglings of templates: only the type's name.
  llvm::StringRef t = p.ret.spelling;
  if (p.ret.cls != CType::Int || p.ret.size || t.ends_with("*") || t.ends_with("&"))
    return false;
  llvm::SmallVector<llvm::StringRef, 4> words;
  t.split(words, ' ', -1, false);
  return !llvm::all_of(words, [](llvm::StringRef w) {
    return llvm::is_contained({"bool", "char", "short", "int", "long", "signed", "unsigned",
                               "wchar_t", "char8_t", "char16_t", "char32_t", "const"},
                              w);
  });
}

/// The bits of a result in one register, or in two.
unsigned resultBits(const common::ArchInfo &arch, bool pair) {
  return (pair ? 16 : 8) * arch.pointerBytes;
}

std::optional<CSignature> computeCSignature(func::FuncOp fn,
                                            x86::Convention conv,
                                            const BinaryImage &image,
                                            const SummaryLookup &callees) {
  using x86::Convention;
  ConventionInfo ci = conventionInfo(conv);
  const common::ArchInfo *arch = common::archOf(fn);
  if (fn.getBody().empty() || !arch || arch != ci.arch || ci.intRets.empty())
    return std::nullopt;
  // The state indices this function needs, from the descriptors.
  const unsigned kNumStateValues = arch->numValues;
  const unsigned kMemIdx = arch->memIdx;
  const unsigned kSp = arch->spIdx;
  const unsigned kRet = ci.intRets[0];   // rax, x0
  // xmm0, v0 (none on i386 yet: float results are in st0).
  const unsigned kFpRet = ci.fpRets.empty() ? ~0u : ci.fpRets[0];
  auto specials = specialValues(*arch);
  auto valueName = [&](unsigned i) { return arch->valueName(i); };
  Block &entry = fn.front();
  CSignature sig;
  sig.arch = arch;
  std::vector<unsigned> intArgs, fpArgs;
  argRegs(conv, intArgs, fpArgs);
  Value entryRsp = entry.getArgument(kSp);
  const auto &starts = image.functions();
  auto isStart = [&](uint64_t a) {
    return std::binary_search(starts.begin(), starts.end(), a);
  };
  auto incomplete = [&](const std::string &why) {
    if (sig.complete) {
      sig.complete = false;
      sig.reason = why;
    }
  };

  // Methods: the mangled class of `this` ("?f@Class@@..." -> "Class") and
  // its vftable ("??_7Class@@6B@"), for virtual calls on `this`.
  std::optional<uint64_t> thisVftable;
  bool thisClass = false;
  if (auto entryAttr = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"))
    if (auto sym = image.symbolAt(entryAttr.getValue().getZExtValue());
        sym && llvm::StringRef(*sym).starts_with("?") &&
        !llvm::StringRef(*sym).starts_with("??"))
      if (auto own = prototypeFromMangledName(*sym); own && own->hasThis) {
        llvm::StringRef rest = llvm::StringRef(*sym).drop_front(1);
        size_t at = rest.find('@'), end = rest.find("@@");
        if (at != llvm::StringRef::npos && end != llvm::StringRef::npos && at < end) {
          std::string cls = rest.slice(at + 1, end).str();
          thisVftable = image.symbolAddress("??_7" + cls + "@@6B@");
          thisClass = thisVftable.has_value();
        }
      }
  Value entryThis = intArgs.empty() ? Value() : entry.getArgument(intArgs[0]);
  // target = load(load(this) + N): the function in slot N of the vftable.
  auto virtualTarget = [&](Value target) -> std::optional<uint64_t> {
    auto ld = target.getDefiningOp<mach::LoadOp>();
    if (!ld || !thisVftable)
      return std::nullopt;
    Value addr = ld.getAddr();
    int64_t off = 0;
    if (auto add = addr.getDefiningOp<arith::AddIOp>()) {
      IntegerAttr k;
      if (!matchPattern(add.getRhs(), m_Constant(&k)))
        return std::nullopt;
      off = k.getValue().getSExtValue();
      addr = add.getLhs();
    }
    auto vptr = addr.getDefiningOp<mach::LoadOp>();
    if (!vptr || vptr.getAddr() != entryThis || off < 0 || off % 8)
      return std::nullopt;
    llvm::ArrayRef<uint8_t> b = image.bytesAt(*thisVftable + uint64_t(off));
    if (b.size() < 8)
      return std::nullopt;
    uint64_t fnAddr = llvm::support::endian::read64le(b.data());
    if (!fnAddr)
      return std::nullopt;
    return fnAddr;
  };

  // The classes of the parameters that are objects.
  std::map<unsigned, size_t> argClasses;
  if (auto at = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"); at && tlVtableUnion)
    argClasses = argumentClasses(image, at.getValue().getZExtValue(), conv);

  // The summary of a call or tail-call target, if known and trustworthy.
  // Records how the target was treated for the diagnostics.
  auto calleeSummary = [&](Value target, StringAttr importAttr,
                           bool allowIncomplete = false)
      -> std::optional<CallSummary> {
    std::optional<CallSummary> s;
    uint64_t key = 0;
    std::string label;
    IntegerAttr k;
    if (importAttr) {
      label = importAttr.getValue().str();
      s = summaryOfImport(image, label, conv);
    } else if (matchPattern(target, m_Constant(&k))) {
      key = k.getValue().getZExtValue();
      // An import thunk (PLT entry): the import's prototype.
      if (auto t = image.importThunks().find(key);
          t != image.importThunks().end()) {
        label = t->second;
        s = summaryOfImport(image, label, conv);
      } else if (callees) {
        // A PLT entry of a function the image defines: that function.
        if (auto al = image.pltAliasMap().find(key); al != image.pltAliasMap().end())
          key = al->second;
        s = callees(key);
      }
    } else if (auto ld = target.getDefiningOp<mach::LoadOp>();
               ld && matchPattern(ld.getAddr(), m_Constant(&k))) {
      key = k.getValue().getZExtValue();
      if (auto imp = image.importAt(key)) {
        label = *imp;
        s = summaryOfImport(image, *imp, conv);
      }
    }
    // A virtual call on `this` in a method of class C: `call [[this] + N]`
    // goes to slot N/8 of C's vftable or of an override, which has the
    // same prototype. Only a slot function with a prototype of its own is
    // used (not pure-virtual stubs).
    if (!s && !importAttr && thisClass)
      if (auto slotFn = virtualTarget(target)) {
        if (auto p = ownPrototype(image, *slotFn, conv)) {
          s = summaryFromPrototype(*p, conv);
          s->source = "virtual: " + p->text();
          key = *slotFn;
          label = "vcall";
        }
      }
    // Another virtual call (load(load(obj) + N)): the target is in slot
    // N/ptr of some vtable of the image. With every function found in that
    // slot summarized, the call reads what any of them reads and returns
    // what any of them returns. (A vtable of another module would escape
    // this; the image's own classes are what its code mostly calls.)
    if (!s && !importAttr && !key && label.empty() && tlVtableUnion) {
      const unsigned pb = arch->pointerBytes;
      Value t = target;
      if (auto a = t.getDefiningOp<arith::AndIOp>()) // ARM interworking
        t = a.getLhs();
      while (auto e = t.getDefiningOp<arith::ExtUIOp>())
        t = e.getIn();
      std::optional<uint64_t> slot;
      std::optional<size_t> objClass; // of the object, if it is a parameter
      uint32_t objOffset = 0;
      if (auto ld = t.getDefiningOp<mach::LoadOp>()) {
        Value a = ld.getAddr();
        while (auto e = a.getDefiningOp<arith::ExtUIOp>())
          a = e.getIn();
        int64_t off = 0;
        if (auto add = a.getDefiningOp<arith::AddIOp>()) {
          IntegerAttr k2;
          if (matchPattern(add.getRhs(), m_Constant(&k2))) {
            off = k2.getValue().getSExtValue();
            a = add.getLhs();
          }
        }
        if (auto table = a.getDefiningOp<mach::LoadOp>(); table && off >= 0 && off % pb == 0) {
          slot = uint64_t(off) / pb;
          Value obj = table.getAddr();
          IntegerAttr k2;
          if (auto add = obj.getDefiningOp<arith::AddIOp>();
              add && matchPattern(add.getRhs(), m_Constant(&k2)) && k2.getValue().isSignedIntN(24) &&
              !k2.getValue().isNegative()) {
            objOffset = uint32_t(k2.getValue().getZExtValue());
            obj = add.getLhs();
          }
          for (auto &[reg, cls] : argClasses)
            if (obj == entry.getArgument(reg))
              objClass = cls;
        }
      }
      if (slot)
        if (auto u = slotSummary(image, conv, callees, unsigned(*slot), objClass, objOffset)) {
          label = "vcall slot " + std::to_string(*slot);
          s = u;
        }
    }
    static const bool debug = getenv("KRAFTWERK_SIG_DEBUG") != nullptr;
    if (debug && (!s || !s->complete)) {
      auto shape = [&]() -> std::string {
        auto ld = target.getDefiningOp<mach::LoadOp>();
        if (!ld)
          return "register";
        Value a = ld.getAddr();
        int64_t off = 0;
        if (auto add = a.getDefiningOp<arith::AddIOp>()) {
          IntegerAttr k2;
          if (matchPattern(add.getRhs(), m_Constant(&k2)))
            off = k2.getValue().getSExtValue(), a = add.getLhs();
        }
        if (a.getDefiningOp<mach::LoadOp>())
          return "vcall+" + std::to_string(off);
        if (isa<BlockArgument>(a))
          return "argfield+" + std::to_string(off);
        return "load-other";
      };
      std::string why = !label.empty()  ? "import " + label
                        : !key          ? "indirect " + shape()
                        : !s            ? "no summary for " + llvm::utohexstr(key)
                                        : "incomplete callee: " + s->source;
      llvm::errs() << "sig-unknown " << fn.getSymName() << " " << why << "\n";
    }
    bool incompleteSummary = s && !s->complete;
    if (key || !label.empty()) {
      std::string how = (s && s->complete)
                            ? s->prototype(conv) + " (" + s->source + ")"
                            : incompleteSummary
                                  ? s->prototype(conv) + " (incomplete: " +
                                        s->source + ")"
                                  : std::string("unknown: all argument registers");
      sig.callees[key] = (label.empty() ? "" : label + ": ") + how;
    }
    if (incompleteSummary && !allowIncomplete)
      s.reset();
    return s;
  };

  // Tail calls (jump_indirect to a known function or an import) return
  // what the callee returns.
  auto tailTarget = [&](mach::JumpIndirectOp j, std::optional<CallSummary> &s,
                        bool allowIncomplete = false) {
    Block *pred = j->getBlock()->getSinglePredecessor();
    if (pred && isa<cf::SwitchOp>(pred->getTerminator()))
      return std::string("switch-default");
    if (auto imp = j->getAttrOfType<StringAttr>("kraftwerk.import")) {
      s = calleeSummary(j.getTarget(), imp, allowIncomplete);
      return std::string("tail");
    }
    IntegerAttr k;
    if (matchPattern(j.getTarget(), m_Constant(&k))) {
      uint64_t t = k.getValue().getZExtValue();
      if (isStart(t)) {
        s = calleeSummary(j.getTarget(), nullptr, allowIncomplete);
        return std::string("tail");
      }
      return llvm::formatv("stub at {0:x}", t).str();
    }
    // A PLT entry of a function the image defines, inlined: that function
    // (RISC-V: `ld t3, slot; jalr t3`, which clears the low bit).
    Value t = j.getTarget();
    if (auto a = t.getDefiningOp<arith::AndIOp>(); a && arch->isRiscv())
      t = a.getLhs();
    if (auto ld = t.getDefiningOp<mach::LoadOp>(); ld && matchPattern(ld.getAddr(), m_Constant(&k)))
      if (auto own = image.pltSlotTarget(k.getValue().getZExtValue())) {
        if (callees)
          s = callees(*own);
        if (s && !s->complete && !allowIncomplete)
          s.reset();
        return std::string("tail");
      }
    // A tail call through a function pointer (`return a->fn(x)`): the
    // frame is gone (rsp as on entry) and the target is loaded from an
    // address that is not indexed (a jump table's is base + i * size).
    auto oSp = offsetFrom(j.getState()[kSp], entryRsp);
    if (oSp && *oSp == 0)
      if (auto ld = j.getTarget().getDefiningOp<mach::LoadOp>()) {
        Value a = ld.getAddr();
        if (auto add = a.getDefiningOp<arith::AddIOp>()) {
          APInt c;
          a = matchPattern(add.getRhs(), m_ConstantInt(&c)) ? add.getLhs()
              : matchPattern(add.getLhs(), m_ConstantInt(&c)) ? add.getRhs()
                                                              : Value();
        }
        if (a && !a.getDefiningOp<arith::MulIOp>() && !a.getDefiningOp<arith::ShLIOp>() &&
            !a.getDefiningOp<arith::AddIOp>())
          return std::string("tail");
      }
    return std::string("unresolved jump");
  };

  // 1. Does some path return rax?
  fn.walk([&](Operation *op) {
    if (auto ret = dyn_cast<func::ReturnOp>(op)) {
      if (ret.getNumOperands() != kNumStateValues)
        return;
      Value rax = ret.getOperand(kRet);
      // rax untouched from entry, undef, or leftover after a call known to
      // return nothing in rax (void, or float/double in xmm0) — including
      // through block-argument merges across if/else diamonds — is not a result.
      llvm::SmallPtrSet<Value, 16> seenRax;
      std::function<bool(Value)> isNonReturnRax = [&](Value v) -> bool {
        if (!v)
          return true;
        if (!seenRax.insert(v).second)
          return true; // cycle (loop): no new definition of rax
        if (v == entry.getArgument(kRet) || v.getDefiningOp<mach::UndefOp>())
          return true;
        if (auto call = v.getDefiningOp<mach::CallOp>();
            call && cast<OpResult>(v).getResultNumber() == kRet &&
            call.getArgs().size() == kNumStateValues) {
          if (auto cs = calleeSummary(call.getTarget(), nullptr);
              cs && !cs->returnsRax)
            return true;
        }
        if (auto arg = dyn_cast<BlockArgument>(v)) {
          Block *blk = arg.getOwner();
          if (blk == &entry)
            return arg.getArgNumber() == kRet;
          if (blk->hasNoPredecessors())
            return true;
          for (auto it = blk->pred_begin(), e = blk->pred_end(); it != e; ++it) {
            auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
            if (!br)
              return false;
            Value in = br.getSuccessorOperands(it.getSuccessorIndex())[arg.getArgNumber()];
            if (!in || !isNonReturnRax(in))
              return false;
          }
          return true;
        }
        return false;
      };
      if (isNonReturnRax(rax))
        return;
      sig.returnsRax = true;
    } else if (auto j = dyn_cast<mach::JumpIndirectOp>(op)) {
      std::optional<CallSummary> s;
      std::string kind = tailTarget(j, s);
      if (kind == "switch-default")
        return;
      if (kind == "tail") {
        // Unknown tail callee: assume it returns something.
        if (!s || s->returnsRax)
          sig.returnsRax = true;
        if (!s)
          incomplete("tail call to an unknown function");
      } else {
        sig.returnsRax = true;
        incomplete(kind);
      }
    }
  });

  // 1-64. 32-bit targets: is the result 64 bits in r0:r1 (eax:edx)? On
  // every return r1 is the high half of the value whose low half is r0, or
  // both are the result of a callee that returns 64 bits.
  if (sig.returnsRax && arch->pointerBytes == 4 && ci.intRets.size() > 1) {
    const unsigned kHi = ci.intRets[1];
    auto peelExt = [](Value v) {
      while (auto e = v.getDefiningOp<arith::ExtUIOp>())
        v = e.getIn();
      return v;
    };
    // The 64-bit value v is the low half of (trunc / slice 0 / & 2^32-1).
    auto lowOf = [&](Value v) -> Value {
      v = peelExt(v);
      if (auto t = v.getDefiningOp<arith::TruncIOp>())
        return t.getIn().getType().getIntOrFloatBitWidth() == 64 ? t.getIn() : Value();
      if (auto sl = v.getDefiningOp<mach::SliceOp>())
        return sl.getOffset() == 0 &&
                       sl.getInput().getType().getIntOrFloatBitWidth() == 64
                   ? sl.getInput()
                   : Value();
      if (auto a = v.getDefiningOp<arith::AndIOp>()) {
        APInt k;
        if (matchPattern(a.getRhs(), m_ConstantInt(&k)) && k == 0xffffffffull)
          return a.getLhs();
      }
      return Value();
    };
    auto highOf = [&](Value v) -> Value {
      v = peelExt(v);
      if (auto t = v.getDefiningOp<arith::TruncIOp>())
        v = t.getIn();
      else if (auto sl = v.getDefiningOp<mach::SliceOp>())
        return sl.getOffset() == 32 &&
                       sl.getInput().getType().getIntOrFloatBitWidth() == 64
                   ? sl.getInput()
                   : Value();
      if (auto sh = v.getDefiningOp<arith::ShRUIOp>()) {
        APInt k;
        if (matchPattern(sh.getRhs(), m_ConstantInt(&k)) && k == 32)
          return sh.getLhs();
      }
      return Value();
    };
    bool all = true, any = false;
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() != kNumStateValues)
        return;
      any = true;
      Value lo = ret.getOperand(kRet), hi = ret.getOperand(kHi);
      if (auto call = lo.getDefiningOp<mach::CallOp>();
          call && hi.getDefiningOp<mach::CallOp>() == call &&
          cast<OpResult>(lo).getResultNumber() == kRet &&
          cast<OpResult>(hi).getResultNumber() == kHi) {
        auto cs = calleeSummary(call.getTarget(), nullptr);
        if (!cs || !cs->returnsPair)
          all = false;
        return;
      }
      Value x = lowOf(lo), y = highOf(hi);
      if (x && x == y)
        return;
      // Multi-word arithmetic: r1 is computed from the carry (or borrow) of
      // the operation that produces r0, or from the high half of the value
      // whose low half is r0 (umull, adds/adc, subs/sbc).
      Operation *loDef = peelExt(lo).getDefiningOp();
      // RISC-V has no flags: the carry is sltu of the low result against an
      // addend, the borrow sltu of the subtraction's operands, and the high
      // product mulhu of the low product's operands (all at 32 bits).
      auto strip = [](Value v) {
        for (;;) {
          Operation *d = v.getDefiningOp();
          if (auto sl = dyn_cast_or_null<mach::SliceOp>(d);
              sl && sl.getOffset() == 0)
            v = sl.getInput();
          else if (isa_and_nonnull<arith::ExtUIOp, arith::TruncIOp>(d))
            v = d->getOperand(0);
          else
            return v;
        }
      };
      Value loCore = strip(lo);
      Operation *loOp = loCore.getDefiningOp();
      auto sameOperands = [&](Operation *d) {
        if (!loOp || loOp->getNumOperands() != 2 || d->getNumOperands() != 2)
          return false;
        Value a = strip(d->getOperand(0)), b = strip(d->getOperand(1));
        Value p = strip(loOp->getOperand(0)), q = strip(loOp->getOperand(1));
        return (a == p && b == q) || (a == q && b == p);
      };
      const bool rvCarry = arch->isRiscv();
      bool found = false;
      llvm::SmallVector<std::pair<Value, unsigned>> work{{hi, 0}};
      llvm::DenseSet<Value> seenV;
      while (!work.empty() && !found) {
        auto [v, depth] = work.pop_back_val();
        if (depth > 10 || !seenV.insert(v).second || seenV.size() > 96)
          continue;
        if (x && highOf(v) == x) {
          found = true;
          break;
        }
        Operation *d = v.getDefiningOp();
        if (!d)
          continue;
        if (auto fl = dyn_cast<mach::FlagOpOp>(d);
            fl && loDef && loDef->getNumOperands() == fl->getNumOperands() &&
            llvm::equal(loDef->getOperands(), fl->getOperands())) {
          found = true;
          break;
        }
        if (rvCarry) {
          if (auto c = dyn_cast<arith::CmpIOp>(d);
              c && c.getPredicate() == arith::CmpIPredicate::ult &&
              (strip(c.getLhs()) == loCore || sameOperands(d))) {
            found = true;
            break;
          }
          if (isa<arith::MulUIExtendedOp, arith::MulSIExtendedOp>(d) &&
              cast<OpResult>(v).getResultNumber() == 1 && sameOperands(d)) {
            found = true;
            break;
          }
        }
        for (Value o : d->getOperands())
          work.push_back({o, depth + 1});
      }
      if (!found)
        all = false;
    });
    sig.returnsPair = any && all;
  }

  std::optional<ResultSources> sources;
  if (arch->pointerBytes == 8)
    if (auto at = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry")) {
      std::vector<uint64_t> blocks; // behind jump tables
      fn.walk([&](Operation *op) {
        if (auto a = addrOfLoc(op->getLoc()))
          blocks.push_back(*a);
      });
      sources = resultSourcesOf(image, at.getValue().getZExtValue(), conv, callees, blocks);
    }

  // 1a. i386: a function that returns no float leaves the x87 stack as it
  // found it (the logical stack rotates back, X87.cpp), so st0 at a return
  // that differs from st0 at entry is a float result, whatever eax holds.
  // (Only a value computed by floating-point code counts: st0 after a call
  // is the callee's leftover unless the callee returns a float.)
  bool i386FloatResult = false;
  if (arch->arch == common::Arch::X86_32 && kFpRet != ~0u)
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() == kNumStateValues &&
          ret.getOperand(kFpRet) != entry.getArgument(kFpRet))
        i386FloatResult = true;
    });

  // 1b. No path returns rax: does every path return a float or double in
  // xmm0 (computed by floating-point code, or the result of a callee that
  // returns one)?
  auto fpWidth = [&](Value v) -> unsigned {
    llvm::SmallVector<std::pair<Value, unsigned>> work{{v, 0}};
    llvm::DenseSet<Value> seenV;
    unsigned bits = 0;
    while (!work.empty()) {
      auto [x, depth] = work.pop_back_val();
      if (depth > 12 || !seenV.insert(x).second)
        continue;
      if (auto ft = dyn_cast<FloatType>(x.getType()))
        return ft.getWidth() <= 64 ? ft.getWidth()
               : ft.getWidth() == 80 && arch->arch == common::Arch::X86_32
                   ? 80 // x87 st0
                   : 0;
      // RISC-V: fmin/fmax and sign injection are integer selects on the
      // bit pattern; the operands are bitcast to float for the compares.
      if (arch->isRiscv() && x != entry.getArgument(kFpRet))
        for (Operation *u : x.getUsers())
          if (auto bc = dyn_cast<arith::BitcastOp>(u))
            if (auto ft = dyn_cast<FloatType>(bc.getType());
                ft && ft.getWidth() <= 64)
              return ft.getWidth();
      if (auto arg = dyn_cast<BlockArgument>(x)) {
        if (arg.getOwner() == &entry)
          return 0;
        for (auto it = arg.getOwner()->pred_begin();
             it != arg.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            if (Value in = br.getSuccessorOperands(it.getSuccessorIndex())
                               [arg.getArgNumber()])
              work.push_back({in, depth + 1});
        continue;
      }
      Operation *d = x.getDefiningOp();
      if (!d)
        return 0;
      if (auto call = dyn_cast<mach::CallOp>(d)) {
        if (cast<OpResult>(x).getResultNumber() == kFpRet &&
            call.getArgs().size() == kNumStateValues)
          if (auto cs = calleeSummary(call.getTarget(), nullptr); cs && cs->returnsFP)
            return cs->returnsFP;
        return 0;
      }
      if (auto ins = dyn_cast<mach::InsertOp>(d)) {
        if (ins.getOffset() == 0)
          work.push_back({ins.getValue(), depth + 1});
        continue;
      }
      // A NaN-boxed single (RISC-V): the value with all ones above it.
      if (auto cat = dyn_cast<mach::ConcatOp>(d);
          cat && arch->isRiscv()) {
        APInt k;
        if (cat.getParts().size() == 2 &&
            matchPattern(cat.getParts()[1], m_ConstantInt(&k)) && k.isAllOnes())
          work.push_back({cat.getParts()[0], depth + 1});
        continue;
      }
      if (isa<arith::BitcastOp, arith::ExtUIOp, arith::TruncIOp, mach::SliceOp,
              mach::BitcastOp>(d)) {
        work.push_back({d->getOperand(0), depth + 1});
        continue;
      }
      if (isa<arith::SelectOp>(d)) {
        work.push_back({d->getOperand(1), depth + 1});
        work.push_back({d->getOperand(2), depth + 1});
        continue;
      }
    }
    return bits;
  };
  if (i386FloatResult) {
    bool computed = false;
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() == kNumStateValues &&
          ret.getOperand(kFpRet) != entry.getArgument(kFpRet) &&
          fpWidth(ret.getOperand(kFpRet)))
        computed = true;
    });
    if (computed)
      sig.returnsRax = false;
  }
  // RISC-V code builds FP constants in an integer register (`li a0, K;
  // fmv.d.x fa5, a0`), so a0 often holds a scratch value at the return of
  // a function whose result is in fa0. When every path returns a value
  // computed by FP code in fa0 and a0 is only scratch there (a constant,
  // or a value something else in the function uses too), the result is
  // fa0.
  // RISC-V: a constant returned in fa0 (`fmv.d.x fa0, zero` on the path of
  // an empty loop) is built from an integer register and says nothing
  // about the type: neither FP nor not.
  auto constFa0 = [&](Value f) {
    if (!arch->isRiscv())
      return false;
    if (matchPattern(f, m_Constant()))
      return true;
    auto cat = f.getDefiningOp<mach::ConcatOp>();
    return cat && llvm::all_of(cat.getParts(), [](Value p) {
             return matchPattern(p, m_Constant());
           });
  };
  if (sig.returnsRax && kFpRet != ~0u &&
      arch->isRiscv()) {
    bool all = true, any = false;
    Value entryF = entry.getArgument(kFpRet);
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() != kNumStateValues) {
        all = false;
        return;
      }
      Value f = ret.getOperand(kFpRet), r = ret.getOperand(kRet);
      if (constFa0(f))
        return;
      any = true;
      if (f == entryF || !fpWidth(f)) {
        all = false;
        return;
      }
      // Scratch: a constant, a value something other than returns and
      // branches uses, or a merge (block argument) of scratch values.
      llvm::DenseSet<Value> seenR;
      std::function<bool(Value, unsigned)> scratchOf = [&](Value v,
                                                           unsigned depth) {
        if (matchPattern(v, m_Constant()))
          return true;
        if (llvm::any_of(v.getUsers(), [](Operation *u) {
              return !isa<func::ReturnOp, BranchOpInterface>(u);
            }))
          return true;
        auto arg = dyn_cast<BlockArgument>(v);
        if (!arg || arg.getOwner() == &entry || depth > 8)
          return false;
        if (!seenR.insert(v).second)
          return true; // a loop: decided by the other inputs
        Block *blk = arg.getOwner();
        if (blk->hasNoPredecessors())
          return false;
        for (auto it = blk->pred_begin(); it != blk->pred_end(); ++it) {
          auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
          if (!br)
            return false;
          Value in = br.getSuccessorOperands(
              it.getSuccessorIndex())[arg.getArgNumber()];
          if (!in || !scratchOf(in, depth + 1))
            return false;
        }
        return true;
      };
      bool scratch = matchPattern(r, m_Constant()) ||
                     llvm::any_of(r.getUsers(), [](Operation *u) {
                       return !isa<func::ReturnOp>(u);
                     }) ||
                     scratchOf(r, 0);
      if (!scratch)
        all = false;
    });
    if (all && any)
      sig.returnsRax = false;
  }
  if (!sig.returnsRax && kFpRet != ~0u) {
    bool all = true, any = false;
    unsigned bits = 0;
    Value entryX = entry.getArgument(kFpRet);
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() != kNumStateValues) {
        all = false;
        return;
      }
      Value x = ret.getOperand(kFpRet);
      if (constFa0(x))
        return;
      unsigned b = x == entryX ? 0 : fpWidth(x);
      if (!b) {
        all = false;
        return;
      }
      any = true;
      bits = std::max(bits, b);
    });
    if (all && any)
      sig.returnsFP = bits;
  }

  // 64-bit targets: the machine code shows which registers are the result
  // (what the lifted code leaves in rax may be a scratch value, and a second
  // register needs telling apart from a leftover).
  if (sources) {
    unsigned bits = 0;
    if (kFpRet != ~0u)
      fn.walk([&](func::ReturnOp ret) {
        if (ret.getNumOperands() == kNumStateValues &&
            ret.getOperand(kFpRet) != entry.getArgument(kFpRet))
          bits = std::max(bits, fpWidth(ret.getOperand(kFpRet)));
      });
    ResultShape guess = shapeOf(sig);
    // (x0 is an argument as well: `return {s, strlen(s)}` leaves it alone.)
    if (!guess.rax && !guess.fp && !llvm::is_contained(intArgs, kRet))
      sources->from[kInt1] = 0;
    setShape(sig, resultShape(conv, *sources, guess, bits));
  }

  // 2. Inputs the kept outputs depend on: a backward slice from rax (if
  // returned), the returned memory (stores), branch conditions and ops with
  // side effects. Other returned registers are dropped by the wrapper, so
  // what only feeds them (rsp + 8 in the epilogue) is not an input.
  // Stack arguments start above what the call pushed (the x86 return
  // address) and the home space.
  const int64_t pushed = arch->callPushBytes;
  int64_t firstArgSlot = pushed + ci.homeSpace;
  std::set<int64_t> homeLoads; // home-space slots read back (va_start)
  unsigned stackSlots = 0;
  fn.walk([&](mach::LoadOp ld) {
    auto off = offsetFrom(ld.getAddr(), entryRsp);
    if (!off)
      return;
    // Slots up to the last byte read (a double is two i386 slots).
    int64_t size = ld.getType().getIntOrFloatBitWidth() / 8;
    if (*off >= firstArgSlot)
      stackSlots = std::max<unsigned>(
          stackSlots, unsigned((*off + std::max<int64_t>(size, 1) - 1 -
                                firstArgSlot) /
                                   arch->pointerBytes +
                               1));
    else if (*off >= pushed)
      homeLoads.insert(*off & ~7);
  });
  // Win64: spills into the caller's home space ([entry rsp + 8, + 40)) are
  // invisible to the caller unless the function reads them back.
  auto isPrivateSpill = [&](Value addr) {
    if (!ci.homeSpace)
      return false;
    auto off = offsetFrom(addr, entryRsp);
    return off && *off >= pushed && *off < firstArgSlot &&
           !homeLoads.count(*off & ~7);
  };

  // Narrow writes (al, ax) on the way to a returned rax: the upper bits are
  // leftover register contents a C caller of a bool/char/short function
  // never reads, so what they come from is not an input.
  llvm::DenseSet<Operation *> narrowRaxWrites;
  if (sig.returnsRax) {
    llvm::DenseSet<Value> chainSeen;
    llvm::SmallVector<Value> chain;
    fn.walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() == kNumStateValues)
        chain.push_back(ret.getOperand(kRet));
    });
    while (!chain.empty()) {
      Value v = chain.pop_back_val();
      if (!chainSeen.insert(v).second)
        continue;
      if (auto ins = v.getDefiningOp<mach::InsertOp>()) {
        if (ins.getOffset() == 0 &&
            ins.getValue().getType().getIntOrFloatBitWidth() <= 16)
          narrowRaxWrites.insert(ins);
        continue;
      }
      if (auto arg = dyn_cast<BlockArgument>(v); arg && arg.getOwner() != &entry)
        for (auto it = arg.getOwner()->pred_begin();
             it != arg.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            if (Value in = br.getSuccessorOperands(it.getSuccessorIndex())
                               [arg.getArgNumber()])
              chain.push_back(in);
    }
  }

  llvm::BitVector used(kNumStateValues);
  llvm::DenseSet<Value> seen;
  llvm::SmallVector<Value> work;
  auto push = [&](Value v) {
    if (v && seen.insert(v).second)
      work.push_back(v);
  };
  // Stores into the function's own frame (below the return address) are
  // inputs only if something live reads them: a load the walk reaches,
  // the stack arguments of a call, or an unknown read while the frame's
  // address has escaped. `push rax` to align the stack and `pop rcx` into
  // a dead register at the end reads no rax. Deferred until the walk
  // knows its reads; repeated until nothing changes.
  // A frame slot holding the entry value of a scratch register (not an
  // argument, not callee-saved: rax, r10, r11) is no stack argument of a
  // call under either convention; only loads count for it.
  struct FrameRead {
    int64_t lo, hi; // [lo, hi) from entry rsp
    bool call;
  };
  std::vector<FrameRead> frameReads;
  bool unknownLoad = false, unknownCall = false;
  struct FrameStore {
    mach::StoreOp st;
    int64_t lo, hi;
    bool scratch;
    bool used = false;
  };
  // A SysV variadic function's va_start register save area: the incoming
  // argument GPRs after the named ones at base + 8*i, and (behind `test
  // al, al`) xmm k..7 at base + 48 + 16*k. Those saves are no reads: what
  // reads them is va_arg, for the caller's extra arguments.
  llvm::DenseSet<Operation *> vaSaves;
  unsigned vaNamedInt = 0, vaNamedFp = 0;
  bool vaFpSaved = false;
  if (conv == x86::Convention::SysV) {
    std::map<unsigned, std::pair<int64_t, Operation *>> savedInt, savedFp; // index -> (offset, store)
    fn.walk([&](mach::StoreOp st) {
      auto a = dyn_cast<BlockArgument>(st.getValue());
      if (!a || a.getOwner() != &entry)
        return;
      auto off = offsetFrom(st.getAddr(), entryRsp);
      if (!off || *off >= 0)
        return;
      for (unsigned j = 0; j < intArgs.size(); ++j)
        if (intArgs[j] == a.getArgNumber())
          savedInt.try_emplace(j, *off, st.getOperation());
      for (unsigned k = 0; k < fpArgs.size(); ++k)
        if (fpArgs[k] == a.getArgNumber())
          savedFp.try_emplace(k, *off, st.getOperation());
    });
    // A run of indices first..last-of-list at the given stride; its first.
    auto run = [](const std::map<unsigned, std::pair<int64_t, Operation *>> &m, unsigned count,
                  int64_t stride) -> std::optional<unsigned> {
      if (m.empty() || m.rbegin()->first != count - 1)
        return std::nullopt;
      unsigned first = m.begin()->first;
      if (m.size() != count - first)
        return std::nullopt;
      for (auto &[i, v] : m)
        if (v.first != m.begin()->second.first + stride * int64_t(i - first))
          return std::nullopt;
      return first;
    };
    auto fpFirst = run(savedFp, unsigned(fpArgs.size()), 16);
    auto intFirst = run(savedInt, unsigned(intArgs.size()), 8);
    // The vector saves are behind a test of the incoming al (the vector
    // count): `test al, al; je`. Without it (a tail jump into a variadic
    // function after setting al) the save area is not the function's own;
    // -mno-sse code without vector saves is not recognised.
    auto testsAl = [&] {
      bool found = false;
      fn.walk([&](arith::CmpIOp cmp) {
        for (Value v : {cmp.getLhs(), cmp.getRhs()})
          for (int d = 0; d < 4 && v && !found; ++d) {
            if (v == entry.getArgument(kRet))
              found = true;
            else if (auto tr = v.getDefiningOp<arith::TruncIOp>())
              v = tr.getIn();
            else if (auto an = v.getDefiningOp<arith::AndIOp>())
              v = an.getLhs();
            else if (Operation *op = v.getDefiningOp(); op && op->getNumOperands() == 1)
              v = op->getOperand(0); // slices, extensions
            else
              break;
          }
      });
      return found;
    };
    bool layout = false;
    if (fpFirst) {
      int64_t base = savedFp.begin()->second.first - 48 - 16 * int64_t(*fpFirst);
      layout = savedInt.empty() ||
               (intFirst && savedInt.begin()->second.first == base + 8 * int64_t(*intFirst));
    }
    bool ok = layout && testsAl();
    // -mno-sse code: no vector saves and no al test; the GPR saves (a run
    // to the last argument register) count only with va_start's other
    // mark, its overflow area: the caller's stack arguments' address
    // (entry rsp + 8) stored to the frame.
    if (!fpFirst && savedFp.empty() && intFirst) {
      bool overflow = false;
      fn.walk([&](mach::StoreOp st) {
        auto v = offsetFrom(st.getValue(), entryRsp);
        auto at = offsetFrom(st.getAddr(), entryRsp);
        overflow |= v && *v == 8 && at && *at < 0;
      });
      // The named registers' slots stay empty: a tail jump into a variadic
      // function shows its saves with the caller's computed values there.
      int64_t base = savedInt.begin()->second.first - 8 * int64_t(*intFirst);
      bool namedSlotWritten = false;
      fn.walk([&](mach::StoreOp st) {
        auto at = offsetFrom(st.getAddr(), entryRsp);
        if (at && *at >= base && *at < base + 8 * int64_t(*intFirst))
          namedSlotWritten = true;
      });
      ok = layout = overflow && !namedSlotWritten;
      // A tail jump into it: the registers saved as they came in are no
      // reads (the save area is the callee's).
      if (overflow && namedSlotWritten)
        for (auto &[i, v] : savedInt)
          vaSaves.insert(v.second);
    }
    if (layout && !ok) {
      // A tail jump into a variadic function, the al test folded (al was a
      // nonzero constant): the registers it saves as they came in are not
      // read, but for xmm0 (al >= 1; the real count is unknown).
      for (auto &[i, v] : savedInt)
        vaSaves.insert(v.second);
      for (auto &[k, v] : savedFp)
        if (fpArgs[k] != fpArgs[0])
          vaSaves.insert(v.second);
    }
    if (ok) {
      vaNamedInt = intFirst ? *intFirst : unsigned(intArgs.size());
      vaNamedFp = fpFirst ? *fpFirst : 0;
      vaFpSaved = bool(fpFirst);
      for (auto &[i, v] : savedInt) {
        vaSaves.insert(v.second);
        sig.vaRegs.push_back(intArgs[i]);
      }
      for (auto &[i, v] : savedFp) {
        vaSaves.insert(v.second);
        sig.vaRegs.push_back(fpArgs[i]);
      }
      if (fpFirst)
        sig.vaRegs.push_back(kRet);
      sig.variadic = true;
    }
  }
  // AAPCS64: va_start fills in a va_list {stack, gr_top, vr_top, gr_offs,
  // vr_offs}: the caller's stack arguments, the ends of the two save areas,
  // and minus the bytes of each that hold unnamed arguments.
  if (conv == x86::Convention::AAPCS64 && !image.isMachO() && !image.isPE()) {
    std::map<int64_t, llvm::SmallVector<Value, 2>> stored;
    std::map<std::pair<unsigned, int64_t>, Operation *> saves; // (register, offset)
    llvm::SmallVector<int64_t> lists;
    fn.walk([&](mach::StoreOp st) {
      auto off = offsetFrom(st.getAddr(), entryRsp);
      if (!off || *off >= 0)
        return;
      stored[*off].push_back(st.getValue());
      if (auto v = offsetFrom(st.getValue(), entryRsp); v && *v >= 0 && !(*v & 7))
        lists.push_back(*off);
      else if (auto a = dyn_cast<BlockArgument>(st.getValue()); a && a.getOwner() == &entry)
        saves.try_emplace({a.getArgNumber(), *off}, st.getOperation());
    });
    auto pointerAt = [&](int64_t at) -> std::optional<int64_t> {
      auto it = stored.find(at);
      if (it != stored.end())
        for (Value v : it->second)
          if (auto off = offsetFrom(v, entryRsp); off && *off <= 0)
            return off;
      return std::nullopt;
    };
    // The 32-bit integer at `at`, stored alone or as the half of another.
    auto wordAt = [&](int64_t at) -> std::optional<int32_t> {
      for (int64_t from : {at, at - 4})
        if (auto it = stored.find(from); it != stored.end())
          for (Value v : it->second) {
            llvm::APInt k;
            if (matchPattern(v, m_ConstantInt(&k)) && int64_t(k.getBitWidth()) >= 8 * (at - from) + 32)
              return int32_t(k.extractBitsAsZExtValue(32, unsigned(8 * (at - from))));
          }
      return std::nullopt;
    };
    // How many of the last registers of `regs` are for unnamed arguments, by
    // the size of their save area. `whole`: all are stored there as they came
    // in. (Not so behind a jump into a variadic function, which sets some.)
    llvm::SmallVector<std::pair<unsigned, Operation *>> found;
    auto area = [&](const std::vector<unsigned> &regs, int64_t top, int32_t offs, int64_t size,
                    bool &whole) -> std::optional<unsigned> {
      if (offs > 0 || offs % size || -offs > size * int64_t(regs.size()))
        return std::nullopt;
      const unsigned n = unsigned(-offs / size);
      for (unsigned j = 0; j < n; ++j) {
        unsigned reg = regs[regs.size() - n + j];
        if (auto it = saves.find({reg, top + offs + size * int64_t(j)}); it != saves.end())
          found.push_back({reg, it->second});
        else
          whole = false;
      }
      return n;
    };
    bool any = false, whole = true;
    unsigned ints = 0, fps = 0;
    for (int64_t at : lists) {
      auto grOffs = wordAt(at + 24), vrOffs = wordAt(at + 28);
      if (!grOffs || !vrOffs)
        continue;
      auto grTop = pointerAt(at + 8), vrTop = pointerAt(at + 16);
      if ((!grTop && *grOffs) || (!vrTop && *vrOffs))
        continue;
      auto i = area(intArgs, grTop.value_or(0), *grOffs, 8, whole);
      auto f = area(fpArgs, vrTop.value_or(0), *vrOffs, 16, whole);
      if (!i || !f || (!*i && !*f))
        continue;
      any = true;
      ints = *i;
      fps = *f;
    }
    // Without the list (va_arg on fields kept in registers): the vector
    // registers to the last and the integer ones, but for a named one at
    // least. Code that saves all of them is a trampoline.
    if (!any) {
      auto run = [&](const std::vector<unsigned> &regs, int64_t size) {
        unsigned best = 0;
        for (auto &[key, op] : saves)
          if (key.first == regs.back()) {
            unsigned n = 1;
            while (n < regs.size() &&
                   saves.count({regs[regs.size() - 1 - n], key.second - size * int64_t(n)}))
              ++n;
            if (n > best) {
              best = n;
              for (unsigned j = 0; j < n; ++j)
                found.push_back({regs[regs.size() - 1 - j],
                                 saves.at({regs[regs.size() - 1 - j], key.second - size * int64_t(j)})});
            }
          }
        return best;
      };
      ints = run(intArgs, 8);
      fps = run(fpArgs, 16);
      any = fps >= 4 && ints >= 2 && ints < intArgs.size();
    }
    if (any) {
      for (auto &[reg, op] : found) {
        vaSaves.insert(op);
        sig.vaRegs.push_back(reg);
      }
      if (whole) {
        sig.variadic = true;
        vaNamedInt = unsigned(intArgs.size()) - ints;
        vaNamedFp = fps ? unsigned(fpArgs.size()) - fps : 0;
      }
    }
  }
  // A Win64 variadic function homes the argument registers after the named
  // ones in its caller's shadow space (entry rsp + 8 + 8*i, a run to r9)
  // and takes the address of the first (the va_list), storing it. (At -O0
  // every function homes all four, from rcx, and takes no address.)
  if (conv == x86::Convention::Win64) {
    std::map<unsigned, Operation *> homed;
    fn.walk([&](mach::StoreOp st) {
      auto a = dyn_cast<BlockArgument>(st.getValue());
      auto off = offsetFrom(st.getAddr(), entryRsp);
      if (!a || a.getOwner() != &entry || !off)
        return;
      for (unsigned j = 0; j < intArgs.size(); ++j)
        if (intArgs[j] == a.getArgNumber() && *off == 8 + 8 * int64_t(j))
          homed.try_emplace(j, st.getOperation());
    });
    unsigned n = unsigned(intArgs.size());
    if (!homed.empty() && homed.rbegin()->first == n - 1 &&
        homed.size() == n - homed.begin()->first && homed.begin()->first > 0) {
      unsigned named = homed.begin()->first;
      bool listTaken = false;
      fn.walk([&](mach::StoreOp st) {
        auto v = offsetFrom(st.getValue(), entryRsp);
        listTaken |= v && *v == 8 + 8 * int64_t(named);
      });
      if (listTaken) {
        vaNamedInt = named;
        vaNamedFp = 0; // positional slots: integers unless a prototype says
        for (auto &[j, op] : homed) {
          vaSaves.insert(op);
          sig.vaRegs.push_back(intArgs[j]);
        }
        sig.variadic = true;
      }
    }
  }
  // Apple arm64 passes variadic arguments on the stack: va_start is the
  // address of the stack pointer on entry, stored or passed to a call.
  if (conv == x86::Convention::AAPCS64 && image.isMachO()) {
    bool listTaken = false;
    fn.walk([&](Operation *op) {
      if (auto st = dyn_cast<mach::StoreOp>(op)) {
        auto v = offsetFrom(st.getValue(), entryRsp);
        listTaken |= v && *v == 0;
      } else if (auto call = dyn_cast<mach::CallOp>(op)) {
        ValueRange args = call.getArgs();
        for (unsigned r : intArgs)
          if (r < args.size())
            if (auto v = offsetFrom(args[r], entryRsp); v && *v == 0)
              listTaken = true;
      }
    });
    // Or va_arg in a loop: a load through a pointer that starts at the
    // entry stack pointer and steps (a block argument, its incoming value
    // the entry sp); fixed stack parameters are read at fixed offsets.
    if (!listTaken)
      fn.walk([&](mach::LoadOp ld) {
        Value p = ld.getAddr();
        if (auto add = p.getDefiningOp<arith::AddIOp>())
          if (matchPattern(add.getRhs(), m_Constant()))
            p = add.getLhs();
        auto arg = dyn_cast<BlockArgument>(p);
        if (!arg || arg.getOwner() == &entry)
          return;
        bool fromSp = false, steps = false;
        for (auto it = arg.getOwner()->pred_begin(); it != arg.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            if (Value in = br.getSuccessorOperands(it.getSuccessorIndex())[arg.getArgNumber()]) {
              if (auto v = offsetFrom(in, entryRsp); v && *v == 0)
                fromSp = true;
              else if (auto add = in.getDefiningOp<arith::AddIOp>(); add && add.getLhs() == arg)
                steps = true;
            }
        listTaken |= fromSp && steps;
      });
    if (listTaken) {
      sig.variadic = true;
      vaNamedInt = 0; // the named ones: what the code reads
    }
  }
  auto scratchEntry = [&](Value v) {
    auto a = dyn_cast<BlockArgument>(v);
    if (!a || a.getOwner() != &entry)
      return false;
    unsigned n = a.getArgNumber();
    // rax counts as an argument (al: the vector count of a variadic call),
    // but the incoming rax pushed to align the stack is no stack argument.
    return n < kNumStateValues && n != kSp && n != kMemIdx &&
           (n == kRet || !ci.arguments.test(n)) && !ci.calleeSaved.test(n);
  };
  std::vector<FrameStore> frameStores;
  auto byteSize = [](Type t) -> int64_t {
    if (t.isIntOrFloat())
      return std::max<int64_t>(1, t.getIntOrFloatBitWidth() / 8);
    if (auto v = dyn_cast<VectorType>(t))
      if (v.getElementType().isIntOrFloat())
        return v.getNumElements() *
               std::max<int64_t>(1, v.getElementType().getIntOrFloatBitWidth() / 8);
    return 64;
  };
  // Whether a value derived from the entry rsp reaches something other
  // than an address, rsp itself, or a register the convention gives no
  // meaning at a call.
  std::optional<bool> escapes;
  auto frameEscapes = [&]() {
    if (escapes)
      return *escapes;
    bool esc = false;
    llvm::SmallVector<Value> derived{entryRsp};
    llvm::DenseSet<Value> seenD{entryRsp};
    auto add = [&](Value v) {
      if (seenD.insert(v).second)
        derived.push_back(v);
    };
    auto stateArg = [&](unsigned n, unsigned base, unsigned size) {
      return n >= base && n < base + size && ci.arguments.test(n - base) && n - base != kSp;
    };
    while (!derived.empty() && !esc) {
      if (seenD.size() > 20000) {
        esc = true;
        break;
      }
      Value v = derived.pop_back_val();
      for (OpOperand &u : v.getUses()) {
        Operation *op = u.getOwner();
        unsigned n = u.getOperandNumber();
        if (auto st = dyn_cast<mach::StoreOp>(op)) {
          esc = u.get() == st.getValue() && n == st.getValueMutable().getOperandNumber();
        } else if (isa<mach::LoadOp>(op) || isa<func::ReturnOp>(op)) {
        } else if (auto call = dyn_cast<mach::CallOp>(op)) {
          esc = n == call.getTargetMutable().getOperandNumber() ||
                stateArg(n, call.getArgs().getBeginOperandIndex(), call.getArgs().size());
        } else if (auto j = dyn_cast<mach::JumpIndirectOp>(op)) {
          esc = n == j.getTargetMutable().getOperandNumber() ||
                stateArg(n, j.getState().getBeginOperandIndex(), j.getState().size());
        } else if (auto br = dyn_cast<BranchOpInterface>(op)) {
          for (unsigned i = 0; i < op->getNumSuccessors(); ++i) {
            OperandRange r = br.getSuccessorOperands(i).getForwardedOperands();
            if (!r.empty() && n >= r.getBeginOperandIndex() &&
                n < r.getBeginOperandIndex() + r.size())
              add(op->getSuccessor(i)->getArgument(n - r.getBeginOperandIndex()));
          }
        } else if (!isMemoryEffectFree(op)) {
          esc = true;
        } else {
          for (Value r : op->getResults())
            add(r);
        }
        if (esc)
          break;
      }
    }
    escapes = esc;
    return esc;
  };
  // Frame addresses handed out: stored to memory or passed to a call (a
  // va_list's reg_save_area, a local buffer). Whoever gets one reads from
  // there upwards.
  std::optional<std::vector<int64_t>> handedOut;
  auto handedOutNear = [&](int64_t lo) {
    if (!handedOut) {
      handedOut.emplace();
      auto note = [&](Value v) {
        if (auto o = offsetFrom(v, entryRsp))
          handedOut->push_back(*o);
      };
      fn.walk([&](Operation *op) {
        if (auto st = dyn_cast<mach::StoreOp>(op))
          note(st.getValue());
        else if (auto call = dyn_cast<mach::CallOp>(op))
          for (unsigned j = 0; j < call.getArgs().size(); ++j)
            if (j != kSp && ci.arguments.test(j))
              note(call.getArgs()[j]);
      });
    }
    for (int64_t e : *handedOut)
      if (e <= lo && lo - e < 256)
        return true;
    return false;
  };
  auto readFrom = [&](Value rsp, int64_t bytes, bool call) {
    auto c = offsetFrom(rsp, entryRsp);
    if (!c)
      (call ? unknownCall : unknownLoad) = true;
    else
      frameReads.push_back({*c, bytes < 0 ? INT64_MAX : *c + bytes, call});
  };
  // What a call reads: with a summary its arguments, else every argument
  // register (callee-saved registers only pass through; PruneState
  // forwards them). Always rsp, the segment bases and memory.
  // v is the entry value of a callee-saved register, possibly with narrow
  // writes (mach.insert) over it, also through merges.
  auto overCalleeSavedEntry = [&](Value v0) {
    llvm::SmallVector<Value> work{v0};
    llvm::DenseSet<Value> seenV;
    unsigned reg = ~0u;
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (!seenV.insert(v).second)
        continue;
      if (seenV.size() > 64)
        return false;
      if (auto arg = dyn_cast<BlockArgument>(v)) {
        if (arg.getOwner() == &entry) {
          unsigned n = arg.getArgNumber();
          if (!ci.calleeSaved.test(n) || n == kSp || n == kMemIdx ||
              (reg != ~0u && reg != n))
            return false;
          reg = n;
          continue;
        }
        for (auto it = arg.getOwner()->pred_begin();
             it != arg.getOwner()->pred_end(); ++it) {
          auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
          if (!br)
            return false;
          Value in = br.getSuccessorOperands(it.getSuccessorIndex())
                         [arg.getArgNumber()];
          if (!in)
            return false;
          work.push_back(in);
        }
        continue;
      }
      if (auto ins = v.getDefiningOp<mach::InsertOp>()) {
        work.push_back(ins.getDest());
        continue;
      }
      return false;
    }
    return reg != ~0u;
  };
  // The registers of the function's own declared parameters (its
  // prototype: applied, debug info, mangling): passed on as they came in,
  // they are real arguments, not leftovers (unknown and variadic callees).
  // Apple arm64's variadic convention (arguments past the named ones on
  // the stack): the 8-byte slots stored at a call's stack pointer, from 0.
  const bool appleVariadic = conv == x86::Convention::AAPCS64 && image.isMachO();
  struct AppleVa {
    bool saved = tlAppleVariadic;
    ~AppleVa() { tlAppleVariadic = saved; }
  } appleVaGuard;
  tlAppleVariadic = appleVariadic; // (summaries from variadic prototypes)
  auto appleVaSlots = [&](Value sp) -> unsigned {
    auto c = offsetFrom(sp, entryRsp);
    if (!c)
      return 0;
    std::set<int64_t> stored;
    fn.walk([&](mach::StoreOp st) {
      if (auto o = offsetFrom(st.getAddr(), entryRsp))
        stored.insert(*o);
    });
    unsigned n = 0;
    while (n < 16 && stored.count(*c + 8 * int64_t(n)))
      ++n;
    return n;
  };
  llvm::BitVector ownArgRegs(kNumStateValues);
  if (auto entryAttr = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"))
    if (auto own = ownPrototype(image, entryAttr.getValue().getZExtValue(), conv);
        own && !own->variadic) {
      CallSummary ps = summaryFromPrototype(*own, conv);
      for (unsigned j = 0; j < ps.intArgs && j < intArgs.size(); ++j)
        ownArgRegs.set(intArgs[j]);
      for (unsigned j = 0; j < ps.fpArgs && j < fpArgs.size(); ++j)
        ownArgRegs.set(fpArgs[j]);
    }
  // Lazy dominance check: if a volatile argument register was clobbered by an
  // earlier dominating call yet holds its entry value at `op`, the caller
  // explicitly saved it across that call and restored it as an argument.
  std::optional<DominanceInfo> domInfo;
  llvm::SmallVector<mach::CallOp> allCalls;
  bool callsCollected = false;
  auto clobberedBefore = [&](Operation *op, unsigned reg) -> bool {
    if (!op || ci.calleeSaved.test(reg))
      return false;
    if (!callsCollected) {
      callsCollected = true;
      fn.walk([&](mach::CallOp c) { allCalls.push_back(c); });
    }
    if (allCalls.empty())
      return false;
    if (!domInfo)
      domInfo.emplace(fn);
    for (mach::CallOp prev : allCalls) {
      if (prev.getOperation() == op)
        continue;
      if (prev->hasAttr("kraftwerk.preserves_ret") && reg == kRet)
        continue;
      if (domInfo->dominates(prev.getOperation(), op))
        return true;
    }
    return false;
  };
  llvm::DenseMap<Operation *, std::optional<CallSummary>> callSummaries;
  auto summaryOfCall = [&](mach::CallOp call) -> std::optional<CallSummary> & {
    auto it = callSummaries.find(call);
    if (it == callSummaries.end())
      it = callSummaries
               .try_emplace(call, calleeSummary(call.getTarget(), nullptr,
                                                /*allowIncomplete=*/true))
               .first;
    return it->second;
  };
  // An FP result register after a call that only further calls receive (every
  // call gets every register), none of them known to take FP arguments: left
  // there, no result. (rewriteStateCalls: fpResultRead.)
  llvm::DenseMap<Value, bool> fpLeftovers;
  // (AAPCS64: a variadic callee, if the format says so.)
  auto formatOf = [&](const CallSummary &s, ValueRange state) {
    return formatAtCall(image, s, conv, intArgs, [&](unsigned reg) -> std::optional<uint64_t> {
      llvm::APInt k;
      if (reg < state.size() && matchPattern(state[reg], m_ConstantInt(&k)))
        return k.getZExtValue();
      return std::nullopt;
    });
  };
  auto takesFp = [&](const std::optional<CallSummary> &s, ValueRange state) {
    if (!s || s->fpArgs || !s->variadic || !variadicInRegisters(conv))
      return s && (s->fpArgs || s->variadic);
    auto seq = formatOf(*s, state);
    return seq && llvm::is_contained(*seq, true);
  };
  auto fpLeftover = [&](Value result) {
    auto [it, fresh] = fpLeftovers.try_emplace(result, false);
    if (!fresh)
      return it->second;
    llvm::SmallVector<Value> work{result};
    llvm::DenseSet<Value> seen;
    bool read = false;
    while (!work.empty() && !read) {
      Value v = work.pop_back_val();
      if (!seen.insert(v).second)
        continue;
      for (OpOperand &u : v.getUses()) {
        Operation *op = u.getOwner();
        unsigned n = u.getOperandNumber();
        if (auto call = dyn_cast<mach::CallOp>(op)) {
          std::optional<CallSummary> &s = summaryOfCall(call);
          read = n != call.getArgs().getBeginOperandIndex() + kFpRet ||
                 takesFp(s, call.getArgs());
        } else if (auto j = dyn_cast<mach::JumpIndirectOp>(op);
                   j && j.getState().size() == kNumStateValues) {
          std::optional<CallSummary> s;
          std::string kind = tailTarget(j, s, /*allowIncomplete=*/true);
          read = n != j.getState().getBeginOperandIndex() + kFpRet ||
                 (kind == "tail" ? takesFp(s, j.getState()) : kind != "switch-default");
        } else if (isa<func::ReturnOp>(op)) {
          read = sig.returnsFP != 0;
        } else if (auto br = dyn_cast<BranchOpInterface>(op)) {
          bool forwarded = false;
          for (unsigned i = 0; i < op->getNumSuccessors(); ++i) {
            OperandRange r = br.getSuccessorOperands(i).getForwardedOperands();
            if (!r.empty() && n >= r.getBeginOperandIndex() &&
                n < r.getBeginOperandIndex() + r.size()) {
              work.push_back(op->getSuccessor(i)->getArgument(n - r.getBeginOperandIndex()));
              forwarded = true;
            }
          }
          read = !forwarded;
        } else {
          read = true;
        }
        if (read)
          break;
      }
    }
    return fpLeftovers[result] = !read;
  };
  // What the calls of the same function elsewhere in the image pass.
  auto otherSites = [&](Value target, Operation *op) -> SiteArguments {
    if (auto imp = op ? op->getAttrOfType<StringAttr>("kraftwerk.import") : StringAttr())
      return importSiteArguments(image, imp.getValue().str(), conv);
    IntegerAttr k;
    if (matchPattern(target, m_Constant(&k)))
      return callSiteArguments(image, k.getValue().getZExtValue(), conv);
    if (auto ld = target.getDefiningOp<mach::LoadOp>(); ld && matchPattern(ld.getAddr(), m_Constant(&k)))
      if (auto imp = image.importAt(k.getValue().getZExtValue()))
        return importSiteArguments(image, *imp, conv);
    return {};
  };
  // The function of the image a call goes to, if that is certain.
  auto calleeOf = [&](Value target) -> std::optional<uint64_t> {
    IntegerAttr at;
    if (!matchPattern(target, m_Constant(&at)))
      return std::nullopt;
    uint64_t to = at.getValue().getZExtValue();
    if (auto al = image.pltAliasMap().find(to); al != image.pltAliasMap().end())
      to = al->second;
    return image.isExecutable(to) && !image.importThunks().count(to) ? std::optional(to) : std::nullopt;
  };
  // target = load(load(obj) + N): obj.
  auto virtualObject = [&](Value target) -> Value {
    auto ld = target.getDefiningOp<mach::LoadOp>();
    if (!ld)
      return Value();
    Value a = ld.getAddr();
    if (auto add = a.getDefiningOp<arith::AddIOp>(); add && matchPattern(add.getRhs(), m_Constant()))
      a = add.getLhs();
    auto table = a.getDefiningOp<mach::LoadOp>();
    return table ? table.getAddr() : Value();
  };
  // How many integer arguments the calls of this function pass, or it reads
  // itself: nothing where too few calls tell.
  std::optional<std::optional<unsigned>> ownParametersOnce;
  auto ownParameters = [&]() -> std::optional<unsigned> {
    if (ownParametersOnce)
      return *ownParametersOnce;
    ownParametersOnce.emplace();
    auto own = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry");
    if (!own || !sig.vaRegs.empty())
      return std::nullopt;
    const uint64_t at = own.getValue().getZExtValue();
    const SiteArguments s = callSiteArguments(image, at, conv);
    auto read = argumentRegistersRead(image, at);
    if (s.calls < 2 || !read)
      return std::nullopt;
    unsigned n = s.intArgs;
    for (unsigned j = 0; j < intArgs.size(); ++j)
      if (intArgs[j] < 32 && (*read >> intArgs[j] & 1))
        n = std::max(n, j + 1);
    return *ownParametersOnce = n;
  };
  auto pushCallInputs = [&](Operation *callOp, Value target, ValueRange state,
                            const std::optional<CallSummary> &s) {
    // A virtual call: its class's functions may all leave arguments unused
    // that the caller passes. Without a class they are only a guess: the call
    // may as well go through a table of functions in C.
    const bool slotOfClass = s && llvm::StringRef(s->source).starts_with("vtable slot");
    const bool slotOfAny = s && llvm::StringRef(s->source).starts_with("any vtable's slot");
    const bool complete = s && s->argumentsKnown() && !slotOfAny;
    // What it reads against the convention.
    if (s)
      for (unsigned i = 0; i < arch->numGPRs && i < 32; ++i)
        if (s->alsoReads >> i & 1)
          push(state[i]);
    if (callOp) {
      // (`push rax` to make room counts as a read there; a summary knows
      // better.)
      if (auto reads = callOp->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.reads");
          reads && !complete && !slotOfAny)
        for (int32_t i : reads.asArrayRef())
          if (unsigned(i) < arch->numGPRs)
            push(state[i]);
      if (auto carries = callOp->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.carries"))
        for (size_t p = 0; p + 1 < size_t(carries.size()); p += 2)
          if (unsigned(carries[p + 1]) < arch->numGPRs &&
              !callOp->getResult(carries[p]).use_empty())
            push(state[carries[p + 1]]);
    }
    // Its stack arguments (and Win64 home space) from the call's rsp;
    // without a complete summary anything above it.
    // Apple arm64: a variadic callee's extra arguments are the 8-byte
    // slots stored from the call's stack pointer up.
    int64_t appleVa = 0;
    if (complete && s->variadic && appleVariadic)
      appleVa = 8 * int64_t(appleVaSlots(state[kSp]));
    // A variadic callee with a constant format: exactly its arguments, in
    // registers in convention order (Win64: by position), then stack slots.
    std::optional<std::vector<unsigned>> fmtRegs;
    if (complete && s->variadic && !appleVariadic) {
      if (auto seq = formatOf(*s, state)) {
        fmtRegs.emplace();
        bool win = conv == x86::Convention::Win64;
        unsigned ni = s->intArgs, nf = s->fpArgs, pos = std::max(s->intArgs, s->fpArgs), stack = 0;
        for (bool fp : *seq) {
          if (win) {
            if (pos < intArgs.size())
              fmtRegs->push_back(fp ? fpArgs[pos] : intArgs[pos]);
            else
              ++stack;
            ++pos;
          } else if (fp ? nf < fpArgs.size() : ni < intArgs.size()) {
            fmtRegs->push_back(fp ? fpArgs[nf++] : intArgs[ni++]);
          } else {
            ++stack;
          }
        }
        appleVa = 8 * int64_t(stack); // (stack slots past the named ones)
      }
    }
    // (From the call's rsp, which points at the pushed return address.)
    readFrom(state[kSp],
             complete || slotOfAny ? int64_t(arch->callPushBytes) + int64_t(ci.homeSpace) + 8 * int64_t(s->stackArgs) + appleVa : -1,
             true);
    push(target);
    // Whether a register is as it came in on some way to the call. al
    // counts a variadic call's vector registers, set on every way to it: a
    // scratch value on one and rax as it came in on another is none.
    auto mayBeUntouched = [&](unsigned reg) {
      llvm::SmallVector<Value> work{state[reg]};
      llvm::DenseSet<Value> seen;
      while (!work.empty()) {
        Value v = work.pop_back_val();
        auto a = dyn_cast_or_null<BlockArgument>(v);
        if (!a || !seen.insert(v).second)
          continue;
        if (a.getOwner() == &entry) {
          if (a.getArgNumber() == reg)
            return true;
          continue;
        }
        for (auto it = a.getOwner()->pred_begin(); it != a.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            work.push_back(br.getSuccessorOperands(it.getSuccessorIndex())[a.getArgNumber()]);
      }
      return false;
    };
    if (complete) {
      // (Win64: each position passes its integer or its float register.)
      bool win = conv == x86::Convention::Win64;
      SiteArguments site;
      if (slotOfClass && callOp)
        if (auto at = addrOfLoc(callOp->getLoc()))
          site = argumentsSetAt(image, *at, conv);
      const unsigned nInt = std::max(s->intArgs, site.intArgs), nFp = std::max(s->fpArgs, site.fpArgs);
      for (unsigned j = 0; j < nInt && j < intArgs.size(); ++j)
        if (!(win && (s->winFloatPositions >> j & 1)))
          push(state[intArgs[j]]);
      for (unsigned j = 0; j < nFp && j < fpArgs.size(); ++j)
        if (!win || (s->winFloatPositions >> j & 1) || !s->winFloatPositions)
          push(state[fpArgs[j]]);
      // It may take more, handed on to functions nobody looked at: so may this
      // one, if the register is as it came in.
      for (auto &[to, reg] : s->passedOnTo)
        if (auto a = dyn_cast<BlockArgument>(state[reg]);
            a && a.getOwner() == &entry && a.getArgNumber() == reg)
          if (auto at = calleeOf(target))
            sig.passedOnTo.insert({*at, reg});
      // A variadic callee: the extra arguments this caller sets (not the
      // registers it leaves as they came in), as many vector registers as
      // al says.
      if (fmtRegs) {
        for (unsigned r : *fmtRegs)
          push(state[r]);
        if (conv == x86::Convention::SysV)
          push(state[kRet]); // al
      } else if (s->variadic && !appleVariadic && conv == x86::Convention::Win64) {
        // Win64: the further integer registers the caller sets (variadic
        // floats are copied into them).
        auto passed = [&](unsigned reg) {
          Value v = state[reg];
          if (isa_and_nonnull<mach::UndefOp>(v.getDefiningOp()))
            return false;
          auto a = dyn_cast<BlockArgument>(v);
          return !(a && a.getOwner() == &entry && a.getArgNumber() == reg) || ownArgRegs.test(reg);
        };
        unsigned last = std::max(s->intArgs, s->fpArgs);
        for (unsigned j = last; j < intArgs.size(); ++j)
          if (passed(intArgs[j]))
            last = j + 1;
        for (unsigned j = std::max(s->intArgs, s->fpArgs); j < last; ++j)
          push(state[intArgs[j]]);
      } else if (s->variadic && !appleVariadic) {
        auto passed = [&](unsigned reg) {
          Value v = state[reg];
          if (isa_and_nonnull<mach::UndefOp>(v.getDefiningOp()))
            return false;
          auto a = dyn_cast<BlockArgument>(v);
          return !(a && a.getOwner() == &entry && a.getArgNumber() == reg) || ownArgRegs.test(reg);
        };
        for (unsigned j = s->intArgs; j < intArgs.size(); ++j)
          if (passed(intArgs[j]))
            push(state[intArgs[j]]);
        if (conv != x86::Convention::SysV) {
          // (Merged with a register as it came in: a scratch value.)
          for (unsigned j = s->fpArgs; j < fpArgs.size(); ++j)
            if (passed(fpArgs[j]) && (ownArgRegs.test(fpArgs[j]) || !mayBeUntouched(fpArgs[j])))
              push(state[fpArgs[j]]);
        } else {
        // The first al vector registers are passed, as they came in or not.
        unsigned nFp = fpArgs.size();
        if (auto al = lowByteConstant(state[kRet]))
          nFp = std::min<unsigned>(*al, fpArgs.size());
        for (unsigned j = s->fpArgs; j < fpArgs.size(); ++j)
          if (j < nFp && (passed(fpArgs[j]) || nFp != fpArgs.size()))
            push(state[fpArgs[j]]);
        push(state[kRet]);
        }
      }
    } else {
      // An unknown (or incomplete) callee takes the arguments the caller sets,
      // as a prefix in convention order (C passes no gaps): the GPRs up to the
      // last one set, the vector registers likewise, other argument registers
      // (al, upper halves) when set. A volatile register restored to its entry
      // value after an earlier dominating call was explicitly saved and passed.
      // Garbage: undefined, or what an earlier call left in a register it
      // does not return in; no argument comes after it.
      auto leftover = [&](Value v, unsigned reg) {
        if (isa_and_nonnull<mach::UndefOp>(v.getDefiningOp()))
          return true;
        auto r = dyn_cast<OpResult>(v);
        if (!r || !isa<mach::CallOp>(r.getOwner()) || r.getResultNumber() != reg ||
            ci.calleeSaved.test(reg))
          return false;
        // A result is the next call's first argument where that is the same
        // register (x0). Not on x86: there nobody set al by it.
        if (reg == kRet)
          return !llvm::is_contained(intArgs, reg);
        return ci.fpRets.empty() || reg != ci.fpRets[0] || fpLeftover(v);
      };
      // Through merges (a call in a loop): garbage on one path, and on the
      // others garbage too or the register as it came in.
      auto garbage = [&](unsigned reg) {
        if (leftover(state[reg], reg))
          return true;
        bool any = false;
        llvm::SmallVector<Value> work{state[reg]};
        llvm::DenseSet<Value> seen;
        while (!work.empty()) {
          Value v = work.pop_back_val();
          if (!seen.insert(v).second)
            continue;
          if (seen.size() > 64)
            return false;
          if (leftover(v, reg)) {
            any = true;
            continue;
          }
          auto a = dyn_cast<BlockArgument>(v);
          if (!a)
            return false;
          if (a.getOwner() == &entry) {
            if (a.getArgNumber() != reg)
              return false;
            continue;
          }
          for (auto it = a.getOwner()->pred_begin(); it != a.getOwner()->pred_end(); ++it) {
            auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
            Value in = br ? br.getSuccessorOperands(it.getSuccessorIndex())[a.getArgNumber()]
                          : Value();
            if (!in)
              return false;
            work.push_back(in);
          }
        }
        return any;
      };
      // (scratchVector, for the calls; x86-64 too: the C view goes by `given`.)
      auto scratch = [&](unsigned reg) {
        const bool sysv = conv == x86::Convention::SysV;
        if ((conv != x86::Convention::AAPCS64 && !sysv) || !llvm::is_contained(fpArgs, reg))
          return false;
        auto stored = [](Value v) {
          return llvm::any_of(v.getUsers(), [&](Operation *u) {
            auto st = dyn_cast<mach::StoreOp>(u);
            return st && st.getValue() == v;
          });
        };
        bool cameIn = false, zero = false, wide = false;
        llvm::SmallVector<Value> work{state[reg]};
        llvm::DenseSet<Value> seen;
        while (!work.empty()) {
          Value v = work.pop_back_val();
          if (!seen.insert(v).second)
            continue;
          if (seen.size() > 64)
            return false;
          APInt k;
          if (auto a = dyn_cast<BlockArgument>(v)) {
            if (a.getOwner() == &entry) {
              (a.getArgNumber() == reg ? cameIn : wide) = true;
              continue;
            }
            for (auto it = a.getOwner()->pred_begin(); it != a.getOwner()->pred_end(); ++it) {
              auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
              Value in = br ? br.getSuccessorOperands(it.getSuccessorIndex())[a.getArgNumber()]
                            : Value();
              if (!in)
                return false;
              work.push_back(in);
            }
          } else if (matchPattern(v, m_ConstantInt(&k))) {
            // (x86: xorps, for 0.0 as for clearing.)
            if (k.isZero() ? sysv && !stored(v) : k.getActiveBits() <= 64)
              return false;
            zero = true;
          } else if (auto e = v.getDefiningOp<arith::ExtUIOp>();
                     e && e.getIn().getType().getIntOrFloatBitWidth() <= 64) {
            return false;
          } else if (stored(v)) {
            zero = true;
          } else if (sysv && !v.getDefiningOp<mach::LoadOp>()) {
            return false; // (a result, arithmetic: may be a double)
          } else {
            wide = true;
          }
        }
        return cameIn ? zero || wide : zero && !wide;
      };
      auto set = [&](unsigned reg) {
        if (garbage(reg) || scratch(reg))
          return false;
        auto a = dyn_cast<BlockArgument>(state[reg]);
        if (a && a.getOwner() == &entry && a.getArgNumber() == reg)
          return ownArgRegs.test(reg) || clobberedBefore(callOp, reg);
        return true;
      };
      // On some way to the call the register holds what no C code passes: what
      // an earlier call left, a register no caller of this function sets, or
      // either with only a part written (setcc). So it is no argument, and none
      // comes after it.
      const std::optional<unsigned> own = ownParameters();
      auto junk = [&](unsigned reg) {
        const size_t position = llvm::find(intArgs, reg) - intArgs.begin();
        const bool vector = position == intArgs.size();
        if (ownArgRegs.test(reg))
          return false;
        llvm::SmallVector<Value> work{state[reg]};
        llvm::DenseSet<Value> seen;
        while (!work.empty()) {
          Value v = work.pop_back_val();
          if (!seen.insert(v).second)
            continue;
          if (seen.size() > 64)
            return false;
          if (leftover(v, reg))
            return true;
          if (auto in = v.getDefiningOp<mach::InsertOp>()) {
            work.push_back(in.getDest());
            continue;
          }
          auto a = dyn_cast<BlockArgument>(v);
          if (!a)
            continue;
          if (a.getOwner() == &entry) {
            if (a.getArgNumber() == reg && own && !vector && position >= *own)
              return true;
            continue;
          }
          for (auto it = a.getOwner()->pred_begin(); it != a.getOwner()->pred_end(); ++it)
            if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
              if (Value in = br.getSuccessorOperands(it.getSuccessorIndex())[a.getArgNumber()])
                work.push_back(in);
        }
        return false;
      };
      // `atLeast`: arguments it takes for another reason, passed on as they
      // came in.
      unsigned last = 0;
      auto prefix = [&](const std::vector<unsigned> &regs, unsigned atLeast) {
        last = 0;
        for (unsigned j = 0; j < regs.size() && !garbage(regs[j]) && (j < atLeast || !junk(regs[j])); ++j)
          if (set(regs[j]) || j < atLeast)
            last = j + 1;
        for (unsigned j = 0; j < last; ++j)
          push(state[regs[j]]);
        // The next one as it came in: only the callee tells.
        return last < regs.size() && !garbage(regs[last]) ? std::optional(regs[last]) : std::nullopt;
      };
      const SiteArguments other = otherSites(target, callOp);
      unsigned atLeastInt = other.intArgs;
      // A virtual call passes the object its table comes from.
      if (!atLeastInt && !intArgs.empty())
        if (Value obj = virtualObject(target); obj && obj == state[intArgs[0]])
          atLeastInt = 1;
      if (slotOfAny)
        atLeastInt = std::max(atLeastInt, s->intArgs);
      // Through a function pointer, no callee tells whether a register that
      // is handed on as it came in is an argument (`return o->f(o, a, b)`):
      // the calls of this function do.
      if (IntegerAttr k; !s && !other.sites && !matchPattern(target, m_Constant(&k)))
        if (auto own = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"); own && sig.vaRegs.empty())
          atLeastInt = std::max(atLeastInt, callSiteArguments(image, own.getValue().getZExtValue(), conv).intArgs);
      const std::optional<unsigned> moreInt = prefix(intArgs, atLeastInt);
      const unsigned lastInt = last;
      const std::optional<unsigned> moreFp = prefix(fpArgs, slotOfAny ? std::max(other.fpArgs, s->fpArgs) : other.fpArgs);
      if (auto at = callOp && conv != x86::Convention::Win64 ? addrOfLoc(callOp->getLoc()) : std::nullopt) {
        // Up to the first that is none; the C view leaves those out that are
        // no parameters of this function either. (Copies of a call: the most.)
        auto upTo = [&](const std::vector<unsigned> &regs, unsigned from) {
          while (from < regs.size() && !garbage(regs[from]) && !junk(regs[from]) && !scratch(regs[from]))
            ++from;
          return from;
        };
        auto &g = sig.given[*at];
        g = {std::max(g.first, upTo(intArgs, lastInt)), std::max(g.second, upTo(fpArgs, last))};
      }
      if (auto to = !s ? calleeOf(target) : std::nullopt) {
        for (unsigned j = 0; j < other.intArgs && j < intArgs.size(); ++j)
          if (auto a = dyn_cast<BlockArgument>(state[intArgs[j]]);
              a && a.getOwner() == &entry && a.getArgNumber() == intArgs[j] && !set(intArgs[j]))
            sig.guessed = true;
        // Not where several calls agree on less and its own code does not
        // read the register, and not what is saved for va_arg, unless the
        // call was given such a register already (other calls set as many).
        auto given = [&](const std::vector<unsigned> &regs, unsigned reg) {
          for (unsigned r : regs) {
            if (r == reg)
              break;
            auto a = dyn_cast<BlockArgument>(state[r]);
            if (llvm::is_contained(sig.vaRegs, r) && a && a.getOwner() == &entry && a.getArgNumber() == r)
              return true;
          }
          return false;
        };
        auto open = [&](unsigned reg) {
          if (llvm::is_contained(sig.vaRegs, reg))
            return given(llvm::is_contained(intArgs, reg) ? intArgs : fpArgs, reg);
          if (other.sites < 2)
            return true;
          auto read = argumentRegistersRead(image, *to);
          return !read || (reg < 32 && (*read >> reg & 1));
        };
        // (A vector register is hardly ever set, so that says little: only
        // where a caller of this function passes one.)
        auto takesFp = [&](unsigned reg) {
          auto own = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry");
          unsigned n = own ? callSiteArguments(image, own.getValue().getZExtValue(), conv).fpArgs : 0;
          return llvm::is_contained(llvm::ArrayRef<unsigned>(fpArgs).take_front(n), reg);
        };
        if (moreInt && open(*moreInt))
          sig.passedOnTo.insert({*to, *moreInt});
        if (moreFp && takesFp(*moreFp) && open(*moreFp))
          sig.passedOnTo.insert({*to, *moreFp});
      }
      // Win64: an incomplete callee that is already proven to read stack
      // arguments occupies all four positional register slots (rcx..r9 /
      // xmm0..xmm3) before stack slot 0.
      if (s && s->stackArgs > 0 && conv == x86::Convention::Win64) {
        for (unsigned j = 0; j < intArgs.size(); ++j) {
          if (j < fpArgs.size() && set(fpArgs[j]) && !set(intArgs[j]))
            push(state[fpArgs[j]]);
          else if (!garbage(intArgs[j]))
            push(state[intArgs[j]]);
          else if (j < fpArgs.size() && !garbage(fpArgs[j]))
            push(state[fpArgs[j]]);
        }
      }
      for (unsigned i = 0; i < kNumStateValues; ++i)
        if (ci.arguments.test(i) && !llvm::is_contained(intArgs, i) &&
            !llvm::is_contained(fpArgs, i) && set(i) && !(i == kRet && mayBeUntouched(i)))
          push(state[i]);
    }
    push(state[kSp]);
    for (auto &sp : specials)
      push(state[sp.first]);
    push(state[kMemIdx]);
  };
  // The returned rax: followed through the merges of its own chain. Where
  // it arrives at the incoming rax, that path does not set rax and returns
  // whatever the caller had there (unspecified, like a C function that
  // falls off its end); that is not a read of the incoming rax. A real use
  // of it elsewhere still reaches it through the slice below.
  llvm::DenseSet<Value> raxChainSeen;
  // A function whose only ways out are switch defaults (every other path
  // loops, e.g. a loop a snapshot read made endless) still reads its
  // inputs there: without them the C view's wrapper would pass poison and
  // LLVM would delete the whole body as undefined.
  bool anyExit = false;
  llvm::SmallVector<mach::JumpIndirectOp> switchDefaults;
  auto pushReturnedRax = [&](Value v) {
    llvm::SmallVector<Value> chain{v};
    while (!chain.empty()) {
      Value x = chain.pop_back_val();
      if (!raxChainSeen.insert(x).second)
        continue;
      if (x == entry.getArgument(kRet) && !(sig.returnsPair && llvm::is_contained(intArgs, kRet)))
        continue;
      if (auto arg = dyn_cast<BlockArgument>(x); arg && arg.getOwner() != &entry) {
        for (auto it = arg.getOwner()->pred_begin();
             it != arg.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            if (Value in = br.getSuccessorOperands(it.getSuccessorIndex())
                               [arg.getArgNumber()])
              chain.push_back(in);
        continue;
      }
      push(x);
    }
  };
  // The low bits of a vector register: what `cvtsi2sd xmm0, rax` leaves above
  // them is no input.
  auto pushLow = [&](Value v0, unsigned bits) {
    llvm::SmallVector<Value> chain{v0};
    llvm::DenseSet<Value> seenLow;
    while (!chain.empty()) {
      Value v = chain.pop_back_val();
      if (!v || !seenLow.insert(v).second)
        continue;
      if (auto ins = v.getDefiningOp<mach::InsertOp>()) {
        if (ins.getOffset() >= bits) {
          chain.push_back(ins.getDest());
          continue;
        }
        if (ins.getOffset() == 0 && ins.getValue().getType().getIntOrFloatBitWidth() >= bits) {
          push(ins.getValue());
          continue;
        }
      }
      if (auto arg = dyn_cast<BlockArgument>(v); arg && arg.getOwner() != &entry) {
        for (auto it = arg.getOwner()->pred_begin(); it != arg.getOwner()->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            chain.push_back(br.getSuccessorOperands(it.getSuccessorIndex())[arg.getArgNumber()]);
        continue;
      }
      push(v);
    }
  };
  // `mov dl, 1` for a bool there: the rest is the caller's own garbage.
  auto pushSecond = [&](Value v) {
    if (auto ins = v.getDefiningOp<mach::InsertOp>();
        ins && ins.getOffset() == 0 && ins.getDest() == entry.getArgument(ci.intRets[1])) {
      v = ins.getValue();
      sig.secondIsPart = true;
    }
    push(v);
  };
  fn.walk([&](Operation *op) {
    if (auto ret = dyn_cast<func::ReturnOp>(op)) {
      anyExit = true;
      if (ret.getNumOperands() == kNumStateValues) {
        push(ret.getOperand(kMemIdx));
        if (sig.returnsRax)
          pushReturnedRax(ret.getOperand(kRet));
        if (sig.returnsRax && sig.returnsPair)
          pushSecond(ret.getOperand(ci.intRets[1])); // r1, edx, rdx, x1
        for (unsigned k = 0; sig.returnsFP && k < sig.fpRegs; ++k)
          pushLow(ret.getOperand(ci.fpRets[k]), sig.returnsFP);
      } else {
        for (Value v : ret.getOperands())
          push(v);
      }
      return;
    }
    if (auto j = dyn_cast<mach::JumpIndirectOp>(op);
        j && j.getState().size() == kNumStateValues) {
      std::optional<CallSummary> s;
      std::string kind = tailTarget(j, s, /*allowIncomplete=*/true);
      if (kind == "switch-default") {
        // Out-of-table targets of a resolved switch: no exit of their own,
        // unless the function has no other (below).
        switchDefaults.push_back(j);
        return;
      }
      anyExit = true;
      if (kind == "tail") {
        pushCallInputs(j.getOperation(), j.getTarget(), j.getState(), s);
        return;
      }
      for (Value v : op->getOperands())
        push(v);
      return;
    }
    if (auto br = dyn_cast<BranchOpInterface>(op)) {
      llvm::DenseSet<unsigned> forwarded;
      for (unsigned i = 0; i < op->getNumSuccessors(); ++i) {
        OperandRange r = br.getSuccessorOperands(i).getForwardedOperands();
        for (unsigned k = 0; k < r.size(); ++k)
          forwarded.insert(r.getBeginOperandIndex() + k);
      }
      for (OpOperand &o : op->getOpOperands())
        if (!forwarded.count(o.getOperandNumber()))
          push(o.get());
      return;
    }
    if (auto call = dyn_cast<mach::CallOp>(op);
        call && call.getArgs().size() == kNumStateValues) {
      pushCallInputs(call.getOperation(), call.getTarget(), call.getArgs(),
                     summaryOfCall(call));
      return;
    }
    if (op->hasTrait<OpTrait::IsTerminator>() || !isMemoryEffectFree(op))
      for (Value v : op->getOperands())
        push(v);
  });
  if (!anyExit)
    for (mach::JumpIndirectOp j : switchDefaults)
      for (Value v : j->getOperands())
        push(v);
  while (!work.empty()) {
   while (!work.empty()) {
    Value v = work.pop_back_val();
    if (auto arg = dyn_cast<BlockArgument>(v)) {
      Block *b = arg.getOwner();
      if (b == &entry) {
        used.set(arg.getArgNumber());
        continue;
      }
      for (auto it = b->pred_begin(); it != b->pred_end(); ++it)
        if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
          push(br.getSuccessorOperands(it.getSuccessorIndex())
                   [arg.getArgNumber()]);
      continue;
    }
    if (Operation *d = v.getDefiningOp()) {
      if (auto st = dyn_cast<mach::StoreOp>(d);
          st && isPrivateSpill(st.getAddr())) {
        push(st.getMem());
        continue;
      }
      // A store the next memory operation overwrites in full before
      // anything reads memory (`push rax` as an 8-byte allocation, then
      // `mov qword [rsp], 0`): what it stored is no input.
      // (Also past stores to other frame slots in between: `push rax`,
      // homing r8 and r9, then `mov [rsp], rdx`.)
      if (auto st = dyn_cast<mach::StoreOp>(d); st && st.getResult().hasOneUse()) {
        auto bytesOf = [](Type t) -> int64_t {
          return t.isIntOrFloat() ? std::max<int64_t>(1, t.getIntOrFloatBitWidth() / 8) : 0;
        };
        auto a = offsetFrom(st.getAddr(), entryRsp);
        int64_t aw = bytesOf(st.getValue().getType());
        bool overwritten = false;
        mach::StoreOp cur = st;
        for (int step = 0; step < 8 && cur.getResult().hasOneUse(); ++step) {
          auto next = dyn_cast<mach::StoreOp>(*cur.getResult().getUsers().begin());
          if (!next || next.getMem() != cur.getResult())
            break;
          auto b = next.getAddr() == st.getAddr() ? a : offsetFrom(next.getAddr(), entryRsp);
          int64_t bw = bytesOf(next.getValue().getType());
          if (next.getAddr() == st.getAddr() || (a && b && *a == *b)) {
            overwritten = bw >= aw;
            break;
          }
          // another slot: disjoint from the stored bytes, or give up
          if (!a || !b || !aw || !bw || !(*b + bw <= *a || *a + aw <= *b))
            break;
          cur = next;
        }
        if (overwritten) {
          push(st.getMem());
          push(st.getAddr());
          continue;
        }
      }
      // Saving the incoming value of a callee-saved register (push rbx in
      // a prologue) is not a use: under the convention that value means
      // nothing to the function except that it is restored.
      // AAPCS64 also saves the link register (stp x29, x30) and the low
      // halves of v8-v15 (stp d8, d9): those are saves, not inputs either.
      if (auto st = dyn_cast<mach::StoreOp>(d)) {
        Value saved = st.getValue();
        bool lowHalf = false;
        if (auto sl = saved.getDefiningOp<mach::SliceOp>();
            sl && sl.getOffset() == 0 && arch->arch == common::Arch::AArch64 &&
            sl.getType().getIntOrFloatBitWidth() == 64) {
          saved = sl.getInput();
          lowHalf = true;
        }
        // i386: push ebx stores the 32-bit register, the whole value of
        // its container.
        bool i386Low = false;
        if (auto sl = saved.getDefiningOp<mach::SliceOp>();
            sl && sl.getOffset() == 0 && arch->pointerBytes == 4 &&
            sl.getType().getIntOrFloatBitWidth() == 32) {
          saved = sl.getInput();
          i386Low = true;
        } else if (auto tr = saved.getDefiningOp<arith::TruncIOp>();
                   tr && arch->pointerBytes == 4 &&
                   tr.getType().getIntOrFloatBitWidth() == 32) {
          saved = tr.getIn();
          i386Low = true;
        }
        (void)i386Low;
        auto arg = dyn_cast<BlockArgument>(saved);
        unsigned n = arg ? arg.getArgNumber() : ~0u;
        bool v8to15 = arch->arch == common::Arch::AArch64 && n >= 36 + 8 &&
                      n <= 36 + 15; // v8-v15 (MachineState: v0 at 36)
        bool isSave = arg && arg.getOwner() == &entry &&
                      ((!lowHalf && ci.calleeSaved.test(n) && n != kSp &&
                        n != kMemIdx) ||
                       (!lowHalf && arch->linkReg && n == *arch->linkReg) ||
                       (lowHalf && v8to15));
        if (isSave) {
          push(st.getMem());
          push(st.getAddr());
          continue;
        }
      }
      if (auto st = dyn_cast<mach::StoreOp>(d)) {
        if (auto off = offsetFrom(st.getAddr(), entryRsp); off && *off < 0) {
          frameStores.push_back({st, *off, *off + byteSize(st.getValue().getType()),
                                 scratchEntry(st.getValue())});
          push(st.getMem());
          push(st.getAddr());
          continue;
        }
      }
      if (auto ld = dyn_cast<mach::LoadOp>(d))
        readFrom(ld.getAddr(), byteSize(ld.getType()), false);
      if (auto call = dyn_cast<mach::CallOp>(d);
          call && call.getArgs().size() == kNumStateValues) {
        pushCallInputs(call.getOperation(), call.getTarget(), call.getArgs(),
                       summaryOfCall(call));
        continue;
      }
      // `setz al` / `mov al, 1` into the incoming rax: the upper bits are
      // the caller's own garbage; a C caller of a bool/char function reads
      // only the low part, so this is not a use of the incoming rax.
      if (auto ins = dyn_cast<mach::InsertOp>(d);
          ins && (narrowRaxWrites.count(d) ||
                  (ins.getOffset() == 0 &&
                   ins.getDest() == entry.getArgument(kRet)))) {
        push(ins.getValue());
        continue;
      }
      // A narrow write into a callee-saved register used as scratch (`mov
      // sil, 1` in a loop): the rest of the register is its entry value,
      // which under the convention is only something to restore, never
      // data. Only the written part is a use.
      if (auto ins = dyn_cast<mach::InsertOp>(d);
          ins && overCalleeSavedEntry(ins.getDest())) {
        push(ins.getValue());
        continue;
      }
      for (Value o : d->getOperands())
        push(o);
    }
   }
    // The deferred frame stores that a live read sees.
    for (FrameStore &f : frameStores) {
      if (f.used || vaSaves.count(f.st.getOperation()))
        continue;
      bool seenBy = (unknownLoad || (unknownCall && !f.scratch)) && frameEscapes();
      // A store just above a frame address that is handed out (a va_list
      // over the incoming registers, a local buffer) is read too.
      seenBy |= handedOutNear(f.lo);
      // AArch64: a whole vector register saved as it came in is no stack
      // argument of a call either (va_start's save area at the stack pointer).
      auto in = dyn_cast<BlockArgument>(f.st.getValue());
      const bool vectorSave = conv == x86::Convention::AAPCS64 && in && in.getOwner() == &entry &&
                              llvm::is_contained(fpArgs, in.getArgNumber());
      for (const FrameRead &r : frameReads)
        seenBy |= (!r.call || !(f.scratch || vectorSave)) && r.lo < f.hi && f.lo < r.hi;
      if (seenBy) {
        f.used = true;
        push(f.st.getValue());
      }
    }
  }

  // 3. Parameters: argument registers in convention order, up to the last
  // one used, so positions match a C prototype.
  if (sig.variadic) {
    // The named arguments are parameters; al (the vector count tested
    // before the saves) is not.
    for (unsigned j = 0; j < vaNamedInt && j < intArgs.size(); ++j)
      // (Win64: a named float position reads its xmm register, not the GPR.)
      if (!(conv == x86::Convention::Win64 && j < fpArgs.size() && used.test(fpArgs[j]) &&
            !used.test(intArgs[j])))
        used.set(intArgs[j]);
    for (unsigned j = 0; j < vaNamedFp && j < fpArgs.size(); ++j)
      used.set(fpArgs[j]);
    if (vaFpSaved)
      used.reset(kRet);
    // Those saved for va_arg are no parameters: what reads them there passes
    // them on to a callee not known yet (recursion).
    if (conv == x86::Convention::AAPCS64)
      for (unsigned reg : sig.vaRegs)
        used.reset(reg);
  }
  llvm::BitVector taken(kNumStateValues);
  auto addPrefix = [&](const std::vector<unsigned> &regs) {
    int last = -1;
    for (unsigned j = 0; j < regs.size(); ++j)
      if (used.test(regs[j]))
        last = int(j);
    for (int j = 0; j <= last; ++j) {
      sig.params.push_back(regs[j]);
      taken.set(regs[j]);
    }
    return unsigned(last + 1);
  };
  sig.intCount = addPrefix(intArgs);
  sig.fpCount = addPrefix(fpArgs);
  // Win64 assigns argument registers by position: a position is an integer
  // or a float, so the other register of a used position is no filler
  // parameter (`f(int a, double d)`: rcx, xmm1; not xmm0).
  if (conv == x86::Convention::Win64)
    for (unsigned j = 0; j < intArgs.size() && j < fpArgs.size(); ++j) {
      bool i = used.test(intArgs[j]), f = used.test(fpArgs[j]);
      unsigned drop = i && !f ? fpArgs[j] : f && !i ? intArgs[j] : ~0u;
      if (drop != ~0u && taken.test(drop)) {
        llvm::erase(sig.params, drop);
        taken.reset(drop);
      }
    }
  sig.stackArgs = stackSlots;
  unsigned rsp = kSp;
  sig.ownStack = used.test(rsp) && stackSlots == 0;
  // i386 (all arguments) and ARM (the fifth word on): stack slots; the
  // wrapper takes them as parameters and passes a stack of its own with
  // them stored in place.
  if (arch->pointerBytes == 4 && used.test(rsp)) {
    sig.ownStack = true;
    sig.stackParams = stackSlots;
  }
  auto special = [&](unsigned k) {
    return k < specials.size() ? std::optional<unsigned>(specials[k].first)
                               : std::nullopt;
  };
  sig.fsGlobal = special(0) && used.test(*special(0));
  sig.gsGlobal = special(1) && used.test(*special(1));
  // Anything else the code reads stays a parameter (rsp when there are
  // stack arguments, callee-saved registers it uses as inputs): replacing
  // a real input by poison would change the meaning. For callers such a
  // function is not described by an argument count.
  // i386: the x87 control word (r8, X87.cpp) is the ABI default at entry.
  auto defaultCw = [&](unsigned i) {
    return arch->arch == common::Arch::X86_32 && i == 8;
  };
  const bool onlyReads = sig.complete && arch->arch == common::Arch::X86_64;
  bool allGPRs = true;
  for (unsigned i = 0; i < kNumStateValues; ++i)
    if (used.test(i) && !taken.test(i) && i != kMemIdx &&
        !(i == rsp && sig.ownStack) && !(special(0) == i && sig.fsGlobal) &&
        !(special(1) == i && sig.gsGlobal) && !defaultCw(i)) {
      sig.params.push_back(i);
      // i386 fastcall (ecx, edx) and thiscall (ecx) pass arguments there.
      bool regArg = arch->arch == common::Arch::X86_32 && (i == 1 || i == 2);
      if (i != rsp && !regArg) {
        incomplete("reads " + valueName(i) + " on entry");
        if (i < arch->numGPRs)
          sig.alsoReads |= 1u << i;
        else
          allGPRs = false;
      }
    }
  if (!onlyReads || !allGPRs)
    sig.alsoReads = 0;

  // 4. The function's own prototype (its C++ mangling, or a C name from the
  // platform headers) is what its callers rely on: it decides the argument
  // registers and the return, whatever the code passes on to unknown
  // callees. What the code reads besides argument registers stays a
  // parameter.
  if (auto entryAttr = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"))
    if (auto own = ownPrototype(image, entryAttr.getValue().getZExtValue(), conv)) {
      CallSummary ps = summaryFromPrototype(*own, conv);
      llvm::BitVector isArg(kNumStateValues);
      for (unsigned r : intArgs)
        isArg.set(r);
      for (unsigned r : fpArgs)
        isArg.set(r);
      std::vector<unsigned> params;
      std::vector<std::pair<std::string, CType>> types;
      bool typed = !own->variadic;
      std::vector<unsigned> his;
      std::vector<std::pair<std::string, CType>> armStack;
      bool armStackOk = true;
      if (typed) {
        for (const ProtoParam &pp : protoParams(*own, conv)) {
          if (pp.reg != ~0u) {
            params.push_back(pp.reg);
            types.push_back({pp.name, pp.type});
            // A 64-bit value in a core register pair (jlong, soft double).
            his.push_back(arch->arch == common::Arch::ARM &&
                                  pp.reg < arch->numGPRs && wideOn32(pp.type)
                              ? pp.reg + 1
                              : ~0u);
          } else if (arch->arch == common::Arch::ARM) {
            if (pp.type.cls == CType::Record)
              armStackOk = false;
            armStack.push_back({pp.name, pp.type});
          }
        }
      } else {
        for (unsigned j = 0; j < ps.intArgs && j < intArgs.size(); ++j)
          params.push_back(intArgs[j]);
        for (unsigned j = 0; j < ps.fpArgs && j < fpArgs.size(); ++j)
          params.push_back(fpArgs[j]);
        types.resize(params.size());
      }
      bool armOwnStack = arch->arch == common::Arch::ARM && typed &&
                         !armStack.empty() && armStackOk;
      for (unsigned i : sig.params)
        if (!isArg.test(i) &&
            !(armOwnStack && i == arch->spIdx) &&
            std::find(params.begin(), params.end(), i) == params.end()) {
          params.push_back(i);
          types.push_back({});
        }
      his.resize(params.size(), ~0u);
      sig.params = std::move(params);
      sig.paramTypes = std::move(types);
      sig.paramHi = std::move(his);
      if (armOwnStack) {
        // The declared stack parameters, in order (4-byte slots, 64-bit
        // values 8-byte aligned).
        unsigned off = 0;
        for (auto &[pn, t] : armStack)
          off = (wideOn32(t) ? (off + 7) / 8 * 8 + 8 : off + 4);
        sig.stackParamTypes = std::move(armStack);
        sig.stackParams = off / 4;
        sig.ownStack = true;
      }
      sig.intCount = ps.intArgs;
      sig.fpCount = ps.fpArgs;
      sig.stackArgs = ps.stackArgs;
      // An unknown return type (Itanium mangling): what the code returns.
      const bool codeTells = arch->pointerBytes == 8 && codeTellsResult(*own);
      if (!own->retUnknown && !(codeTells && sig.returnsFP)) {
        const bool pair = sig.returnsPair;
        setShape(sig, shapeOf(ps));
        if (codeTells)
          sig.returnsPair = pair;
        else
          sig.returnsPair = ps.returnsPair;
      }
      sig.complete = true;
      sig.reason.clear();
      sig.prototype = own->text() + " (" + own->source + ")";
      if ((sig.returnsPair && arch->pointerBytes == 8) || (codeTells && sig.returnsFP))
        sig.retType = {}; // what the registers hold
      else if (ps.returnsRax && !own->hiddenReturn && own->ret.cls == CType::Int)
        sig.retType = own->ret;
      else if (ps.returnsRax && own->ret.cls == CType::Record)
        sig.retType = CType{own->ret.spelling + " *", CType::Int, 8, true}; // hidden pointer
      else if (!ps.returnsRax && ps.returnsFP && own->ret.cls == CType::FP)
        sig.retType = own->ret; // the declared spelling (jfloat, FLOAT, ...)
      // i386: the declared parameters are the stack slots, in order.
      if (arch->arch == common::Arch::X86_32 && !own->variadic) {
        unsigned slots = 0;
        bool ok = true;
        std::vector<std::pair<std::string, CType>> st;
        for (auto &[pname, t] : own->params) {
          unsigned size = t.pointer ? 4
                          : t.cls == CType::Int && t.size == 8 && !wideOn32(t)
                              ? 4
                              : t.size;
          if (!size || (t.cls == CType::Record && size > 8)) {
            ok = false;
            break;
          }
          st.push_back({pname, t});
          slots += (size + 3) / 4;
        }
        if (ok && slots) {
          sig.stackParamTypes = std::move(st);
          sig.stackParams = slots;
          sig.ownStack = true;
          sig.stackArgs = slots;
        }
      }
    }
  return sig;
}

/// The C view's own stack: 64 KB while LLVM optimizes, so that nothing the
/// code touches near its frame is out of bounds (compactStackFrame cuts it
/// afterwards). The stack pointer has 64 bytes (home space, alignment) above
/// it and points at the return-address slot on x86 (8 mod 16 as after a
/// call), 16-byte aligned on AArch64.
constexpr uint64_t kOwnStackBytes = 0x10000;
int64_t ownStackEntrySp(const common::ArchInfo &arch) {
  return int64_t(kOwnStackBytes - 64 - arch.callPushBytes);
}

/// "i64", "i128" (two registers), "double", "{i64, double}".
std::string resultText(const ResultShape &r, bool wide) {
  std::string gpr = wide && r.pair ? "i128" : wide || r.pair ? "i64" : "i32";
  std::string fp = r.fp == 80    ? "long double"
                   : r.fp == 128 ? "i128"
                   : r.fp == 64  ? "double"
                   : r.fp == 32  ? "float"
                                 : "";
  if (fp.empty() || (r.rax && !wide))
    return r.rax ? gpr : "void";
  if (!r.fields())
    return fp;
  std::string out = r.rax ? "{" + gpr : "{" + fp;
  for (unsigned k = r.rax ? 0 : 1; k < r.fpRegs; ++k)
    out += ", " + fp;
  return out + "}";
}

/// The LLVM type of a result: the register's, i128 for a pair, a struct for a
/// mix or several vector registers.
llvm::Type *resultType(llvm::LLVMContext &ctx, const common::ArchInfo &arch, const ResultShape &r) {
  llvm::Type *fp = r.fp == 80    ? llvm::Type::getX86_FP80Ty(ctx)
                   : r.fp == 128 ? llvm::Type::getInt128Ty(ctx)
                   : r.fp == 64  ? llvm::Type::getDoubleTy(ctx)
                   : r.fp == 32  ? llvm::Type::getFloatTy(ctx)
                                 : nullptr;
  llvm::Type *gpr = llvm::Type::getIntNTy(ctx, resultBits(arch, r.pair));
  if (fp && r.rax)
    return llvm::StructType::get(ctx, {gpr, fp});
  if (fp && r.fpRegs > 1)
    return llvm::StructType::get(ctx, llvm::SmallVector<llvm::Type *, 4>(r.fpRegs, fp));
  return r.rax ? gpr : fp ? fp : llvm::Type::getVoidTy(ctx);
}

/// A floating-point value as the bits a register of type `t` holds (RISC-V
/// boxes a float: all ones above it).
llvm::Value *fpToRegister(llvm::IRBuilder<> &b, llvm::Value *v, llvm::Type *t,
                          const common::ArchInfo &arch) {
  if (v->getType()->isFloatingPointTy())
    v = b.CreateBitCast(v, b.getIntNTy(v->getType()->getPrimitiveSizeInBits()));
  if (!t->isIntegerTy())
    return v;
  const bool box = arch.isRiscv() && v->getType()->isIntegerTy(32) && t->isIntegerTy(64);
  v = b.CreateZExtOrTrunc(v, t);
  return box ? b.CreateOr(v, 0xffffffff00000000ull) : v;
}

/// What a vector register passes, as a float or double where its bits show
/// one: a constant, or a value converted from one.
llvm::Value *fpArgument(llvm::IRBuilder<> &b, llvm::Value *v) {
  using namespace llvm::PatternMatch;
  llvm::Value *x = nullptr;
  if (match(v, m_ZExtOrSelf(m_BitCast(m_Value(x)))) && (x->getType()->isDoubleTy() || x->getType()->isFloatTy()))
    return x;
  if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(v); k && k->getValue().getActiveBits() <= 64) {
    const uint64_t bits = k->getZExtValue();
    const unsigned exp = bits >> 52 & 0x7ff, exp32 = bits >> 23 & 0xff;
    if (bits == 0 || (exp > 0x3ff - 64 && exp < 0x3ff + 64))
      return llvm::ConstantFP::get(b.getContext(), llvm::APFloat(llvm::bit_cast<double>(bits)));
    if (bits >> 32 == 0 && exp32 > 127 - 32 && exp32 < 127 + 32)
      return llvm::ConstantFP::get(b.getContext(), llvm::APFloat(llvm::bit_cast<float>(uint32_t(bits))));
  }
  return v;
}

/// Register `reg` after a call whose result is a struct (resultType); null if
/// it is none of its parts.
llvm::Value *resultField(llvm::IRBuilder<> &b, llvm::Value *call, unsigned reg, llvm::Type *t,
                         const ConventionInfo &ci) {
  auto *st = llvm::dyn_cast<llvm::StructType>(call->getType());
  if (!st)
    return nullptr;
  unsigned fps = 0;
  for (unsigned k = 0; k < st->getNumElements(); ++k) {
    const bool gpr = st->getElementType(k)->isIntegerTy(64);
    if (reg == (gpr ? ci.intRets[0] : ci.fpRets[fps++]))
      return gpr ? b.CreateExtractValue(call, {k})
                 : fpToRegister(b, b.CreateExtractValue(call, {k}), t, *ci.arch);
  }
  return nullptr;
}

/// Ends a C wrapper at `b` with a result made by `combine` from registers
/// `regs` of the state `call` returns. Inlines the call.
void returnMerged(llvm::IRBuilder<> &b, llvm::CallInst *call, llvm::ArrayRef<unsigned> regs,
                  llvm::function_ref<llvm::Value *(llvm::ArrayRef<llvm::Value *>)> combine) {
  // A place holder keeps track of the returned state across inlining.
  llvm::FreezeInst *state = llvm::cast<llvm::FreezeInst>(b.Insert(new llvm::FreezeInst(call)));
  llvm::Instruction *end = b.CreateUnreachable();
  llvm::InlineFunctionInfo info;
  (void)llvm::InlineFunction(*call, info);
  llvm::Value *v = state->getOperand(0);
  auto part = [&](unsigned r) -> llvm::Value * {
    auto *phi = llvm::dyn_cast<llvm::PHINode>(v);
    if (!phi) {
      b.SetInsertPoint(state);
      return b.CreateExtractValue(v, {r});
    }
    b.SetInsertPoint(phi);
    auto *p = b.CreatePHI(llvm::cast<llvm::StructType>(v->getType())->getElementType(r),
                          phi->getNumIncomingValues());
    for (unsigned i = 0; i < phi->getNumIncomingValues(); ++i) {
      llvm::BasicBlock *from = phi->getIncomingBlock(i);
      b.SetInsertPoint(from->getTerminator());
      p->addIncoming(b.CreateExtractValue(phi->getIncomingValue(i), {r}), from);
    }
    return p;
  };
  llvm::SmallVector<llvm::Value *, 4> parts;
  for (unsigned r : regs)
    parts.push_back(part(r));
  b.SetInsertPoint(end);
  b.CreateRet(combine(parts));
  end->eraseFromParent();
  state->eraseFromParent();
  if (auto *phi = llvm::dyn_cast<llvm::PHINode>(v); phi && phi->use_empty())
    phi->eraseFromParent();
}

/// Renames the lifted function to NAME.state (internal, always inlined)
/// and adds `NAME` with the C signature calling it.
bool addCWrapper(llvm::Module &m, const std::string &name,
                 const CSignature &sig, uint64_t base, uint64_t entryAddr,
                 const std::map<unsigned, size_t> &classes, std::string &error) {
  const common::ArchInfo &arch =
      sig.arch ? *sig.arch : common::archInfo(common::Arch::X86_64);
  llvm::Function *st = m.getFunction(name);
  if (!st || st->arg_size() != arch.numValues) {
    error = "unexpected signature of the lifted function";
    return false;
  }
  st->setName(name + ".state");
  st->setLinkage(llvm::GlobalValue::InternalLinkage);
  st->addFnAttr(llvm::Attribute::AlwaysInline);
  llvm::LLVMContext &ctx = m.getContext();
  // Parameter types: the prototype's (pointers, narrow integers, float and
  // double) where there is one, else the register's.
  auto cType = [&](const CType &t) -> llvm::Type * {
    if (t.spelling.empty())
      return nullptr;
    if (t.pointer)
      return llvm::PointerType::get(ctx, 0);
    if (t.cls == CType::FP)
      return t.size == 4 ? llvm::Type::getFloatTy(ctx)
             : t.size == 8 ? llvm::Type::getDoubleTy(ctx)
                           : nullptr;
    if (t.size == 1 || t.size == 2 || t.size == 4 || t.size == 8)
      return llvm::Type::getIntNTy(ctx, t.size * 8);
    return nullptr;
  };
  std::vector<llvm::Type *> types;
  for (unsigned j = 0; j < sig.params.size(); ++j) {
    llvm::Type *t = j < sig.paramTypes.size() ? cType(sig.paramTypes[j].second)
                                              : nullptr;
    // i386 registers hold 32-bit values.
    if (!t && arch.pointerBytes == 4 && sig.params[j] < arch.numGPRs)
      t = llvm::Type::getInt32Ty(ctx);
    types.push_back(t ? t : st->getFunctionType()->getParamType(sig.params[j]));
  }
  // Stack slots as parameters (i386): the prototype's (pointers as 32-bit
  // values: the lifted code reads 4-byte slots), else one integer each.
  std::vector<unsigned> stackOffsets; // per stack parameter
  if (!sig.stackParamTypes.empty()) {
    unsigned off = 0;
    for (auto &[pname, t] : sig.stackParamTypes) {
      unsigned size = t.pointer ? 4
                      : t.cls == CType::Int && t.size == 8 && !wideOn32(t)
                          ? 4
                          : t.size;
      if (arch.arch == common::Arch::ARM && size == 8)
        off = (off + 7) / 8 * 8; // AAPCS: 8-byte aligned
      llvm::Type *ty = t.pointer ? llvm::Type::getInt32Ty(ctx)
                       : t.cls == CType::FP
                           ? (size == 4 ? llvm::Type::getFloatTy(ctx)
                                        : llvm::Type::getDoubleTy(ctx))
                           : llvm::Type::getIntNTy(ctx, 8 * size);
      types.push_back(ty);
      stackOffsets.push_back(off);
      off += (size + 3) / 4 * 4;
    }
  } else {
    for (unsigned j = 0; j < sig.stackParams; ++j) {
      types.push_back(llvm::Type::getIntNTy(ctx, 8 * arch.pointerBytes));
      stackOffsets.push_back(j * arch.pointerBytes);
    }
  }
  llvm::Type *declaredRet = sig.returnsRax ? cType(sig.retType) : nullptr;
  const ResultShape shape = shapeOf(sig);
  llvm::Type *ret = declaredRet ? declaredRet : resultType(ctx, arch, shape);
  auto *w = llvm::Function::Create(llvm::FunctionType::get(ret, types, false),
                                   llvm::GlobalValue::ExternalLinkage, name, m);
  for (unsigned j = 0; j < sig.params.size(); ++j) {
    std::string pname = j < sig.paramTypes.size() ? sig.paramTypes[j].first : "";
    w->getArg(j)->setName(pname.empty() ? arch.valueName(sig.params[j]) : pname);
  }
  for (unsigned j = 0; j < sig.params.size(); ++j)
    if (auto c = classes.find(sig.params[j]); c != classes.end())
      w->addParamAttr(j, llvm::Attribute::get(ctx, "kraftwerk.class", std::to_string(c->second)));
  for (unsigned j = 0; j < stackOffsets.size(); ++j)
    w->getArg(unsigned(sig.params.size()) + j)
        ->setName(j < sig.stackParamTypes.size() &&
                          !sig.stackParamTypes[j].first.empty()
                      ? sig.stackParamTypes[j].first
                      : "arg" + std::to_string(j + 1));
  llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", w));
  llvm::Type *i64 = llvm::Type::getInt64Ty(ctx);
  // A typed parameter as the register value the lifted code expects.
  auto toState = [&](llvm::Value *v, llvm::Type *t) -> llvm::Value * {
    if (v->getType() == t)
      return v;
    if (v->getType()->isPointerTy())
      v = b.CreatePtrToInt(v, i64);
    else if (v->getType()->isFloatingPointTy())
      v = b.CreateBitCast(v, b.getIntNTy(v->getType()->getPrimitiveSizeInBits()));
    return b.CreateZExtOrTrunc(v, t);
  };
  llvm::Value *ownRsp = nullptr;
  if (sig.ownStack) {
    auto *frame = b.CreateAlloca(llvm::ArrayType::get(b.getInt8Ty(), kOwnStackBytes),
                                 nullptr, "stack");
    frame->setAlignment(llvm::Align(16));
    ownRsp = b.CreateAdd(b.CreatePtrToInt(frame, i64),
                         b.getInt64(uint64_t(ownStackEntrySp(arch))),
                         arch.valueName(arch.spIdx));
    // The stack arguments in their slots above the return address.
    for (unsigned j = 0; j < stackOffsets.size(); ++j) {
      llvm::Value *slot = b.CreateAdd(
          ownRsp, b.getInt64(arch.callPushBytes + stackOffsets[j]));
      b.CreateStore(w->getArg(unsigned(sig.params.size()) + j),
                    b.CreateIntToPtr(slot, llvm::PointerType::get(ctx, 0)));
    }
  }
  auto segGlobal = [&](const char *gname) -> llvm::Value * {
    llvm::GlobalVariable *g = m.getGlobalVariable(gname);
    if (!g)
      g = new llvm::GlobalVariable(m, i64, /*isConstant=*/false,
                                   llvm::GlobalValue::ExternalLinkage,
                                   nullptr, gname);
    return b.CreateLoad(i64, g, llvm::StringRef(gname).drop_front(12));
  };
  auto specials = specialValues(arch);
  auto specialAt = [&](unsigned k, unsigned i) {
    return k < specials.size() && specials[k].first == i;
  };
  ConventionInfo wci = common::conventionInfo(
      arch.arch == common::Arch::AArch64  ? x86::Convention::AAPCS64
      : arch.arch == common::Arch::X86_32 ? x86::Convention::Cdecl
      : arch.arch == common::Arch::BPF    ? x86::Convention::EBPF
      : arch.arch == common::Arch::RISCV64 ? x86::Convention::LP64D
      : arch.arch == common::Arch::RISCV32 ? x86::Convention::ILP32D
      : arch.arch == common::Arch::ARM
          ? (sig.returnsFP ? x86::Convention::AAPCSVFP : x86::Convention::AAPCS)
          : x86::Convention::SysV);
  std::vector<llvm::Value *> args;
  for (unsigned i = 0; i < arch.numValues; ++i) {
    llvm::Type *t = st->getFunctionType()->getParamType(i);
    auto it = std::find(sig.params.begin(), sig.params.end(), i);
    auto hiIt = std::find(sig.paramHi.begin(), sig.paramHi.end(), i);
    auto asI64 = [&](llvm::Value *v) -> llvm::Value * {
      if (v->getType()->isFloatingPointTy())
        v = b.CreateBitCast(v, b.getIntNTy(v->getType()->getPrimitiveSizeInBits()));
      return b.CreateZExtOrTrunc(v, i64);
    };
    if (it != sig.params.end()) {
      unsigned j = unsigned(it - sig.params.begin());
      if (j < sig.paramHi.size() && sig.paramHi[j] != ~0u)
        args.push_back(b.CreateZExtOrTrunc(
            b.CreateAnd(asI64(w->getArg(j)), 0xffffffffull), t));
      else
        args.push_back(toState(w->getArg(j), t));
    } else if (i != ~0u && hiIt != sig.paramHi.end()) {
      unsigned j = unsigned(hiIt - sig.paramHi.begin());
      args.push_back(b.CreateZExtOrTrunc(b.CreateLShr(asI64(w->getArg(j)), 32), t));
    }
    else if (i == arch.spIdx && ownRsp)
      args.push_back(ownRsp);
    else if (specialAt(0, i) && sig.fsGlobal)
      args.push_back(segGlobal(specials[0].second));
    else if (specialAt(1, i) && sig.gsGlobal)
      args.push_back(segGlobal(specials[1].second));
    else if (i == arch.memIdx)
      args.push_back(llvm::Constant::getNullValue(t)); // token placeholder
    else if (arch.arch == common::Arch::X86_32 && i == 8)
      args.push_back(llvm::ConstantInt::get(t, 0x37f)); // x87 control word
    else if (llvm::is_contained(sig.vaRegs, i)) {
      // The caller's variadic arguments: unknown, but not undefined (an
      // external value, like the segment bases; LLVM would fold a frozen
      // poison to 0).
      std::string gname = "va_" + arch.valueName(i);
      llvm::GlobalVariable *g = m.getGlobalVariable(gname);
      if (!g)
        g = new llvm::GlobalVariable(m, t, /*isConstant=*/true,
                                     llvm::GlobalValue::ExternalLinkage, nullptr, gname);
      auto *ld = b.CreateLoad(t, g);
      ld->setMetadata(llvm::LLVMContext::MD_invariant_load, llvm::MDNode::get(ctx, {}));
      args.push_back(ld);
    }
    else if (sig.returnsPair && sig.secondIsPart && i == wci.intRets[1])
      // The rest of a register a bool is returned in (`mov dl, 1`): unknown,
      // but poison there would take the first half of the result with it.
      args.push_back(llvm::Constant::getNullValue(t));
    else
      args.push_back(llvm::PoisonValue::get(t));
  }
  llvm::CallInst *call = b.CreateCall(st, args);
  // A subprogram for the wrapper keeps the inlined debug lines (the
  // addresses) valid.
  if (llvm::DISubprogram *sp = st->getSubprogram()) {
    llvm::DIBuilder dib(m, /*AllowUnresolved=*/false, sp->getUnit());
    unsigned line = entryAddr >= base ? unsigned(entryAddr - base + 1) : 0;
    llvm::DISubprogram *wsp = dib.createFunction(
        sp->getFile(), name, name, sp->getFile(), line,
        dib.createSubroutineType(dib.getOrCreateTypeArray({})), line,
        llvm::DINode::FlagZero, llvm::DISubprogram::SPFlagDefinition);
    w->setSubprogram(wsp);
    call->setDebugLoc(llvm::DILocation::get(ctx, line, 0, wsp));
    dib.finalize();
  }
  // Two results of one call keep a merge of whole states alive where the
  // function returns in several places (LLVM splits it only for a single
  // use): inlined here, the merge is made for the two registers.
  if (sig.returnsRax && sig.returnsPair && arch.pointerBytes == 8 &&
      call->getType()->isStructTy()) {
    returnMerged(b, call, {wci.intRets[0], wci.intRets[1]}, [&](llvm::ArrayRef<llvm::Value *> v) {
      return b.CreateOr(b.CreateZExt(v[0], ret), b.CreateShl(b.CreateZExt(v[1], ret), 64));
    });
    return true;
  }
  if (shape.fields() && ret->isStructTy() && call->getType()->isStructTy()) {
    llvm::SmallVector<unsigned, 4> regs;
    if (shape.rax)
      regs.push_back(wci.intRets[0]);
    for (unsigned k = 0; k < shape.fpRegs; ++k)
      regs.push_back(wci.fpRets[k]);
    returnMerged(b, call, regs, [&](llvm::ArrayRef<llvm::Value *> v) {
      llvm::Value *r = llvm::PoisonValue::get(ret);
      for (unsigned k = 0; k < v.size(); ++k) {
        llvm::Type *t = llvm::cast<llvm::StructType>(ret)->getElementType(k);
        llvm::Value *x = b.CreateTrunc(v[k], b.getIntNTy(t->getPrimitiveSizeInBits()));
        r = b.CreateInsertValue(r, b.CreateBitCast(x, t), {k});
      }
      return r;
    });
    return true;
  }
  if (sig.returnsRax) {
    unsigned r0 = wci.intRets[0];
    llvm::Value *rax = call->getType()->isStructTy()
                           ? b.CreateExtractValue(call, {r0},
                                                  arch.valueName(r0))
                           : static_cast<llvm::Value *>(call);
    if (sig.returnsPair && call->getType()->isStructTy() &&
        wci.intRets.size() > 1) {
      // r0:r1 (eax:edx): low and high words of the 64-bit result.
      unsigned r1 = wci.intRets[1];
      llvm::Value *hi = b.CreateExtractValue(call, {r1}, arch.valueName(r1));
      rax = b.CreateOr(b.CreateAnd(rax, 0xffffffffull), b.CreateShl(hi, 32));
    }
    if (ret->isPointerTy())
      rax = b.CreateIntToPtr(rax, ret);
    else if (ret != rax->getType())
      rax = b.CreateTrunc(rax, ret);
    b.CreateRet(rax);
  } else if (sig.returnsFP && call->getType()->isStructTy()) {
    unsigned f0 = wci.fpRets[0];
    llvm::Value *x = b.CreateExtractValue(call, {f0}, arch.valueName(f0));
    x = b.CreateTrunc(x, b.getIntNTy(sig.returnsFP));
    b.CreateRet(b.CreateBitCast(x, ret));
  } else {
    b.CreateRetVoid();
  }
  return true;
}

/// `kraftwerk.field` metadata on a named field address: the record and the
/// field ("_STARTUPINFOW", "dwFlags"), for the pseudo C's constant names.
/// Compiler runtime helpers (MSVC stack cookie checks, stack probes) that
/// preserve the caller's return value registers (rax / xmm0 / x0) across calls.
static bool preservesReturnReg(llvm::StringRef name) {
  return name == "__security_check_cookie" ||
         name == "_security_check_cookie" ||
         name == "__chkstk" || name == "_chkstk" ||
         name == "___chkstk_ms" ||
         name == "__alloca_probe" || name == "__alloca_probe_16" ||
         name.ends_with(".__security_check_cookie") ||
         name.ends_with(".__chkstk");
}

/// A caller-saved register read after a call the callee does not set (a
/// result register it leaves, xmm0 after a function returning in rax): what
/// the callee's own calls left there, unknown. Poison lets LLVM drop junk
/// built on it, but a value that reaches memory or the return would print as
/// a made-up constant (poison folds to 0), and for one that decides a branch
/// (also an address, a divisor or the target of a call) LLVM would pick a side
/// and drop the code on the other. Such a value becomes an opaque
/// `<reg>_after_<callee>()` instead, one per call (inaccessible memory only,
/// so neither merged nor in the way of other folds). Null if not observable.
static llvm::Value *clobberedAfterCall(llvm::IRBuilder<> &b, llvm::ExtractValueInst *ev,
                                       const common::ArchInfo &arch, llvm::StringRef callee) {
  if (ev->use_empty() || !ev->getType()->isIntegerTy())
    return nullptr;
  // Observable: reaches a store, a return, a branch, an address, a divisor or
  // the target of a call through arithmetic.
  auto isCallTarget = [](llvm::User *u, llvm::Value *v) {
    auto *c = llvm::dyn_cast<llvm::CallBase>(u);
    if (!c)
      return false;
    llvm::Function *f = c->getCalledFunction();
    return c->getCalledOperand() == v ||
           (f && c->arg_size() && c->getArgOperand(0) == v &&
            (f->getName().starts_with("__kraftwerk_call") ||
             f->getName().starts_with("__kraftwerk_jump_indirect")));
  };
  llvm::SmallVector<std::pair<llvm::Value *, unsigned>, 16> work{{ev, 0}};
  llvm::SmallPtrSet<llvm::Value *, 32> seen;
  bool observable = false;
  while (!work.empty() && !observable) {
    auto [v, depth] = work.pop_back_val();
    if (!seen.insert(v).second || depth > 8)
      continue;
    for (llvm::User *u : v->users()) {
      auto *bin = llvm::dyn_cast<llvm::BinaryOperator>(u);
      if (llvm::isa<llvm::StoreInst, llvm::LoadInst>(u) ||
          llvm::cast<llvm::Instruction>(u)->isTerminator() ||
          (bin && bin->isIntDivRem() && bin->getOperand(1) == v) || isCallTarget(u, v)) {
        observable = true;
      } else if (llvm::isa<llvm::CastInst, llvm::BinaryOperator, llvm::SelectInst, llvm::PHINode,
                           llvm::ICmpInst, llvm::FreezeInst, llvm::GetElementPtrInst,
                           llvm::InsertValueInst, llvm::ExtractValueInst>(u)) {
        work.push_back({u, depth + 1});
      }
      if (observable)
        break;
    }
  }
  if (!observable)
    return nullptr;
  std::string reg = arch.valueName(ev->getIndices()[0]);
  std::string fname = reg + "_after_" + (callee.empty() ? std::string("call") : callee.str());
  for (char &ch : fname)
    if (!(std::isalnum((unsigned char)ch) || ch == '_'))
      ch = '_';
  llvm::Module &m = *b.GetInsertBlock()->getModule();
  auto fty = llvm::FunctionType::get(ev->getType(), false);
  llvm::FunctionCallee f = m.getOrInsertFunction(fname, fty);
  if (auto *fn = llvm::dyn_cast<llvm::Function>(f.getCallee())) {
    fn->setMemoryEffects(llvm::MemoryEffects::inaccessibleMemOnly());
    fn->addFnAttr(llvm::Attribute::NoUnwind);
    fn->addFnAttr(llvm::Attribute::WillReturn);
  }
  return b.CreateCall(f, {}, reg + "_after");
}

/// How a record object's fields are named: "." for an object, "->" for one
/// reached through a pointer (kraftwerk.pointer_object: SharedUserData).
static const char *memberSep(const llvm::GlobalVariable *gv) {
  return gv->getMetadata("kraftwerk.pointer_object") ? "->" : ".";
}

static void markField(llvm::Instruction *i, llvm::StringRef record, llvm::StringRef field) {
  llvm::LLVMContext &ctx = i->getContext();
  i->setMetadata("kraftwerk.field", llvm::MDNode::get(ctx, {llvm::MDString::get(ctx, record),
                                                             llvm::MDString::get(ctx, field)}));
}

/// The loads and stores through `p` itself, the object's address: accesses
/// of its first field (offset 0), marked as such.
static void markFirstFieldAccesses(llvm::Value *p, const RecordType &rec,
                                   const llvm::DataLayout &dl) {
  for (llvm::User *u : p->users()) {
    llvm::Instruction *acc = nullptr;
    unsigned bytes = 0;
    if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(u); ld && ld->getPointerOperand() == p) {
      acc = ld;
      bytes = unsigned(dl.getTypeStoreSize(ld->getType()));
    } else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u); st && st->getPointerOperand() == p) {
      acc = st;
      bytes = unsigned(dl.getTypeStoreSize(st->getValueOperand()->getType()));
    }
    if (!acc)
      continue;
    // The first field at offset 0 of the access's width (a union there picks
    // the member of that size, not whichever the field list happens to end on).
    std::string first = rec.fieldAt(0, bytes);
    if (!first.empty())
      markField(acc, rec.name, first);
  }
}

/// An import call with its header prototype: the parameters in declaration
/// order from the registers or stack slots the convention assigns, as the
/// declared types (pointers, narrow integers, float/double from the low
/// bits of the xmm register), and the result into rax or xmm0. Returns
/// false (nothing changed) for what it cannot type: SysV records passed by
/// value, x87 long double.
/// Apple arm64: the extra arguments of a variadic call, the 8-byte slots
/// stored from the call's stack pointer `sp` up, before the call in its
/// block (addresses compared as root + constant through add/sub chains).
std::vector<llvm::Value *> appleStackVarArgs(llvm::CallInst *c, llvm::Value *sp,
                                             llvm::IRBuilder<> &b) {
  auto rooted = [](llvm::Value *v) {
    int64_t off = 0;
    for (int d = 0; d < 8; ++d) {
      if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v)) {
        v = ip->getOperand(0);
        continue;
      }
      auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(v);
      auto *k = bo ? llvm::dyn_cast<llvm::ConstantInt>(bo->getOperand(1)) : nullptr;
      if (!k || (bo->getOpcode() != llvm::Instruction::Add &&
                 bo->getOpcode() != llvm::Instruction::Sub))
        break;
      off += bo->getOpcode() == llvm::Instruction::Add ? k->getSExtValue() : -k->getSExtValue();
      v = bo->getOperand(0);
    }
    return std::make_pair(v, off);
  };
  std::set<int64_t> slots;
  auto [spRoot, spOff] = rooted(sp);
  for (llvm::Instruction *i = c->getPrevNode(); i; i = i->getPrevNode())
    if (auto *st = llvm::dyn_cast<llvm::StoreInst>(i)) {
      auto [root, off] = rooted(st->getPointerOperand());
      off -= spOff;
      if (root == spRoot && off >= 0 && off % 8 == 0)
        slots.insert(off);
    }
  std::vector<llvm::Value *> out;
  for (int64_t k = 0; k < 16 && slots.count(8 * k); ++k) {
    llvm::Value *at = b.CreateAdd(sp, b.getInt64(8 * k));
    out.push_back(b.CreateLoad(b.getInt64Ty(), b.CreateIntToPtr(at, b.getPtrTy()),
                               "va_arg" + std::to_string(k + 1)));
  }
  return out;
}

llvm::CallInst *typedImportCall(llvm::CallInst *c, const Prototype &proto,
                                x86::Convention conv, llvm::StringRef import,
                                llvm::Value *indirectTarget = nullptr,
                                llvm::StringRef overloadName = "",
                                const ResultShape &unknownResult = {true}) {
  using x86::Convention;
  bool win = conv == Convention::Win64;
  bool arm32 = common::isArm32(conv);
  bool armVfp = conv == Convention::AAPCSVFP && !proto.variadic;
  unsigned sUsed = 0; // AAPCS-VFP: bit i set when s_i is taken
  llvm::LLVMContext &ctx = c->getContext();
  llvm::Module &m = *c->getModule();
  llvm::Type *i64 = llvm::Type::getInt64Ty(ctx), *i128 = llvm::Type::getInt128Ty(ctx);
  llvm::Type *ptr = llvm::PointerType::get(ctx, 0);
  ConventionInfo ci = convInfo(conv);
  const common::ArchInfo &archI = *ci.arch;
  const unsigned kNumStateValues = archI.numValues, kMemIdx = archI.memIdx,
                 kSp = archI.spIdx, kRet = ci.intRets[0],
                 kFpRet = ci.fpRets.empty() ? ~0u : ci.fpRets[0];
  const int64_t kFirstArgSlot = int64_t(archI.callPushBytes) + ci.homeSpace;
  (void)kNumStateValues;
  std::vector<unsigned> intRegs, fpRegs;
  argRegs(conv, intRegs, fpRegs);
  auto state = [&](unsigned i) { return c->getArgOperand(1 + i); };

  // LLVM type of a C type as passed (nullptr: cannot type it).
  auto passType = [&](const CType &t) -> llvm::Type * {
    if (t.pointer)
      return ptr;
    if (arm32) { // ILP32: only the explicitly 64-bit types are 8 bytes
      if (t.cls == CType::Record) // up to 4 bytes in one register
        return t.size && t.size <= 4 ? llvm::Type::getInt32Ty(ctx) : nullptr;
      if (t.cls == CType::Int && t.size == 8 && !wideOn32(t))
        return llvm::Type::getInt32Ty(ctx);
    }
    switch (t.cls) {
    case CType::Void:
      return llvm::Type::getVoidTy(ctx);
    case CType::FP:
      return t.size == 4 ? llvm::Type::getFloatTy(ctx)
             : t.size == 8 ? llvm::Type::getDoubleTy(ctx)
                           : nullptr;
    case CType::Record:
      if (win)
        return t.size == 1 || t.size == 2 || t.size == 4 || t.size == 8
                   ? llvm::Type::getIntNTy(ctx, t.size * 8)
                   : ptr; // by reference
      return t.size && t.size <= 8 ? i64 : nullptr;
    case CType::Int:
      return t.size == 1 || t.size == 2 || t.size == 4 || t.size == 8
                 ? llvm::Type::getIntNTy(ctx, t.size * 8)
                 : i64;
    }
    return nullptr;
  };

  std::vector<CType> params;
  bool hidden = proto.hiddenReturn;
  // AAPCS: records over 4 bytes are returned through a pointer the caller
  // passes in r0 (r0 is not meaningful afterwards); smaller ones in r0.
  bool armHidden = arm32 && (hidden || (proto.ret.cls == CType::Record &&
                                         proto.ret.size > 4));
  if (armHidden) {
    hidden = false;
    params.push_back(CType{"void *", CType::Int, 4, true});
  }
  if (!arm32 && !hidden && proto.ret.cls == CType::Record &&
      (win ? !(proto.ret.size == 1 || proto.ret.size == 2 ||
               proto.ret.size == 4 || proto.ret.size == 8)
           : proto.ret.size > 8)) {
    if (!win && proto.ret.size <= 16)
      return nullptr; // rax:rdx pair
    if (conv == Convention::AAPCS64)
      return nullptr; // result address in x8 (not modelled yet)
    hidden = true;
    params.push_back(CType{"void *", CType::Int, 8, true});
  }
  for (auto &[n, t] : proto.params)
    params.push_back(t);

  llvm::IRBuilder<> b(c);
  std::vector<llvm::Value *> args;
  std::vector<llvm::Type *> types;
  int64_t firstSlot = kFirstArgSlot;
  unsigned pos = 0, ints = 0, fps = 0, slot = 0;
  auto fromReg = [&](llvm::Value *v, llvm::Type *ty) -> llvm::Value * {
    if (ty->isPointerTy())
      return b.CreateIntToPtr(v, ty);
    if (ty->isFloatingPointTy()) {
      unsigned bits = ty->getPrimitiveSizeInBits();
      return b.CreateBitCast(b.CreateTrunc(v, b.getIntNTy(bits)), ty);
    }
    unsigned bits = ty->getIntegerBitWidth();
    return bits < v->getType()->getIntegerBitWidth() ? b.CreateTrunc(v, ty) : v;
  };
  auto fromStack = [&](llvm::Type *ty) -> llvm::Value * {
    llvm::Value *at = b.CreateAdd(
        state(kSp), b.getInt64(firstSlot + archI.pointerBytes * slot));
    if (archI.pointerBytes == 4) {
      // i386: 4-byte slots; a pointer is a 32-bit value, a double or a
      // 64-bit integer takes two slots.
      unsigned size = ty->isPointerTy() ? 4 : ty->getPrimitiveSizeInBits() / 8;
      slot += std::max(1u, (size + 3) / 4);
      if (ty->isPointerTy())
        return b.CreateIntToPtr(
            b.CreateZExt(b.CreateLoad(b.getInt32Ty(), b.CreateIntToPtr(at, ptr)),
                         i64),
            ty);
      return b.CreateLoad(ty, b.CreateIntToPtr(at, ptr));
    }
    ++slot;
    return b.CreateLoad(ty, b.CreateIntToPtr(at, ptr));
  };
  for (const CType &t : params) {
    llvm::Type *ty = passType(t);
    if (!ty || ty->isVoidTy())
      return nullptr;
    bool fp = ty->isFloatingPointTy();
    llvm::Value *v;
    if (armVfp && fp) {
      // s0-s15 / d0-d7 with back-filling; s(2k+1) is the high half of dk.
      unsigned need = ty->isDoubleTy() ? 2 : 1, at = ~0u;
      for (unsigned i = 0; i + need <= 16; i += need) {
        unsigned m = ((1u << need) - 1) << i;
        if (!(sUsed & m)) {
          sUsed |= m;
          at = i;
          break;
        }
      }
      if (at == ~0u) {
        sUsed = 0xffff;
        v = fromStack(ty);
      } else {
        llvm::Value *d = state(fpRegs[at / 2]);
        if (need == 2)
          v = b.CreateBitCast(d, ty);
        else
          v = b.CreateBitCast(
              b.CreateTrunc(b.CreateLShr(d, (at & 1) ? 32 : 0), b.getInt32Ty()),
              ty);
      }
    } else if (arm32) {
      // r0-r3, 64-bit values in an even/odd pair (low word first).
      bool wide = ty->isDoubleTy() || ty->isIntegerTy(64);
      if (wide && (ints & 1))
        ++ints;
      if (ints + (wide ? 2 : 1) <= intRegs.size()) {
        if (wide) {
          llvm::Value *lo = b.CreateAnd(state(intRegs[ints]), 0xffffffffull);
          llvm::Value *hi = b.CreateShl(state(intRegs[ints + 1]), 32);
          llvm::Value *v64 = b.CreateOr(lo, hi);
          v = ty->isDoubleTy() ? b.CreateBitCast(v64, ty) : v64;
          ints += 2;
        } else {
          v = fromReg(state(intRegs[ints++]), ty);
        }
      } else {
        ints = intRegs.size();
        v = fromStack(ty);
      }
    } else if (win) {
      if (pos < 4)
        v = fromReg(state(fp ? fpRegs[pos] : intRegs[pos]), ty);
      else
        v = fromStack(ty);
      ++pos;
    } else if (fp) {
      v = fps < fpRegs.size() ? fromReg(state(fpRegs[fps++]), ty) : fromStack(ty);
    } else {
      v = ints < intRegs.size() ? fromReg(state(intRegs[ints++]), ty) : fromStack(ty);
    }
    args.push_back(v);
    types.push_back(ty);
  }
  if (proto.variadic && tlAppleVariadic) {
    // Apple arm64: the further arguments in the caller's stack slots.
    llvm::IRBuilder<> sb(c);
    for (llvm::Value *v : appleStackVarArgs(c, state(archI.spIdx), sb))
      args.push_back(v);
  } else if (proto.variadic && (win || conv == Convention::SysV || variadicInRegisters(conv))) {
    // Further arguments: what a constant format asks for (in its order:
    // integers and doubles from their registers, then the stack), else the
    // integer registers up to the last one the caller sets and as many
    // vector registers as a constant al says (SysV) or as hold doubles.
    llvm::Type *dbl = llvm::Type::getDoubleTy(ctx);
    std::optional<std::vector<bool>> seq;
    CallSummary fs = summaryFromPrototype(proto, conv);
    if (tlImage && fs.formatArg >= 0)
      seq = formatAtCall(*tlImage, fs, conv, intRegs, [&](unsigned reg) -> std::optional<uint64_t> {
        auto *k = llvm::dyn_cast<llvm::ConstantInt>(state(reg));
        return k ? std::optional(k->getZExtValue()) : std::nullopt;
      });
    if (seq) {
      for (bool fp : *seq) {
        llvm::Type *ty = fp ? dbl : i64;
        if (win) {
          args.push_back(pos < intRegs.size()
                             ? fromReg(state(fp ? fpRegs[pos] : intRegs[pos]), ty)
                             : fromStack(ty));
          ++pos;
        } else if (fp) {
          args.push_back(fps < fpRegs.size() ? fromReg(state(fpRegs[fps++]), ty) : fromStack(ty));
        } else {
          args.push_back(ints < intRegs.size() ? fromReg(state(intRegs[ints++]), ty) : fromStack(ty));
        }
      }
    } else {
      auto set = [&](unsigned reg) {
        llvm::Value *v = state(reg);
        if (llvm::isa<llvm::PoisonValue>(v) || llvm::isa<llvm::UndefValue>(v))
          return false;
        if (auto *fr = llvm::dyn_cast<llvm::FreezeInst>(v);
            fr && (llvm::isa<llvm::PoisonValue>(fr->getOperand(0)) || llvm::isa<llvm::UndefValue>(fr->getOperand(0))))
          return false;
        if (auto *a = llvm::dyn_cast<llvm::Argument>(v))
          return !(a->getParent()->arg_size() == kNumStateValues && a->getArgNo() == reg) ||
                 (tlOwnArgRegs.count(reg) && a->getParent()->getName().starts_with(tlOwnFunction));
        return true;
      };
      unsigned from = win ? pos : ints, last = from;
      for (unsigned j = from; j < intRegs.size(); ++j)
        if (set(intRegs[j]))
          last = j + 1;
      for (unsigned j = from; j < last; ++j)
        args.push_back(state(intRegs[j]));
      if (variadicInRegisters(conv)) {
        for (; fps < fpRegs.size() && holdsDouble(state(fpRegs[fps]), c->getDataLayout()); ++fps)
          args.push_back(fromReg(state(fpRegs[fps]), dbl));
      } else if (!win) {
        namespace pm = llvm::PatternMatch;
        const llvm::APInt *al = nullptr, *mask = nullptr;
        llvm::Value *rax = state(kRet);
        std::optional<uint64_t> n;
        if (pm::match(rax, pm::m_APInt(al)))
          n = al->getZExtValue() & 0xff;
        else if (pm::match(rax, pm::m_c_Or(pm::m_And(pm::m_Value(), pm::m_APInt(mask)), pm::m_APInt(al))) &&
                 (mask->getZExtValue() & 0xff) == 0)
          n = al->getZExtValue() & 0xff;
        if (n)
          for (unsigned j = fps; j < *n && j < fpRegs.size(); ++j)
            args.push_back(fromReg(state(fpRegs[j]), dbl));
      }
    }
  } else if (proto.variadic) {
    // Further arguments the caller may pass: the remaining integer argument
    // registers.
    unsigned from = win ? pos : ints;
    for (unsigned j = from; j < intRegs.size(); ++j)
      args.push_back(state(intRegs[j]));
  }

  llvm::Type *retTy = armHidden ? llvm::Type::getVoidTy(ctx)
                     : hidden  ? ptr
                     : proto.retUnknown
                         ? resultType(ctx, archI, unknownResult)
                     : isInt128(proto.ret) && ci.intRets.size() > 1 && archI.pointerBytes == 8
                         ? i128
                         : passType(proto.ret);
  if (!retTy)
    return nullptr;
  auto *fty = llvm::FunctionType::get(retTy, types, proto.variadic);
  llvm::CallInst *nc;
  if (indirectTarget) {
    // A call through a function pointer (a vftable slot) with the slot's
    // prototype.
    llvm::Value *fp = indirectTarget->getType()->isPointerTy()
                          ? indirectTarget
                          : b.CreateIntToPtr(indirectTarget, ptr);
    nc = b.CreateCall(fty, fp, args, retTy->isVoidTy() ? "" : "ret");
  } else {
    std::string sym = llvm::StringRef(import).rsplit('!').second.str();
    if (sym.empty())
      sym = import.str();
    // Overloads share a readable name: another type under it takes the
    // exact (mangled) name.
    if (llvm::Function *ex = m.getFunction(sym);
        ex && ex->getFunctionType() != fty && !overloadName.empty())
      sym = overloadName.str();
    llvm::FunctionCallee callee = m.getOrInsertFunction(sym, fty);
    // A prototype not from the platform headers (a C++ mangling, ...): kept
    // on the declaration in the type library's form, for the pseudo C's
    // types ({"ret": T, "params": [{"name", "type"}]}).
    if (auto *cf = llvm::dyn_cast<llvm::Function>(callee.getCallee());
        cf && !llvm::StringRef(proto.source).ends_with("headers") &&
        !cf->hasFnAttribute("kraftwerk.proto")) {
      llvm::json::Array ps;
      for (const auto &[pn, pt] : proto.params)
        ps.push_back(llvm::json::Object{{"name", pn}, {"type", pt.spelling}});
      llvm::json::Object o{{"params", std::move(ps)}};
      if (!proto.retUnknown && !proto.ret.spelling.empty())
        o["ret"] = proto.ret.spelling;
      if (!overloadName.empty())
        o["symbol"] = overloadName;
      std::string text;
      llvm::raw_string_ostream os(text);
      os << llvm::json::Value(std::move(o));
      cf->addFnAttr("kraftwerk.proto", os.str());
    }
    nc = b.CreateCall(fty, callee.getCallee(), args,
                      retTy->isVoidTy() ? "" : "ret");
  }
  nc->setDebugLoc(c->getDebugLoc());

  // The result in the state: rax for integers and pointers, xmm0 for
  // floating point; other caller-saved registers become poison.
  llvm::Value *rax = nullptr, *xmm0 = nullptr, *r1 = nullptr;
  llvm::Value *d0 = nullptr;
  if (armVfp && retTy->isFloatingPointTy()) {
    // s0 / d0.
    unsigned bits = retTy->getPrimitiveSizeInBits();
    d0 = b.CreateZExt(b.CreateBitCast(nc, b.getIntNTy(bits)), i64);
  } else if (arm32 && !retTy->isVoidTy()) {
    // Soft-float: r0 (and r1 for 64-bit results), 32-bit values zero-
    // extended in their containers.
    unsigned bits = retTy->isPointerTy() ? 32 : retTy->getPrimitiveSizeInBits();
    llvm::Value *v = retTy->isPointerTy() ? b.CreatePtrToInt(nc, i64)
                     : retTy->isFloatingPointTy()
                         ? b.CreateZExt(b.CreateBitCast(nc, b.getIntNTy(bits)), i64)
                         : b.CreateZExtOrTrunc(nc, i64);
    rax = b.CreateAnd(v, 0xffffffffull);
    if (bits == 64 && ci.intRets.size() > 1)
      r1 = b.CreateLShr(v, 32);
  } else if (retTy->isPointerTy())
    rax = b.CreatePtrToInt(nc, i64);
  else if (retTy->isFloatingPointTy() ||
           (retTy->isIntegerTy(128) && proto.retUnknown && unknownResult.fp == 128))
    xmm0 = nc;
  else if (retTy->isIntegerTy(128)) { // rax:rdx, x0:x1
    rax = b.CreateTrunc(nc, i64);
    r1 = b.CreateTrunc(b.CreateLShr(nc, 64), i64);
  } else if (retTy->isIntegerTy())
    rax = retTy->getIntegerBitWidth() < 64 ? b.CreateZExt(nc, i64) : nc;
  std::vector<llvm::ExtractValueInst *> uses;
  for (llvm::User *u : c->users())
    uses.push_back(llvm::cast<llvm::ExtractValueInst>(u));
  llvm::StringRef calleeName =
      nc->getCalledFunction() ? nc->getCalledFunction()->getName() : "";
  for (llvm::ExtractValueInst *ev : uses) {
    unsigned i = ev->getIndices()[0];
    llvm::Value *r;
    if (i == kRet && rax)
      r = rax;
    else if (r1 && i == ci.intRets[1])
      r = r1;
    else if (d0 && i == ci.fpRets[0])
      r = d0;
    else if (i == kFpRet && xmm0)
      r = fpToRegister(b, xmm0, ev->getType(), archI);
    else if (llvm::Value *f = resultField(b, nc, i, ev->getType(), ci))
      r = f;
    else if (ci.calleeSaved.test(i) || i == kSp || i == kMemIdx ||
             ((i == kRet || i == kFpRet) && preservesReturnReg(calleeName)))
      r = state(i);
    else if (ci.calleeSavedLow64.test(i) && ev->getType()->isIntegerTy(128))
      r = b.CreateZExt(b.CreateTrunc(state(i), b.getInt64Ty()), ev->getType());
    else if (llvm::Value *k = clobberedAfterCall(b, ev, *ci.arch, calleeName))
      r = k;
    else if (llvm::any_of(ev->users(), [](const llvm::User *u) {
               return !llvm::isa<llvm::CallBase, llvm::ReturnInst>(u);
             }))
      // Partial-register writes like `mov cl, 1` mask and OR into a
      // clobbered register: unfrozen poison would poison the defined low
      // bits and collapse downstream phis/branches (and dead-eliminate the
      // call that produced the condition).
      r = b.CreateFreeze(llvm::PoisonValue::get(ev->getType()));
    else
      r = llvm::PoisonValue::get(ev->getType());
    if (r->getType() != ev->getType())
      r = llvm::PoisonValue::get(ev->getType());
    ev->replaceAllUsesWith(r);
    ev->eraseFromParent();
  }
  c->eraseFromParent();
  return nc;
}

/// C view: a stack object passed where a prototype expects a pointer to a
/// known struct (`CreateProcessW(..., &si, &pi)`) gets its accesses named
/// after the struct and its fields: `%_STARTUPINFOW.cb = getelementptr i8,
/// ptr %stack, i64 N`. Only names change. Returns the number of named
/// values.
/// A call's prototype: the library's, else the one the lift kept on the
/// declaration (an own function's, kraftwerk.proto).
static std::optional<Prototype> calleePrototype(const PrototypeDB &db, const llvm::Function &callee) {
  if (auto p = db.function(callee.getName()))
    return p;
  if (!callee.hasFnAttribute("kraftwerk.proto"))
    return std::nullopt;
  auto v = llvm::json::parse(callee.getFnAttribute("kraftwerk.proto").getValueAsString());
  if (!v) {
    llvm::consumeError(v.takeError());
    return std::nullopt;
  }
  const llvm::json::Object *o = v->getAsObject();
  const llvm::json::Array *ps = o ? o->getArray("params") : nullptr;
  if (!ps)
    return std::nullopt;
  Prototype p;
  p.name = callee.getName().str();
  for (const llvm::json::Value &pv : *ps) {
    const llvm::json::Object *po = pv.getAsObject();
    std::string sp = po ? po->getString("type").value_or("").str() : "";
    CType t;
    t.spelling = sp;
    t.pointer = llvm::StringRef(sp).ends_with("*");
    if (!t.pointer)
      if (auto td = db.typedefOf(sp))
        t.pointer = td->pointer;
    p.params.push_back({po ? po->getString("name").value_or("").str() : "", t});
  }
  return p;
}

/// Types the user applied to the pseudo C temporaries of `func`
/// (PrototypeDB::appliedTemps, keyed by stable keys): the values the
/// printer named so get `kraftwerk.ctype` (their declared type); a pointer
/// to a known record also gets its fields (`p->len`) where the code adds a
/// constant to it and dereferences. True if something changed (print again).
bool retypeTemps(const PseudoC &pc, const PrototypeDB &db, uint64_t func) {
  std::vector<PrototypeDB::AppliedVar> temps = db.appliedTemps(func);
  if (temps.empty())
    return false;
  std::map<std::string, std::string> byKey;
  for (const auto &[printer, key] : stableVarKeys(pc.text, pc.lineAddrs))
    byKey[key] = printer;
  bool changed = false;
  for (const PrototypeDB::AppliedVar &t : temps) {
    std::string name = llvm::StringRef(t.key).starts_with("@")
                           ? (byKey.count(t.key) ? byKey[t.key] : std::string())
                           : t.key;
    auto it = pc.values.find(name);
    auto *v = it == pc.values.end()
                  ? nullptr
                  : llvm::dyn_cast<llvm::Instruction>(const_cast<llvm::Value *>(it->second));
    if (!v || !(v->getType()->isIntegerTy() || v->getType()->isPointerTy()))
      continue;
    llvm::LLVMContext &ctx = v->getContext();
    v->setMetadata("kraftwerk.ctype", llvm::MDNode::get(ctx, {llvm::MDString::get(ctx, t.type)}));
    changed = true;
    // Fields through a record pointer: v + C dereferenced -> v->field.
    const RecordType *rec = db.recordForType(t.type, true);
    if (!rec || !v->getType()->isIntegerTy(64))
      continue;
    std::vector<std::pair<llvm::IntToPtrInst *, int64_t>> sites;
    for (llvm::User *u : v->users()) {
      if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(u)) {
        sites.push_back({ip, 0});
        continue;
      }
      auto *add = llvm::dyn_cast<llvm::BinaryOperator>(u);
      auto *k = add && add->getOpcode() == llvm::Instruction::Add
                    ? llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))
                    : nullptr;
      if (!k)
        continue;
      for (llvm::User *w : add->users())
        if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(w))
          sites.push_back({ip, k->getSExtValue()});
    }
    for (auto [ip, off] : sites) {
      if (off < 0 || off >= int64_t(rec->size))
        continue;
      std::string field = rec->fieldAt(off);
      if (field.empty())
        continue;
      llvm::IRBuilder<> b(ip);
      llvm::Value *base = b.CreateIntToPtr(v, b.getPtrTy());
      auto *gep = llvm::cast<llvm::Instruction>(
          b.CreateGEP(b.getInt8Ty(), base, b.getInt64(off), name + "->" + field));
      gep->setMetadata("kraftwerk.struct", llvm::MDNode::get(ctx, {}));
      markField(gep, rec->name, field);
      ip->replaceAllUsesWith(gep);
      ip->eraseFromParent();
    }
  }
  return changed;
}

/// Debug info's register-held variables as names of pseudo C temporaries:
/// a line `tN = ...` (or `T tN = ...`) at address A whose instruction ends
/// where exactly one variable's register range starts names tN after it.
/// One temporary per name (another assignment to the same variable in SSA
/// form keeps its tN), not a name the text already uses.
void nameRegisterVars(std::string &text, const std::vector<uint64_t> &lineAddrs,
                      const BinaryImage &image,
                      const std::function<std::vector<std::string>(uint64_t)> &varsFrom) {
  static const llvm::Regex assign("^[ \t]*([A-Za-z_][A-Za-z0-9_ ]*[ *])?(t[0-9]+) = ");
  Disassembler dis;
  std::map<std::string, std::string> names;
  std::set<std::string> givenTo;
  llvm::SmallVector<llvm::StringRef> lines;
  llvm::StringRef(text).split(lines, '\n');
  std::set<std::string> idents; // identifiers the text already uses
  {
    static const llvm::Regex ident("[A-Za-z_][A-Za-z0-9_]*");
    llvm::StringRef rest = text;
    llvm::SmallVector<llvm::StringRef> m;
    while (ident.match(rest, &m)) {
      idents.insert(m[0].str());
      rest = rest.substr(m[0].end() - rest.begin());
    }
  }
  for (size_t i = 0; i < lines.size() && i < lineAddrs.size(); ++i) {
    if (!lineAddrs[i])
      continue;
    llvm::SmallVector<llvm::StringRef> m;
    if (!assign.match(lines[i], &m))
      continue;
    std::string temp = m[2].str();
    if (names.count(temp))
      continue;
    Insn in = dis.decode(image, lineAddrs[i]);
    if (in.kind == Insn::Kind::Invalid || !in.length)
      continue;
    std::vector<std::string> vars = varsFrom(lineAddrs[i] + in.length);
    if (vars.empty() || !llvm::all_equal(vars))
      continue;
    const std::string &v = vars[0];
    if (!isCIdentifier(v) || isCReserved(v) || idents.count(v) || givenTo.count(v))
      continue;
    names[temp] = v;
    givenTo.insert(v);
  }
  if (!names.empty())
    text = applyVarNames(text, names);
}

/// Indirect calls whose target is a constant code address, or a value
/// chosen from such constants (phi/select, e.g. per configuration): the
/// constant call becomes a direct call of the function there, and the
/// chosen constants become that function's address, so the pseudo C reads
/// `t2 = sub_14006DC30` and `target_a(...)` instead of raw numbers. Names:
/// the user's, else the symbol, else sub_<address>. Returns the number of
/// constants named.
unsigned nameCodeTargets(llvm::Function &f, const BinaryImage &image,
                         const std::function<std::string(uint64_t)> &nameOf) {
  llvm::Module &m = *f.getParent();
  auto isCode = [&](uint64_t a) {
    if (a < 0x1000 || image.importAt(a))
      return false;
    // AArch64: data between the code where no instruction can start, or
    // where a word is `udf` (upper half zero: small numbers, zeros).
    if (image.arch() == BinaryImage::Arch::AArch64) {
      llvm::ArrayRef<uint8_t> b = image.bytesAt(a);
      if (a % 4 != 0 || (b.size() >= 4 && b[2] == 0 && b[3] == 0))
        return false;
    }
    for (const BinaryImage::Segment &sg : image.segments())
      if (a >= sg.addr && a < sg.addr + sg.bytes.size())
        return sg.executable;
    return false;
  };
  auto codeConst = [&](llvm::Value *v) -> llvm::ConstantInt * {
    auto *k = llvm::dyn_cast<llvm::ConstantInt>(v);
    return k && k->getBitWidth() <= 64 && isCode(k->getZExtValue()) ? k : nullptr;
  };
  auto functionAt = [&](uint64_t a, llvm::FunctionType *ty) {
    if (auto al = image.pltAliasMap().find(a); al != image.pltAliasMap().end())
      a = al->second;
    std::string n = nameOf ? nameOf(a) : std::string();
    if (n.empty())
      n = image.symbolAt(a).value_or("");
    if (n.empty())
      n = detectCryptoTableAt(image, a);
    for (char &c : n)
      if (!(std::isalnum((unsigned char)c) || c == '_'))
        c = '_';
    if (n.empty() || std::isdigit((unsigned char)n[0]))
      n = "sub_" + llvm::utohexstr(a, true);
    if (llvm::Function *g = m.getFunction(n))
      return g;
    return llvm::Function::Create(ty, llvm::GlobalValue::ExternalLinkage, n, m);
  };
  llvm::FunctionType *plain =
      llvm::FunctionType::get(llvm::Type::getVoidTy(m.getContext()), false);
  // A block that ends the function (ret / unreachable) and calls through a
  // phi of its own with constant code addresses among the incoming values:
  // one copy per predecessor (what the pseudo C prints anyway), so each
  // copy's call has a constant target and becomes a direct call below.
  auto calleeInt = [](llvm::CallBase *c) -> llvm::Value * {
    llvm::Value *t = c->getCalledOperand();
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(t);
        ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
      return ce->getOperand(0);
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(t))
      return ip->getOperand(0);
    return t;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (llvm::BasicBlock &bb : f) {
      llvm::Instruction *term = bb.getTerminator();
      if (!term || term->getNumSuccessors() != 0 || bb.size() > 48 ||
          &bb == &f.getEntryBlock())
        continue;
      llvm::PHINode *target = nullptr;
      for (llvm::Instruction &inst : bb)
        if (auto *c = llvm::dyn_cast<llvm::CallBase>(&inst))
          if (auto *phi = llvm::dyn_cast<llvm::PHINode>(calleeInt(c));
              phi && phi->getParent() == &bb)
            target = phi;
      if (!target)
        continue;
      bool anyCode = false;
      for (llvm::Value *v : target->incoming_values())
        anyCode |= codeConst(v) != nullptr;
      llvm::SmallSetVector<llvm::BasicBlock *, 8> preds(llvm::pred_begin(&bb),
                                                        llvm::pred_end(&bb));
      if (!anyCode || preds.size() < 2 || preds.size() > 8)
        continue;
      for (llvm::BasicBlock *pred : preds) {
        llvm::ValueToValueMapTy vm;
        llvm::BasicBlock *copy = llvm::BasicBlock::Create(
            m.getContext(), bb.getName(), &f, &bb);
        for (llvm::Instruction &inst : bb) {
          if (auto *phi = llvm::dyn_cast<llvm::PHINode>(&inst)) {
            llvm::Value *in = phi->getIncomingValueForBlock(pred);
            vm[phi] = in;
            // An optimizer temporary (".mux.i") takes the phi's name, or
            // "target".
            if (auto *ii = llvm::dyn_cast<llvm::Instruction>(in);
                ii && (!ii->hasName() || ii->getName().starts_with(".")))
              ii->setName(phi->hasName() && !phi->getName().starts_with(".")
                              ? phi->getName()
                              : "target");
            continue;
          }
          llvm::Instruction *c = inst.clone();
          if (inst.hasName())
            c->setName(inst.getName());
          c->insertInto(copy, copy->end());
          vm[&inst] = c;
        }
        for (llvm::Instruction &c : *copy)
          llvm::RemapInstruction(&c, vm,
                                 llvm::RF_NoModuleLevelChanges |
                                     llvm::RF_IgnoreMissingLocals);
        pred->getTerminator()->replaceSuccessorWith(&bb, copy);
      }
      bb.dropAllReferences();
      bb.eraseFromParent();
      changed = true;
      break;
    }
  }
  // A call through a target chosen between two code addresses
  // (`select c, A, B`): `if (c) A(...) else B(...)`, each a direct call
  // below; other uses of the choice inside the call (the target register
  // passed on) become that branch's constant.
  {
    llvm::SmallVector<llvm::CallInst *, 4> choices;
    for (llvm::BasicBlock &bb : f)
      for (llvm::Instruction &inst : bb)
        if (auto *c = llvm::dyn_cast<llvm::CallInst>(&inst))
          if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(calleeInt(c));
              sel && codeConst(sel->getTrueValue()) &&
              codeConst(sel->getFalseValue()) &&
              !llvm::isa<llvm::Function>(
                  c->getCalledOperand()->stripPointerCasts()))
            choices.push_back(c);
    for (llvm::CallInst *c : choices) {
      auto *sel = llvm::cast<llvm::SelectInst>(calleeInt(c));
      llvm::Instruction *thenT = nullptr, *elseT = nullptr;
      llvm::SplitBlockAndInsertIfThenElse(sel->getCondition(), c->getIterator(),
                                          &thenT, &elseT);
      llvm::BasicBlock *join = c->getParent();
      auto branchCall = [&](llvm::Instruction *at, llvm::Value *target) {
        auto *k = llvm::cast<llvm::Instruction>(c->clone());
        k->insertBefore(at->getIterator());
        llvm::IRBuilder<> kb(k);
        k->setOperand(k->getNumOperands() - 1, // the callee
                      kb.CreateIntToPtr(target, c->getCalledOperand()->getType()));
        for (llvm::Use &u : llvm::cast<llvm::CallBase>(k)->args())
          if (u.get() == sel)
            u.set(target);
        return k;
      };
      llvm::Instruction *a = branchCall(thenT, sel->getTrueValue());
      llvm::Instruction *b = branchCall(elseT, sel->getFalseValue());
      if (!c->getType()->isVoidTy()) {
        auto *phi = llvm::PHINode::Create(c->getType(), 2, c->getName(),
                                          join->begin());
        phi->addIncoming(a, a->getParent());
        phi->addIncoming(b, b->getParent());
        c->replaceAllUsesWith(phi);
      }
      llvm::Value *old = c->getCalledOperand();
      c->eraseFromParent();
      if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(old); ip && ip->use_empty())
        ip->eraseFromParent();
      if (sel->use_empty())
        sel->eraseFromParent();
    }
  }
  unsigned named = 0;
  for (llvm::BasicBlock &bb : f)
    for (llvm::Instruction &inst : bb) {
      auto *c = llvm::dyn_cast<llvm::CallBase>(&inst);
      if (!c || llvm::isa<llvm::Function>(c->getCalledOperand()->stripPointerCasts()))
        continue;
      llvm::Value *t = c->getCalledOperand();
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(t);
          ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
        t = ce->getOperand(0);
      else if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(t))
        t = ip->getOperand(0);
      // call C: a direct call (the inttoptr left behind goes).
      if (llvm::ConstantInt *k = codeConst(t)) {
        llvm::Value *old = c->getCalledOperand();
        llvm::Function *fn = functionAt(k->getZExtValue(), c->getFunctionType());
        c->setCalledOperand(fn);
        // The target register passed on as well: the function's address.
        for (llvm::Use &arg : c->args())
          if (auto *ak = llvm::dyn_cast<llvm::ConstantInt>(arg.get());
              ak && ak->getBitWidth() <= 64 &&
              ak->getZExtValue() == k->getZExtValue())
            arg.set(llvm::ConstantExpr::getPtrToInt(fn, ak->getType()));
        if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(old); ip && ip->use_empty())
          ip->eraseFromParent();
        ++named;
        continue;
      }
      // A choice of constants: each one as the function's address.
      llvm::SmallVector<llvm::Instruction *, 8> work;
      llvm::SmallPtrSet<llvm::Instruction *, 8> seen;
      if (auto *i = llvm::dyn_cast<llvm::Instruction>(t))
        work.push_back(i);
      while (!work.empty() && seen.size() < 32) {
        llvm::Instruction *i = work.pop_back_val();
        if (!seen.insert(i).second ||
            !(llvm::isa<llvm::PHINode>(i) || llvm::isa<llvm::SelectInst>(i)))
          continue;
        for (unsigned o = llvm::isa<llvm::SelectInst>(i) ? 1 : 0;
             o < i->getNumOperands(); ++o) {
          llvm::Value *v = i->getOperand(o);
          if (llvm::ConstantInt *k = codeConst(v)) {
            llvm::Function *fn = functionAt(k->getZExtValue(), plain);
            i->setOperand(o, llvm::ConstantExpr::getPtrToInt(fn, k->getType()));
            ++named;
          } else if (auto *vi = llvm::dyn_cast<llvm::Instruction>(v)) {
            work.push_back(vi);
          }
        }
      }
    }
  // A code address used as a value: stored (a callback in a structure or
  // on the stack), passed or returned: the function there, `&sub_X`. A
  // string kept with the code stays a constant (the printer shows its text).
  const unsigned pbits = image.arch() == BinaryImage::Arch::X86_64 ||
                                 image.arch() == BinaryImage::Arch::AArch64 ||
                                 image.arch() == BinaryImage::Arch::RISCV64
                             ? 64u
                             : 32u;
  auto asFunction = [&](llvm::Use &u) {
    auto *k = llvm::dyn_cast<llvm::ConstantInt>(u.get());
    if (!k || k->getBitWidth() != pbits || !isCode(k->getZExtValue()) ||
        argnotes::autoString(image, k->getZExtValue(), 1) ||
        argnotes::autoString(image, k->getZExtValue(), 2))
      return;
    u.set(llvm::ConstantExpr::getPtrToInt(functionAt(k->getZExtValue(), plain), k->getType()));
    ++named;
  };
  for (llvm::Instruction &i : llvm::instructions(f)) {
    if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
      asFunction(st->getOperandUse(0));
    else if (auto *r = llvm::dyn_cast<llvm::ReturnInst>(&i); r && r->getNumOperands())
      asFunction(r->getOperandUse(0));
    else if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i)) {
      if (c->getCalledFunction() && c->getCalledFunction()->isIntrinsic())
        continue;
      for (llvm::Use &u : c->args())
        asFunction(u);
    }
  }
  return named;
}

/// C view: virtual calls on `this` (`load(load(this) + N)`) in a method
/// that RTTI vtables hold, where every one of them has the same function in
/// slot N: marked `kraftwerk.vcall` {label, name} (still called through the
/// pointer; the printer names the function). Returns the number marked.
unsigned resolveVirtualCalls(
    llvm::Function &f, uint64_t entry, const BinaryImage &image,
    const std::function<std::optional<std::pair<uint64_t, std::string>>(uint64_t, int64_t)> &vt,
    const std::function<std::string(uint64_t)> &nameOf) {
  if (!vt || f.arg_empty())
    return 0;
  llvm::Value *self = thisArgument(f, image);
  if (!self)
    return 0;
  auto peel = [](llvm::Value *v) {
    for (;;) {
      if (auto *c = llvm::dyn_cast<llvm::CastInst>(v);
          c && (llvm::isa<llvm::IntToPtrInst>(c) || llvm::isa<llvm::PtrToIntInst>(c) ||
                llvm::isa<llvm::ZExtInst>(c) || llvm::isa<llvm::BitCastInst>(c))) {
        v = c->getOperand(0);
        continue;
      }
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v); ce && ce->isCast()) {
        v = ce->getOperand(0);
        continue;
      }
      return v;
    }
  };
  // base + constant (an add, or a byte GEP)
  auto split = [&](llvm::Value *v, int64_t &off) {
    v = peel(v);
    off = 0;
    if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(v);
        add && add->getOpcode() == llvm::Instruction::Add)
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
        off = k->getSExtValue();
        return peel(add->getOperand(0));
      }
    if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(v);
        g && g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8))
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(g->getOperand(1))) {
        off = k->getSExtValue();
        return peel(g->getPointerOperand());
      }
    return v;
  };
  unsigned marked = 0;
  llvm::LLVMContext &ctx = f.getContext();
  for (llvm::Instruction &i : llvm::instructions(f)) {
    auto *c = llvm::dyn_cast<llvm::CallInst>(&i);
    if (!c || c->getCalledFunction() || c->getMetadata("kraftwerk.vcall"))
      continue;
    auto *slotLoad = llvm::dyn_cast<llvm::LoadInst>(peel(c->getCalledOperand()));
    if (!slotLoad)
      continue;
    int64_t off = 0;
    auto *vptr = llvm::dyn_cast<llvm::LoadInst>(split(slotLoad->getPointerOperand(), off));
    if (!vptr)
      continue;
    int64_t objOff = 0;
    if (split(vptr->getPointerOperand(), objOff) != self || objOff != 0)
      continue;
    auto r = vt(entry, off);
    if (!r)
      continue;
    std::string n = nameOf ? nameOf(r->first) : std::string();
    if (n.empty())
      n = image.symbolAt(r->first).value_or("");
    if (auto p = prototypeFromMangledName(n); p && !p->name.empty())
      n = p->name;
    else
      for (char &ch : n)
        if (!(std::isalnum((unsigned char)ch) || ch == '_'))
          ch = '_';
    if (n.empty() || std::isdigit((unsigned char)n[0]))
      n = "sub_" + llvm::utohexstr(r->first, true);
    c->setMetadata("kraftwerk.vcall",
                   llvm::MDNode::get(ctx, {llvm::MDString::get(ctx, r->second),
                                           llvm::MDString::get(ctx, n)}));
    ++marked;
  }
  return marked;
}

/// C view of a C++ method or constructor (RTTI gives the class of `this`):
/// the first parameter is renamed `this` and marked with its class
/// (`kraftwerk.this_class`, `kraftwerk.this_poly`) for the printer, which
/// shows accesses through it as fields. Returns the C type for the
/// parameter ("struct ns_Foo *"), empty if unknown.
std::string markThisClass(
    llvm::Function &f, uint64_t entry, const BinaryImage &image,
    const std::function<std::optional<std::pair<std::string, bool>>(
        uint64_t, const std::vector<uint64_t> &)> &thisClass) {
  if (!thisClass || f.arg_empty())
    return "";
  llvm::Argument *self = thisArgument(f, image);
  if (!self)
    return "";
  // A mangled name does not tell a method from a static one: the assumed
  // `this` is one parameter too many then, and the last is unused.
  if (auto sym = image.symbolAt(entry); sym && llvm::StringRef(*sym).starts_with("_Z") &&
                                        f.arg_size() > 1 && f.getArg(f.arg_size() - 1)->use_empty())
    if (auto rtti = rttiInfo(image); !classOfThis(image, *rtti, entry, /*sure=*/true))
      return "";
  // x86-64: a method returning a class through a hidden pointer gets that
  // first, and returns it.
  if (image.arch() == BinaryImage::Arch::X86_64 && !image.isPE())
    if (auto sym = image.symbolAt(entry))
      if (auto p = prototypeFromMangledName(*sym);
          p && p->retUnknown && llvm::StringRef(p->name).rsplit("::").second.find("operator") != 0) {
        bool any = false, all = true;
        for (llvm::BasicBlock &bb : f)
          if (auto *r = llvm::dyn_cast<llvm::ReturnInst>(bb.getTerminator())) {
            any = true;
            llvm::Value *v = r->getReturnValue();
            if (auto *pi = llvm::dyn_cast_or_null<llvm::PtrToIntInst>(v))
              v = pi->getOperand(0);
            all &= v == self;
          }
        if (any && all)
          return "";
      }
  // vftable addresses stored at offset 0 of the object
  std::vector<uint64_t> stored;
  for (llvm::User *u : self->users())
    if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u); st && st->getPointerOperand() == self)
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(st->getValueOperand()); k && k->getBitWidth() <= 64)
        stored.push_back(k->getZExtValue());
  for (llvm::User *u : self->users())
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(u))
      for (llvm::User *w : ip->users())
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(w);
            st && st->getPointerOperand() == ip)
          // A vftable pointer is pointer-sized; a wider constant (an SSE
          // store of 16 bytes) is not one.
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(st->getValueOperand());
              k && k->getBitWidth() <= 64)
            stored.push_back(k->getZExtValue());
  auto c = thisClass(entry, stored);
  if (!c)
    return "";
  f.addFnAttr("kraftwerk.this_class", c->first);
  if (c->second)
    f.addFnAttr("kraftwerk.this_poly");
  f.addFnAttr("kraftwerk.this_arg", std::to_string(self->getArgNo()));
  self->setName("this");
  return "struct " + rttiIdentifier(c->first) + " *";
}

/// Constant addresses of writable data in `f` (load and store addresses,
/// call arguments) as named external globals, so the pseudo C reads
/// `g_tm_api = x` and `copy(&buf_6430790, ...)` instead of raw addresses:
/// the user's name for the address, else its symbol, else g_<address>.
/// Read-only memory (strings, RELRO, import slots) keeps its own forms.
unsigned nameDataGlobals(llvm::Function &f, const BinaryImage &image, const PrototypeDB &db,
                         const std::function<std::string(uint64_t)> &nameOf) {
  llvm::Module &m = *f.getParent();
  // Typed globals (the user's, debug info's) keep their own naming with
  // their declared type (the printer's AppliedGlobal, nameStructArgs).
  std::set<uint64_t> typed;
  for (const PrototypeDB::AppliedVar &v : db.appliedGlobals())
    typed.insert(v.addr);
  auto isData = [&](uint64_t a) {
    if (a < 0x1000 || typed.count(a) || image.importAt(a) || !image.readOnlyBytes(a, 1).empty())
      return false;
    for (const BinaryImage::Segment &sg : image.segments())
      if (a >= sg.addr && a < sg.addr + sg.bytes.size())
        return sg.writable && !sg.executable;
    return false;
  };
  // Typed by its first load or store (it prints as itself, `g = x`); an
  // address only passed on is a byte.
  auto globalFor = [&](uint64_t a, llvm::Type *t) {
    std::string n = nameOf ? nameOf(a) : std::string();
    if (n.empty())
      n = image.symbolAt(a).value_or("");
    if (n.empty())
      n = detectCryptoTableAt(image, a);
    // C++ names ("ns::Foo<int>::vftable"): one '_' per run of other
    // characters, as the class types print (rttiIdentifier).
    if (n.find("::") != std::string::npos)
      n = rttiIdentifier(n);
    for (char &c : n)
      if (!(std::isalnum((unsigned char)c) || c == '_'))
        c = '_';
    if (n.empty() || std::isdigit((unsigned char)n[0]))
      n = "g_" + llvm::utohexstr(a, true);
    llvm::GlobalVariable *g = m.getGlobalVariable(n, true);
    if (!g) {
      g = new llvm::GlobalVariable(m, t, false,
                                   llvm::GlobalValue::ExternalLinkage, nullptr, n);
      g->setMetadata("kraftwerk.data_addr",
                     llvm::MDNode::get(m.getContext(),
                                       {llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(
                                           llvm::Type::getInt64Ty(m.getContext()), a))}));
    }
    return g;
  };
  // A named address in data (read-only too: RTTI vftables and type
  // descriptors, the user's names) used as a value: stored (an object's
  // vftable pointer), returned or passed.
  const unsigned pbits = image.arch() == BinaryImage::Arch::X86_64 ||
                                 image.arch() == BinaryImage::Arch::AArch64 ||
                                 image.arch() == BinaryImage::Arch::RISCV64
                             ? 64u
                             : 32u;
  auto namedData = [&](uint64_t a) {
    if (a < 0x1000 || typed.count(a) || image.importAt(a) || image.isExecutable(a) ||
        image.bytesAt(a).empty())
      return false;
    return nameOf && !nameOf(a).empty();
  };
  unsigned named = 0;
  for (llvm::Instruction &i : llvm::instructions(f)) {
    llvm::Value *ptr = nullptr;
    llvm::Type *t = nullptr;
    if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i))
      ptr = ld->getPointerOperand(), t = ld->getType();
    else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
      ptr = st->getPointerOperand(), t = st->getValueOperand()->getType();
    if (ptr)
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(ptr);
          ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
          if (isData(k->getZExtValue())) {
            i.replaceUsesOfWith(ptr, globalFor(k->getZExtValue(), t));
            ++named;
          }
  }
  for (llvm::Instruction &i : llvm::instructions(f))
    if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i))
      for (llvm::Use &u : c->args()) {
        llvm::Type *i8 = llvm::Type::getInt8Ty(m.getContext());
        // A typed pointer argument: inttoptr(constant).
        if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(u.get());
            ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
            if (isData(k->getZExtValue())) {
              u.set(globalFor(k->getZExtValue(), i8));
              ++named;
              continue;
            }
        auto *k = llvm::dyn_cast<llvm::ConstantInt>(u.get());
        if (!k || k->getBitWidth() != pbits ||
            !(isData(k->getZExtValue()) || namedData(k->getZExtValue())))
          continue;
        u.set(llvm::ConstantExpr::getPtrToInt(globalFor(k->getZExtValue(), i8), k->getType()));
        ++named;
      }
  // (after the loads and stores: a global gets its type from its first
  // access)
  for (llvm::Instruction &i : llvm::instructions(f)) {
    llvm::Use *val = nullptr;
    if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
      val = &st->getOperandUse(0);
    else if (auto *r = llvm::dyn_cast<llvm::ReturnInst>(&i); r && r->getNumOperands())
      val = &r->getOperandUse(0);
    if (!val)
      continue;
    auto *k = llvm::dyn_cast<llvm::ConstantInt>(val->get());
    if (!k || k->getBitWidth() != pbits || !namedData(k->getZExtValue()))
      continue;
    val->set(llvm::ConstantExpr::getPtrToInt(
        globalFor(k->getZExtValue(), llvm::Type::getInt8Ty(m.getContext())), k->getType()));
    ++named;
  }
  return named;
}

/// `mainName` is the lifted function (at `entry`, its stack pointer on
/// entry at `entrySp` in its frame): it also gets the stack variables and
/// globals the user typed.
unsigned nameStructArgs(llvm::Module &m, const PrototypeDB &db, llvm::StringRef mainName = "",
                        uint64_t entry = 0, int64_t entrySp = 0, bool windows = false) {
  unsigned named = 0;
  for (llvm::Function &f : m) {
    if (f.isDeclaration())
      continue;
    // Constant-offset addresses into an alloca: base, offset.
    auto stackOffset = [](llvm::Value *v)
        -> std::optional<std::pair<llvm::AllocaInst *, int64_t>> {
      // inttoptr(ptrtoint(alloca) + C)
      if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v)) {
        llvm::Value *x = ip->getOperand(0);
        int64_t off = 0;
        if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x);
            add && add->getOpcode() == llvm::Instruction::Add)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
            off = k->getSExtValue();
            x = add->getOperand(0);
          }
        if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(x))
          if (auto *base = llvm::dyn_cast<llvm::AllocaInst>(pi->getOperand(0)))
            return std::make_pair(base, off);
        return std::nullopt;
      }
      auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(v);
      if (!g || g->getNumIndices() != 1 || !g->getSourceElementType()->isIntegerTy(8))
        return std::nullopt;
      auto *base = llvm::dyn_cast<llvm::AllocaInst>(g->getPointerOperand());
      auto *k = llvm::dyn_cast<llvm::ConstantInt>(g->getOperand(1));
      if (!base || !k)
        return std::nullopt;
      return std::make_pair(base, k->getSExtValue());
    };
    struct Obj {
      llvm::AllocaInst *base;
      int64_t off;
      const RecordType *rec; // null: a declared scalar (`type`, `size`)
      std::string var;
      std::string type = {};
      unsigned size = 0;
    };
    std::vector<Obj> objs;
    std::map<std::string, unsigned> counts;
    llvm::DominatorTree dt(f);
    for (llvm::Instruction &i : llvm::instructions(f)) {
      auto *c = llvm::dyn_cast<llvm::CallInst>(&i);
      llvm::Function *callee = c ? c->getCalledFunction() : nullptr;
      if (!callee || !callee->isDeclaration())
        continue;
      auto proto = calleePrototype(db, *callee);
      if (!proto)
        continue;
      for (unsigned a = 0; a < c->arg_size() && a < proto->params.size(); ++a) {
        const CType &t = proto->params[a].second;
        if (!t.pointer)
          continue;
        const RecordType *rec = db.recordForType(t.spelling, /*throughPointer=*/true);
        auto so = stackOffset(c->getArgOperand(a));
        if (!rec || !so || rec->fields.empty())
          continue;
        // Pass the object as an address into the stack (as a getelementptr,
        // like fixStackProvenance does for loads and stores).
        if (llvm::isa<llvm::IntToPtrInst>(c->getArgOperand(a))) {
          llvm::Value *gep = nullptr;
          for (llvm::Instruction &j : llvm::instructions(f))
            if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(&j))
              if (dt.dominates(g, c))
                if (auto go = stackOffset(g); go && *go == *so) {
                  gep = g;
                  break;
                }
          if (!gep) {
            llvm::IRBuilder<> b(c);
            gep = b.CreateInBoundsGEP(b.getInt8Ty(), so->first,
                                      b.getInt64(so->second));
          }
          c->setArgOperand(a, gep);
        }
        bool dup = false;
        for (const Obj &o : objs)
          dup |= o.base == so->first && o.off == so->second;
        if (dup)
          continue;
        unsigned n = counts[rec->name]++;
        objs.push_back({so->first, so->second, rec,
                        rec->name + (n ? std::to_string(n + 1) : "")});
      }
    }
    // Stack variables of record type the user applied: objects at their
    // offset from the entry stack pointer.
    if (f.getName() == mainName)
      if (llvm::AllocaInst *frame = [&]() -> llvm::AllocaInst * {
            for (llvm::Instruction &i : f.getEntryBlock())
              if (auto *al = llvm::dyn_cast<llvm::AllocaInst>(&i); al && al->getName() == "stack")
                return al;
            return nullptr;
          }())
        for (const PrototypeDB::AppliedVar &v : db.appliedLocals(entry)) {
          int64_t off = entrySp + v.offset;
          // Not a record (int, a pointer): an object of its own when it
          // has a name (the printer types the slot or names its address).
          if (!v.rec) {
            if (!v.var.empty() && v.size && v.size <= 16)
              objs.push_back({frame, off, nullptr, v.var, v.type, v.size});
            continue;
          }
          if (v.rec->fields.empty())
            continue;
          bool dup = false;
          for (Obj &o : objs)
            if (o.base == frame && o.off == off && o.rec) {
              o.rec = v.rec; // the user's type wins
              if (!v.var.empty())
                o.var = v.var;
              dup = true;
            }
          if (!dup)
            objs.push_back({frame, off, v.rec,
                            v.var.empty() ? v.rec->name + "_" + llvm::utohexstr(uint64_t(-v.offset), true)
                                          : v.var});
        }
    // Globals passed as struct pointers (a constant address): a named
    // external object, and constant addresses inside it as named fields.
    struct GlobalObj {
      uint64_t addr;
      const RecordType *rec;
      llvm::GlobalVariable *gv;
    };
    std::vector<GlobalObj> globals;
    auto constAddr = [](llvm::Value *v) -> std::optional<uint64_t> {
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v))
        if (ce->getOpcode() == llvm::Instruction::IntToPtr)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
            return k->getZExtValue();
      return std::nullopt;
    };
    for (llvm::Instruction &i : llvm::instructions(f)) {
      auto *c = llvm::dyn_cast<llvm::CallInst>(&i);
      llvm::Function *callee = c ? c->getCalledFunction() : nullptr;
      if (!callee || !callee->isDeclaration())
        continue;
      auto proto = calleePrototype(db, *callee);
      if (!proto)
        continue;
      for (unsigned a = 0; a < c->arg_size() && a < proto->params.size(); ++a) {
        const CType &t = proto->params[a].second;
        auto addr = constAddr(c->getArgOperand(a));
        const RecordType *rec =
            t.pointer && addr ? db.recordForType(t.spelling, true) : nullptr;
        if (!rec || rec->fields.empty())
          continue;
        bool dup = false;
        for (const GlobalObj &g : globals)
          dup |= g.addr == *addr;
        if (dup)
          continue;
        std::string gname = rec->name + "_" + llvm::utohexstr(*addr, true);
        llvm::GlobalVariable *gv = m.getGlobalVariable(gname);
        if (!gv)
          gv = new llvm::GlobalVariable(
              m, llvm::ArrayType::get(llvm::Type::getInt8Ty(m.getContext()), rec->size),
              false, llvm::GlobalValue::ExternalLinkage, nullptr, gname);
        {
          std::string first = rec->fieldAt(0);
          gv->setMetadata("kraftwerk.struct",
                          llvm::MDNode::get(m.getContext(),
                                            {llvm::MDString::get(m.getContext(), first)}));
          // The record and the address, for elements at variable indexes.
          gv->setMetadata("kraftwerk.record",
                          llvm::MDNode::get(m.getContext(),
                                            {llvm::MDString::get(m.getContext(), rec->name),
                                             llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(
                                                 llvm::Type::getInt64Ty(m.getContext()), *addr))}));
        }
        globals.push_back({*addr, rec, gv});
      }
    }
    // Globals of record type the user applied (their name, or the
    // record's with the address).
    for (const PrototypeDB::AppliedVar &v : db.appliedGlobals()) {
      if (!v.rec || v.rec->fields.empty())
        continue;
      std::string gname = v.var.empty() ? v.rec->name + "_" + llvm::utohexstr(v.addr, true) : v.var;
      llvm::GlobalVariable *gv = m.getGlobalVariable(gname);
      if (!gv)
        gv = new llvm::GlobalVariable(
            m, llvm::ArrayType::get(llvm::Type::getInt8Ty(m.getContext()), v.rec->size), false,
            llvm::GlobalValue::ExternalLinkage, nullptr, gname);
      gv->setMetadata("kraftwerk.struct",
                      llvm::MDNode::get(m.getContext(),
                                        {llvm::MDString::get(m.getContext(), v.rec->fieldAt(0))}));
      gv->setMetadata("kraftwerk.record",
                      llvm::MDNode::get(m.getContext(),
                                        {llvm::MDString::get(m.getContext(), v.rec->name),
                                         llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(
                                             llvm::Type::getInt64Ty(m.getContext()), v.addr))}));
      llvm::erase_if(globals, [&](const GlobalObj &g) { return g.addr == v.addr; });
      globals.push_back({v.addr, v.rec, gv});
    }
    // Windows: KUSER_SHARED_DATA, mapped read-only at 0x7FFE0000 in every
    // process (SharedUserData in the WDK), unless the user typed that
    // address otherwise.
    constexpr uint64_t kSharedUserData = 0x7ffe0000;
    if (windows && llvm::none_of(globals, [&](const GlobalObj &g) { return g.addr == kSharedUserData; }))
      if (const RecordType *rec = db.recordForType("KUSER_SHARED_DATA"); rec && !rec->fields.empty()) {
        llvm::GlobalVariable *gv = m.getGlobalVariable("SharedUserData");
        if (!gv)
          gv = new llvm::GlobalVariable(
              m, llvm::ArrayType::get(llvm::Type::getInt8Ty(m.getContext()), rec->size), false,
              llvm::GlobalValue::ExternalLinkage, nullptr, "SharedUserData");
        gv->setMetadata("kraftwerk.struct",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), rec->fieldAt(0))}));
        // A pointer, as the WDK declares it: SharedUserData->NtMajorVersion.
        gv->setMetadata("kraftwerk.pointer_object", llvm::MDNode::get(m.getContext(), {}));
        gv->setMetadata("kraftwerk.record",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), rec->name),
                                           llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(
                                               llvm::Type::getInt64Ty(m.getContext()), kSharedUserData))}));
        globals.push_back({kSharedUserData, rec, gv});
      }
    // Windows x64: the thread's TEB at gs (NtCurrentTeb()), also through
    // its self pointer (TEB+0x30), and the PEB it points to (TEB+0x60).
    // Matched symbolically, at made-up kernel-space bases no image or dump
    // occupies; printed through pointers: NtCurrentTeb()->Field,
    // NtCurrentTeb()->ProcessEnvironmentBlock->BeingDebugged.
    constexpr uint64_t kTebBase = 0xffff900000000000ull, kPebBase = 0xffffa00000000000ull;
    llvm::GlobalVariable *tebGv = nullptr, *pebGv = nullptr;
    llvm::GlobalVariable *gsVar = m.getGlobalVariable("__kraftwerk_gsbase");
    if (windows && gsVar && !gsVar->use_empty()) {
      auto object = [&](const char *type, const char *name, uint64_t base) -> llvm::GlobalVariable * {
        const RecordType *rec = db.recordForType(type);
        if (!rec || rec->fields.empty())
          return nullptr;
        llvm::GlobalVariable *gv = m.getGlobalVariable(name);
        if (!gv)
          gv = new llvm::GlobalVariable(
              m, llvm::ArrayType::get(llvm::Type::getInt8Ty(m.getContext()), rec->size), false,
              llvm::GlobalValue::ExternalLinkage, nullptr, name);
        gv->setMetadata("kraftwerk.struct",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), rec->fieldAt(0))}));
        gv->setMetadata("kraftwerk.pointer_object", llvm::MDNode::get(m.getContext(), {}));
        globals.push_back({base, rec, gv});
        return gv;
      };
      tebGv = object("TEB64", "NtCurrentTeb()", kTebBase);
      if (tebGv)
        pebGv = object("PEB", "NtCurrentTeb()->ProcessEnvironmentBlock", kPebBase);
    }
    // The symbolic address of a pointer or integer: TEB / PEB based.
    std::function<std::optional<uint64_t>(llvm::Value *, int)> symAddr, symPtr;
    symAddr = [&](llvm::Value *v, int depth) -> std::optional<uint64_t> {
      if (!tebGv || depth > 8)
        return std::nullopt;
      if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(v)) {
        if (ld->getPointerOperand() == gsVar)
          return kTebBase;
        if (!ld->getType()->isIntegerTy(64))
          return std::nullopt;
        auto at = symPtr(ld->getPointerOperand(), depth + 1);
        if (at == kTebBase + 0x30)
          return kTebBase; // NtTib.Self
        if (at == kTebBase + 0x60 && pebGv)
          return kPebBase; // ProcessEnvironmentBlock
        return std::nullopt;
      }
      if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(v); bo && bo->getOpcode() == llvm::Instruction::Add)
        for (int k = 0; k < 2; ++k)
          if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(bo->getOperand(1 - k)))
            if (auto b = symAddr(bo->getOperand(k), depth + 1))
              return *b + c->getSExtValue();
      if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(v))
        return symPtr(pi->getOperand(0), depth + 1);
      return std::nullopt;
    };
    symPtr = [&](llvm::Value *p, int depth) -> std::optional<uint64_t> {
      if (!tebGv || depth > 8)
        return std::nullopt;
      if (p == tebGv)
        return kTebBase;
      if (pebGv && p == pebGv)
        return kPebBase;
      if (auto *itp = llvm::dyn_cast<llvm::IntToPtrInst>(p))
        return symAddr(itp->getOperand(0), depth + 1);
      if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(p)) {
        llvm::APInt off(64, 0);
        if (gep->accumulateConstantOffset(m.getDataLayout(), off))
          if (auto b = symPtr(gep->getPointerOperand(), depth + 1))
            return *b + off.getSExtValue();
      }
      return std::nullopt;
    };
    // Each named address once, at the top of the entry block (it dominates
    // every use; one instruction per name, not "Field" "Field1" ...).
    std::map<std::tuple<llvm::Value *, int64_t, std::string>, llvm::Instruction *> entryAddrs;
    llvm::Instruction *lastEntryAddr = nullptr;
    auto entryAddr = [&](llvm::Value *base, int64_t off, const std::string &name,
                         bool asStruct) -> llvm::Instruction * {
      auto key = std::make_tuple(base, off, name);
      if (auto it = entryAddrs.find(key); it != entryAddrs.end())
        return it->second;
      llvm::Type *i8 = llvm::Type::getInt8Ty(m.getContext());
      auto *gep = llvm::GetElementPtrInst::Create(
          i8, base, {llvm::ConstantInt::get(llvm::Type::getInt64Ty(m.getContext()), off)}, name);
      if (lastEntryAddr)
        gep->insertAfter(lastEntryAddr->getIterator());
      else
        gep->insertBefore(f.getEntryBlock().getFirstInsertionPt());
      lastEntryAddr = gep;
      if (asStruct)
        gep->setMetadata("kraftwerk.struct", llvm::MDNode::get(m.getContext(), {}));
      entryAddrs[key] = gep;
      return gep;
    };
    for (llvm::Instruction &i : llvm::instructions(f))
      for (llvm::Use &u : i.operands()) {
        auto addr = constAddr(u.get());
        // TEB / PEB fields: only where the address is used as a pointer.
        if (!addr && tebGv && u.get()->getType()->isPointerTy() && u.get() != tebGv && u.get() != pebGv &&
            !(llvm::isa<llvm::GetElementPtrInst>(u.get()) &&
              llvm::cast<llvm::GetElementPtrInst>(u.get())->getPointerOperand()->getName().starts_with("NtCurrentTeb()")))
          if (auto sa = symPtr(u.get(), 0); sa && *sa >= kTebBase)
            addr = sa;
        if (!addr || llvm::isa<llvm::PHINode>(i))
          continue;
        for (const GlobalObj &g : globals) {
          if (*addr < g.addr || *addr >= g.addr + g.rec->size)
            continue;
          int64_t rel = int64_t(*addr - g.addr);
          llvm::Value *r = g.gv;
          // The access's width (picks the union member of that size).
          unsigned bytes = 0;
          const llvm::DataLayout &dl = m.getDataLayout();
          if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i); ld && u.getOperandNo() == 0)
            bytes = unsigned(dl.getTypeStoreSize(ld->getType()));
          else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i); st && u.getOperandNo() == 1)
            bytes = unsigned(dl.getTypeStoreSize(st->getValueOperand()->getType()));
          if (rel) {
            std::string field = g.rec->fieldAt(rel, bytes);
            std::string sep = memberSep(g.gv);
            if (field.empty())
              if (auto in = g.rec->containingField(rel)) {
                // Inside a scalar field (a byte of a ULONG): the field's
                // address, then the bytes into it, named as C reads them
                // (the printer prints the name as the lvalue).
                std::string path = g.gv->getName().str() + sep + in->first;
                llvm::Instruction *fieldAddr = entryAddr(g.gv, rel - in->second, path, true);
                markField(fieldAddr, g.rec->name, in->first);
                std::string k = std::to_string(in->second), name;
                if (bytes == 1)
                  name = "((uint8_t *)&" + path + ")[" + k + "]";
                else if (bytes == 2 || bytes == 4 || bytes == 8)
                  name = "(*(uint" + std::to_string(bytes * 8) + "_t *)((uint8_t *)&" + path + " + " + k + "))";
                r = name.empty() ? entryAddr(fieldAddr, in->second, "", false)
                                 : entryAddr(fieldAddr, in->second, name, true);
                u.set(r);
                ++named;
                break;
              }
            r = field.empty() ? entryAddr(g.gv, rel, g.gv->getName().str() + sep + std::to_string(rel), false)
                              : entryAddr(g.gv, rel, g.gv->getName().str() + sep + field, true);
            if (!field.empty())
              markField(llvm::cast<llvm::Instruction>(r), g.rec->name, field);
          } else if ((llvm::isa<llvm::LoadInst>(i) && u.getOperandNo() == 0) ||
                     (llvm::isa<llvm::StoreInst>(i) && u.getOperandNo() == 1)) {
            std::string first = g.rec->fieldAt(0);
            if (!first.empty())
              markField(&i, g.rec->name, first);
          }
          u.set(r);
          ++named;
          break;
        }
      }
    if (objs.empty())
      continue;
    // Each object's address as an instruction of its own (offset 0: what
    // the printer names, and the base of elements at variable indexes),
    // also where the address is used as an integer (passed to an untyped
    // callee: (uint64_t)&obj).
    for (const Obj &o : objs) {
      llvm::GetElementPtrInst *base = nullptr;
      for (llvm::Instruction &i : f.getEntryBlock())
        if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(&i))
          if (auto so = stackOffset(g); so && so->first == o.base && so->second == o.off)
            base = g;
      if (!base) {
        llvm::IRBuilder<> b(o.base->getNextNode());
        base = llvm::cast<llvm::GetElementPtrInst>(
            b.CreateInBoundsGEP(b.getInt8Ty(), o.base, b.getInt64(o.off)));
      }
      std::vector<llvm::Instruction *> asInt;
      for (llvm::Instruction &i : llvm::instructions(f))
        if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(&i);
            add && add->getOpcode() == llvm::Instruction::Add)
          if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(add->getOperand(0));
              pi && pi->getOperand(0) == o.base)
            if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1));
                k && k->getSExtValue() == o.off)
              asInt.push_back(add);
      // (An existing one can be further down the entry block than its new
      // uses.)
      if (!asInt.empty())
        base->moveAfter(o.base);
      for (llvm::Instruction *add : asInt) {
        llvm::IRBuilder<> b(add);
        add->replaceAllUsesWith(b.CreatePtrToInt(base, add->getType()));
        add->eraseFromParent();
      }
    }
    for (llvm::Instruction &i : llvm::instructions(f)) {
      if (!llvm::isa<llvm::GetElementPtrInst>(i))
        continue;
      auto so = stackOffset(&i);
      if (!so)
        continue;
      for (const Obj &o : objs) {
        // A declared scalar: its address only, by name; what it holds is
        // the printer's (kraftwerk.scalar: the type and size).
        if (!o.rec) {
          if (o.base != so->first || so->second != o.off)
            continue;
          i.setName(o.var);
          i.setMetadata("kraftwerk.struct",
                        llvm::MDNode::get(m.getContext(), {llvm::MDString::get(m.getContext(), "")}));
          i.setMetadata("kraftwerk.scalar",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), o.type),
                                           llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(
                                               llvm::Type::getInt64Ty(m.getContext()), o.size))}));
          ++named;
          break;
        }
        if (o.base != so->first || so->second < o.off ||
            so->second >= o.off + int64_t(o.rec->size))
          continue;
        int64_t rel = (so->second - o.off) * 8;
        std::string field = rel % 8 ? "" : o.rec->fieldAt(rel / 8);
        // Offset 0 is also the object itself (what the call receives).
        if (rel == 0)
          i.setName(o.var);
        else if (!field.empty())
          i.setName(o.var + "." + field);
        else
          i.setName(o.var + "+" + std::to_string(rel / 8));
        // For the pseudo C: printed as the object / field by name (an object
        // carries the name of its first field, at offset 0).
        if (rel == 0) {
          std::string first = o.rec->fieldAt(0);
          i.setMetadata("kraftwerk.struct",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), first)}));
          // The record, for elements at variable indexes.
          i.setMetadata("kraftwerk.record",
                        llvm::MDNode::get(m.getContext(),
                                          {llvm::MDString::get(m.getContext(), o.rec->name)}));
          markFirstFieldAccesses(&i, *o.rec, m.getDataLayout());
        } else if (!field.empty()) {
          i.setMetadata("kraftwerk.struct", llvm::MDNode::get(m.getContext(), {}));
          markField(&i, o.rec->name, field);
        }
        ++named;
        break;
      }
    }
  }
  return named;
}

/// In the C view of a method `?f@Class@@...` whose first parameter is
/// `this`: if `target` is `load(inttoptr(load(this) + N))`, the prototype
/// of the function in slot N of Class's vftable and its name.
/// `load(load(%env) + off)` in a function with a JNIEnv parameter named
/// env: the JNI function in that table slot.
std::optional<Prototype> jniCall(llvm::CallInst *c, llvm::Value *target) {
  llvm::Function *f = c->getFunction();
  llvm::Argument *env = nullptr;
  for (llvm::Argument &a : f->args())
    if (a.getName() == "env")
      env = &a;
  if (!env)
    return std::nullopt;
  auto strip = [](llvm::Value *v) {
    while (true) {
      if (auto *ci = llvm::dyn_cast<llvm::CastInst>(v))
        v = ci->getOperand(0);
      else
        return v;
    }
  };
  // ARM interworking: blx clears bit 0 of the target (and x, ~1).
  llvm::Value *t = strip(target);
  if (auto *andi = llvm::dyn_cast<llvm::BinaryOperator>(t);
      andi && andi->getOpcode() == llvm::Instruction::And)
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(andi->getOperand(1));
        k && (k->getSExtValue() == -2 || k->getZExtValue() == 0xfffffffe))
      t = strip(andi->getOperand(0));
  auto *ld = llvm::dyn_cast<llvm::LoadInst>(t);
  if (!ld)
    return std::nullopt;
  unsigned pb = ld->getType()->isIntegerTy(32) ? 4 : 8;
  llvm::Value *p = strip(ld->getPointerOperand());
  int64_t off = 0;
  if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(p);
      add && add->getOpcode() == llvm::Instruction::Add)
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
      off = k->getSExtValue();
      p = strip(add->getOperand(0));
    }
  if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(p))
    if (gep->getNumIndices() == 1)
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(gep->getOperand(1))) {
        off += k->getSExtValue() *
               int64_t(gep->getSourceElementType()->getPrimitiveSizeInBits() / 8 ?: 1);
        p = strip(gep->getPointerOperand());
      }
  auto *table = llvm::dyn_cast<llvm::LoadInst>(p);
  if (!table || off < 0 || off % pb)
    return std::nullopt;
  // env itself, or (i386) env reloaded from the stack slot the wrapper
  // stored it to.
  auto isEnv = [&](llvm::Value *v) {
    v = strip(v);
    if (v == env)
      return true;
    auto *reload = llvm::dyn_cast<llvm::LoadInst>(v);
    if (!reload)
      return false;
    auto addrKey = [&](llvm::Value *a) -> std::pair<llvm::Value *, int64_t> {
      a = strip(a);
      int64_t o = 0;
      if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(a);
          add && add->getOpcode() == llvm::Instruction::Add)
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
          o = k->getSExtValue();
          a = strip(add->getOperand(0));
        }
      return {a, o};
    };
    auto want = addrKey(reload->getPointerOperand());
    for (llvm::Instruction &i : f->getEntryBlock())
      if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
        if (strip(st->getValueOperand()) == env &&
            addrKey(st->getPointerOperand()) == want)
          return true;
    return false;
  };
  if (!isEnv(table->getPointerOperand()))
    return std::nullopt;
  return service::jniFunction(unsigned(off / pb));
}

std::optional<std::pair<Prototype, std::string>>
virtualCallPrototype(llvm::CallInst *c, llvm::Value *target,
                     const BinaryImage &image, x86::Convention conv) {
  llvm::Function *f = c->getFunction();
  llvm::StringRef fname = f->getName();
  if (!fname.starts_with("?") || fname.starts_with("??") || f->arg_empty() ||
      f->getArg(0)->getName() != "this")
    return std::nullopt;
  llvm::StringRef rest = fname.drop_front(1);
  size_t at = rest.find('@'), end = rest.find("@@");
  if (at == llvm::StringRef::npos || end == llvm::StringRef::npos || at >= end)
    return std::nullopt;
  auto vft = image.symbolAddress(("??_7" + rest.slice(at + 1, end) + "@@6B@").str());
  if (!vft)
    return std::nullopt;
  auto *ld = llvm::dyn_cast<llvm::LoadInst>(target);
  if (!ld)
    return std::nullopt;
  llvm::Value *p = ld->getPointerOperand();
  if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(p))
    p = ip->getOperand(0);
  else
    return std::nullopt;
  int64_t off = 0;
  if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(p);
      add && add->getOpcode() == llvm::Instruction::Add)
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
      off = k->getSExtValue();
      p = add->getOperand(0);
    }
  auto *vptr = llvm::dyn_cast<llvm::LoadInst>(p);
  if (!vptr || off < 0 || off % 8)
    return std::nullopt;
  llvm::Value *obj = vptr->getPointerOperand();
  if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(obj))
    if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(ip->getOperand(0)))
      obj = pi->getOperand(0);
  if (obj != f->getArg(0))
    return std::nullopt;
  llvm::ArrayRef<uint8_t> b = image.bytesAt(*vft + uint64_t(off));
  if (b.size() < 8)
    return std::nullopt;
  uint64_t slotFn = llvm::support::endian::read64le(b.data());
  auto sym = image.symbolAt(slotFn);
  if (!sym)
    return std::nullopt;
  auto proto = PrototypeDB::forImage(image).function(*sym);
  if (!proto)
    return std::nullopt;
  return std::make_pair(*proto, proto->name);
}

/// C view: addresses computed from a pointer parameter as integers
/// (`inttoptr(ptrtoint(%p) + C)`) become `getelementptr i8, ptr %p, C`;
/// when the parameter's declared type points to a known struct, they are
/// named after its fields (`%info.dwFlags`). Returns the number rewritten.
unsigned pointerParamGEPs(llvm::Module &m, const std::string &name,
                          const std::vector<std::pair<std::string, CType>> &paramTypes,
                          const PrototypeDB &db) {
  llvm::Function *f = m.getFunction(name);
  if (!f || f->isDeclaration())
    return 0;
  unsigned n = 0;
  for (llvm::Argument &a : f->args()) {
    if (!a.getType()->isPointerTy())
      continue;
    const RecordType *rec = nullptr;
    if (a.getArgNo() < paramTypes.size() && !paramTypes[a.getArgNo()].second.spelling.empty())
      rec = db.recordForType(paramTypes[a.getArgNo()].second.spelling, true);
    const llvm::DataLayout &dl = m.getDataLayout();
    // Fields through the pointer: "rcx->dwFlags". A pointer parameter to a
    // record is indexed like an array when the offset runs past one element
    // (`TEE_Param params[4]` decays to `TEE_Param *`, so `params + 0x10` is
    // `params[1]`); an element index is capped so a stray large offset is not
    // read as an absurd index.
    static constexpr int64_t kMaxElem = 4096;
    std::string base = a.getName().str();
    // The record field (with any array index) at `off` for an access of
    // `bytes`, or "" if none; `bytes` 0 means width is unknown.
    auto fieldOf = [&](int64_t off, unsigned bytes) -> std::string {
      if (!rec || off < 0 || !rec->size)
        return "";
      int64_t idx = off / int64_t(rec->size), inner = off % int64_t(rec->size);
      if (idx > kMaxElem)
        return "";
      std::string f = bytes ? rec->fieldAt(inner, bytes) : rec->fieldAt(inner);
      if (f.empty())
        return "";
      return idx ? "[" + std::to_string(idx) + "]." + f : std::string("->") + f;
    };
    auto fieldName = [&](int64_t off, unsigned bytes) -> std::string {
      std::string f = fieldOf(off, bytes);
      return f.empty() ? "" : base + f;
    };
    // The byte width of the access an inttoptr feeds (its first load/store).
    auto accessBytes = [&](llvm::IntToPtrInst *ip) -> unsigned {
      for (llvm::User *u : ip->users()) {
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(u); ld && ld->getPointerOperand() == ip)
          return unsigned(dl.getTypeStoreSize(ld->getType()));
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u); st && st->getPointerOperand() == ip)
          return unsigned(dl.getTypeStoreSize(st->getValueOperand()->getType()));
      }
      return 0;
    };
    std::vector<llvm::PtrToIntInst *> casts;
    for (llvm::User *u : a.users())
      if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(u))
        casts.push_back(pi);
    for (llvm::PtrToIntInst *pi : casts) {
      std::vector<std::pair<llvm::IntToPtrInst *, int64_t>> sites;
      for (llvm::User *u : pi->users()) {
        if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(u)) {
          sites.push_back({ip, 0});
          continue;
        }
        auto *add = llvm::dyn_cast<llvm::BinaryOperator>(u);
        auto *k = add && add->getOpcode() == llvm::Instruction::Add
                      ? llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))
                      : nullptr;
        if (!k)
          continue;
        for (llvm::User *v : add->users())
          if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v))
            sites.push_back({ip, k->getSExtValue()});
      }
      for (auto [ip, off] : sites) {
        llvm::Value *r = &a;
        if (off) {
          unsigned bytes = accessBytes(ip);
          llvm::IRBuilder<> b(ip);
          std::string fname = fieldName(off, bytes);
          r = b.CreateGEP(b.getInt8Ty(), &a, b.getInt64(off), fname);
          if (!fname.empty())
            if (auto *gi = llvm::dyn_cast<llvm::Instruction>(r)) {
              gi->setMetadata("kraftwerk.struct", llvm::MDNode::get(m.getContext(), {}));
              // markField wants the record's field path (no array index): the
              // element-relative field.
              std::string inner = rec->fieldAt(off % int64_t(rec->size), bytes);
              if (inner.empty())
                inner = rec->fieldAt(off % int64_t(rec->size));
              markField(gi, rec->name, inner);
            }
        }
        ip->replaceAllUsesWith(r);
        ip->eraseFromParent();
        ++n;
      }
    }
    // Loads and stores through the parameter itself: its first field.
    if (rec)
      markFirstFieldAccesses(&a, *rec, dl);
  }
  // Integer arithmetic left without users.
  for (llvm::BasicBlock &bb : *f)
    for (llvm::Instruction &i : llvm::make_early_inc_range(llvm::reverse(bb)))
      if ((llvm::isa<llvm::PtrToIntInst>(i) || llvm::isa<llvm::BinaryOperator>(i)) &&
          i.use_empty())
        i.eraseFromParent();
  return n;
}

/// Whether the caller of an unknown function leaves argument register `reg`
/// unset: undefined, or what an earlier unknown call left there
/// (freeze(poison), which LLVM folds to 0 later; `leftBehind` tells for calls
/// not rewritten yet). `state` gives the registers at the call.
bool argumentUnset(llvm::function_ref<llvm::Value *(unsigned)> state, unsigned reg,
                   x86::Convention conv, const std::vector<unsigned> &intArgs,
                   llvm::function_ref<bool(llvm::Value *)> leftBehind) {
  const ConventionInfo ci = convInfo(conv);
  const common::ArchInfo &archI = *ci.arch;
  // (Through phis and selects: every incoming value unset.)
  std::function<bool(llvm::Value *, llvm::SmallPtrSetImpl<llvm::Value *> &)> unsetRec =
      [&](llvm::Value *v, llvm::SmallPtrSetImpl<llvm::Value *> &seen) -> bool {
    if (llvm::isa<llvm::PoisonValue>(v) || llvm::isa<llvm::UndefValue>(v))
      return true;
    if (auto *fr = llvm::dyn_cast<llvm::FreezeInst>(v))
      return llvm::isa<llvm::PoisonValue>(fr->getOperand(0)) ||
             llvm::isa<llvm::UndefValue>(fr->getOperand(0));
    if (!seen.insert(v).second)
      return true; // a cycle adds nothing
    if (seen.size() > 64)
      return false;
    if (leftBehind(v))
      return true;
    if (auto *phi = llvm::dyn_cast<llvm::PHINode>(v))
      return llvm::all_of(phi->incoming_values(),
                          [&](llvm::Value *in) { return unsetRec(in, seen); });
    if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(v))
      return unsetRec(sel->getTrueValue(), seen) && unsetRec(sel->getFalseValue(), seen);
    return false;
  };
  // `reg` as the function got it: no argument where the other ways to the
  // call (a loop's) leave something unset in it.
  auto asItCameIn = [&](llvm::Value *v) {
    auto *a = llvm::dyn_cast<llvm::Argument>(v);
    return a && (a->getParent()->arg_size() == archI.numValues
                     ? a->getArgNo() == reg
                     : a->getName() == stateValueName(reg, archI.arch));
  };
  // The second half of an earlier call's result, still where that call left
  // it: an argument only right behind the first half (`foo(g())` on AArch64).
  auto halfOf = [&](llvm::Value *v, bool second) -> llvm::Value * {
    using namespace llvm::PatternMatch;
    llvm::Value *w = nullptr;
    bool ok = second ? match(v, m_Trunc(m_LShr(m_Value(w), m_SpecificInt(64))))
                     : match(v, m_Trunc(m_Value(w)));
    return ok && w->getType()->isIntegerTy(128) && llvm::isa<llvm::CallInst>(w) ? w : nullptr;
  };
  if (archI.pointerBytes == 8 && ci.intRets.size() > 1 && reg == ci.intRets[1])
    if (llvm::Value *w = halfOf(state(reg), true);
        w && !(reg == intArgs[1] && halfOf(state(intArgs[0]), false) == w))
      return true;
  llvm::SmallPtrSet<llvm::Value *, 8> seen;
  if (unsetRec(state(reg), seen))
    return true;
  bool any = false;
  llvm::SmallVector<llvm::Value *, 8> work{state(reg)};
  seen.clear();
  while (!work.empty()) {
    llvm::Value *v = work.pop_back_val();
    if (!seen.insert(v).second)
      continue;
    if (seen.size() > 64)
      return false;
    if (auto *phi = llvm::dyn_cast<llvm::PHINode>(v)) {
      work.append(phi->op_begin(), phi->op_end());
      continue;
    }
    llvm::SmallPtrSet<llvm::Value *, 8> sub;
    if (unsetRec(v, sub))
      any = true;
    else if (!asItCameIn(v))
      return false;
  }
  return any;
}

/// AArch64: whether what vector register `reg` holds at the call of an unknown
/// function is scratch of the caller, no argument: zero or a whole vector that
/// it also stores (a structure cleared or copied), or a whole one on some ways
/// and the register as it came in on others. A double is an argument.
bool scratchVector(llvm::Value *v, unsigned reg, x86::Convention conv, const llvm::DataLayout &dl) {
  if (conv != x86::Convention::AAPCS64)
    return false;
  const common::ArchInfo &archI = *convInfo(conv).arch;
  bool cameIn = false, zero = false, wide = false;
  llvm::SmallVector<llvm::Value *, 8> work{v};
  llvm::SmallPtrSet<llvm::Value *, 8> seen;
  while (!work.empty()) {
    llvm::Value *x = work.pop_back_val();
    if (!seen.insert(x).second)
      continue;
    if (seen.size() > 64)
      return false;
    if (auto *phi = llvm::dyn_cast<llvm::PHINode>(x)) {
      work.append(phi->op_begin(), phi->op_end());
    } else if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(x)) {
      work.push_back(sel->getTrueValue());
      work.push_back(sel->getFalseValue());
    } else if (auto *a = llvm::dyn_cast<llvm::Argument>(x);
               a && (a->getParent()->arg_size() == archI.numValues
                         ? a->getArgNo() == reg
                         : a->getName() == stateValueName(reg, archI.arch))) {
      cameIn = true;
    } else if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(x); k && k->isZero()) {
      zero = true;
    } else if (holdsDouble(x, dl)) {
      return false;
    } else if (llvm::isa<llvm::Constant>(x) ||
               llvm::any_of(x->users(), [&](llvm::User *u) {
                 auto *st = llvm::dyn_cast<llvm::StoreInst>(u);
                 return st && st->getValueOperand() == x;
               })) {
      zero = true;
    } else {
      wide = true;
    }
  }
  return cameIn ? zero || wide : zero && !wide;
}

/// C view of tail calls to imports (`jmp [iat slot]`): the
/// `__kraftwerk_jump_indirect(target, state...)` + `unreachable` left in
/// the C function becomes a typed call of the import and a return of its
/// result (rax; an unspecified value if the import returns nothing in rax).
unsigned rewriteImportTailJumps(llvm::Module &m, x86::Convention conv,
                                const BinaryImage &image, const SummaryLookup &callees,
                                const std::map<uint64_t, std::pair<unsigned, unsigned>> &given, uint64_t base) {
  struct AppleVa {
    bool saved = tlAppleVariadic;
    const BinaryImage *savedImage = tlImage;
    ~AppleVa() { tlAppleVariadic = saved; tlImage = savedImage; }
  } appleVa;
  tlAppleVariadic = conv == x86::Convention::AAPCS64 && image.isMachO();
  tlImage = &image;
  if (conv == x86::Convention::None)
    return 0;
  const unsigned kNumStateValues = convInfo(conv).arch->numValues;
  std::vector<llvm::CallInst *> jumps;
  for (llvm::Function &f : m)
    for (llvm::Instruction &i : llvm::instructions(f))
      if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i))
        if (llvm::Function *callee = c->getCalledFunction())
          if (callee->getName() == "__kraftwerk_jump_indirect" &&
              c->arg_size() == kNumStateValues + 1 &&
              llvm::isa_and_nonnull<llvm::UnreachableInst>(c->getNextNode()))
            jumps.push_back(c);
  const common::ArchInfo &archI = *convInfo(conv).arch;
  std::vector<unsigned> intArgs, fpArgs;
  argRegs(conv, intArgs, fpArgs);
  auto sanitize = [](std::string n) {
    size_t bang = n.find('!');
    if (bang != std::string::npos)
      n = n.substr(bang + 1);
    for (char &c : n)
      if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.'))
        c = '_';
    return n;
  };
  unsigned n = 0;
  for (llvm::CallInst *c : jumps) {
    llvm::Value *target = c->getArgOperand(0);
    if (llvm::Value *t; archI.isRiscv() && // jalr clears the low bit
        llvm::PatternMatch::match(target, llvm::PatternMatch::m_And(llvm::PatternMatch::m_Value(t),
                                                                    llvm::PatternMatch::m_SpecificInt(-2))))
      target = t;
    auto *ld = llvm::dyn_cast<llvm::LoadInst>(target);
    auto *ce = ld ? llvm::dyn_cast<llvm::ConstantExpr>(ld->getPointerOperand())
                  : nullptr;
    auto *k = ce && ce->getOpcode() == llvm::Instruction::IntToPtr
                  ? llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0))
                  : nullptr;
    auto imp = k ? image.importAt(k->getZExtValue()) : std::nullopt;
    // A PLT entry's slot holding one of the image's own functions (the
    // stub, inlined after a tail jump): that function under its symbol.
    std::optional<uint64_t> ownFn;
    if (!imp && k)
      if (auto t = image.pltSlotTarget(k->getZExtValue()))
        if (auto sym = image.symbolAt(*t)) {
          imp = *sym;
          ownFn = *t;
        }
    // A tail call through a function pointer (`return a->fn(x)`): the
    // target loaded from an address that is not indexed (a jump table's
    // is base + i * size).
    bool viaPointer = false;
    if (!imp && ld && !k) {
      llvm::Value *a = ld->getPointerOperand();
      while (auto *cast = llvm::dyn_cast<llvm::CastInst>(a))
        a = cast->getOperand(0);
      if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(a))
        a = gep->hasAllConstantIndices() ? gep->getPointerOperand() : nullptr;
      else if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(a);
               add && add->getOpcode() == llvm::Instruction::Add)
        a = llvm::isa<llvm::ConstantInt>(add->getOperand(1)) ? add->getOperand(0) : nullptr;
      while (a && llvm::isa<llvm::CastInst>(a))
        a = llvm::cast<llvm::CastInst>(a)->getOperand(0);
      auto *bo = a ? llvm::dyn_cast<llvm::BinaryOperator>(a) : nullptr;
      viaPointer = a && !llvm::isa<llvm::Constant>(a) &&
                   !(bo && (bo->getOpcode() == llvm::Instruction::Mul ||
                            bo->getOpcode() == llvm::Instruction::Shl ||
                            bo->getOpcode() == llvm::Instruction::Add ||
                            bo->getOpcode() == llvm::Instruction::Or));
    }
    if (!imp && !viaPointer)
      continue;
    llvm::Instruction *unreachable = c->getNextNode();
    llvm::Function *f = c->getFunction();
    llvm::CallInst *nc = nullptr;
    // The function returns what its tail callee does.
    ResultShape shape{true};
    if (llvm::Type *t = f->getReturnType(); archI.pointerBytes == 8 && !t->isVoidTy()) {
      auto *st = llvm::dyn_cast<llvm::StructType>(t);
      if (st || t->isFloatingPointTy()) {
        shape.rax = st && st->getElementType(0)->isIntegerTy(64);
        shape.fp = unsigned((st ? st->getElementType(shape.rax) : t)->getPrimitiveSizeInBits());
        shape.fpRegs = st ? st->getNumElements() - shape.rax : 1;
      } else {
        shape.pair = t->isIntegerTy(128);
      }
    }
    auto state = [&](unsigned i) { return c->getArgOperand(1 + i); };
    // (All calls are rewritten by now.)
    auto unset = [&](unsigned reg) {
      return argumentUnset(state, reg, conv, intArgs, [](llvm::Value *) { return false; }) ||
             (llvm::is_contained(fpArgs, reg) && scratchVector(state(reg), reg, conv, m.getDataLayout()));
    };
    if (viaPointer) {
      // Arguments as at an unknown call: a prefix without unset registers.
      std::vector<llvm::Value *> args;
      std::vector<llvm::Type *> types;
      llvm::IRBuilder<> cb(c);
      auto prefix = [&](const std::vector<unsigned> &regs) {
        size_t end = 0;
        while (end < regs.size() && !unset(regs[end]))
          ++end;
        if (const llvm::DebugLoc &dl = c->getDebugLoc(); dl && dl.getLine())
          if (auto g = given.find(base + dl.getLine() - 1); g != given.end())
            end = std::min<size_t>(end, &regs == &fpArgs ? g->second.second : g->second.first);
        // The register the target was loaded into is no argument.
        while (end > 0 && state(regs[end - 1]) == c->getArgOperand(0))
          --end;
        for (size_t j = 0; j < end; ++j) {
          args.push_back(state(regs[j]));
          if (&regs == &fpArgs)
            args.back() = fpArgument(cb, args.back());
          types.push_back(args.back()->getType());
        }
      };
      prefix(intArgs);
      prefix(fpArgs);
      llvm::Type *retTy = resultType(m.getContext(), archI, shape);
      auto *fty = llvm::FunctionType::get(retTy, types, false);
      nc = cb.CreateCall(fty, cb.CreateIntToPtr(c->getArgOperand(0), cb.getPtrTy()), args, "ret");
      nc->setDebugLoc(c->getDebugLoc());
      c->eraseFromParent();
    } else if (ownFn) {
      if (auto own = conv != x86::Convention::None ? ownPrototype(image, *ownFn, conv) : std::nullopt)
        nc = typedImportCall(c, *own, conv, own->name.empty() ? *imp : own->name, nullptr, *imp, shape);
    } else if (auto proto = prototypeOfImport(image, *imp, conv)) {
      std::string targetImp = *imp;
      std::string shortName = llvm::StringRef(*imp).rsplit('!').second.str();
      if (shortName.empty())
        shortName = *imp;
      if (m.getFunction(shortName) == f)
        targetImp = "__imp_" + shortName;
      nc = typedImportCall(c, *proto, conv, targetImp, nullptr, "", shape);
    }
    if (!nc) {
      std::string sym = sanitize(*imp);
      if (sym.empty())
        continue;
      if (m.getFunction(sym) == f)
        sym = "__imp_" + sym;
      std::vector<llvm::Value *> args;
      std::vector<llvm::Type *> types;
      auto add = [&](llvm::Value *v) {
        args.push_back(v);
        types.push_back(v->getType());
      };
      // Exactly those a function of the image is known to take.
      std::optional<CallSummary> s = ownFn && callees ? callees(*ownFn) : std::nullopt;
      if (s && (!s->complete || s->variadic || s->stackArgs || conv == x86::Convention::Win64))
        s.reset();
      std::vector<llvm::Value *> liveFp;
      for (size_t j = 0; j < (s ? s->fpArgs : fpArgs.size()); ++j)
        if (s || !unset(fpArgs[j]))
          liveFp.push_back(state(fpArgs[j]));
      // No argument after one that is unset (C passes no gaps), except on
      // Win64, where a floating-point argument leaves one.
      size_t intEnd = s ? s->intArgs : intArgs.size();
      if (!s && (liveFp.empty() || conv != x86::Convention::Win64))
        for (size_t j = 0; j < intEnd; ++j)
          if (unset(intArgs[j]))
            intEnd = j;
      for (size_t j = 0; j < intEnd; ++j)
        add(state(intArgs[j]));
      llvm::IRBuilder<> cb(c);
      for (llvm::Value *v : liveFp)
        add(fpArgument(cb, v));
      llvm::Type *retTy = resultType(m.getContext(), archI, shape);
      auto *fty = llvm::FunctionType::get(retTy, types, false);
      llvm::FunctionCallee callee = m.getOrInsertFunction(sym, fty);
      nc = cb.CreateCall(fty, callee.getCallee(), args, "ret");
      nc->setDebugLoc(c->getDebugLoc());
      c->eraseFromParent();
      if (ld && ld->use_empty())
        ld->eraseFromParent();
    }
    if (!nc)
      continue;
    nc->setTailCall();
    llvm::IRBuilder<> b(unreachable);
    llvm::Type *rt = f->getReturnType();
    if (rt->isVoidTy()) {
      b.CreateRetVoid();
    } else {
      llvm::Value *v = nullptr;
      llvm::Type *t = nc->getType();
      if (t == rt)
        v = nc;
      else if (t->isPointerTy() && rt->isIntegerTy())
        v = b.CreatePtrToInt(nc, rt);
      else if (t->isIntegerTy() && rt->isIntegerTy())
        v = b.CreateZExtOrTrunc(nc, rt);
      else
        v = b.CreateFreeze(llvm::PoisonValue::get(rt));
      b.CreateRet(v);
    }
    unreachable->eraseFromParent();
    ++n;
  }
  return n;
}

/// C view of calls: `__kraftwerk_call.*(target, state...)` becomes
/// `i64|void NAME(args)` with NAME the callee's symbol, import or sub_ADDR.
/// With a complete summary the arguments are exactly the callee's (stack
/// arguments loaded from the call's stack); otherwise all argument
/// registers (vector ones only where a value is passed). Under the
/// convention the call returns rax and keeps the callee-saved registers,
/// rsp and memory; other registers become poison. Only calls whose results
/// are all read through extractvalue are rewritten.
unsigned rewriteStateCalls(llvm::Module &m, x86::Convention conv,
                           const BinaryImage &image,
                           const SummaryLookup &callees,
                           const std::function<std::string(uint64_t)> &nameOf,
                           const std::map<uint64_t, std::pair<unsigned, unsigned>> &given, uint64_t base) {
  struct AppleVa {
    bool saved = tlAppleVariadic;
    const BinaryImage *savedImage = tlImage;
    ~AppleVa() { tlAppleVariadic = saved; tlImage = savedImage; }
  } appleVa;
  tlAppleVariadic = conv == x86::Convention::AAPCS64 && image.isMachO();
  tlImage = &image;
  using x86::Convention;
  ConventionInfo ci = convInfo(conv);
  const common::ArchInfo &archI = *ci.arch;
  const unsigned kNumStateValues = archI.numValues, kMemIdx = archI.memIdx,
                 kSp = archI.spIdx, kRet = ci.intRets[0],
                 kFpRet = ci.fpRets.empty() ? ~0u : ci.fpRets[0];
  const int64_t kFirstArgSlot = int64_t(archI.callPushBytes) + ci.homeSpace;
  std::vector<unsigned> intArgs, fpArgs;
  argRegs(conv, intArgs, fpArgs);
  int64_t firstArgSlot = kFirstArgSlot;
  auto sanitize = [](std::string n) {
    size_t bang = n.find('!');
    if (bang != std::string::npos)
      n = n.substr(bang + 1);
    for (char &c : n)
      if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.'))
        c = '_';
    return n;
  };
  std::vector<llvm::CallInst *> calls;
  for (llvm::Function &f : m)
    for (llvm::Instruction &i : llvm::instructions(f))
      if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i))
        if (llvm::Function *callee = c->getCalledFunction())
          if (callee->getName().starts_with("__kraftwerk_call.") &&
              c->arg_size() == kNumStateValues + 1)
            calls.push_back(c);
  // LLVM -O2 can sink extractvalue past a struct-typed phi or select that
  // merges multiple __kraftwerk_call results (e.g. a shared cleanup block).
  // Splitting those back into per-field phis/selects leaves each call with
  // direct extractvalue users so the loop below can rewrite it.
  llvm::SmallPtrSet<llvm::Type *, 4> stateStructTys;
  for (llvm::CallInst *c : calls)
    if (c->getType()->isStructTy())
      stateStructTys.insert(c->getType());
  auto isSingleExtract = [](llvm::User *u) {
    auto *ev = llvm::dyn_cast<llvm::ExtractValueInst>(u);
    return ev && ev->getNumIndices() == 1;
  };
  bool splitChanged = !stateStructTys.empty();
  while (splitChanged) {
    splitChanged = false;
    for (llvm::Function &f : m) {
      if (f.isDeclaration())
        continue;
      std::vector<llvm::Instruction *> work;
      for (llvm::Instruction &i : llvm::instructions(f)) {
        if (!stateStructTys.count(i.getType()))
          continue;
        if (!llvm::isa<llvm::PHINode>(&i) && !llvm::isa<llvm::SelectInst>(&i))
          continue;
        bool ok = true;
        for (llvm::User *u : i.users())
          if (!isSingleExtract(u)) {
            ok = false;
            break;
          }
        if (ok)
          work.push_back(&i);
      }
      for (llvm::Instruction *inst : work) {
        if (inst->use_empty()) {
          inst->eraseFromParent();
          splitChanged = true;
          continue;
        }
        std::map<unsigned, std::vector<llvm::ExtractValueInst *>> byIdx;
        for (llvm::User *u : inst->users()) {
          auto *ev = llvm::cast<llvm::ExtractValueInst>(u);
          byIdx[ev->getIndices()[0]].push_back(ev);
        }
        if (auto *phi = llvm::dyn_cast<llvm::PHINode>(inst)) {
          bool canPlace = true;
          for (unsigned j = 0; j < phi->getNumIncomingValues(); ++j)
            if (llvm::isa<llvm::CatchSwitchInst>(
                    phi->getIncomingBlock(j)->getTerminator()))
              canPlace = false;
          if (!canPlace)
            continue;
          for (auto &[idx, evs] : byIdx) {
            llvm::Type *elemTy = evs[0]->getType();
            auto *nphi = llvm::PHINode::Create(
                elemTy, phi->getNumIncomingValues(), "", phi->getIterator());
            std::map<std::pair<llvm::BasicBlock *, llvm::Value *>,
                     llvm::Value *>
                edgeVal;
            for (unsigned j = 0; j < phi->getNumIncomingValues(); ++j) {
              llvm::Value *iv = phi->getIncomingValue(j);
              llvm::BasicBlock *ib = phi->getIncomingBlock(j);
              llvm::Value *&cached = edgeVal[{ib, iv}];
              if (!cached) {
                if (iv == phi)
                  cached = nphi;
                else if (llvm::isa<llvm::PoisonValue>(iv))
                  cached = llvm::PoisonValue::get(elemTy);
                else if (llvm::isa<llvm::UndefValue>(iv))
                  cached = llvm::UndefValue::get(elemTy);
                else
                  cached = llvm::ExtractValueInst::Create(
                      iv, {idx}, "", ib->getTerminator()->getIterator());
              }
              nphi->addIncoming(cached, ib);
            }
            for (llvm::ExtractValueInst *ev : evs) {
              ev->replaceAllUsesWith(nphi);
              ev->eraseFromParent();
            }
          }
          phi->eraseFromParent();
          splitChanged = true;
        } else if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(inst)) {
          llvm::IRBuilder<> b(sel);
          for (auto &[idx, evs] : byIdx) {
            llvm::Value *tv = b.CreateExtractValue(sel->getTrueValue(), {idx});
            llvm::Value *fv = b.CreateExtractValue(sel->getFalseValue(), {idx});
            llvm::Value *nsel = b.CreateSelect(sel->getCondition(), tv, fv);
            for (llvm::ExtractValueInst *ev : evs) {
              ev->replaceAllUsesWith(nsel);
              ev->eraseFromParent();
            }
          }
          sel->eraseFromParent();
          splitChanged = true;
        }
      }
    }
  }
  // What is known of a call's callee before the call is rewritten: its
  // prototype, its import or its summary.
  auto knownCallee = [&](llvm::CallInst *c) -> std::optional<CallSummary> {
    llvm::Value *t = c->getArgOperand(0);
    std::optional<CallSummary> s;
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(t)) {
      uint64_t a = k->getZExtValue();
      if (auto al = image.pltAliasMap().find(a); al != image.pltAliasMap().end())
        a = al->second;
      if (conv != Convention::None)
        if (auto own = ownPrototype(image, a, conv))
          return summaryFromPrototype(*own, conv);
      if (callees)
        s = callees(a);
    } else {
      if (auto *z = llvm::dyn_cast<llvm::ZExtInst>(t))
        t = z->getOperand(0);
      if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(t))
        if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(ld->getPointerOperand());
            ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
            if (auto imp = image.importAt(k->getZExtValue()))
              s = summaryOfImport(image, *imp, conv);
    }
    if (s && !s->argumentsKnown())
      s.reset();
    return s;
  };
  // A state call not rewritten yet (rewritten ones are erased).
  auto isStateCall = [&](llvm::Value *v) {
    auto *c = llvm::dyn_cast<llvm::CallInst>(v);
    llvm::Function *f = c ? c->getCalledFunction() : nullptr;
    return f && f->getName().starts_with("__kraftwerk_call.") && c->arg_size() == kNumStateValues + 1;
  };
  auto isStateJump = [&](llvm::User *u) { // a tail call not resolved yet
    auto *c = llvm::dyn_cast<llvm::CallInst>(u);
    llvm::Function *f = c ? c->getCalledFunction() : nullptr;
    return f && f->getName().starts_with("__kraftwerk_jump_indirect") &&
           c->arg_size() == kNumStateValues + 1;
  };
  // Whether an FP result register after a call is read. The next call gets
  // every register, so reaching one says nothing, unless its callee is known
  // to take FP arguments.
  auto fpResultRead = [&](llvm::ExtractValueInst *ev) {
    const unsigned position = unsigned(llvm::find(fpArgs, ev->getIndices()[0]) - fpArgs.begin());
    llvm::SmallVector<llvm::Value *, 8> work{ev};
    llvm::SmallPtrSet<llvm::Value *, 8> seen;
    while (!work.empty()) {
      llvm::Value *v = work.pop_back_val();
      if (!seen.insert(v).second)
        continue;
      for (llvm::User *u : v->users()) {
        if (llvm::isa<llvm::PHINode, llvm::SelectInst>(u)) {
          work.push_back(u);
          continue;
        }
        if (!isStateCall(u) && !isStateJump(u))
          return true;
        auto *uc = llvm::cast<llvm::CallInst>(u);
        auto s = knownCallee(uc);
        if (s && s->fpArgs <= position && s->variadic && variadicInRegisters(conv)) {
          // Only the format tells.
          auto seq = formatAtCall(image, *s, conv, intArgs, [&](unsigned reg) -> std::optional<uint64_t> {
            auto *k = llvm::dyn_cast<llvm::ConstantInt>(uc->getArgOperand(1 + reg));
            return k ? std::optional(k->getZExtValue()) : std::nullopt;
          });
          if (seq && s->fpArgs + llvm::count(*seq, true) > position)
            return true;
          continue;
        }
        if (s && (s->fpArgs > position || s->variadic))
          return true;
      }
    }
    return false;
  };
  // 64-bit targets: whether the code reads result register `reg` after a
  // call. In its own place in the next call's state it says nothing, unless
  // that callee is known to take it (or may take it as its first argument);
  // moved elsewhere it does.
  const unsigned kRet2 = archI.pointerBytes == 8 && ci.intRets.size() > 1 ? ci.intRets[1] : ~0u;
  auto resultRead = [&](llvm::CallInst *c, unsigned reg) {
    for (llvm::User *cu : c->users()) {
      auto *ev = llvm::dyn_cast<llvm::ExtractValueInst>(cu);
      if (!ev || ev->getNumIndices() != 1 || ev->getIndices()[0] != reg)
        continue;
      if (llvm::is_contained(ci.fpRets, reg)) {
        if (fpResultRead(ev))
          return true;
        continue;
      }
      for (llvm::Use &use : ev->uses()) {
        llvm::User *u = use.getUser();
        // Merged with other values: they may be what is read.
        if (llvm::isa<llvm::PHINode, llvm::SelectInst, llvm::ReturnInst, llvm::InsertValueInst>(u)) {
          if (reg == kRet)
            return true;
          continue;
        }
        if (use.getOperandNo() != 1 + reg || !(isStateCall(u) || isStateJump(u)))
          return true;
        if (!isStateCall(u))
          continue;
        auto s = knownCallee(llvm::cast<llvm::CallInst>(u));
        const unsigned position = unsigned(llvm::find(intArgs, reg) - intArgs.begin());
        if (s ? !s->variadic && s->intArgs > position && position < intArgs.size()
              : reg == kRet && position == 0)
          return true;
      }
    }
    return false;
  };
  // What of the result the callers use.
  struct Reads {
    bool rax = false, second = false;
    unsigned fpRegs = 0, fpBits = 0;
  };
  auto readsOf = [&](llvm::CallInst *c, Reads &r) {
    r.rax |= resultRead(c, kRet);
    r.second |= resultRead(c, kRet2);
    for (unsigned k = 0; k < ci.fpRets.size() && k < 4; ++k)
      if (resultRead(c, ci.fpRets[k]))
        r.fpRegs = std::max(r.fpRegs, k + 1);
    for (llvm::User *u : c->users())
      if (auto *ev = llvm::dyn_cast<llvm::ExtractValueInst>(u); ev && ev->getIndices()[0] == kFpRet)
        for (llvm::User *eu : ev->users()) {
          unsigned bits = 0;
          if (llvm::isa<llvm::TruncInst, llvm::BitCastInst>(eu))
            bits = unsigned(eu->getType()->getPrimitiveSizeInBits().getFixedValue());
          else if (!llvm::isa<llvm::CallInst, llvm::PHINode, llvm::SelectInst, llvm::ReturnInst>(eu))
            bits = ev->getType()->getIntegerBitWidth();
          r.fpBits = std::max(r.fpBits, bits);
        }
  };
  auto shapeOfReads = [&](const Reads &r) {
    ResultShape sh{true, r.second};
    if (r.fpRegs && (!r.rax || (mixesResults(conv) && !r.second && r.fpRegs == 1))) {
      sh = {r.rax, false, r.fpBits == 32 || r.fpBits == 128 ? r.fpBits : 64u, r.fpRegs};
      if (sh.fp == 128 && (sh.rax || sh.fpRegs > 1))
        sh.fp = 64;
    }
    return sh;
  };
  // Decided for all calls of a callee together, before the first is
  // rewritten: every call site gets the same result type.
  llvm::DenseMap<uint64_t, ResultShape> calleeShapes;
  llvm::DenseMap<llvm::CallInst *, ResultShape> callShapes; // through a pointer
  std::map<llvm::CallInst *, CallSummary> declaredSlots;     // virtual calls
  auto calleeAddress = [&](llvm::CallInst *c) -> std::optional<uint64_t> {
    llvm::Value *t = c->getArgOperand(0);
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(t)) {
      uint64_t a = k->getZExtValue();
      auto al = image.pltAliasMap().find(a);
      return al != image.pltAliasMap().end() ? al->second : a;
    }
    if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(t))
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(ld->getPointerOperand());
          ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
          return k->getZExtValue(); // the import's slot
    return std::nullopt;
  };
  // load(load(object) + slot)(object, ...)
  struct VirtualSlot {
    unsigned slot = 0;
    uint32_t offset = 0;
    std::optional<size_t> cls;
  };
  std::optional<ObjectFlow> objectFlow;
  auto splitAddress = [](llvm::Value *v) {
      int64_t off = 0;
      for (unsigned k = 0; k < 8; ++k) {
        if (auto *ci = llvm::dyn_cast<llvm::CastInst>(v)) {
          v = ci->getOperand(0);
          continue;
        }
        auto *add = llvm::dyn_cast<llvm::BinaryOperator>(v);
        auto *k2 = add && add->getOpcode() == llvm::Instruction::Add
                       ? llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))
                       : nullptr;
        if (!k2)
          break;
        off += k2->getSExtValue();
        v = add->getOperand(0);
      }
      return std::make_pair(v, off);
  };
  // The class of the object a value points to: a parameter, a field, a result.
  std::function<std::optional<size_t>(llvm::Value *, unsigned)> classOfValue =
      [&](llvm::Value *v, unsigned depth) -> std::optional<size_t> {
    if (auto *a = llvm::dyn_cast<llvm::Argument>(v)) {
      unsigned cls = 0;
      if (auto at = a->getParent()->getAttributes().getParamAttr(a->getArgNo(), "kraftwerk.class");
          at.isValid() && !at.getValueAsString().getAsInteger(10, cls))
        return cls;
      return std::nullopt;
    }
    if (depth > 6 || ci.intRets.empty())
      return std::nullopt;
    std::optional<KnownClass> k;
    if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(v)) {
      auto [base, off] = splitAddress(ld->getPointerOperand());
      auto cls = off > 0 ? classOfValue(base, depth + 1) : std::nullopt;
      if (!cls)
        return std::nullopt;
      if (!objectFlow)
        objectFlow.emplace(image);
      k = objectFlow->field(*cls, off);
    } else if (auto *ev = llvm::dyn_cast<llvm::ExtractValueInst>(v);
               ev && ev->getNumIndices() == 1 && ev->getIndices()[0] == ci.intRets[0]) {
      auto *c = llvm::dyn_cast<llvm::CallInst>(ev->getAggregateOperand());
      auto at = c && isStateCall(c) ? calleeAddress(c) : std::nullopt;
      if (!at || !image.isExecutable(*at))
        return std::nullopt;
      if (!objectFlow)
        objectFlow.emplace(image);
      k = objectFlow->returned(*at);
    } else if (auto *c = llvm::dyn_cast<llvm::CallInst>(v)) { // rewritten already
      auto *callee = c->getCalledFunction();
      auto at = callee ? image.symbolAddress(callee->getName()) : std::nullopt;
      if (!at)
        return std::nullopt;
      if (!objectFlow)
        objectFlow.emplace(image);
      k = objectFlow->returned(*at);
    }
    return k ? std::optional<size_t>(k->cls) : std::nullopt;
  };
  auto virtualSlotOf = [&](llvm::CallInst *c) -> std::optional<VirtualSlot> {
    const auto &split = splitAddress;
    if (intArgs.empty())
      return std::nullopt;
    auto *ld = llvm::dyn_cast<llvm::LoadInst>(split(c->getArgOperand(0)).first);
    if (!ld || split(c->getArgOperand(0)).second)
      return std::nullopt;
    auto [table, off] = split(ld->getPointerOperand());
    auto *vptr = llvm::dyn_cast<llvm::LoadInst>(table);
    const int64_t pb = archI.pointerBytes;
    if (!vptr || off < 0 || off % pb || off / pb > 4096)
      return std::nullopt;
    auto [obj, sub] = split(vptr->getPointerOperand());
    if (sub < 0 || split(c->getArgOperand(1 + intArgs[0])) != std::make_pair(obj, sub))
      return std::nullopt;
    VirtualSlot v{unsigned(off / pb), uint32_t(sub), std::nullopt};
    v.cls = classOfValue(obj, 0);
    return v;
  };
  if (kRet2 != ~0u) {
    llvm::DenseMap<uint64_t, Reads> importReads;
    for (llvm::CallInst *c : calls) {
      if (!isStateCall(c))
        continue;
      std::optional<uint64_t> a = calleeAddress(c);
      if (!a) {
        Reads r;
        readsOf(c, r);
        ResultShape sh = shapeOfReads(r);
        // A virtual call: what the functions in that slot return, unless
        // the code reads something else.
        bool declared = false;
        if (auto v = virtualSlotOf(c))
          if (auto cs = slotSummary(image, conv, callees, v->slot, v->cls, v->offset, !v->cls, &declared)) {
            if (ResultShape vs = shapeOf(*cs); !r.rax && !r.second && (vs.fp || !r.fpRegs))
              sh = vs;
            if (v->cls && declared && !cs->variadic) {
              setShape(*cs, sh);
              // (Their code may seem to read more: what it passes to a call
              // through a pointer is a guess.)
              const std::vector<uint64_t> fns = rttiInfo(image)->targets(*v->cls, v->offset, v->slot, false);
              ConventionInfo ci = conventionInfo(conv);
              unsigned ints = 0, fps = 0;
              bool inRegs = !fns.empty();
              for (uint64_t f : fns)
                if (auto own = ownPrototype(image, f, conv)) {
                  inRegs &= !own->variadic;
                  for (const ProtoParam &pp : protoParams(*own, conv)) {
                    auto i = llvm::find(ci.intArgs, pp.reg);
                    auto x = llvm::find(ci.fpArgs, pp.reg);
                    if (i != ci.intArgs.end())
                      ints = std::max(ints, unsigned(i - ci.intArgs.begin()) + 1);
                    else if (x != ci.fpArgs.end())
                      fps = std::max(fps, unsigned(x - ci.fpArgs.begin()) + 1);
                    else
                      inRegs = false;
                  }
                }
              // (Not for a record passed by value: its registers are unknown.)
              if (inRegs && conv != x86::Convention::Win64) {
                cs->intArgs = ints;
                cs->fpArgs = fps;
                cs->stackArgs = 0;
                cs->alsoReads = 0;
                declaredSlots[c] = *cs;
              }
            }
          }
        callShapes[c] = sh;
        continue;
      }
      // A function of the image: its own code (or summary) tells better than
      // its callers.
      if (image.isExecutable(*a) && !image.importThunks().count(*a)) {
        auto [it, isNew] = calleeShapes.try_emplace(*a, ResultShape{true});
        std::optional<CallSummary> cs = callees ? callees(*a) : std::nullopt;
        if (isNew) {
          if (cs)
            it->second = shapeOf(*cs);
          else if (auto src = resultSourcesOf(image, *a, conv, callees))
            it->second = resultShape(conv, *src, {true});
        }
        // (Nor does a function that goes on elsewhere show its result.)
        if ((cs && cs->complete) || it->second.pair || it->second.fp)
          continue;
      }
      readsOf(c, importReads[*a]);
    }
    for (auto &[a, r] : importReads)
      if (ResultShape sh = shapeOfReads(r); sh.fp || !calleeShapes.count(a))
        calleeShapes[a] = sh;
  }
  auto shapeAt = [&](llvm::CallInst *c) -> ResultShape {
    std::optional<uint64_t> a = calleeAddress(c);
    if (auto it = a ? calleeShapes.find(*a) : calleeShapes.end(); it != calleeShapes.end())
      return it->second;
    if (auto it = callShapes.find(c); it != callShapes.end())
      return it->second;
    return {true};
  };
  // A register an unknown callee left behind, seen before its call is
  // rewritten (a call further down a loop).
  auto leftBehind = [&](llvm::Value *v) {
    auto *ev = llvm::dyn_cast<llvm::ExtractValueInst>(v);
    if (!ev || ev->getNumIndices() != 1 || !isStateCall(ev->getAggregateOperand()))
      return false;
    unsigned i = ev->getIndices()[0];
    if (i == kRet || i == kSp || i == kMemIdx || ci.calleeSaved.test(i))
      return false;
    // The other result registers (a pair, v1-v3) only for a callee known to
    // return in them.
    if (llvm::is_contained(ci.intRets, i) || llvm::is_contained(ci.fpRets, i))
      return !(i == kFpRet && fpResultRead(ev)) &&
             !knownCallee(llvm::cast<llvm::CallInst>(ev->getAggregateOperand()));
    return true;
  };
  unsigned rewritten = 0;
  std::vector<llvm::StoreInst *> consumedStackArgStores;
  llvm::LLVMContext &ctx = m.getContext();
  for (llvm::CallInst *c : calls) {
    bool ok = c->getType()->isStructTy();
    for (llvm::User *u : c->users())
      ok = ok && llvm::isa<llvm::ExtractValueInst>(u) &&
           llvm::cast<llvm::ExtractValueInst>(u)->getNumIndices() == 1;
    if (!ok)
      continue;
    llvm::Value *target = c->getArgOperand(0);
    auto state = [&](unsigned i) { return c->getArgOperand(1 + i); };
    // Callee-saved registers the callee is seen to change (markSavedChanges):
    // their values after the call are not known. Those it reads although they
    // pass no argument are shown behind the arguments, as in its signature.
    std::vector<unsigned> alsoRead, maybeRead;
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(target)) {
      auto breaks = x86::conventionBreaksOf(image, k->getZExtValue(), conv);
      auto read = [&](unsigned i) {
        if (i < archI.numGPRs && !llvm::is_contained(alsoRead, i))
          alsoRead.push_back(i);
      };
      maybeRead = breaks.reads; // unless a summary knows better
      for (auto [after, before] : breaks.carries)
        if (after != before)
          for (llvm::User *u : c->users())
            if (!u->use_empty() &&
                llvm::cast<llvm::ExtractValueInst>(u)->getIndices()[0] == after)
              read(before);
      const std::vector<unsigned> &changed = breaks.changed;
      llvm::SmallVector<llvm::ExtractValueInst *> lost;
      for (llvm::User *u : c->users())
        if (auto *ev = llvm::cast<llvm::ExtractValueInst>(u);
            llvm::is_contained(changed, ev->getIndices()[0]))
          lost.push_back(ev);
      if (!lost.empty()) {
        llvm::IRBuilder<> b(c->getNextNode());
        std::string callee = image.symbolAt(k->getZExtValue()).value_or("call");
        for (llvm::ExtractValueInst *ev : lost) {
          llvm::Value *r = clobberedAfterCall(b, ev, archI, callee);
          if (!r)
            r = b.CreateFreeze(llvm::PoisonValue::get(ev->getType()));
          ev->replaceAllUsesWith(r);
          ev->eraseFromParent();
        }
      }
    }
    std::string name;
    std::optional<CallSummary> s;
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(target)) {
      uint64_t a = k->getZExtValue();
      if (archI.arch == common::Arch::BPF && bpf::isHelperTarget(a)) {
        int32_t id = bpf::helperIdFromTarget(a);
        if (const bpf::HelperInfo *h = bpf::lookupHelper(id)) {
          if (conv != Convention::None)
            if (auto proto = PrototypeDB::forImage(image).function(h->name))
              if (typedImportCall(c, *proto, conv, h->name)) {
                ++rewritten;
                continue;
              }
          name = h->name;
        } else {
          name = "bpf_helper_" + std::to_string(id);
        }
      } else if (archI.arch == common::Arch::BPF && bpf::isKfuncTarget(a)) {
        uint64_t site = a & 0x0fff'ffffULL;
        if (auto ext = image.bpfExternAt(site))
          name = sanitize(*ext);
        else
          name = "bpf_kfunc_" + llvm::utohexstr(site, true);
      } else {
      // A PLT entry of a function the image defines: that function.
      if (auto al = image.pltAliasMap().find(a); al != image.pltAliasMap().end())
        a = al->second;
      std::string user = nameOf ? nameOf(a) : std::string();
      // A function with a prototype of its own (C++ mangling, or a C name
      // the headers declare): a typed call under its symbol (or the user's
      // name for it).
      bool userIsMangled = llvm::StringRef(user).starts_with("?") ||
                           llvm::StringRef(user).starts_with("_Z");
      if (conv != Convention::None) {
        auto own = ownPrototype(image, a, conv);
        if (!own && userIsMangled)
          own = prototypeFromMangledName(user);
        if (own) {
          // A prototype applied to (or from debug info for) a function
          // without a symbol: the user's or the prototype's name.
          std::string sym = image.symbolAt(a).value_or("");
          if (sym.empty())
            sym = !user.empty() ? sanitize(user)
                  : !own->name.empty() ? own->name
                                       : "sub_" + llvm::utohexstr(a, true);
          // The user's name if they explicitly renamed it (not a mangled
          // symbol from PDB/symtab), else the readable qualified name
          // ("QMutex::lock", "operator delete[]").
          std::string callName = (!user.empty() && !userIsMangled && user != sym)
                                     ? sanitize(user)
                                 : !own->name.empty() ? own->name
                                                      : sym;
          if (typedImportCall(c, *own, conv, callName, nullptr, sym, shapeAt(c))) {
            ++rewritten;
            continue;
          }
        }
      }
      if (!user.empty()) {
        if (userIsMangled) {
          if (auto p = prototypeFromMangledName(user); p && !p->name.empty())
            name = p->name;
          else
            name = sanitize(user);
        } else {
          name = sanitize(user);
        }
      } else if (auto sym = image.symbolAt(a)) {
        if (auto p = prototypeFromMangledName(*sym); p && !p->name.empty())
          name = p->name;
        else
          name = sanitize(*sym);
      } else if (image.isSecurityCheckCookie(a)) {
        name = "__security_check_cookie";
      } else if (image.isChkstkHelper(a)) {
        name = "__chkstk";
      } else {
        name = "sub_" + llvm::utohexstr(a, true);
      }
      if (callees)
        s = callees(a);
      }
    } else if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(
                   llvm::isa<llvm::ZExtInst>(target)
                       ? llvm::cast<llvm::ZExtInst>(target)->getOperand(0)
                       : target)) {
      // call [slot]: an import (i386: the 32-bit slot widened).
      llvm::Value *p = ld->getPointerOperand();
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(p))
        if (ce->getOpcode() == llvm::Instruction::IntToPtr)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
            if (auto imp = image.importAt(k->getZExtValue())) {
              name = sanitize(*imp);
              s = summaryOfImport(image, *imp, conv);
              if (conv != Convention::None)
                if (auto proto = prototypeOfImport(image, *imp, conv))
                  if (typedImportCall(c, *proto, conv,
                                      proto->source.find("mangling") != std::string::npos
                                          ? proto->name
                                          : std::string(*imp),
                                      nullptr,
                                      llvm::StringRef(*imp).rsplit('!').second,
                                      shapeAt(c))) {
                    ++rewritten;
                    continue;
                  }
            }
    }
    // A call through the JNI function table (`(*env)->Fn(env, ...)`:
    // load(load(%env) + slot * pointer size)) in a JNI function.
    if (name.empty() && conv != Convention::None)
      if (auto jc = jniCall(c, target)) {
        if (llvm::CallInst *nc = typedImportCall(c, *jc, conv, "", target)) {
          if (auto *ti = llvm::dyn_cast<llvm::Instruction>(nc->getCalledOperand()))
            ti->setName("env->" + jc->name);
          ++rewritten;
          continue;
        }
      }
    // A virtual call on `this` in a method (`load(load(%this) + N)`): typed
    // with the prototype of the function in that slot of the class's
    // vftable (overrides share it), still called through the pointer.
    if (name.empty() && conv != Convention::None)
      if (auto vc = virtualCallPrototype(c, target, image, conv)) {
        if (llvm::CallInst *nc =
                typedImportCall(c, vc->first, conv, "", target)) {
          if (auto *ti = llvm::dyn_cast<llvm::Instruction>(nc->getCalledOperand()))
            ti->setName("vfn." + vc->second);
          ++rewritten;
          continue;
        }
      }
    if (auto it = declaredSlots.find(c); !s && name.empty() && it != declaredSlots.end())
      s = it->second;
    unsigned partialStackArgs = 0;
    if (s)
      for (unsigned i = 0; i < archI.numGPRs && i < 32; ++i)
        if ((s->alsoReads >> i & 1) && !llvm::is_contained(alsoRead, i))
          alsoRead.push_back(i);
    if (!s || !s->argumentsKnown())
      for (unsigned i : maybeRead)
        if (i < archI.numGPRs && !llvm::is_contained(alsoRead, i))
          alsoRead.push_back(i);
    if (s && !s->argumentsKnown()) {
      // An incomplete summary cannot drop register arguments or fix the
      // return type, but its stackArgs count comes purely from explicit
      // [entryRsp + firstArgSlot + ...] loads observed in the callee.
      partialStackArgs = s->stackArgs;
      s.reset();
    }
    llvm::IRBuilder<> b(c);
    std::vector<llvm::Value *> args;
    std::vector<llvm::Type *> types;
    auto add = [&](llvm::Value *v) {
      args.push_back(v);
      types.push_back(v->getType());
    };
    auto rootedOffset = [&](llvm::Value *v) -> std::pair<llvm::Value *, int64_t> {
      int64_t off = 0;
      const llvm::DataLayout &dl = m.getDataLayout();
      for (int d = 0; d < 12; ++d) {
        if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v)) {
          v = ip->getOperand(0);
          continue;
        }
        if (auto *bc = llvm::dyn_cast<llvm::BitCastInst>(v)) {
          v = bc->getOperand(0);
          continue;
        }
        if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(v)) {
          v = pi->getOperand(0);
          continue;
        }
        if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(v)) {
          llvm::APInt k(64, 0);
          if (gep->accumulateConstantOffset(dl, k)) {
            off += k.getSExtValue();
            v = gep->getPointerOperand();
            continue;
          }
          break;
        }
        if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(v)) {
          auto *k = llvm::dyn_cast<llvm::ConstantInt>(bo->getOperand(1));
          if (k && (bo->getOpcode() == llvm::Instruction::Add ||
                    bo->getOpcode() == llvm::Instruction::Sub)) {
            off += bo->getOpcode() == llvm::Instruction::Add ? k->getSExtValue()
                                                             : -k->getSExtValue();
            v = bo->getOperand(0);
            continue;
          }
        }
        break;
      }
      return {v, off};
    };
    auto loadStackArg = [&](llvm::Value *sp, int64_t slotOff,
                            unsigned idx) -> llvm::Value * {
      const llvm::DataLayout &dl = m.getDataLayout();
      auto [spRoot, spOff] = rootedOffset(sp);
      int64_t targetOff = spOff + slotOff;
      int64_t slotEnd = targetOff + int64_t(archI.pointerBytes);
      // Forward a direct store to this exact stack argument slot in the same
      // block (including narrow stores like `mov byte [rsp+0x20], cl` whose
      // upper padding bytes would block an 8-byte load from forwarding).
      for (llvm::Instruction *i = c->getPrevNode(); i; i = i->getPrevNode()) {
        if (llvm::isa<llvm::CallBase>(i))
          break;
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(i)) {
          auto [root, off] = rootedOffset(st->getPointerOperand());
          if (root != spRoot) {
            if (!llvm::isa<llvm::GlobalVariable>(root))
              break;
            continue;
          }
          llvm::Type *vt = st->getValueOperand()->getType();
          int64_t sz = int64_t(dl.getTypeStoreSize(vt));
          if (off == targetOff && sz > 0 && sz <= int64_t(archI.pointerBytes) &&
              (vt->isIntegerTy() || vt->isFloatingPointTy() || vt->isPointerTy())) {
            consumedStackArgStores.push_back(st);
            return st->getValueOperand();
          }
          if (off < slotEnd && targetOff < off + sz)
            break;
        }
      }
      llvm::Value *at = b.CreateAdd(sp, b.getInt64(slotOff));
      return b.CreateLoad(b.getIntNTy(8 * archI.pointerBytes),
                          b.CreateIntToPtr(at, b.getPtrTy()),
                          "stack_arg" + std::to_string(idx + 1));
    };
    unsigned namedArgs = 0; // variadic callee: its named arguments
    std::optional<std::vector<bool>> format;
    if (s && s->variadic && !tlAppleVariadic)
      format = formatAtCall(image, *s, conv, intArgs, [&](unsigned reg) -> std::optional<uint64_t> {
        auto *k = llvm::dyn_cast<llvm::ConstantInt>(state(reg));
        return k ? std::optional(k->getZExtValue()) : std::nullopt;
      });
    // Win64: each position passes its integer or its float register.
    auto intPos = [&](unsigned j) {
      return !(conv == Convention::Win64 && (s->winFloatPositions >> j & 1));
    };
    auto fpPos = [&](unsigned j) {
      return conv != Convention::Win64 || !s->winFloatPositions || (s->winFloatPositions >> j & 1);
    };
    if (s) {
      for (unsigned j = 0; j < s->intArgs && j < intArgs.size(); ++j)
        if (intPos(j))
          add(state(intArgs[j]));
      if (s->variadic && tlAppleVariadic) {
        // Apple arm64: the named arguments in registers, the others in the
        // 8-byte slots the caller stored from the call's sp up (in this
        // block, before the call).
        for (unsigned j = 0; j < s->fpArgs && j < fpArgs.size(); ++j)
          add(state(fpArgs[j]));
        namedArgs = unsigned(args.size());
        for (llvm::Value *v : appleStackVarArgs(c, state(kSp), b))
          add(v);
      } else if (format) {
        // What the constant format asks for, in its order.
        for (unsigned j = 0; j < s->fpArgs && j < fpArgs.size(); ++j)
          if (fpPos(j))
            add(fpArgument(b, state(fpArgs[j])));
        namedArgs = unsigned(args.size());
        const bool win = conv == Convention::Win64;
        unsigned ni = s->intArgs, nf = s->fpArgs, stack = s->stackArgs;
        if (win)
          ni = nf = std::max(ni, nf);
        for (bool fp : *format) {
          unsigned &next = fp && !win ? nf : ni;
          const std::vector<unsigned> &regs = fp ? fpArgs : intArgs;
          llvm::Value *v;
          if (next < regs.size()) {
            v = state(regs[next++]);
          } else {
            v = loadStackArg(state(kSp), firstArgSlot + int64_t(archI.pointerBytes) * stack, stack);
            ++stack;
          }
          if (fp)
            v = b.CreateBitCast(b.CreateZExtOrTrunc(v, b.getInt64Ty()), b.getDoubleTy());
          add(v);
        }
      } else if (s->variadic) {
        // Extra arguments: the GPRs up to the last one the caller sets (a
        // register as it came in, or undefined, is not set), then the
        // named vector registers and as many more as al says.
        auto set = [&](unsigned reg) {
          llvm::Value *v = state(reg);
          if (argumentUnset(state, reg, conv, intArgs, leftBehind))
            return false;
          if (auto *a = llvm::dyn_cast<llvm::Argument>(v))
            return !(a->getParent()->arg_size() == kNumStateValues && a->getArgNo() == reg) &&
                   a->getName() != stateValueName(reg, archI.arch);
          return true;
        };
        unsigned last = s->intArgs;
        for (unsigned j = s->intArgs; j < intArgs.size(); ++j)
          if (set(intArgs[j]))
            last = j + 1;
        // al: a constant, or a byte merged in (`or (and rax, ~0xff), N`).
        unsigned nFp = s->fpArgs;
        std::optional<uint64_t> al;
        if (variadicInRegisters(conv)) {
          while (nFp < fpArgs.size() && holdsDouble(state(fpArgs[nFp]), m.getDataLayout()))
            ++nFp;
        } else {
          namespace pm = llvm::PatternMatch;
          const llvm::APInt *c, *mask;
          llvm::Value *v = state(kRet);
          if (pm::match(v, pm::m_APInt(c)))
            al = c->getZExtValue() & 0xff;
          else if (pm::match(v, pm::m_c_Or(pm::m_And(pm::m_Value(), pm::m_APInt(mask)), pm::m_APInt(c))) &&
                   (mask->getZExtValue() & 0xff) == 0)
            al = c->getZExtValue() & 0xff;
        }
        if (al)
          nFp = std::max<unsigned>(nFp, unsigned(std::min<uint64_t>(*al, fpArgs.size())));
        for (unsigned j = 0; j < s->fpArgs && j < fpArgs.size(); ++j)
          if (fpPos(j))
            add(fpArgument(b, state(fpArgs[j])));
        namedArgs = unsigned(args.size());
        for (unsigned j = s->intArgs; j < last; ++j)
          add(state(intArgs[j]));
        for (unsigned j = s->fpArgs; j < nFp && j < fpArgs.size(); ++j)
          add(state(fpArgs[j]));
      } else {
        for (unsigned j = 0; j < s->fpArgs && j < fpArgs.size(); ++j)
          if (fpPos(j))
            add(fpArgument(b, state(fpArgs[j])));
      }
      // Stack arguments: the callee's entry rsp is the call's rsp.
      for (unsigned j = 0; j < s->stackArgs; ++j)
        add(loadStackArg(state(kSp),
                         firstArgSlot + int64_t(archI.pointerBytes) * j, j));
    } else {
      // Unknown callee: the argument registers the caller sets. Not set:
      // undefined, or what an earlier unknown call left (freeze(poison),
      // which LLVM folds to 0 later), or, past the first argument, the
      // base the target is loaded from (`call [rcx+0x18]` with rcx the
      // table, `api->fn(...)`).
      llvm::Value *targetBase = nullptr;
      {
        llvm::Value *t = target;
        while (auto *ci2 = llvm::dyn_cast<llvm::CastInst>(t))
          t = ci2->getOperand(0);
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(t)) {
          llvm::Value *p = ld->getPointerOperand();
          while (auto *ci2 = llvm::dyn_cast<llvm::CastInst>(p))
            p = ci2->getOperand(0);
          if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(p))
            p = gep->getPointerOperand();
          else if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(p);
                   add && add->getOpcode() == llvm::Instruction::Add &&
                   llvm::isa<llvm::ConstantInt>(add->getOperand(1)))
            p = add->getOperand(0);
          while (auto *ci2 = llvm::dyn_cast<llvm::CastInst>(p))
            p = ci2->getOperand(0);
          targetBase = p;
        }
      }
      auto unset = [&](unsigned reg) {
        return argumentUnset(state, reg, conv, intArgs, leftBehind);
      };
      // A register as the function got it, behind the arguments that other
      // calls of the callee pass.
      SiteArguments other;
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(target))
        other = callSiteArguments(image, k->getZExtValue(), conv);
      auto onlyPassing = [&](unsigned reg, unsigned position) {
        auto *a = llvm::dyn_cast<llvm::Argument>(state(reg));
        return other.sites >= 2 && position >= other.intArgs && a && !tlOwnArgRegs.count(reg) &&
               (a->getParent()->arg_size() == kNumStateValues ? a->getArgNo() == reg
                                                              : a->getName() == stateValueName(reg, archI.arch));
      };
      std::vector<llvm::Value *> liveFp;
      for (unsigned r : fpArgs) {
        if (unset(r) || scratchVector(state(r), r, conv, m.getDataLayout()))
          continue;
        liveFp.push_back(state(r));
      }
      size_t intEnd = intArgs.size();
      // (Win64: a floating-point argument leaves a gap.)
      if (liveFp.empty() || conv != Convention::Win64) {
        // Leading argument registers clobbered to poison by an earlier call do
        // not prove a short argument list: if a later register is set, C's
        // no-gap rule makes the clobbered ones arguments too. For an indirect
        // call (through a function pointer, whose arity is unknown) skip a
        // leading run of unset registers before the no-gap truncation, so real
        // arguments are not lost when an earlier register reads as poison --
        // e.g. a vtable-style call whose object in x0 came from a prior call.
        size_t start = 0;
        if (!llvm::isa<llvm::ConstantInt>(target)) {
          // Only skip the leading run when there is a genuine argument after it
          // -- a set register that is neither the call target itself nor the
          // base the pointer was loaded from. Otherwise a call with no real
          // arguments (where the only set register is the saved target) keeps
          // its empty argument list.
          auto realArg = [&](unsigned reg) {
            llvm::Value *v = state(reg);
            return !unset(reg) && v != target && !(targetBase && v == targetBase);
          };
          bool hasRealArg = false;
          for (size_t j = 0; j < intArgs.size(); ++j)
            if (realArg(intArgs[j])) {
              hasRealArg = true;
              break;
            }
          if (hasRealArg)
            while (start + 1 < intArgs.size() && unset(intArgs[start]))
              ++start;
        }
        // No argument after one that is unset (C passes no gaps).
        for (size_t j = start; j < intEnd; ++j)
          if (unset(intArgs[j])) {
            intEnd = j;
            break;
          }
        if (intEnd <= start)
          intEnd = 0; // no set register past the leading run: no arguments
        while (intEnd > 0) {
          llvm::Value *v = state(intArgs[intEnd - 1]);
          // (The target itself: loaded into the next free register, `br x2`.)
          if (unset(intArgs[intEnd - 1]) || (targetBase && v == targetBase) || v == target ||
              onlyPassing(intArgs[intEnd - 1], unsigned(intEnd - 1)))
            --intEnd;
          else
            break;
        }
      }
      // What the signature found (LLVM folds what is junk on some way).
      if (const llvm::DebugLoc &dl = c->getDebugLoc(); dl && dl.getLine())
        if (auto g = given.find(base + dl.getLine() - 1); g != given.end()) {
          intEnd = std::min<size_t>(intEnd, g->second.first);
          if (liveFp.size() > g->second.second)
            liveFp.resize(g->second.second);
        }
      for (size_t j = 0; j < intEnd; ++j)
        add(state(intArgs[j]));
      for (llvm::Value *v : liveFp)
        add(fpArgument(b, v));
      for (unsigned j = 0; j < partialStackArgs; ++j)
        add(loadStackArg(state(kSp),
                         firstArgSlot + int64_t(archI.pointerBytes) * j, j));
    }
    llvm::sort(alsoRead);
    for (unsigned i : alsoRead)
      add(state(i));
    std::vector<llvm::ExtractValueInst *> uses;
    bool usesIntRet = false, usesFpRet = false;
    unsigned inferredFpBits = 0;
    for (llvm::User *u : c->users()) {
      auto *ev = llvm::cast<llvm::ExtractValueInst>(u);
      uses.push_back(ev);
      if (ev->use_empty())
        continue;
      unsigned idx = ev->getIndices()[0];
      if (idx == kRet)
        usesIntRet = true;
      else if (idx == kFpRet && (s || fpResultRead(ev))) {
        usesFpRet = true;
        // Infer float (32), double (64), or vector (128) return width from how
        // the caller slices the FP return register.
        unsigned maxBits = 0;
        for (llvm::User *eu : ev->users()) {
          if (auto *tr = llvm::dyn_cast<llvm::TruncInst>(eu))
            maxBits = std::max(maxBits, tr->getType()->getIntegerBitWidth());
          else if (auto *bc = llvm::dyn_cast<llvm::BitCastInst>(eu))
            maxBits = std::max(
                maxBits,
                unsigned(bc->getType()->getPrimitiveSizeInBits().getFixedValue()));
          else
            maxBits = std::max(maxBits, ev->getType()->getIntegerBitWidth());
        }
        inferredFpBits = std::max(inferredFpBits, maxBits);
      }
    }
    ResultShape shape;
    if (kRet2 != ~0u) {
      // An import's prototype is certain; what was inferred from the callee's
      // code is not, and what is known of all its calls agrees with it.
      shape = s && (llvm::StringRef(s->source).starts_with("import") || !calleeAddress(c))
                  ? shapeOf(*s)
                  : shapeAt(c);
    } else {
      shape = s ? shapeOf(*s) : ResultShape{true};
      shape.pair = shape.pair && ci.intRets.size() > 1;
      if (s && s->returnsRax)
        shape.fp = 0;
      if (!s && !usesIntRet && usesFpRet && kFpRet != ~0u)
        shape = {false, false,
                 inferredFpBits == 32 || inferredFpBits == 64 || inferredFpBits == 80 ||
                         inferredFpBits == 128
                     ? inferredFpBits
                     : 64};
    }
    if (preservesReturnReg(name))
      shape.rax = shape.pair = false;
    const bool returns = shape.rax, pair = shape.pair;
    const unsigned fpRet = shape.fp;
    llvm::Type *retTy = resultType(ctx, archI, shape);
    auto *fty = s && s->variadic
                    ? llvm::FunctionType::get(
                          retTy, llvm::ArrayRef<llvm::Type *>(types).take_front(namedArgs), true)
                    : llvm::FunctionType::get(retTy, types, false);
    llvm::CallInst *nc;
    if (!name.empty()) {
      llvm::FunctionCallee callee = m.getOrInsertFunction(name, fty);
      nc = b.CreateCall(fty, callee.getCallee(), args,
                        retTy->isVoidTy() ? "" : "ret");
    } else {
      llvm::Value *fp = b.CreateIntToPtr(target, b.getPtrTy());
      nc = b.CreateCall(fty, fp, args, retTy->isVoidTy() ? "" : "ret");
    }
    nc->setDebugLoc(c->getDebugLoc());
    llvm::Value *xmm0 = nullptr; // the FP result bits (xmm0, d0)
    if (fpRet && !shape.fields())
      xmm0 = retTy->isIntegerTy()
                 ? static_cast<llvm::Value *>(nc)
                 : b.CreateBitCast(nc, b.getIntNTy(fpRet));
    for (llvm::ExtractValueInst *ev : uses) {
      unsigned i = ev->getIndices()[0];
      llvm::Value *r;
      if (llvm::Value *f = resultField(b, nc, i, ev->getType(), ci))
        r = f;
      else if (i == kRet && pair && kRet2 != ~0u)
        r = b.CreateTrunc(nc, ev->getType());
      else if (pair && i == kRet2)
        r = b.CreateTrunc(b.CreateLShr(nc, 64), ev->getType());
      else if (i == kRet && returns && pair)
        r = b.CreateAnd(nc, 0xffffffffull);
      else if (pair && i == ci.intRets[1])
        r = b.CreateLShr(nc, 32);
      else if (i == kRet && returns)
        r = nc->getType() == ev->getType()
                ? static_cast<llvm::Value *>(nc)
                : b.CreateZExt(nc, ev->getType()); // i386: eax in rax
      else if (i == kFpRet && xmm0)
        r = fpToRegister(b, xmm0, ev->getType(), archI);
      else if (ci.calleeSaved.test(i) || i == kSp || i == kMemIdx ||
               ((i == kRet || i == kFpRet) && preservesReturnReg(name)))
        r = state(i);
      else if (ci.calleeSavedLow64.test(i) && ev->getType()->isIntegerTy(128))
        r = b.CreateZExt(b.CreateTrunc(state(i), b.getInt64Ty()), ev->getType());
      else if (llvm::Value *k = clobberedAfterCall(b, ev, archI, name))
        r = k;
      else if ((!s && !ev->use_empty()) ||
               llvm::any_of(ev->users(), [](const llvm::User *u) {
                 return !llvm::isa<llvm::CallBase, llvm::ReturnInst>(u);
               }))
        r = b.CreateFreeze(llvm::PoisonValue::get(ev->getType()));
      else
        r = llvm::PoisonValue::get(ev->getType());
      if (r->getType() != ev->getType())
        r = llvm::PoisonValue::get(ev->getType());
      ev->replaceAllUsesWith(r);
      ev->eraseFromParent();
    }
    c->eraseFromParent();
    ++rewritten;
  }
  // Clean up outgoing stack-argument stores that were just lifted into direct
  // call arguments when targeting an unescaped `i64 %rsp` parameter strictly
  // below entry rsp (this function's own private stack frame).
  if (!consumedStackArgStores.empty()) {
    const llvm::DataLayout &dl = m.getDataLayout();
    llvm::DenseMap<llvm::Function *, llvm::SmallVector<llvm::StoreInst *, 8>> byFn;
    for (llvm::StoreInst *st : consumedStackArgStores)
      byFn[st->getFunction()].push_back(st);
    for (auto &[fn, sts] : byFn) {
      llvm::Argument *rspArg = nullptr;
      for (llvm::Argument &a : fn->args()) {
        if (a.getName() == "rsp" && a.getType()->isIntegerTy(64)) {
          rspArg = &a;
          break;
        }
      }
      if (!rspArg)
        continue;
      struct Range {
        int64_t lo, hi;
      };
      std::vector<Range> reads;
      llvm::DenseMap<llvm::StoreInst *, Range> writeRanges;
      bool rspEscapes = false;
      llvm::SmallVector<std::pair<llvm::Value *, int64_t>, 16> work{{rspArg, 0}};
      llvm::DenseSet<llvm::Value *> seen{rspArg};
      while (!work.empty() && !rspEscapes) {
        auto [v, off] = work.pop_back_val();
        for (llvm::User *u : v->users()) {
          if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(u)) {
            auto *k = llvm::dyn_cast<llvm::ConstantInt>(bo->getOperand(1));
            if (k && bo->getOperand(0) == v &&
                (bo->getOpcode() == llvm::Instruction::Add ||
                 bo->getOpcode() == llvm::Instruction::Sub)) {
              int64_t noff = off + (bo->getOpcode() == llvm::Instruction::Add
                                        ? k->getSExtValue()
                                        : -k->getSExtValue());
              if (seen.insert(bo).second)
                work.push_back({bo, noff});
              continue;
            }
            rspEscapes = true;
            break;
          }
          if (llvm::isa<llvm::IntToPtrInst, llvm::BitCastInst>(u)) {
            if (seen.insert(u).second)
              work.push_back({u, off});
            continue;
          }
          if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(u);
              g && g->getPointerOperand() == v) {
            llvm::APInt k(64, 0);
            if (g->accumulateConstantOffset(dl, k)) {
              if (seen.insert(g).second)
                work.push_back({g, off + k.getSExtValue()});
              continue;
            }
            rspEscapes = true;
            break;
          }
          if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(u);
              ld && ld->getPointerOperand() == v) {
            int64_t sz = int64_t(dl.getTypeStoreSize(ld->getType()));
            reads.push_back({off, off + sz});
            continue;
          }
          if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u);
              st && st->getPointerOperand() == v && st->getValueOperand() != v) {
            int64_t sz =
                int64_t(dl.getTypeStoreSize(st->getValueOperand()->getType()));
            writeRanges[st] = {off, off + sz};
            continue;
          }
          rspEscapes = true;
          break;
        }
      }
      if (rspEscapes)
        continue;
      llvm::SmallPtrSet<llvm::StoreInst *, 8> erasedSet;
      for (llvm::StoreInst *st : sts) {
        if (!erasedSet.insert(st).second)
          continue;
        auto it = writeRanges.find(st);
        if (it == writeRanges.end() || it->second.hi > 0)
          continue;
        Range wr = it->second;
        bool readOverlap = false;
        for (const Range &rd : reads)
          if (wr.lo < rd.hi && rd.lo < wr.hi) {
            readOverlap = true;
            break;
          }
        if (!readOverlap)
          st->eraseFromParent();
      }
    }
  }
  return rewritten;
}


/// Eliminates dead stores into the synthetic C-view `stack` alloca when its
/// address only escapes through arithmetic-only `ptrtoint` hashing (e.g.
/// obfuscated anti-tamper stack entropy mixed into globals via xor/mul) and
/// never as a dereferenceable pointer.
unsigned eliminateDeadStackStores(llvm::Module &m) {
  unsigned erased = 0;
  const llvm::DataLayout &dl = m.getDataLayout();
  for (llvm::Function &f : m) {
    if (f.isDeclaration())
      continue;
    for (llvm::Instruction &i : f.getEntryBlock()) {
      auto *alloca = llvm::dyn_cast<llvm::AllocaInst>(&i);
      if (!alloca || alloca->getName() != "stack")
        continue;
      bool pointerEscapes = false;
      struct Range {
        int64_t lo, hi;
      };
      std::vector<Range> reads;
      std::vector<std::pair<llvm::StoreInst *, Range>> writes;
      // Stack slots the stack's own address (as an integer) is stored in:
      // harmless while nothing reads them back.
      std::vector<Range> addrSlots;
      auto stackSlot = [&](llvm::Value *p) -> std::optional<int64_t> {
        if (p == alloca)
          return 0;
        if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(p); g && g->getPointerOperand() == alloca) {
          llvm::APInt off(64, 0);
          if (g->accumulateConstantOffset(dl, off))
            return off.getSExtValue();
        }
        return std::nullopt;
      };

      // Verify any ptrtoint(stack) is strictly mixed by non-pointer integer
      // arithmetic (xor/mul) before any store, and never reaches inttoptr or
      // a call argument.
      auto checkPtrToInt = [&](llvm::PtrToIntInst *pi) -> bool {
        llvm::SmallVector<std::pair<llvm::Value *, bool>, 16> work{{pi, false}};
        llvm::DenseSet<llvm::Value *> seen;
        while (!work.empty()) {
          auto [v, mixed] = work.pop_back_val();
          if (!seen.insert(v).second)
            continue;
          for (llvm::User *u : v->users()) {
            if (llvm::isa<llvm::IntToPtrInst, llvm::CallBase>(u))
              return false;
            if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u)) {
              // Only allow storing an already-hashed (xor/mul) value into a
              // non-stack address, never the raw pointer or pointer + const.
              if (st->getPointerOperand() == v)
                return false;
              if (!mixed) {
                // Into the stack itself: escapes only if read back.
                auto at = stackSlot(st->getPointerOperand());
                if (!at)
                  return false;
                int64_t sz = int64_t(dl.getTypeStoreSize(st->getValueOperand()->getType()));
                addrSlots.push_back({*at, *at + sz});
              }
              continue;
            }
            if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(u)) {
              bool nextMixed = mixed ||
                               bo->getOpcode() == llvm::Instruction::Xor ||
                               bo->getOpcode() == llvm::Instruction::Mul;
              work.push_back({bo, nextMixed});
              continue;
            }
            if (llvm::isa<llvm::TruncInst, llvm::ZExtInst, llvm::SExtInst,
                          llvm::ICmpInst, llvm::SelectInst, llvm::PHINode>(u)) {
              work.push_back({u, mixed});
              continue;
            }
            return false;
          }
        }
        return true;
      };

      for (llvm::User *u : alloca->users()) {
        if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(u)) {
          if (!checkPtrToInt(pi)) {
            pointerEscapes = true;
            break;
          }
          continue;
        }
        if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(u)) {
          llvm::APInt off(64, 0);
          if (!g->accumulateConstantOffset(dl, off)) {
            pointerEscapes = true;
            break;
          }
          int64_t baseOff = off.getSExtValue();
          for (llvm::User *gu : g->users()) {
            if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(gu)) {
              int64_t sz = int64_t(dl.getTypeStoreSize(ld->getType()));
              reads.push_back({baseOff, baseOff + sz});
            } else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(gu);
                       st && st->getPointerOperand() == g) {
              int64_t sz =
                  int64_t(dl.getTypeStoreSize(st->getValueOperand()->getType()));
              writes.push_back({st, {baseOff, baseOff + sz}});
            } else {
              pointerEscapes = true;
              break;
            }
          }
          if (pointerEscapes)
            break;
          continue;
        }
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(u)) {
          int64_t sz = int64_t(dl.getTypeStoreSize(ld->getType()));
          reads.push_back({0, sz});
          continue;
        }
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u);
            st && st->getPointerOperand() == alloca) {
          int64_t sz =
              int64_t(dl.getTypeStoreSize(st->getValueOperand()->getType()));
          writes.push_back({st, {0, sz}});
          continue;
        }
        pointerEscapes = true;
        break;
      }
      for (const Range &a : addrSlots)
        for (const Range &rd : reads)
          if (a.lo < rd.hi && rd.lo < a.hi)
            pointerEscapes = true;
      if (pointerEscapes)
        continue;
      for (auto &[st, wr] : writes) {
        bool readOverlap = false;
        for (const Range &rd : reads)
          if (wr.lo < rd.hi && rd.lo < wr.hi) {
            readOverlap = true;
            break;
          }
        if (!readOverlap) {
          llvm::Value *ptr = st->getPointerOperand();
          st->eraseFromParent();
          if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(ptr);
              g && g->use_empty())
            g->eraseFromParent();
          ++erased;
        }
      }
    }
  }
  return erased;
}

/// After LLVM -O2 collapses phi nodes from rewritten state calls into poison,
/// trim trailing poison/undef arguments from calls to unsummarized `sub_*`
/// helpers (e.g. `sub_1003e6a20(*x0, poison, ...)` -> `sub_1003e6a20(*x0)`)
/// and unused variadic register slots on declared variadic functions (e.g.
/// `bpf_trace_printk(fmt, len, v, poison, poison)`).
unsigned trimTrailingUndefSubCalls(llvm::Module &m) {
  unsigned trimmed = 0;
  struct WorkItem {
    llvm::CallInst *call;
    unsigned minArgs;
    bool isVarArg;
  };
  std::vector<WorkItem> work;
  for (llvm::Function &f : m)
    for (llvm::Instruction &i : llvm::instructions(f))
      if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i))
        if (llvm::Function *callee = c->getCalledFunction();
            callee && callee->isDeclaration()) {
          unsigned minArgs = 0;
          bool eligible = false;
          bool varArg = false;
          // sub_ADDR, or an RTTI placeholder ("ns_Foo_M3"): no prototype
          llvm::StringRef cn = callee->getName();
          bool placeholder = false;
          if (size_t m = cn.rfind("_M"); m != llvm::StringRef::npos && m + 2 < cn.size() &&
                                         !callee->hasFnAttribute("kraftwerk.proto"))
            placeholder = llvm::all_of(cn.drop_front(m + 2), [](char ch) { return std::isdigit((unsigned char)ch); });
          if (cn.starts_with("sub_") || placeholder) {
            eligible = true;
          } else if (callee->isVarArg()) {
            eligible = true;
            varArg = true;
            minArgs = callee->getFunctionType()->getNumParams();
          }
          if (eligible && c->arg_size() > minArgs) {
            llvm::Value *last = c->getArgOperand(c->arg_size() - 1);
            if (llvm::isa<llvm::PoisonValue>(last) ||
                llvm::isa<llvm::UndefValue>(last))
              work.push_back({c, minArgs, varArg});
          }
        }
  for (const WorkItem &item : work) {
    llvm::CallInst *c = item.call;
    unsigned n = c->arg_size();
    while (n > item.minArgs) {
      llvm::Value *v = c->getArgOperand(n - 1);
      if (llvm::isa<llvm::PoisonValue>(v) || llvm::isa<llvm::UndefValue>(v))
        --n;
      else
        break;
    }
    if (n == c->arg_size())
      continue;
    std::vector<llvm::Value *> args;
    std::vector<llvm::Type *> tys;
    for (unsigned j = 0; j < n; ++j) {
      args.push_back(c->getArgOperand(j));
      tys.push_back(c->getArgOperand(j)->getType());
    }
    llvm::FunctionType *fty =
        item.isVarArg ? c->getCalledFunction()->getFunctionType()
                      : llvm::FunctionType::get(c->getType(), tys, false);
    llvm::IRBuilder<> b(c);
    auto *nc = b.CreateCall(fty, c->getCalledOperand(), args, c->getName());
    nc->setTailCallKind(c->getTailCallKind());
    nc->setDebugLoc(c->getDebugLoc());
    c->replaceAllUsesWith(nc);
    c->eraseFromParent();
    ++trimmed;
  }
  return trimmed;
}

/// Removes parameters of the C-view function `name` that the optimized
/// code no longer uses (inputs an obfuscation read and cancelled out).
/// Returns the remaining parameter names, or nullopt if nothing changed.
std::optional<std::vector<std::string>> dropUnusedParams(llvm::Module &m,
                                                         const std::string &name) {
  llvm::Function *f = m.getFunction(name);
  if (!f || f->isDeclaration())
    return std::nullopt;
  // Bail out if the function's address is taken (non-call use or mismatched arity).
  llvm::SmallVector<llvm::CallInst *> selfCalls;
  for (llvm::Use &u : f->uses()) {
    auto *ci = llvm::dyn_cast<llvm::CallInst>(u.getUser());
    if (!ci || ci->getCalledOperand() != f || ci->arg_size() != f->arg_size())
      return std::nullopt;
    selfCalls.push_back(ci);
  }
  std::vector<unsigned> keep;
  for (llvm::Argument &a : f->args())
    if (!a.use_empty())
      keep.push_back(a.getArgNo());
  if (keep.size() == f->arg_size())
    return std::nullopt;
  std::vector<llvm::Type *> types;
  for (unsigned i : keep)
    types.push_back(f->getArg(i)->getType());
  auto *nf = llvm::Function::Create(
      llvm::FunctionType::get(f->getReturnType(), types, false),
      f->getLinkage(), "", &m);
  nf->copyAttributesFrom(f);
  nf->setAttributes(llvm::AttributeList());
  nf->setSubprogram(f->getSubprogram());
  f->setSubprogram(nullptr);
  nf->splice(nf->begin(), f);
  std::vector<std::string> names;
  for (unsigned j = 0; j < keep.size(); ++j) {
    llvm::Argument *old = f->getArg(keep[j]);
    nf->getArg(j)->setName(old->getName());
    names.push_back(old->getName().str());
    old->replaceAllUsesWith(nf->getArg(j));
  }
  for (llvm::CallInst *ci : selfCalls) {
    llvm::SmallVector<llvm::Value *> newArgs;
    for (unsigned i : keep)
      newArgs.push_back(ci->getArgOperand(i));
    auto *nc = llvm::CallInst::Create(nf, newArgs, ci->getName(), ci->getIterator());
    nc->setTailCallKind(ci->getTailCallKind());
    nc->setDebugLoc(ci->getDebugLoc());
    ci->replaceAllUsesWith(nc);
    ci->eraseFromParent();
  }
  f->eraseFromParent();
  nf->setName(name);
  return names;
}


/// RISC-V: 64-bit FP-register parameters (arguments `boxed`) read as a
/// double (`bitcast i64 to double`) or as a NaN-boxed float (the check
/// `icmp ugt %fa, 0xfffffffeffffffff` and `trunc to i32`) become double or
/// float parameters; the register value is rebuilt from them (the float
/// NaN-boxed), and InstCombine folds the box check away. Returns how many
/// were retyped.
unsigned retypeBoxedFPParams(llvm::Module &m, const std::string &name,
                             const std::set<unsigned> &boxed) {
  llvm::Function *f = m.getFunction(name);
  if (!f || f->isDeclaration() || boxed.empty())
    return 0;
  llvm::LLVMContext &ctx = m.getContext();
  std::vector<llvm::Type *> types;
  std::vector<llvm::Type *> fpOf(f->arg_size(), nullptr);
  unsigned changed = 0;
  for (llvm::Argument &a : f->args()) {
    llvm::Type *nt = a.getType();
    if (boxed.count(a.getArgNo()) && a.getType()->isIntegerTy(64)) {
      bool isFloat = false, isDouble = false;
      for (llvm::User *u : a.users()) {
        llvm::ConstantInt *k = nullptr;
        if (auto *c = llvm::dyn_cast<llvm::ICmpInst>(u))
          k = llvm::dyn_cast<llvm::ConstantInt>(c->getOperand(1));
        if (k && k->getZExtValue() == 0xfffffffeffffffffull)
          isFloat = true;
        if (auto *bc = llvm::dyn_cast<llvm::BitCastInst>(u);
            bc && bc->getType()->isDoubleTy())
          isDouble = true;
      }
      if (isFloat != isDouble) {
        nt = isFloat ? llvm::Type::getFloatTy(ctx) : llvm::Type::getDoubleTy(ctx);
        fpOf[a.getArgNo()] = nt;
        ++changed;
      }
    }
    types.push_back(nt);
  }
  if (!changed)
    return 0;
  auto *nf = llvm::Function::Create(
      llvm::FunctionType::get(f->getReturnType(), types, false),
      f->getLinkage(), "", &m);
  nf->copyAttributesFrom(f);
  nf->setAttributes(llvm::AttributeList());
  nf->setSubprogram(f->getSubprogram());
  f->setSubprogram(nullptr);
  nf->splice(nf->begin(), f);
  llvm::IRBuilder<> b(&*nf->getEntryBlock().getFirstInsertionPt());
  for (llvm::Argument &a : f->args()) {
    llvm::Argument *na = nf->getArg(a.getArgNo());
    na->setName(a.getName());
    llvm::Value *v = na;
    if (llvm::Type *t = fpOf[a.getArgNo()]) {
      if (t->isFloatTy())
        v = b.CreateOr(b.CreateZExt(b.CreateBitCast(na, b.getInt32Ty()),
                                    b.getInt64Ty()),
                       b.getInt64(0xffffffff00000000ull));
      else
        v = b.CreateBitCast(na, b.getInt64Ty());
    }
    a.replaceAllUsesWith(v);
  }
  f->eraseFromParent();
  nf->setName(name);
  // Fold the rebuilt register values into their uses.
  llvm::PassBuilder pb;
  llvm::LoopAnalysisManager lam;
  llvm::FunctionAnalysisManager fam;
  llvm::CGSCCAnalysisManager cgam;
  llvm::ModuleAnalysisManager mam;
  pb.registerModuleAnalyses(mam);
  pb.registerCGSCCAnalyses(cgam);
  pb.registerFunctionAnalyses(fam);
  pb.registerLoopAnalyses(lam);
  pb.crossRegisterProxies(lam, fam, cgam, mam);
  llvm::FunctionPassManager fpm;
  fpm.addPass(llvm::InstCombinePass());
  fpm.addPass(llvm::SimplifyCFGPass());
  fpm.addPass(llvm::InstCombinePass());
  fpm.run(*nf, fam);
  return changed;
}

/// C view: vector-register parameters the function only reads as a float
/// or double (`bitcast (trunc i128 %xmm0 to i64) to double`) become float
/// or double parameters. Returns how many were retyped.
unsigned retypeFPParams(llvm::Module &m, const std::string &name) {
  llvm::Function *f = m.getFunction(name);
  if (!f || f->isDeclaration())
    return 0;
  // Per argument: the bitcasts that give its float value (all uses).
  std::vector<llvm::Type *> types;
  std::vector<std::vector<llvm::Instruction *>> casts(f->arg_size());
  unsigned changed = 0;
  for (llvm::Argument &a : f->args()) {
    llvm::Type *nt = a.getType();
    if (a.getType()->isIntegerTy(128) && !a.use_empty()) {
      llvm::Type *fpTy = nullptr;
      bool ok = true;
      std::vector<llvm::Instruction *> found;
      for (llvm::User *u : a.users()) {
        auto *tr = llvm::dyn_cast<llvm::TruncInst>(u);
        unsigned bits = tr ? tr->getType()->getIntegerBitWidth() : 0;
        ok &= bits == 32 || bits == 64;
        if (!ok)
          break;
        for (llvm::User *v : tr->users()) {
          auto *bc = llvm::dyn_cast<llvm::BitCastInst>(v);
          llvm::Type *t = bc ? bc->getType() : nullptr;
          ok &= t && t->isFloatingPointTy() && (!fpTy || fpTy == t);
          if (!ok)
            break;
          fpTy = t;
          found.push_back(bc);
        }
        if (!ok)
          break;
      }
      // One float type, read at its own width (a float parameter read as
      // double would be a different value).
      if (ok && fpTy && !found.empty()) {
        nt = fpTy;
        casts[a.getArgNo()] = std::move(found);
        ++changed;
      }
    }
    types.push_back(nt);
  }
  if (!changed)
    return 0;
  auto *nf = llvm::Function::Create(
      llvm::FunctionType::get(f->getReturnType(), types, false),
      f->getLinkage(), "", &m);
  nf->copyAttributesFrom(f);
  nf->setAttributes(llvm::AttributeList());
  nf->setSubprogram(f->getSubprogram());
  f->setSubprogram(nullptr);
  nf->splice(nf->begin(), f);
  for (llvm::Argument &a : f->args()) {
    llvm::Argument *na = nf->getArg(a.getArgNo());
    na->setName(a.getName());
    if (!casts[a.getArgNo()].empty()) {
      for (llvm::Instruction *bc : casts[a.getArgNo()])
        bc->replaceAllUsesWith(na);
      for (llvm::Instruction *bc : casts[a.getArgNo()]) {
        llvm::Instruction *tr = llvm::cast<llvm::Instruction>(bc->getOperand(0));
        bc->eraseFromParent();
        if (tr->use_empty())
          tr->eraseFromParent();
      }
    } else {
      a.replaceAllUsesWith(na);
    }
  }
  f->eraseFromParent();
  nf->setName(name);
  return changed;
}

/// The convention of the image's own functions.
x86::Convention platformConvention(const BinaryImage &image) {
  if (image.arch() == BinaryImage::Arch::AArch64)
    return x86::Convention::AAPCS64;
  return image.isPE() ? x86::Convention::Win64 : x86::Convention::SysV;
}

} // namespace

std::optional<Prototype> service::declaredPrototype(const BinaryImage &image, uint64_t addr) {
  return ownPrototype(image, addr, platformConvention(image));
}

std::optional<Prototype> service::importPrototype(const BinaryImage &image, llvm::StringRef name) {
  return prototypeOfImport(image, name, platformConvention(image));
}

std::map<unsigned, size_t> service::declaredArgumentClasses(const BinaryImage &image,
                                                            uint64_t addr) {
  return argumentClasses(image, addr, platformConvention(image));
}

void service::initializeLiftPipeline() {
  static std::once_flag once;
  std::call_once(once, [] {
    // The service (Studio, kraftwerk-lift, the patcher, agent tools) always
    // generates x86-64 code, whatever the host or input architecture: set up
    // the X86 backend, not the host's.
    LLVMInitializeX86TargetInfo();
    LLVMInitializeX86Target();
    LLVMInitializeX86TargetMC();
    LLVMInitializeX86AsmPrinter();
    LLVMInitializeX86AsmParser();
  });
}

/// Lift (with resolution if asked) and the simplification pipeline of the
/// mach view. Errors go to `res.error`.
bool liftAndSimplify(ModuleOp module, const BinaryImage &image,
                     const LiftRequest &req,
                     std::optional<x86::Convention> conv,
                     const std::string &name, LiftResult &res,
                     const std::string &diagText) {
  x86::LiftOptions opts;
  opts.stubUntranslatable = true;
  opts.regionEnd = req.regionEnd; // region lift: [req.addr, regionEnd)
  if (image.arch() != BinaryImage::Arch::X86_64 &&
      image.arch() != BinaryImage::Arch::X86_32 && !req.resolve) {
    if (failed(x86::liftForImage(module, image, req.addr, name, opts))) {
      res.error = diagText.empty() ? "lifting failed" : diagText;
      return false;
    }
  } else if (req.resolve) { // either architecture
    x86::ResolveOptions ro;
    ro.stopTargets = req.stopTargets;
    ro.maxIterations = req.resolveIterations;
    ro.cancel = req.cancel;
    if (conv)
      ro.stack.convention = *conv;
    // System V i386: 16-byte aligned at calls (entry esp = 12 mod 16).
    if (image.arch() == BinaryImage::Arch::X86_32 && !image.isPE()) {
      ro.stack.entryAlign = 16;
      ro.stack.entryBias = 12;
    }
    if (image.arch() == BinaryImage::Arch::X86_32)
      ro.stack.callPops = importCallPops(image);
#ifdef KRAFTWERK_HAVE_SIMBA
    if (req.mba) {
      ro.proveCondition = mba::proveConstantCondition;
      ro.proveConstantValue = mba::proveConstantValue;
      ro.mbaPass = [] { return mba::createSimplifyMBAPass({}); };
      ro.stack.proveStackOffset = mba::proveStackOffset;
      ro.proveConditionUnder = mba::proveConditionUnderCode;
    }
#endif
    if (failed(x86::liftFunctionResolved(module, image, req.addr, name, opts,
                                         ro, &res.stats))) {
      res.error = diagText.empty() ? "lifting failed" : diagText;
      return false;
    }
  } else if (failed(x86::liftFunction(module, image, req.addr, name, opts))) {
    res.error = diagText.empty() ? "lifting failed" : diagText;
    return false;
  }
  if (req.devirtualize) {
    // The function, evaluated through the interpreter it runs.
    func::FuncOp fn = module.lookupSymbol<func::FuncOp>(name);
    vm::DevirtualizeOptions dvo;
    dvo.resolve.maxIterations = req.resolveIterations;
    dvo.resolve.cancel = req.cancel;
    if (conv)
      dvo.resolve.stack.convention = *conv;
#ifdef KRAFTWERK_HAVE_SIMBA
    // Addresses and jump targets behind obfuscated arithmetic.
    dvo.resolve.proveConstantValue = mba::proveConstantValue;
    dvo.resolve.proveConstantValueUnder = mba::proveConstantValueUnder;
    dvo.resolve.proveConstantValueWide = mba::proveConstantValueWide;
    if (req.mba)
      dvo.resolve.proveCondition = mba::proveConstantCondition;
#endif
    vm::DevirtualizeStats dvs;
    if (fn && succeeded(vm::devirtualize(fn, image, dvo, dvs))) {
      res.diagnostics.push_back(
          {0, "note",
           llvm::formatv("devirtualized: {0} virtual instructions in {1} "
                         "interpreter run(s), {2} callee(s) evaluated, {3} "
                         "operations",
                         dvs.insns, dvs.interpreters, dvs.callees,
                         dvs.evaluated)
               .str()});
      if (!dvs.assumptions.empty())
        res.diagnostics.push_back(
            {0, "note",
             "devirtualized assuming writable memory held its initial value "
             "at entry: " +
                 llvm::join(vm::assumedRanges(dvs), ", ")});
      if (!dvs.envAssumptions.empty())
        res.diagnostics.push_back(
            {0, "note",
             "devirtualized assuming environment: " +
                 llvm::join(dvs.envAssumptions, ", ")});
    } else
      res.diagnostics.push_back(
          {0, "note", "not devirtualized: " +
                          (fn ? dvs.failure : std::string("no function"))});
  }
  if (req.cancel && req.cancel->load()) {
    res.error = "cancelled";
    return false;
  }

  {
    std::set<uint64_t> addrs;
    module->walk([&](Operation *op) {
      if (auto a = addrOfLoc(op->getLoc()))
        addrs.insert(*a);
    });
    res.instructions = addrs.size();
  }

#ifdef KRAFTWERK_HAVE_SIMBA
  mba::SimplifyStats mbaPassStats;
#endif
  PassManager pm(module.getContext());
  bool cleanup = req.optimize || conv || req.mba;
  if (cleanup) {
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addNestedPass<func::FuncOp>(x86::createFoldImageLoadsPass(image));
  }
  if (conv && *conv != x86::Convention::None) {
    x86::PromoteStackOptions po;
    po.convention = *conv;
    po.stackArgBytes = 64;
    po.image = &image;
    if (image.arch() == BinaryImage::Arch::X86_32 && !image.isPE()) {
      po.entryAlign = 16;
      po.entryBias = 12;
    }
    if (image.arch() == BinaryImage::Arch::X86_32)
      po.callPops = importCallPops(image);
#ifdef KRAFTWERK_HAVE_SIMBA
    if (req.mba)
      po.proveStackOffset = mba::proveStackOffset;
#endif
    x86::addAbiPipeline(pm, po);
  } else if (req.optimize || req.mba) {
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addPass(createCanonicalizerPass());
  }
  if (req.mba) {
#ifdef KRAFTWERK_HAVE_SIMBA
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    res.mba.ran = true;
    pm.addNestedPass<func::FuncOp>(mba::createSimplifyMBAPass({}, &mbaPassStats));
#else
    res.diagnostics.push_back(
        {0, "note", "MBA simplification needs a build with SiMBA"});
#endif
  }
  std::map<uint64_t, std::pair<unsigned, uint64_t>> pureConstants;
  if (cleanup) {
    pm.addNestedPass<func::FuncOp>(x86::createFoldImageLoadsPass(image));
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    if (req.vectorize)
      pm.addPass(createMachVectorize());
    for (int r = 0; r < 3; ++r) {
      if ((req.mba || req.resolve) && r < 2) {
        x86::PureCallFoldOptions pco;
        if (conv)
          pco.convention = *conv;
        pco.onlyThunkDispatchers = !req.mba;
#ifdef KRAFTWERK_HAVE_SIMBA
        if (req.mba) {
          pco.mbaPass = [] { return mba::createSimplifyMBAPass({}); };
          pco.proveConstantValue = mba::proveConstantValue;
        }
#endif
        pco.detectedConstants = &pureConstants;
        pm.addNestedPass<func::FuncOp>(x86::createFoldPureCallsPass(image, pco));
      }
      pm.addPass(createCanonicalizerPass());
      pm.addPass(createCSEPass());
      pm.addNestedPass<func::FuncOp>(x86::createFoldImageLoadsPass(image));
    }
    if ((req.resolve || req.mba) && conv) {
      x86::PromoteStackOptions po;
      po.convention = *conv;
      pm.addNestedPass<func::FuncOp>(x86::createPromoteStackPass(po));
    }
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
  }
  {
    if (failed(pm.run(module))) {
      res.error = diagText.empty() ? "the pass pipeline failed" : diagText;
      return false;
    }
  }
  for (const auto &[addr, info] : pureConstants)
    res.diagnostics.push_back(
        {addr, "note",
         llvm::formatv("mba: constant-returning pure callee {0:x} -> {1:x} (i{2})",
                       addr, info.second, info.first)
             .str()});
#ifdef KRAFTWERK_HAVE_SIMBA
  res.mba.candidates = mbaPassStats.candidates;
  res.mba.simplified = mbaPassStats.simplified;
  res.mba.rejected = mbaPassStats.rejected;
#endif

  return true;
}

LiftResult service::runLift(const BinaryImage &image, const LiftRequest &req) {
  struct Summarize {
    const std::function<void(const std::vector<uint64_t> &)> *saved = tlSummarize;
    ~Summarize() { tlSummarize = saved; }
  } summarize;
  tlSummarize = req.summarize ? &req.summarize : nullptr;
  BinaryImage::ScopedSnapshot snapScope(req.snapshot);
  initializeLiftPipeline();
  auto t0 = std::chrono::steady_clock::now();
  LiftResult res;
  res.imageBase = image.programBase(req.addr);
  // Lean: the provers record on this thread while the lift runs (the
  // context is single-threaded); the theorems are checked when it is done.
  std::optional<lean::RecordScope> leanScope;
  if (req.lean) {
    res.lean = std::make_shared<LeanVerification>();
    leanScope.emplace(res.lean->recording);
  }
  auto finish = [&]() -> LiftResult & {
    if (res.lean) {
      leanScope.reset();
      res.lean->recording.seen.clear();
      if (res.ok) {
        lean::RunOptions lo;
        lo.lean = req.leanBin;
        lo.satTimeoutSec = req.leanSatTimeout;
        lo.removeIfAllProven = true;
        lo.title = llvm::formatv("Kraftwerk proof obligations: {0} at {1:x}",
                                 req.name.empty() ? "function" : req.name,
                                 req.addr)
                       .str();
        res.lean->title = lo.title;
        res.lean->satTimeoutSec = lo.satTimeoutSec;
        res.lean->run = lean::run(res.lean->recording, lo);
      }
    }
    res.seconds = std::chrono::duration<double>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
    return res;
  };

  MLIRContext ctx(MLIRContext::Threading::DISABLED);
  ctx.loadDialect<mach::MachDialect, arith::ArithDialect, math::MathDialect,
                  cf::ControlFlowDialect, func::FuncDialect,
                  LLVM::LLVMDialect>();
  registerBuiltinDialectTranslation(ctx);
  registerLLVMDialectTranslation(ctx);

  std::string diagText;
  ScopedDiagnosticHandler handler(&ctx, [&](Diagnostic &d) {
    LiftDiagnostic ld;
    ld.addr = addrOfLoc(d.getLocation()).value_or(0);
    ld.kind = d.getSeverity() == DiagnosticSeverity::Error ? "error" : "note";
    ld.message = d.str();
    res.diagnostics.push_back(ld);
    if (d.getSeverity() == DiagnosticSeverity::Error) {
      if (!diagText.empty())
        diagText += "\n";
      diagText += d.str();
    }
    return success();
  });

  OwningOpRef<ModuleOp> module = ModuleOp::create(UnknownLoc::get(&ctx));
  std::string name =
      req.name.empty() ? "sub_" + llvm::utohexstr(req.addr, true) : req.name;

  std::optional<x86::Convention> conv;
  if (!req.abi.empty()) {
    conv = common::parseConvention(req.abi);
    if (!conv) {
      res.error = "unknown calling convention '" + req.abi + "'";
      return finish();
    }
    common::Arch ia =
        common::archOfImage(image.arch()).value_or(common::Arch::X86_64);
    if (auto ca = common::conventionArch(*conv); ca && *ca != ia) {
      res.error = "calling convention '" + req.abi + "' does not belong to " +
                  common::archInfo(ia).name.str() + " code";
      return finish();
    }
  }
  if (!liftAndSimplify(*module, image, req, conv, name, res, diagText))
    return finish();

  // Diagnostics: what is left as jumps out of the lifted code.
  module->walk([&](mach::JumpIndirectOp j) {
    Block *pred = j->getBlock()->getSinglePredecessor();
    if (pred && isa<cf::SwitchOp>(pred->getTerminator()))
      return; // default of a resolved switch
    uint64_t at = addrOfLoc(j->getLoc()).value_or(0);
    if (auto imp = j->getAttrOfType<StringAttr>("kraftwerk.import")) {
      res.diagnostics.push_back({at, "import", imp.getValue().str()});
      return;
    }
    IntegerAttr k;
    if (matchPattern(j.getTarget(), m_Constant(&k))) {
      res.diagnostics.push_back(
          {at, "stub",
           llvm::formatv("continues at {0:x} (not lifted: untaken side, "
                         "unmapped or no semantics)",
                         k.getValue().getZExtValue())
               .str()});
      return;
    }
    res.diagnostics.push_back(
        {at, "unresolved", "target " + shapeOf(j.getTarget(), 3)});
  });
  module->walk([&](Operation *) { ++res.ops; });

  res.mach = printMach(*module);
  if (req.inspectMach)
    req.inspectMach(module->getOperation());

  if (!(req.wantLLVM || req.wantLLVMOpt || req.wantAsm)) {
    res.ok = true;
    return finish();
  }

  uint64_t base = image.segments().empty()
                      ? 0
                      : image.segments().front().addr & ~0xFFFFull;
  std::optional<CSignature> csig;
  if (req.returnRax) {
    if (!conv || *conv == x86::Convention::None)
      res.diagnostics.push_back(
          {0, "note", "returning rax needs a calling convention (abi); "
                      "showing the full state signature"});
    else if (auto fn = module->lookupSymbol<func::FuncOp>(name))
      csig = computeCSignature(fn, *conv, image, req.callees);
  }
  addressesToLines(*module, base);
  PassManager lower(&ctx);
  lower.addPass(vm::createStripVMPass());
  lower.addPass(createConvertMachToLLVM());
  lower.addPass(LLVM::createDIScopeForLLVMFuncOpPass());
  if (failed(lower.run(*module))) {
    res.error = "lowering to the LLVM dialect failed: " + diagText;
    return finish();
  }
  llvm::LLVMContext llctx;
  std::unique_ptr<llvm::Module> llmod =
      translateModuleToLLVMIR(*module, llctx, name);
  if (!llmod) {
    res.error = "translation to LLVM IR failed: " + diagText;
    return finish();
  }
  std::string tmErr;
  auto tm = makeTargetMachine(tmErr);
  if (!tm) {
    res.error = "no x86-64 target machine: " + tmErr;
    return finish();
  }
  prepareModule(*llmod, *tm);
  if (csig) {
    std::string err;
    if (!addCWrapper(*llmod, name, *csig, base, req.addr,
                     argumentClasses(image, req.addr, *conv), err))
      res.diagnostics.push_back({0, "note", err});
    else {
      std::string proto =
          resultText(shapeOf(*csig), csig->arch->pointerBytes == 8) + " " +
          name + "(";
      unsigned np = 0;
      for (unsigned j = 0; j < csig->params.size(); ++j)
        proto += (np++ ? ", " : "") + csig->arch->valueName(csig->params[j]);
      // i386 stack parameters: their names, else the slot offsets.
      if (!csig->stackParamTypes.empty()) {
        for (auto &[pn, t] : csig->stackParamTypes)
          proto += (np++ ? ", " : "") + t.spelling + (pn.empty() ? "" : " " + pn);
      } else {
        for (unsigned j = 0; j < csig->stackParams; ++j)
          proto += (np++ ? ", " : "") +
                   ("[esp+" + std::to_string(4 + 4 * j) + "]");
      }
      res.diagnostics.push_back({0, "note", "C signature: " + proto + ")"});
      if (!csig->prototype.empty())
        res.diagnostics.push_back(
            {0, "note", "declared prototype: " + csig->prototype});
      for (auto &[t, how] : csig->callees)
        res.diagnostics.push_back({t, "callee", how});
      if (!csig->passedOnTo.empty() && csig->prototype.empty())
        res.diagnostics.push_back({0, "note", "C signature uncertain: " +
                                                  passedOnNote(csig->passedOnTo)});
      if (!csig->complete)
        res.diagnostics.push_back(
            {0, "note", "callers cannot rely on this signature: " + csig->reason});
    }
  }

  std::unique_ptr<llvm::Module> optMod;
  std::string thisType; // C view: the class `this` points to (RTTI)
  if (req.wantLLVMOpt || req.wantAsm) {
    optMod = llvm::CloneModule(*llmod);
    optimizeModule(*optMod, *tm, req.llvmOptLevel);
    // C view: calls to other functions as C calls too, and the function's
    // own stack addressed so that LLVM can promote its slots; then clean
    // up.
    if (csig && req.llvmOptLevel > 0) {
      tlOwnArgRegs.clear();
      tlOwnFunction = name;
      if (auto own = ownPrototype(image, req.addr, *conv); own && !own->variadic) {
        CallSummary ps = summaryFromPrototype(*own, *conv);
        std::vector<unsigned> ir, fr;
        argRegs(*conv, ir, fr);
        for (unsigned j = 0; j < ps.intArgs && j < ir.size(); ++j)
          tlOwnArgRegs.insert(ir[j]);
      }
      bool again =
          rewriteStateCalls(*optMod, *conv, image, req.callees, req.nameOf, csig->given, base);
      again |= rewriteImportTailJumps(*optMod, *conv, image, req.callees, csig->given, base) > 0;
      again |= fixStackProvenance(*optMod) > 0;
      if (again)
        optimizeModule(*optMod, *tm, req.llvmOptLevel);
      bool clean2 = eliminateDeadStackStores(*optMod) > 0;
      clean2 |= trimTrailingUndefSubCalls(*optMod) > 0;
      if (clean2)
        optimizeModule(*optMod, *tm, req.llvmOptLevel);
      // Loops whose state is known (integrity checksums over the code,
      // decryption over constant data): computed now.
      for (int round = 0; req.evalLoops && round < 4; ++round) {
        std::vector<std::string> notes;
        unsigned n = service::evaluateConstantLoops(*optMod, image, &notes);
        for (std::string &note : notes)
          res.diagnostics.push_back({0, "note", std::move(note)});
        if (!n)
          break;
        optimizeModule(*optMod, *tm, req.llvmOptLevel);
        // What the loop wrote to the stack and nobody reads.
        if (eliminateDeadStackStores(*optMod))
          optimizeModule(*optMod, *tm, req.llvmOptLevel);
      }
    }
    // Readability, always (exact and cheap): truncated arithmetic narrowed,
    // split sign extensions joined, and expressions / conditions over at
    // most 16 input bits simplified by evaluating every input.
    if (csig && req.llvmOptLevel > 0)
      for (int round = 0; round < 3; ++round) {
        unsigned n = readableCleanups(*optMod);
        unsigned small = simplifyLLVMMBA(*optMod, nullptr, /*smallOnly=*/true);
        res.mba.small += small;
        n += small;
        n += simplifySmallConditions(*optMod);
        if (!n)
          break;
        optimizeModule(*optMod, *tm, req.llvmOptLevel);
      }
    // MBAs hidden in carries and wide intermediate values: fitted and
    // proven at the LLVM level (a second round sees what the first one
    // and the cleanup exposed).
    if (req.mba && req.llvmOptLevel > 0) {
      std::vector<std::string> examples;
      unsigned total = 0;
      unsigned opaque = 0;
      for (int round = 0; round < 3; ++round) {
        unsigned n = simplifyLLVMMBA(*optMod, &examples);
        unsigned k = proveConstantConditions(*optMod, &examples, base);
        // A loop whose last unknown branch was an opaque predicate.
        std::vector<std::string> loopNotes;
        unsigned e = csig && req.evalLoops ? service::evaluateConstantLoops(*optMod, image, &loopNotes) : 0;
        for (std::string &note : loopNotes)
          res.diagnostics.push_back({0, "note", std::move(note)});
        if (!n && !k && !e)
          break;
        if (e)
          eliminateDeadStackStores(*optMod);
        total += n;
        opaque += k;
        optimizeModule(*optMod, *tm, req.llvmOptLevel);
      }
      res.mba.llvmSimplified += total;
      res.mba.llvmOpaque += opaque;
      if (opaque)
        res.diagnostics.push_back(
            {0, "note",
             llvm::formatv("mba: {0} opaque predicates proven constant",
                           opaque)
                 .str()});
      total += opaque;
      if (total) {
        // Inputs the obfuscation read and cancelled are gone now.
        // (A declared prototype keeps its parameters.)
        if (csig && csig->prototype.empty())
          if (auto names = dropUnusedParams(*optMod, name)) {
            std::string proto =
                (csig->returnsRax ? "i64 " : "void ") + name + "(";
            for (unsigned j = 0; j < names->size(); ++j)
              proto += (j ? ", " : "") + (*names)[j];
            for (auto &dg : res.diagnostics)
              if (llvm::StringRef(dg.message).starts_with("C signature: "))
                dg.message = "C signature: " + proto +
                             ") (after MBA simplification)";
          }
        res.diagnostics.push_back(
            {0, "note",
             llvm::formatv("mba: {0} expressions proven simpler in LLVM IR",
                           total)
                 .str()});
        for (auto &e : examples)
          res.diagnostics.push_back({0, "note", "mba: " + e});
      }
    }
  }
  if (req.wantLLVM)
    res.llvm = printLLVM(*llmod, base, &image, req.withAsm);
  if (req.wantAsm && optMod) {
    auto asmMod = llvm::CloneModule(*optMod);
    std::string err;
    res.assembly = assemble(*asmMod, *tm, base, err);
    if (!err.empty())
      res.diagnostics.push_back({0, "error", err});
  }
  if (req.wantLLVMOpt && optMod) {
    if (csig && conv && *conv != x86::Convention::None) {
      retypeFPParams(*optMod, name);
      if (BinaryImage::isRiscv(image.arch())) {
        ConventionInfo ci = common::conventionInfo(
            *conv, *common::archOfImage(image.arch()));
        std::set<unsigned> boxed;
        for (unsigned j = 0; j < csig->params.size(); ++j)
          if (llvm::is_contained(ci.fpArgs, csig->params[j]))
            boxed.insert(j);
        retypeBoxedFPParams(*optMod, name, boxed);
      }
      pointerParamGEPs(*optMod, name, csig->paramTypes, PrototypeDB::forImage(image));
      // The entry stack pointer in the C view's frame (addCWrapper).
      int64_t entrySp = ownStackEntrySp(
          csig->arch ? *csig->arch : common::archInfo(common::Arch::X86_64));
      nameStructArgs(*optMod, PrototypeDB::forImage(image), name, req.addr,
                     entrySp, image.isPE());
      // The printer names slots local_N from the same point.
      if (llvm::Function *cf = optMod->getFunction(name)) {
        // Nothing optimizes this module from here on: the frame can shrink.
        if (req.readableFrame)
          if (auto sp = compactStackFrame(*cf, entrySp))
            entrySp = *sp;
        cf->addFnAttr("kraftwerk.entry_sp", std::to_string(entrySp));
        if (csig->variadic)
          cf->addFnAttr("kraftwerk.variadic");
      }
      if (llvm::Function *cf = optMod->getFunction(name)) {
        resolveVirtualCalls(*cf, req.addr, image, req.virtualTarget, req.nameOf);
        thisType = markThisClass(*cf, req.addr, image, req.thisClass);
        std::vector<std::string> declared;
        for (auto &[pn, pt] : csig->paramTypes)
          declared.push_back(pt.spelling);
        markObjects(*cf, req.addr, image, declared, req.nameOf);
        nameDataGlobals(*cf, image, PrototypeDB::forImage(image), req.nameOf);
        nameCodeTargets(*cf, image, req.nameOf);
      }
    }
    // Pseudo C of the C view (printer from remill-ir2c), before printLLVM
    // strips the debug lines that give its lines their addresses.
    if (csig)
      if (llvm::Function *cf = optMod->getFunction(name); cf && !cf->isDeclaration()) {
        std::vector<std::string> ptypes, firsts;
        // Register parameters, then the stack parameters (i386, ARM).
        std::vector<std::pair<std::string, CType>> allTypes = csig->paramTypes;
        allTypes.insert(allTypes.end(), csig->stackParamTypes.begin(),
                        csig->stackParamTypes.end());
        const llvm::DataLayout &cdl = optMod->getDataLayout();
        if (cf->arg_size() == allTypes.size())
          for (auto &[pn, pt] : allTypes) {
            unsigned argNo = unsigned(ptypes.size());
            ptypes.push_back(pt.spelling);
            std::string first;
            if (pt.pointer)
              if (const RecordType *r =
                      PrototypeDB::forImage(image).recordForType(pt.spelling, true)) {
                // The width of a load/store directly through the parameter
                // picks the union member of that size at offset 0 (an 8-byte
                // read of TEE_Param is `memref.buffer`, not the 4-byte `value.a`).
                unsigned bytes = 0;
                for (llvm::User *u : cf->getArg(argNo)->users()) {
                  if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(u);
                      ld && ld->getPointerOperand() == cf->getArg(argNo)) {
                    bytes = unsigned(cdl.getTypeStoreSize(ld->getType()));
                    break;
                  }
                  if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u);
                      st && st->getPointerOperand() == cf->getArg(argNo)) {
                    bytes = unsigned(cdl.getTypeStoreSize(st->getValueOperand()->getType()));
                    break;
                  }
                }
                first = bytes ? r->fieldAt(0, bytes) : r->fieldAt(0);
              }
            firsts.push_back(first);
          }
        // `this` of a C++ class (RTTI), unless a prototype typed it.
        if (!thisType.empty())
          if (auto a = cf->getFnAttribute("kraftwerk.this_arg"); a.isValid()) {
            unsigned k = 0;
            llvm::StringRef(a.getValueAsString()).getAsInteger(10, k);
            ptypes.resize(std::max<size_t>(ptypes.size(), cf->arg_size()));
            firsts.resize(ptypes.size());
            if (k < ptypes.size() && ptypes[k].empty())
              ptypes[k] = thisType;
          }
        for (llvm::Argument &a : cf->args())
          if (auto at = cf->getAttributes().getParamAttr(a.getArgNo(), "kraftwerk.object"); at.isValid()) {
            ptypes.resize(std::max<size_t>(ptypes.size(), cf->arg_size()));
            firsts.resize(ptypes.size());
            if (std::string &t = ptypes[a.getArgNo()]; t.empty())
              t = "struct " + at.getValueAsString().ltrim('*').str() + " *";
          }
        auto printC = [&] {
          return printPseudoC(*cf, base, ptypes,
                              csig->returnsRax || csig->returnsFP ? csig->retType.spelling : "",
                              firsts, &PrototypeDB::forImage(image),
                              [&image](uint64_t addr, unsigned unit) {
                                if (unit == 3)
                                  return argnotes::autoString(image, addr, 1);
                                if (unit == 4)
                                  return argnotes::autoString(image, addr, 2);
                                return argnotes::cString(image, addr, unit);
                              },
                              req.addr,
                              [&image, &req](uint64_t addr) -> std::string {
                                std::string n = req.nameOf ? req.nameOf(addr) : std::string();
                                if (n.empty())
                                  n = image.symbolAt(addr).value_or("");
                                if (n.empty())
                                  n = detectCryptoTableAt(image, addr);
                                if (n.find("::") != std::string::npos)
                                  n = rttiIdentifier(n);
                                for (char &c : n)
                                  if (!(std::isalnum((unsigned char)c) || c == '_'))
                                    c = '_';
                                if (n.empty() || std::isdigit((unsigned char)n[0]))
                                  return "";
                                return n;
                              },
                              req.elideTempDecls);
        };
        PseudoC pc = printC();
        // Types the user applied to temporaries (var:FUNC:KEY): found by
        // their stable keys in this text, tagged, printed again.
        if (retypeTemps(pc, PrototypeDB::forImage(image), req.addr))
          pc = printC();
        // Win32 decorations are not C names: _f@8 (stdcall), @f@12
        // (fastcall) print as f.
        if (llvm::StringRef n = name;
            (n.starts_with("_") || n.starts_with("@")) && n.contains('@')) {
          llvm::StringRef core = n.drop_front(1);
          size_t at = core.rfind('@');
          unsigned bytes;
          if (at != llvm::StringRef::npos &&
              !core.drop_front(at + 1).getAsInteger(10, bytes)) {
            std::string from = name + "(", to = core.take_front(at).str() + "(";
            if (size_t pos = pc.text.find(from); pos != std::string::npos)
              pc.text.replace(pos, from.size(), to);
          }
        }
        if (req.registerVarsFrom)
          nameRegisterVars(pc.text, pc.lineAddrs, image, req.registerVarsFrom);
        // The project's own types the code uses, defined after the
        // #includes (the platform's come from those).
        if (const TypeLibrary *lib = PrototypeDB::forImage(image).library();
            lib && lib->baseLibrary())
          makeSelfContained(pc.text, pc.lineAddrs, *lib, /*nonPlatformOnly=*/true);
        // The optimized IR's values carry the pseudo C's variable names
        // (%t3, %ret_2), so renames apply to it as well (applyVarNamesIR).
        for (const auto &[n, cv] : pc.values) {
          auto *v = const_cast<llvm::Value *>(cv);
          if (!(llvm::isa<llvm::Instruction>(v) || llvm::isa<llvm::Argument>(v)) ||
              v->getType()->isVoidTy() || v->getName() == n || n.empty() ||
              !(std::isalpha((unsigned char)n[0]) || n[0] == '_') ||
              n.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") !=
                  std::string::npos)
            continue;
          // A name already taken keeps its value (no n1 suffixes that
          // would not match the C name).
          if (llvm::Value *other = cf->getValueSymbolTable()->lookup(n))
            other->setName(n + ".ir");
          v->setName(n);
        }
        // Its buffers and locals too (last: this replaces values).
        if (req.readableFrame)
          nameFrameSlots(*cf, pc.frameSlots);
        res.pseudoC = {std::move(pc.text), std::move(pc.lineAddrs)};
        res.resolvedGlobals = std::move(pc.resolvedGlobals);
      }
    res.llvmOpt = printLLVM(*optMod, base, &image, req.withAsm);
  }
  res.ok = true;
  return finish();
}

CallSummary service::summarizeFunction(const BinaryImage &image, uint64_t addr,
                                       x86::Convention conv,
                                       const SummaryLookup &callees,
                                       bool resolve,
                                       const std::atomic<bool> *cancel) {
  CallSummary out;
  out.source = "lifted";
  if (auto own = ownPrototype(image, addr, conv)) {
    out = summaryFromPrototype(*own, conv);
    if (codeTellsResult(*own))
      if (auto src = resultSourcesOf(image, addr, conv, callees))
        setShape(out, resultShape(conv, *src, shapeOf(out)));
    out.source = "prototype: " + own->source;
    return out;
  }
  MLIRContext ctx(MLIRContext::Threading::DISABLED);
  ctx.loadDialect<mach::MachDialect, arith::ArithDialect, math::MathDialect,
                  cf::ControlFlowDialect, func::FuncDialect>();
  std::string diagText;
  ScopedDiagnosticHandler handler(&ctx, [&](Diagnostic &d) {
    if (d.getSeverity() == DiagnosticSeverity::Error && diagText.empty())
      diagText = d.str();
    return success();
  });
  OwningOpRef<ModuleOp> module = ModuleOp::create(UnknownLoc::get(&ctx));
  std::string name = "sub_" + llvm::utohexstr(addr, true);
  LiftRequest req;
  req.addr = addr;
  req.resolve = resolve;
  req.cancel = cancel;
  req.optimize = true;
  LiftResult res;
  if (!liftAndSimplify(*module, image, req, conv, name, res, diagText)) {
    out.source = "lift failed: " + res.error.substr(0, 200);
    return out;
  }
  auto fn = module->lookupSymbol<func::FuncOp>(name);
  std::optional<CSignature> sig =
      fn ? computeCSignature(fn, conv, image, callees) : std::nullopt;
  if (!sig) {
    out.source = "unexpected function shape";
    return out;
  }
  out.intArgs = sig->intCount;
  out.fpArgs = sig->fpCount;
  out.stackArgs = sig->stackArgs;
  setShape(out, shapeOf(*sig));
  out.complete = sig->complete;
  out.alsoReads = sig->complete ? 0 : sig->alsoReads;
  out.passedOnTo = sig->passedOnTo;
  out.guessed = sig->guessed;
  out.variadic = sig->variadic;
  if (conv == x86::Convention::Win64) {
    std::vector<unsigned> ir, fr;
    argRegs(conv, ir, fr);
    for (unsigned j = 0; j < ir.size() && j < fr.size(); ++j)
      if (llvm::is_contained(sig->params, fr[j]) && !llvm::is_contained(sig->params, ir[j]))
        out.winFloatPositions |= 1u << j;
  }
  if (!sig->complete)
    out.source = sig->reason;
  return out;
}

std::string service::passedOnNote(const std::set<std::pair<uint64_t, unsigned>> &to) {
  std::set<uint64_t> fns;
  for (auto &[f, reg] : to)
    fns.insert(f);
  std::string t = "registers are handed on to ";
  unsigned n = 0;
  for (uint64_t f : fns) {
    if (n == 3) {
      t += " and " + std::to_string(fns.size() - n) + " more";
      break;
    }
    t += (n++ ? ", 0x" : "0x") + llvm::utohexstr(f, true);
  }
  return t + ", not followed to the end (analyze_all does)";
}

std::string CallSummary::prototype(x86::Convention conv) const {
  std::vector<unsigned> intRegs, fpRegs;
  argRegs(conv, intRegs, fpRegs);
  common::Arch arch = convInfo(conv).arch->arch;
  const bool wide = convInfo(conv).arch->pointerBytes == 8;
  std::string p = resultText(shapeOf(*this), wide) + " (";
  bool first = true;
  auto add = [&](const std::string &a) {
    p += (first ? "" : ", ") + a;
    first = false;
  };
  for (unsigned j = 0; j < intArgs && j < intRegs.size(); ++j)
    add(stateValueName(intRegs[j], arch));
  for (unsigned j = 0; j < fpArgs && j < fpRegs.size(); ++j)
    add(stateValueName(fpRegs[j], arch));
  if (stackArgs)
    add("stack+" + std::to_string(stackArgs));
  if (variadic)
    add("...");
  return p + ")";
}

void service::setVtableUnion(bool on) { tlVtableUnion = on; }

std::optional<std::vector<bool>> service::formatArguments(llvm::StringRef format, bool scanf) {
  return formatArgs(format, scanf);
}

CallSummary service::summaryFromPrototype(const Prototype &p,
                                          x86::Convention conv) {
  bool win = conv == x86::Convention::Win64;
  bool a64 = conv == x86::Convention::AAPCS64;
  CallSummary s;
  s.complete = true;
  s.source = "import: " + p.source;
  if (common::isArm32(conv)) {
    // AAPCS: register words in r0-r3, 64-bit values in an even/odd pair;
    // results in r0 (r0:r1). AAPCS-VFP: floats in s0-s15 (d0-d7).
    bool vfp = conv == x86::Convention::AAPCSVFP && !p.variadic;
    unsigned ints = 0, sUsed = 0;
    bool hidden = p.hiddenReturn ||
                  (p.ret.cls == CType::Record && p.ret.size > 4);
    if (hidden)
      ints = 1; // the result address in r0
    for (auto &[n, t] : p.params) {
      if (vfp && t.cls == CType::FP && !t.pointer &&
          (t.size == 4 || t.size == 8)) {
        unsigned need = t.size / 4;
        bool placed = false;
        for (unsigned i = 0; i + need <= 16 && !placed; i += need)
          if (!(sUsed & (((1u << need) - 1) << i))) {
            sUsed |= ((1u << need) - 1) << i;
            s.fpArgs = std::max(s.fpArgs, i / 2 + 1);
            placed = true;
          }
        if (!placed)
          s.stackArgs += need;
        continue;
      }
      unsigned words = wideOn32(t) ? 2 : t.cls == CType::Record
                                            ? std::max(1u, (t.size + 3) / 4)
                                            : 1;
      if (words == 2 && (ints & 1))
        ++ints;
      if (ints + words <= 4)
        ints += words;
      else {
        s.stackArgs += words;
        ints = 4;
      }
    }
    s.intArgs = p.variadic ? 4 : ints;
    bool fpRet = vfp && p.ret.cls == CType::FP && !p.ret.pointer;
    s.returnsRax = p.retUnknown || (!fpRet && !hidden && p.ret.cls != CType::Void);
    s.returnsPair = s.returnsRax && wideOn32(p.ret);
    if (fpRet)
      s.returnsFP = p.ret.size * 8;
    return s;
  }
  unsigned maxInt = win ? 4 : a64 ? 8 : 6, maxFp = win ? 4 : 8;
  auto inRegs = [&](const CType &t) {
    // By-value records: Win64 passes 1/2/4/8 bytes in a register and
    // anything else by reference (still one register); SysV passes up to
    // 16 bytes in registers (counted as integer ones) and more on the stack.
    if (t.cls != CType::Record || t.size == 0)
      return 1u;
    if (win)
      return 1u;
    return t.size <= 16 ? (t.size + 7) / 8 : 0u;
  };
  // A by-value record return that does not fit rax (rax:rdx) comes back
  // through a hidden pointer in the first argument register.
  bool hidden = p.hiddenReturn ||
                (p.ret.cls == CType::Record &&
                 (win ? !(p.ret.size == 1 || p.ret.size == 2 ||
                          p.ret.size == 4 || p.ret.size == 8)
                      : p.ret.size > 16));
  std::vector<CType> params;
  // (AAPCS64 passes the hidden result address in x8, not as an argument.)
  if (hidden && !p.hiddenReturn && !a64)
    params.push_back(CType{"void *", CType::Int, 8});
  for (auto &[n, t] : p.params)
    params.push_back(t);
  unsigned ints = 0, fps = 0, pos = 0;
  for (const CType &t : params) {
    bool fp = t.cls == CType::FP && t.size <= 8; // x87 long double: memory
    if (win) {
      if (pos < 4) {
        if (fp) {
          s.fpArgs = std::max(s.fpArgs, pos + 1);
          s.winFloatPositions |= 1u << pos;
        } else {
          s.intArgs = std::max(s.intArgs, pos + 1);
        }
      } else {
        ++s.stackArgs;
      }
      ++pos;
      continue;
    }
    if (fp) {
      if (fps < maxFp)
        ++fps;
      else
        ++s.stackArgs;
      continue;
    }
    unsigned regs = inRegs(t);
    if (regs && ints + regs <= maxInt)
      ints += regs;
    else
      s.stackArgs += t.size ? (t.size + 7) / 8 : 1;
  }
  if (!win) {
    s.intArgs = ints;
    s.fpArgs = fps;
  }
  if (p.variadic && a64 && tlAppleVariadic) {
    // Apple arm64: the named arguments in registers, the others on the
    // stack (the caller's slots: CallSummary::variadic).
    s.variadic = true;
  } else if (p.variadic && (conv == x86::Convention::SysV || conv == x86::Convention::AAPCS64 || win)) {
    // The named arguments; a caller passes more (the argument registers it
    // sets, al vector registers; exactly what a constant format asks for).
    s.variadic = true;
    if (auto fi = formatParam(p)) {
      unsigned k = 0;
      if (win) {
        k = *fi + (hidden && !p.hiddenReturn ? 1 : 0);
      } else {
        for (unsigned j = 0; j < *fi; ++j)
          if (!(p.params[j].second.cls == CType::FP && p.params[j].second.size <= 8))
            ++k;
        if (hidden && !p.hiddenReturn)
          ++k;
      }
      s.formatArg = int(k);
      s.formatScanf = llvm::StringRef(p.name).lower().find("scanf") != std::string::npos;
      std::string fs = llvm::StringRef(p.params[*fi].second.spelling).lower();
      s.formatWide = fs.find("wchar") != std::string::npos || fs.find("wstr") != std::string::npos;
    }
  } else if (p.variadic) {
    // The caller passes an unknown number of further arguments: Win64
    // variadic callees read them from the integer registers (floats are
    // copied there), SysV ones from all vector registers when al > 0.
    s.intArgs = maxInt;
    if (!win)
      s.fpArgs = maxFp;
  }
  s.returnsRax = p.retUnknown || hidden || p.ret.cls == CType::Int ||
                 (p.ret.cls == CType::Record && p.ret.size <= 16);
  if (conv == x86::Convention::Cdecl) // long long in edx:eax
    s.returnsPair = s.returnsRax && !hidden && wideOn32(p.ret);
  if (conv == x86::Convention::SysV || conv == x86::Convention::AAPCS64)
    s.returnsPair = !p.retUnknown && !hidden && isInt128(p.ret);
  if (!hidden && p.ret.cls == CType::FP && (p.ret.size == 4 || p.ret.size == 8))
    s.returnsFP = p.ret.size * 8;
  return s;
}

std::optional<CallSummary> service::importSummary(llvm::StringRef name,
                                                  x86::Convention conv,
                                                  const PrototypeDB *db) {
  // The stack protector's `void f(void)`, in no header: what the registers
  // hold on the way out is no argument.
  {
    llvm::StringRef n = name.contains('!') ? name.rsplit('!').second : name;
    n.consume_front("_"); // Mach-O
    if (conv != x86::Convention::None &&
        (n == "_stack_chk_fail" || n == "__stack_chk_fail" || n == "_stack_chk_fail_local")) {
      CallSummary s;
      s.complete = true;
      s.source = "import";
      return s;
    }
  }
  // Prototypes from the platform headers (or the C++ mangling).
  if (conv != x86::Convention::None)
    if (auto p = (db ? *db : PrototypeDB::forConvention(conv)).function(name))
      return summaryFromPrototype(*p, conv);
  // Windows API prototypes: integer/pointer argument count and whether a
  // value is returned. Arguments past the fourth are on the stack (win64).
  struct Proto {
    const char *name;
    unsigned args;
    bool returns;
  };
  static const Proto kProtos[] = {
      {"CheckRemoteDebuggerPresent", 2, true}, {"CloseHandle", 1, true},
      {"CreateFileA", 7, true}, {"CreateFileW", 7, true},
      {"CreateThread", 6, true}, {"DeleteCriticalSection", 1, false},
      {"EnterCriticalSection", 1, false}, {"ExitProcess", 1, false},
      {"FindClose", 1, true}, {"FindFirstFileA", 2, true},
      {"FindFirstFileExA", 6, true}, {"FindFirstFileExW", 6, true},
      {"FindFirstFileW", 2, true}, {"FindNextFileA", 2, true},
      {"FindNextFileW", 2, true}, {"FlsAlloc", 1, true}, {"FlsFree", 1, true},
      {"FlsGetValue", 1, true}, {"FlsSetValue", 2, true},
      {"FlushInstructionCache", 3, true}, {"FreeEnvironmentStringsA", 1, true},
      {"FreeEnvironmentStringsW", 1, true}, {"FreeLibrary", 1, true},
      {"GetACP", 0, true}, {"GetCommandLineA", 0, true},
      {"GetCommandLineW", 0, true}, {"GetConsoleMode", 2, true},
      {"GetCPInfo", 2, true}, {"GetCurrentProcess", 0, true},
      {"GetCurrentProcessId", 0, true}, {"GetCurrentThread", 0, true},
      {"GetCurrentThreadId", 0, true}, {"GetEnvironmentStrings", 0, true},
      {"GetEnvironmentStringsA", 0, true}, {"GetEnvironmentStringsW", 0, true},
      {"GetFileType", 1, true}, {"GetLastError", 0, true},
      {"GetModuleFileNameA", 3, true}, {"GetModuleFileNameW", 3, true},
      {"GetModuleHandleA", 1, true}, {"GetModuleHandleExA", 3, true},
      {"GetModuleHandleExW", 3, true}, {"GetModuleHandleW", 1, true},
      {"GetOEMCP", 0, true}, {"GetProcAddress", 2, true},
      {"GetProcessHeap", 0, true}, {"GetStartupInfoA", 1, false},
      {"GetStartupInfoW", 1, false}, {"GetStdHandle", 1, true},
      {"GetStringTypeW", 4, true}, {"GetSystemTimeAsFileTime", 1, false},
      {"GetTickCount", 0, true}, {"GetTickCount64", 0, true},
      {"HeapAlloc", 3, true}, {"HeapCreate", 3, true}, {"HeapDestroy", 1, true},
      {"HeapFree", 3, true}, {"HeapReAlloc", 4, true}, {"HeapSize", 3, true},
      {"InitializeCriticalSection", 1, false},
      {"InitializeCriticalSectionAndSpinCount", 2, true},
      {"InitializeCriticalSectionEx", 3, true},
      {"InitializeSListHead", 1, false}, {"IsDebuggerPresent", 0, true},
      {"IsProcessorFeaturePresent", 1, true}, {"IsValidCodePage", 1, true},
      {"LCMapStringEx", 9, true}, {"LCMapStringW", 6, true},
      {"LeaveCriticalSection", 1, false}, {"LoadLibraryA", 1, true},
      {"LoadLibraryExA", 3, true}, {"LoadLibraryExW", 3, true},
      {"LoadLibraryW", 1, true}, {"MessageBoxA", 4, true},
      {"MessageBoxW", 4, true}, {"MultiByteToWideChar", 6, true},
      {"QueryPerformanceCounter", 1, true},
      {"QueryPerformanceFrequency", 1, true}, {"ReadFile", 5, true},
      {"RtlCaptureContext", 1, false}, {"RtlLookupFunctionEntry", 3, true},
      {"RtlVirtualUnwind", 8, true}, {"SetLastError", 1, false},
      {"SetUnhandledExceptionFilter", 1, true}, {"Sleep", 1, false},
      {"TerminateProcess", 2, true}, {"TlsAlloc", 0, true},
      {"TlsFree", 1, true}, {"TlsGetValue", 1, true}, {"TlsSetValue", 2, true},
      {"UnhandledExceptionFilter", 1, true}, {"VirtualAlloc", 4, true},
      {"VirtualFree", 3, true}, {"VirtualProtect", 4, true},
      {"VirtualQuery", 3, true}, {"WaitForSingleObject", 2, true},
      {"WideCharToMultiByte", 8, true}, {"WriteConsoleA", 5, true},
      {"WriteConsoleW", 5, true}, {"WriteFile", 5, true},
  };
  if (conv != x86::Convention::Win64)
    return std::nullopt;
  size_t bang = name.find('!');
  llvm::StringRef fn = bang == llvm::StringRef::npos ? name : name.substr(bang + 1);
  for (const Proto &p : kProtos)
    if (fn == p.name) {
      CallSummary s;
      s.intArgs = std::min(p.args, 4u);
      s.stackArgs = p.args > 4 ? p.args - 4 : 0;
      s.returnsRax = p.returns;
      s.complete = true;
      s.source = "import";
      return s;
    }
  return std::nullopt;
}

std::string service::compileLLVM(const std::string &ir, unsigned optLevel,
                                 std::string &error,
                                 std::string *optimizedIR) {
  initializeLiftPipeline();
  llvm::LLVMContext ctx;
  llvm::SMDiagnostic diag;
  std::unique_ptr<llvm::Module> m = llvm::parseAssemblyString(ir, diag, ctx);
  if (!m) {
    std::string s;
    llvm::raw_string_ostream os(s);
    diag.print("input", os, /*ShowColors=*/false);
    error = s;
    return "";
  }
  std::string tmErr;
  auto tm = makeTargetMachine(tmErr);
  if (!tm) {
    error = "no x86-64 target machine: " + tmErr;
    return "";
  }
  prepareModule(*m, *tm);
  {
    std::string s;
    llvm::raw_string_ostream os(s);
    if (llvm::verifyModule(*m, &os)) {
      error = "invalid module: " + s;
      return "";
    }
  }
  optimizeModule(*m, *tm, optLevel, /*readable=*/false);
  if (optimizedIR) {
    std::string s;
    llvm::raw_string_ostream os(s);
    m->print(os, nullptr);
    *optimizedIR = s;
  }
  TextView v = assemble(*m, *tm, 0, error);
  return v.text;
}
