//===- Patcher.cpp - Recompile lifted functions into the binary -----------===//
//
// Pipeline (see Patcher.h):
//  1. Lift each function with resolution, no calling convention, and the
//     `<name>.state(ptr)` wrapper; simplify. Unresolved jumps become
//     "record the exit target, return the state" (__kw_exit), so the
//     trampoline continues in the original code with the full state.
//  2. Lower with the call bridge (__kraftwerk_call_state), translate to
//     LLVM IR, rebase constants that point into the image onto
//     __kw_image_base (ASLR), give the environment intrinsics bodies, add
//     the runtime (trampolines, bridge, __chkstk, mem*) as module asm.
//  3. Compile to a COFF object for plain x86-64 (no AVX, so the upper YMM
//     halves are never touched), place its sections in a new PE section,
//     resolve its relocations, patch `jmp trampoline` over each entry.
//  4. Run each patched function against the original in the emulator.
//
// Runtime records (per thread, chained through the TEB's
// ArbitraryUserPointer at gs:[0x28]): {magic, lowest native address in
// use, previous record, exit target | bridge buffer, bridge target,
// original return address}. A nested trampoline places its native stack
// below every active record.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/Patcher.h"

#include "kraftwerk/Conversion/Passes.h"
#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Dialect/Mach/MachDialect.h"
#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Service/FunctionEmulator.h"
#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Target/X86/Lifter.h"
#include "kraftwerk/Target/X86/MachineState.h"
#include "kraftwerk/Target/X86/Passes.h"
#include "kraftwerk/Target/X86/Resolve.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlow.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "mlir/Dialect/Math/IR/Math.h"
#include "mlir/IR/Diagnostics.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/IR/Matchers.h"
#include "mlir/IR/OwningOpRef.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Target/LLVMIR/Dialect/Builtin/BuiltinToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Dialect/LLVMIR/LLVMToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Export.h"
#include "mlir/Transforms/Passes.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Object/COFF.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <chrono>
#include <cstring>
#include <map>
#include <random>
#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;
using namespace mlir;
using llvm::formatv;

namespace {

constexpr uint64_t kMagic = 0x3144524345524b57ull; // "WKRECRD1"
constexpr const char *kTriple = "x86_64-pc-windows-msvc";
constexpr unsigned kStateBytes = 704; // StateLayout::size (672) + rflags

std::string hexs(uint64_t v) { return llvm::utohexstr(v, true); }

//===--- PE headers -----------------------------------------------------------===//

template <typename T> T rd(const std::vector<uint8_t> &b, size_t off) {
  T v;
  std::memcpy(&v, b.data() + off, sizeof(T));
  return v;
}
template <typename T> void wr(std::vector<uint8_t> &b, size_t off, T v) {
  std::memcpy(b.data() + off, &v, sizeof(T));
}

struct PEInfo {
  size_t peOff = 0, coffOff = 0, optOff = 0, secTableOff = 0;
  unsigned numSections = 0;
  uint64_t imageBase = 0;
  uint32_t sectionAlign = 0, fileAlign = 0, sizeOfImage = 0, sizeOfHeaders = 0;
  struct Sec {
    uint32_t va, vsize, rawSize, rawPtr;
  };
  std::vector<Sec> secs;

  bool parse(const std::vector<uint8_t> &b, std::string &err) {
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z')
      return err = "not a PE file", false;
    peOff = rd<uint32_t>(b, 0x3c);
    if (peOff + 24 > b.size() || std::memcmp(b.data() + peOff, "PE\0\0", 4))
      return err = "bad PE signature", false;
    coffOff = peOff + 4;
    if (rd<uint16_t>(b, coffOff) != 0x8664)
      return err = "only x86-64 PE files are supported", false;
    numSections = rd<uint16_t>(b, coffOff + 2);
    uint16_t optSize = rd<uint16_t>(b, coffOff + 16);
    optOff = coffOff + 20;
    if (rd<uint16_t>(b, optOff) != 0x20b)
      return err = "not a PE32+ image", false;
    imageBase = rd<uint64_t>(b, optOff + 24);
    sectionAlign = rd<uint32_t>(b, optOff + 32);
    fileAlign = rd<uint32_t>(b, optOff + 36);
    sizeOfImage = rd<uint32_t>(b, optOff + 56);
    sizeOfHeaders = rd<uint32_t>(b, optOff + 60);
    secTableOff = optOff + optSize;
    for (unsigned i = 0; i < numSections; ++i) {
      size_t o = secTableOff + 40 * i;
      secs.push_back({rd<uint32_t>(b, o + 12), rd<uint32_t>(b, o + 8),
                      rd<uint32_t>(b, o + 16), rd<uint32_t>(b, o + 20)});
    }
    return true;
  }
  std::optional<size_t> fileOffset(uint32_t rva) const {
    for (const Sec &s : secs)
      if (rva >= s.va && rva < s.va + std::max(s.vsize, s.rawSize) &&
          rva - s.va < s.rawSize)
        return s.rawPtr + (rva - s.va);
    return std::nullopt;
  }
};

uint32_t peChecksum(const std::vector<uint8_t> &b, size_t checksumOff) {
  uint64_t sum = 0;
  for (size_t i = 0; i + 1 < b.size() + 1; i += 2) {
    if (i == checksumOff || i == checksumOff + 2)
      continue;
    uint32_t w = b[i] | (i + 1 < b.size() ? b[i + 1] << 8 : 0);
    sum += w;
    sum = (sum & 0xffff) + (sum >> 16);
  }
  sum = (sum & 0xffff) + (sum >> 16);
  return uint32_t(sum + b.size());
}

uint64_t alignUp(uint64_t v, uint64_t a) { return a ? (v + a - 1) / a * a : v; }

//===--- Runtime (module asm) ----------------------------------------------===//

std::string runtimeAsm(const std::vector<uint64_t> &funcs, unsigned gap) {
  std::string s;
  llvm::raw_string_ostream os(s);
  auto flagsToBytes = [&](const char *src, const char *base, unsigned off0,
                          unsigned stride) {
    static const unsigned bits[6] = {0, 2, 4, 6, 7, 11};
    for (unsigned i = 0; i < 6; ++i)
      os << "  mov rdx, " << src << "\n  shr rdx, " << bits[i]
         << "\n  and edx, 1\n  mov byte ptr [" << base << " + "
         << off0 + stride * i << "], dl\n";
  };
  auto bytesToFlags = [&](const char *dst, const char *base, unsigned off0,
                          unsigned stride, const char *tmp) {
    static const unsigned bits[6] = {0, 2, 4, 6, 7, 11};
    os << "  and " << dst << ", -2262\n"; // ~0x8D5: CF PF AF ZF SF OF
    for (unsigned i = 0; i < 6; ++i)
      os << "  movzx " << tmp << ", byte ptr [" << base << " + "
         << off0 + stride * i << "]\n  and " << tmp << ", 1\n  shl " << tmp
         << ", " << bits[i] << "\n  or " << dst << ", "
         << (std::string(tmp) == "ecx" ? "rcx" : "rdx") << "\n";
  };
  os << ".intel_syntax noprefix\n.text\n.p2align 4\n";
  for (uint64_t a : funcs)
    os << ".globl __kw_tramp_" << hexs(a) << "\n__kw_tramp_" << hexs(a)
       << ":\n  pushfq\n  mov qword ptr [rsp - 8], rax\n  lea rax, [rip + kw_s_"
       << hexs(a) << "]\n  jmp __kw_enter\n.p2align 4\n";
  // Entry: rsp = R - 8 with the caller's flags at [rsp] (the stub's
  // pushfq, before anything changes them), rax = state wrapper, original
  // rax at [rsp - 8].
  os << "__kw_enter:\n"
        "  mov qword ptr [rsp - 16], rcx\n"
        "  mov qword ptr [rsp - 24], rdx\n"
        "  mov qword ptr [rsp - 32], rax\n"
        "  lea rcx, [rsp + 8 - "
     << gap
     << "]\n"
        "  mov rdx, qword ptr gs:[0x28]\n"
        "  test rdx, rdx\n"
        "  jz .Lkw_top\n"
        "  movabs rax, "
     << kMagic
     << "\n"
        "  cmp qword ptr [rdx], rax\n"
        "  jne .Lkw_top\n"
        "  cmp rcx, qword ptr [rdx + 8]\n"
        "  jb .Lkw_top\n"
        "  mov rcx, qword ptr [rdx + 8]\n"
        "  sub rcx, 256\n"
        ".Lkw_top:\n"
        "  and rcx, -64\n"
        "  mov rdx, rsp\n"
        "  lea rax, [rcx - 16384]\n"
        ".Lkw_probe:\n"
        "  sub rdx, 4096\n"
        "  cmp rdx, rax\n"
        "  jb .Lkw_probed\n"
        "  test byte ptr [rdx], 0\n"
        "  jmp .Lkw_probe\n"
        ".Lkw_probed:\n"
        "  lea rdx, [rcx - "
     << 64 + kStateBytes
     << "]\n"
        "  mov qword ptr [rdx + 24], rbx\n"
        "  mov rbx, rdx\n"
        "  mov qword ptr [rbx + 96], r12\n"
        "  mov qword ptr [rbx + 104], r13\n"
        "  mov rax, qword ptr [rsp - 8]\n  mov qword ptr [rbx], rax\n"
        "  mov rax, qword ptr [rsp - 16]\n  mov qword ptr [rbx + 8], rax\n"
        "  mov rax, qword ptr [rsp - 24]\n  mov qword ptr [rbx + 16], rax\n"
        "  mov r12, qword ptr [rsp - 32]\n"
        "  lea rax, [rsp + 8]\n"
        "  mov qword ptr [rbx + 32], rax\n"
        "  mov qword ptr [rbx + 40], rbp\n"
        "  mov qword ptr [rbx + 48], rsi\n"
        "  mov qword ptr [rbx + 56], rdi\n"
        "  mov qword ptr [rbx + 64], r8\n"
        "  mov qword ptr [rbx + 72], r9\n"
        "  mov qword ptr [rbx + 80], r10\n"
        "  mov qword ptr [rbx + 88], r11\n"
        "  mov qword ptr [rbx + 112], r14\n"
        "  mov qword ptr [rbx + 120], r15\n"
        "  mov rax, qword ptr [rsp]\n"
        "  mov qword ptr [rbx + 672], rax\n";
  flagsToBytes("rax", "rbx", 128, 1);
  for (unsigned i = 0; i < 16; ++i)
    os << "  movups xmmword ptr [rbx + " << 144 + 16 * i << "], xmm" << i
       << "\n";
  os << "  mov qword ptr [rbx + 400], 0\n"
        "  mov rax, qword ptr gs:[0x30]\n"
        "  mov qword ptr [rbx + 408], rax\n"
        "  xorps xmm0, xmm0\n";
  for (unsigned i = 0; i < 16; ++i)
    os << "  movups xmmword ptr [rbx + " << 416 + 16 * i << "], xmm0\n";
  os << "  lea r13, [rbx + " << kStateBytes
     << "]\n"
        "  movabs rax, "
     << kMagic
     << "\n"
        "  mov qword ptr [r13], rax\n"
        "  lea rax, [rbx - 48]\n"
        "  mov qword ptr [r13 + 8], rax\n"
        "  mov rax, qword ptr gs:[0x28]\n"
        "  mov qword ptr [r13 + 16], rax\n"
        "  mov qword ptr [r13 + 24], 0\n"
        "  mov qword ptr gs:[0x28], r13\n"
        "  lea rsp, [rbx - 48]\n"
        "  mov rcx, rbx\n"
        "  call r12\n"
        "  mov rax, qword ptr [r13 + 16]\n"
        "  mov qword ptr gs:[0x28], rax\n"
        "  mov rcx, qword ptr [rbx + 32]\n"
        "  mov rax, qword ptr [r13 + 24]\n"
        "  test rax, rax\n"
        "  jnz .Lkw_exit\n"
        "  mov rax, qword ptr [rcx - 8]\n"
        ".Lkw_exit:\n"
        "  mov qword ptr [rcx - 8], rax\n"
        "  mov rax, qword ptr [rbx + 672]\n";
  bytesToFlags("rax", "rbx", 128, 1, "edx");
  os << "  push rax\n  popfq\n";
  for (unsigned i = 0; i < 16; ++i)
    os << "  movups xmm" << i << ", xmmword ptr [rbx + " << 144 + 16 * i
       << "]\n";
  os << "  mov rax, qword ptr [rbx]\n"
        "  mov rcx, qword ptr [rbx + 8]\n"
        "  mov rdx, qword ptr [rbx + 16]\n"
        "  mov rbp, qword ptr [rbx + 40]\n"
        "  mov rsi, qword ptr [rbx + 48]\n"
        "  mov rdi, qword ptr [rbx + 56]\n"
        "  mov r8, qword ptr [rbx + 64]\n"
        "  mov r9, qword ptr [rbx + 72]\n"
        "  mov r10, qword ptr [rbx + 80]\n"
        "  mov r11, qword ptr [rbx + 88]\n"
        "  mov r12, qword ptr [rbx + 96]\n"
        "  mov r13, qword ptr [rbx + 104]\n"
        "  mov r14, qword ptr [rbx + 112]\n"
        "  mov r15, qword ptr [rbx + 120]\n"
        "  mov rsp, qword ptr [rbx + 32]\n"
        "  mov rbx, qword ptr [rbx + 24]\n"
        "  jmp qword ptr [rsp - 8]\n";
  // Exit target of the active trampoline (called from lifted code).
  os << ".p2align 4\n.globl __kw_exit\n__kw_exit:\n"
        "  mov rax, qword ptr gs:[0x28]\n"
        "  mov qword ptr [rax + 24], rcx\n"
        "  ret\n";
  // Call bridge: rcx = target, rdx = buffer of 16-byte slots.
  os << ".p2align 4\n.globl __kraftwerk_call_state\n__kraftwerk_call_state:\n"
        "  push rbx\n  push rbp\n  push rdi\n  push rsi\n"
        "  push r12\n  push r13\n  push r14\n  push r15\n"
        "  sub rsp, 168\n";
  for (unsigned i = 0; i < 10; ++i)
    os << "  movups xmmword ptr [rsp + " << 16 * i << "], xmm" << 6 + i
       << "\n";
  os << "  sub rsp, 64\n"
        "  movabs rax, "
     << kMagic
     << "\n"
        "  mov qword ptr [rsp], rax\n"
        "  mov qword ptr [rsp + 8], rsp\n"
        "  mov rax, qword ptr gs:[0x28]\n"
        "  mov qword ptr [rsp + 16], rax\n"
        "  mov qword ptr [rsp + 24], rdx\n"
        "  mov qword ptr [rsp + 32], rcx\n"
        "  mov qword ptr gs:[0x28], rsp\n"
        "  mov r11, qword ptr [rdx + 64]\n"
        "  mov rax, qword ptr [r11]\n"
        "  mov qword ptr [rsp + 40], rax\n"
        "  lea rax, [rip + .Lkw_bridge_ret]\n"
        "  mov qword ptr [r11], rax\n"
        "  mov qword ptr [r11 - 8], rcx\n"
        "  pushfq\n  pop rax\n";
  bytesToFlags("rax", "rdx", 256, 16, "ecx");
  os << "  push rax\n  popfq\n";
  for (unsigned i = 0; i < 16; ++i)
    os << "  movups xmm" << i << ", xmmword ptr [rdx + " << 352 + 16 * i
       << "]\n";
  static const char *gprs[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp",
                                 "rsi", "rdi", "r8",  "r9",  "r10", "r11",
                                 "r12", "r13", "r14", "r15"};
  for (unsigned i = 0; i < 16; ++i)
    if (i != 2 && i != 4)
      os << "  mov " << gprs[i] << ", qword ptr [rdx + " << 16 * i << "]\n";
  os << "  mov rsp, qword ptr [rdx + 64]\n"
        "  mov rdx, qword ptr [rdx + 32]\n"
        "  jmp qword ptr [rsp - 8]\n"
        ".Lkw_bridge_ret:\n"
        "  push rax\n"
        "  mov rax, qword ptr gs:[0x28]\n"
        "  mov rax, qword ptr [rax + 24]\n";
  for (unsigned i = 1; i < 16; ++i)
    if (i != 4)
      os << "  mov qword ptr [rax + " << 16 * i << "], " << gprs[i] << "\n";
  os << "  mov rcx, qword ptr [rsp]\n"
        "  mov qword ptr [rax], rcx\n"
        "  lea rcx, [rsp + 8]\n"
        "  mov qword ptr [rax + 64], rcx\n"
        "  pushfq\n  pop rcx\n";
  flagsToBytes("rcx", "rax", 256, 16);
  for (unsigned i = 0; i < 16; ++i)
    os << "  movups xmmword ptr [rax + " << 352 + 16 * i << "], xmm" << i
       << "\n";
  os << "  mov rcx, qword ptr gs:[0x28]\n"
        "  mov rdx, qword ptr [rcx + 40]\n"
        "  mov qword ptr [rsp], rdx\n"
        "  mov rdx, qword ptr [rcx + 16]\n"
        "  mov qword ptr gs:[0x28], rdx\n"
        "  lea rsp, [rcx + 64]\n";
  for (unsigned i = 0; i < 10; ++i)
    os << "  movups xmm" << 6 + i << ", xmmword ptr [rsp + " << 16 * i
       << "]\n";
  os << "  add rsp, 168\n"
        "  pop r15\n  pop r14\n  pop r13\n  pop r12\n"
        "  pop rsi\n  pop rdi\n  pop rbp\n  pop rbx\n"
        "  ret\n";
  // __chkstk (MSVC semantics: probe rax bytes below the caller's rsp).
  os << ".p2align 4\n.globl __chkstk\n__chkstk:\n"
        "  sub rsp, 16\n"
        "  mov qword ptr [rsp], r10\n"
        "  mov qword ptr [rsp + 8], r11\n"
        "  xor r11, r11\n"
        "  lea r10, [rsp + 24]\n"
        "  sub r10, rax\n"
        "  cmovb r10, r11\n"
        "  mov r11, qword ptr gs:[0x10]\n"
        "  cmp r10, r11\n"
        "  jae .Lkw_ck_done\n"
        "  and r10w, 0xF000\n"
        ".Lkw_ck_loop:\n"
        "  lea r11, [r11 - 4096]\n"
        "  mov byte ptr [r11], 0\n"
        "  cmp r10, r11\n"
        "  jne .Lkw_ck_loop\n"
        ".Lkw_ck_done:\n"
        "  mov r10, qword ptr [rsp]\n"
        "  mov r11, qword ptr [rsp + 8]\n"
        "  add rsp, 16\n"
        "  ret\n";
  // mem* for code the backend emits (large copies of the state).
  os << ".p2align 4\n.globl memcpy\nmemcpy:\n"
        "  mov rax, rcx\n  push rdi\n  push rsi\n"
        "  mov rdi, rcx\n  mov rsi, rdx\n  mov rcx, r8\n"
        "  rep movsb\n  pop rsi\n  pop rdi\n  ret\n"
        ".p2align 4\n.globl memmove\nmemmove:\n"
        "  mov rax, rcx\n  push rdi\n  push rsi\n"
        "  mov rdi, rcx\n  mov rsi, rdx\n  mov rcx, r8\n"
        "  cmp rdi, rsi\n  jbe .Lkw_mm_fwd\n"
        "  lea r9, [rsi + rcx]\n  cmp rdi, r9\n  jae .Lkw_mm_fwd\n"
        "  lea rsi, [rsi + rcx - 1]\n  lea rdi, [rdi + rcx - 1]\n"
        "  std\n  rep movsb\n  cld\n  jmp .Lkw_mm_done\n"
        ".Lkw_mm_fwd:\n  rep movsb\n"
        ".Lkw_mm_done:\n  pop rsi\n  pop rdi\n  ret\n"
        ".p2align 4\n.globl memset\nmemset:\n"
        "  push rdi\n  mov rdi, rcx\n  mov r9, rcx\n  mov eax, edx\n"
        "  mov rcx, r8\n  rep stosb\n  mov rax, r9\n  pop rdi\n  ret\n";
  os << ".att_syntax\n";
  return s;
}

//===--- LLVM IR fixes ----------------------------------------------------===//

/// Constants that point into the image become __kw_image_base + offset, so
/// the code works wherever the loader puts the image.
void rebaseConstants(llvm::Module &m, uint64_t base, uint64_t size) {
  llvm::LLVMContext &ctx = m.getContext();
  llvm::Type *i8 = llvm::Type::getInt8Ty(ctx);
  llvm::Type *i64 = llvm::Type::getInt64Ty(ctx);
  // The whole image, as far as the optimizer knows: writable, of unknown
  // size (a constant one-byte object would let it drop stores and assume
  // offsets stay inside).
  llvm::Type *imageTy = llvm::ArrayType::get(i8, 0);
  auto *g = m.getGlobalVariable("__kw_image_base");
  if (!g) {
    g = new llvm::GlobalVariable(m, imageTy, /*isConstant=*/false,
                                 llvm::GlobalValue::ExternalLinkage, nullptr,
                                 "__kw_image_base");
    g->setDSOLocal(true);
  }
  auto inImage = [&](const llvm::APInt &v) {
    if (v.getBitWidth() != 64)
      return false;
    uint64_t x = v.getZExtValue();
    return x >= base && x < base + size;
  };
  auto ptrAt = [&](uint64_t x) -> llvm::Constant * {
    return llvm::ConstantExpr::getGetElementPtr(
        i8, g, llvm::ConstantInt::get(i64, x - base));
  };
  for (llvm::Function &f : m) {
    for (llvm::Instruction &inst : llvm::instructions(f)) {
      if (auto *sw = llvm::dyn_cast<llvm::SwitchInst>(&inst)) {
        bool any = false;
        for (auto &c : sw->cases())
          any |= inImage(c.getCaseValue()->getValue());
        if (any && sw->getCondition()->getType() == i64) {
          // switch (x - base) over offsets.
          llvm::IRBuilder<> b(sw);
          llvm::Value *rel = b.CreateSub(sw->getCondition(),
                                         llvm::ConstantExpr::getPtrToInt(g, i64));
          sw->setCondition(rel);
          for (auto &c : sw->cases())
            c.setValue(llvm::ConstantInt::get(
                llvm::cast<llvm::IntegerType>(i64),
                c.getCaseValue()->getZExtValue() - base));
        }
        continue;
      }
      for (unsigned i = 0; i < inst.getNumOperands(); ++i) {
        llvm::Value *op = inst.getOperand(i);
        if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(op)) {
          if (inImage(ci->getValue()) && !llvm::isa<llvm::SwitchInst>(inst))
            inst.setOperand(
                i, llvm::ConstantExpr::getPtrToInt(ptrAt(ci->getZExtValue()), i64));
        } else if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(op)) {
          if (ce->getOpcode() == llvm::Instruction::IntToPtr)
            if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0)))
              if (inImage(ci->getValue()))
                inst.setOperand(i, ptrAt(ci->getZExtValue()));
        }
      }
    }
  }
}

/// Bodies for the environment intrinsics the lowering declares.
void defineIntrinsics(llvm::Module &m) {
  llvm::LLVMContext &ctx = m.getContext();
  llvm::Type *i32 = llvm::Type::getInt32Ty(ctx);
  llvm::Type *i64 = llvm::Type::getInt64Ty(ctx);
  for (llvm::Function &f : m) {
    if (!f.isDeclaration())
      continue;
    llvm::StringRef n = f.getName();
    if (!n.starts_with("__kraftwerk_") || n == "__kraftwerk_call_state")
      continue;
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", &f));
    llvm::Type *ret = f.getReturnType();
    auto wide = [&](llvm::Value *v, unsigned sh) {
      return b.CreateShl(b.CreateZExt(v, ret), sh);
    };
    if (n == "__kraftwerk_cpuid") {
      auto *sty = llvm::StructType::get(ctx, {i32, i32, i32, i32});
      auto *ia = llvm::InlineAsm::get(
          llvm::FunctionType::get(sty, {i32, i32}, false), "cpuid",
          "={ax},={bx},={cx},={dx},{ax},{cx},~{dirflag},~{fpsr},~{flags}",
          true);
      llvm::Value *r = b.CreateCall(ia, {f.getArg(0), f.getArg(1)});
      llvm::Value *v = wide(b.CreateExtractValue(r, 0), 0);
      v = b.CreateOr(v, wide(b.CreateExtractValue(r, 1), 32));
      v = b.CreateOr(v, wide(b.CreateExtractValue(r, 2), 64));
      v = b.CreateOr(v, wide(b.CreateExtractValue(r, 3), 96));
      b.CreateRet(v);
    } else if (n == "__kraftwerk_xgetbv" || n == "__kraftwerk_rdtsc") {
      bool xg = n == "__kraftwerk_xgetbv";
      auto *sty = llvm::StructType::get(ctx, {i32, i32});
      std::vector<llvm::Type *> args;
      if (xg)
        args.push_back(i32);
      auto *ia = llvm::InlineAsm::get(
          llvm::FunctionType::get(sty, args, false), xg ? "xgetbv" : "rdtsc",
          xg ? "={ax},={dx},{cx},~{dirflag},~{fpsr},~{flags}"
             : "={ax},={dx},~{dirflag},~{fpsr},~{flags}",
          true);
      llvm::Value *r = xg ? b.CreateCall(ia, {f.getArg(0)}) : b.CreateCall(ia);
      llvm::Value *lo = b.CreateZExt(b.CreateExtractValue(r, 0), i64);
      llvm::Value *hi = b.CreateZExt(b.CreateExtractValue(r, 1), i64);
      b.CreateRet(b.CreateOr(lo, b.CreateShl(hi, 32)));
    } else if (n.starts_with("__kraftwerk_rdrand") ||
               n.starts_with("__kraftwerk_rdseed")) {
      unsigned w = ret->getIntegerBitWidth() - 1;
      llvm::Type *vt = llvm::Type::getIntNTy(ctx, w);
      auto *sty = llvm::StructType::get(ctx, {vt, llvm::Type::getInt8Ty(ctx)});
      std::string mnem = n.contains("rdrand") ? "rdrand" : "rdseed";
      auto *ia = llvm::InlineAsm::get(
          llvm::FunctionType::get(sty, {}, false), mnem + " $0\n\tsetc $1",
          "=r,=r,~{dirflag},~{fpsr},~{flags}", true);
      llvm::Value *r = b.CreateCall(ia);
      llvm::Value *v = b.CreateZExt(b.CreateExtractValue(r, 0), ret);
      llvm::Value *cf = b.CreateZExt(b.CreateExtractValue(r, 1), ret);
      b.CreateRet(b.CreateOr(v, b.CreateShl(cf, w)));
    } else {
      // Unknown hook: trap.
      b.CreateIntrinsic(llvm::Intrinsic::trap, llvm::ArrayRef<llvm::Type *>{}, llvm::ArrayRef<llvm::Value *>{});
      b.CreateUnreachable();
    }
    f.setLinkage(llvm::GlobalValue::InternalLinkage);
  }
}

/// 128-bit divisions by a 64-bit value become div/idiv (the backend would
/// call __udivti3 & co., which a patch cannot link).
unsigned lowerWideDivisions(llvm::Module &m) {
  llvm::LLVMContext &ctx = m.getContext();
  llvm::Type *i64 = llvm::Type::getInt64Ty(ctx);
  llvm::Type *i128 = llvm::Type::getInt128Ty(ctx);
  std::vector<llvm::BinaryOperator *> divs;
  for (llvm::Function &f : m)
    for (llvm::Instruction &i : llvm::instructions(f))
      if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(&i))
        if (bo->getType() == i128 &&
            (bo->getOpcode() == llvm::Instruction::UDiv ||
             bo->getOpcode() == llvm::Instruction::URem ||
             bo->getOpcode() == llvm::Instruction::SDiv ||
             bo->getOpcode() == llvm::Instruction::SRem))
          divs.push_back(bo);
  unsigned done = 0;
  for (llvm::BinaryOperator *bo : divs) {
    bool sign = bo->getOpcode() == llvm::Instruction::SDiv ||
                bo->getOpcode() == llvm::Instruction::SRem;
    bool rem = bo->getOpcode() == llvm::Instruction::URem ||
               bo->getOpcode() == llvm::Instruction::SRem;
    llvm::IRBuilder<> b(bo);
    // The divisor as a 64-bit value: an extension from i64, a constant that
    // fits, or a select of those (the lifter's guard against dividing by
    // zero: select(d == 0, 1, ext d)).
    std::function<llvm::Value *(llvm::Value *, int)> as64 =
        [&](llvm::Value *d, int depth) -> llvm::Value * {
      if (auto *c = llvm::dyn_cast<llvm::CastInst>(d))
        if ((sign ? llvm::isa<llvm::SExtInst>(c) : llvm::isa<llvm::ZExtInst>(c)) &&
            c->getSrcTy() == i64)
          return c->getOperand(0);
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(d))
        if (sign ? k->getValue().isSignedIntN(64) : k->getValue().isIntN(64))
          return llvm::ConstantInt::get(i64, k->getValue().trunc(64));
      if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(d); sel && depth < 4) {
        llvm::Value *t = as64(sel->getTrueValue(), depth + 1);
        llvm::Value *f = t ? as64(sel->getFalseValue(), depth + 1) : nullptr;
        if (t && f)
          return b.CreateSelect(sel->getCondition(), t, f);
      }
      return nullptr;
    };
    llvm::Value *d64 = as64(bo->getOperand(1), 0);
    if (!d64)
      continue;
    llvm::Value *x = bo->getOperand(0);
    llvm::Value *lo = b.CreateTrunc(x, i64);
    llvm::Value *hi = b.CreateTrunc(b.CreateLShr(x, 64), i64);
    auto *sty = llvm::StructType::get(ctx, {i64, i64});
    auto *ia = llvm::InlineAsm::get(
        llvm::FunctionType::get(sty, {i64, i64, i64}, false),
        sign ? "idivq $4" : "divq $4",
        "={ax},={dx},{ax},{dx},r,~{dirflag},~{fpsr},~{flags}", true);
    llvm::Value *r = b.CreateCall(ia, {lo, hi, d64});
    llvm::Value *v = b.CreateExtractValue(r, rem ? 1 : 0);
    v = sign ? b.CreateSExt(v, i128) : b.CreateZExt(v, i128);
    bo->replaceAllUsesWith(v);
    bo->eraseFromParent();
    ++done;
  }
  return done;
}

std::unique_ptr<llvm::TargetMachine> patchTargetMachine(std::string &err) {
  initializeLiftPipeline();
  llvm::Triple triple(kTriple);
  const llvm::Target *t = llvm::TargetRegistry::lookupTarget(triple, err);
  if (!t)
    return nullptr;
  llvm::TargetOptions to;
  return std::unique_ptr<llvm::TargetMachine>(t->createTargetMachine(
      triple, "x86-64", "", to, llvm::Reloc::PIC_, llvm::CodeModel::Small,
      llvm::CodeGenOptLevel::Default));
}

/// Enable non-AVX ISA extensions on functions that call target intrinsics
/// (e.g. llvm.x86.aesni.*, llvm.x86.sse42.*) so baseline x86-64 selection does
/// not abort while still keeping AVX/YMM disabled.
void addIntrinsicTargetFeatures(llvm::Module &m) {
  for (llvm::Function &f : m) {
    if (f.isDeclaration())
      continue;
    bool needAes = false, needSse42 = false, needPclmul = false, needSha = false;
    for (llvm::BasicBlock &bb : f) {
      for (llvm::Instruction &i : bb) {
        auto *call = llvm::dyn_cast<llvm::CallBase>(&i);
        if (!call)
          continue;
        llvm::Function *callee = call->getCalledFunction();
        if (!callee)
          continue;
        llvm::StringRef n = callee->getName();
        if (n.starts_with("llvm.x86.aesni."))
          needAes = true;
        else if (n.starts_with("llvm.x86.sse42."))
          needSse42 = true;
        else if (n.starts_with("llvm.x86.pclmul"))
          needPclmul = true;
        else if (n.starts_with("llvm.x86.sha"))
          needSha = true;
      }
    }
    if (!needAes && !needSse42 && !needPclmul && !needSha)
      continue;
    std::string feats;
    auto add = [&](const char *s) {
      if (!feats.empty())
        feats += ',';
      feats += s;
    };
    if (needAes)
      add("+aes");
    if (needSse42)
      add("+sse4.2");
    if (needPclmul)
      add("+pclmul");
    if (needSha)
      add("+sha");
    if (f.hasFnAttribute("target-features")) {
      std::string prev = f.getFnAttribute("target-features").getValueAsString().str();
      if (!prev.empty())
        feats = prev + "," + feats;
    }
    f.addFnAttr("target-features", feats);
  }
}

void optimize(llvm::Module &m, llvm::TargetMachine &tm) {
  llvm::LoopAnalysisManager lam;
  llvm::FunctionAnalysisManager fam;
  llvm::CGSCCAnalysisManager cgam;
  llvm::ModuleAnalysisManager mam;
  llvm::PassBuilder pb(&tm);
  pb.registerModuleAnalyses(mam);
  pb.registerCGSCCAnalyses(cgam);
  pb.registerFunctionAnalyses(fam);
  pb.registerLoopAnalyses(lam);
  pb.crossRegisterProxies(lam, fam, cgam, mam);
  pb.buildPerModuleDefaultPipeline(llvm::OptimizationLevel::O2).run(m, mam);
}

//===--- Building the module ---------------------------------------------===//

struct Built {
  std::unique_ptr<llvm::LLVMContext> ctx;
  std::unique_ptr<llvm::Module> mod;
  std::unique_ptr<llvm::TargetMachine> tm;
  std::vector<PatchedFunction> funcs;
  std::vector<uint64_t> lifted; // functions in the module
  /// Functions whose lifted code may continue in their own original body
  /// (exits to code that could not be lifted): never wiped.
  std::set<uint64_t> exitsIntoSelf;
  std::vector<std::string> notes;
};

/// Inputs of the upper YMM halves must pass straight through: the runtime
/// does not save or restore them (and the compiled code never uses AVX).
/// The one exception is zero, which VEX code and vzeroupper leave behind (an
/// AVX path of a library routine the function reaches): the patched code
/// leaves the halves unchanged instead. They are volatile in both calling
/// conventions and compiled code never reads upper halves it did not write;
/// `zeroed` reports that it happened.
bool ymmhPassThrough(func::FuncOp fn, bool &zeroed) {
  using namespace x86;
  Block &entry = fn.front();
  // Backward: every ymmh value leaving the function (returns, calls,
  // exits) is an incoming ymmh value, a call's ymmh result, or a merge of
  // those, at the same position.
  llvm::DenseSet<Value> visiting;
  std::function<bool(Value, unsigned)> ok = [&](Value v, unsigned idx) -> bool {
    if (v == entry.getArgument(idx))
      return true;
    if (matchPattern(v, m_Zero())) {
      zeroed = true;
      return true;
    }
    if (!visiting.insert(v).second)
      return true; // a loop through merges: decided by the other inputs
    if (auto call = v.getDefiningOp<mach::CallOp>())
      return call.getArgs().size() == kNumStateValues &&
             cast<OpResult>(v).getResultNumber() == idx &&
             ok(call.getArgs()[idx], idx);
    if (auto arg = dyn_cast<BlockArgument>(v); arg && arg.getOwner() != &entry) {
      for (auto it = arg.getOwner()->pred_begin();
           it != arg.getOwner()->pred_end(); ++it) {
        auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
        if (!br)
          return false;
        Value in = br.getSuccessorOperands(it.getSuccessorIndex())[arg.getArgNumber()];
        if (!in || !ok(in, idx))
          return false;
      }
      return true;
    }
    return false;
  };
  bool good = true;
  fn.walk([&](Operation *op) {
    ValueRange state;
    if (auto r = dyn_cast<func::ReturnOp>(op))
      state = r.getOperands();
    else if (auto c = dyn_cast<mach::CallOp>(op))
      state = c.getArgs();
    else if (auto j = dyn_cast<mach::JumpIndirectOp>(op))
      state = j.getState();
    else
      return;
    if (state.size() != kNumStateValues)
      return;
    for (unsigned i = kYmmhIdx0; i < kYmmhIdx0 + kNumYMMHs; ++i) {
      visiting.clear();
      if (!ok(state[i], i))
        good = false;
    }
  });
  // Forward: nothing computes with them (VEX code would).
  llvm::DenseSet<Value> seen;
  llvm::SmallVector<Value> work;
  for (unsigned i = kYmmhIdx0; i < kYmmhIdx0 + kNumYMMHs; ++i)
    work.push_back(entry.getArgument(i));
  fn.walk([&](mach::CallOp c) {
    if (c.getNumResults() == kNumStateValues)
      for (unsigned i = kYmmhIdx0; i < kYmmhIdx0 + kNumYMMHs; ++i)
        work.push_back(c.getResult(i));
  });
  while (!work.empty() && good) {
    Value v = work.pop_back_val();
    if (!seen.insert(v).second)
      continue;
    for (OpOperand &use : v.getUses()) {
      Operation *u = use.getOwner();
      if (isa<func::ReturnOp, mach::CallOp, mach::JumpIndirectOp>(u))
        continue;
      if (auto br = dyn_cast<BranchOpInterface>(u)) {
        for (unsigned s = 0; s < u->getNumSuccessors(); ++s) {
          OperandRange fwd = br.getSuccessorOperands(s).getForwardedOperands();
          if (fwd.empty())
            continue;
          unsigned n = use.getOperandNumber();
          if (n >= fwd.getBeginOperandIndex() &&
              n < fwd.getBeginOperandIndex() + fwd.size())
            work.push_back(u->getSuccessor(s)->getArgument(
                br.getSuccessorOperands(s).getProducedOperandCount() +
                n - fwd.getBeginOperandIndex()));
        }
        continue;
      }
      good = false;
    }
  }
  return good;
}

bool buildModule(Session &session, const PatchOptions &opts, uint64_t base,
                 uint64_t imageSize, Built &out, std::string &error,
                 const std::atomic<bool> *cancel) {
  const BinaryImage &image = session.originalImage();
  MLIRContext ctx(MLIRContext::Threading::DISABLED);
  ctx.loadDialect<mach::MachDialect, arith::ArithDialect, math::MathDialect,
                  cf::ControlFlowDialect, func::FuncDialect,
                  LLVM::LLVMDialect>();
  registerBuiltinDialectTranslation(ctx);
  registerLLVMDialectTranslation(ctx);
  std::string diag;
  ScopedDiagnosticHandler handler(&ctx, [&](Diagnostic &d) {
    if (d.getSeverity() == DiagnosticSeverity::Error && diag.empty())
      diag = d.str();
    return success();
  });
  OwningOpRef<ModuleOp> module = ModuleOp::create(UnknownLoc::get(&ctx));
  OpBuilder top(&ctx);
  top.setInsertionPointToEnd(module->getBody());
  auto exitFn = func::FuncOp::create(
      top, UnknownLoc::get(&ctx), "__kw_exit",
      top.getFunctionType({top.getI64Type()}, {}));
  exitFn.setPrivate();

  std::set<uint64_t> seenFns;
  for (uint64_t a : opts.functions) {
    if (cancel && cancel->load())
      return error = "cancelled", false;
    if (!seenFns.insert(a).second)
      continue;
    PatchedFunction pf;
    pf.addr = a;
    pf.name = session.displayName(a);
    auto skip = [&](const std::string &why) {
      pf.status = "skipped: " + why;
      out.funcs.push_back(pf);
    };
    if (!image.isExecutable(a)) {
      skip("not in executable code");
      continue;
    }
    // The 5-byte jmp at the entry must not cut through a jump target.
    bool cut = false;
    for (uint64_t k = 1; k < 5; ++k)
      if (!session.xrefsTo(a + k).empty())
        cut = true;
    if (cut) {
      skip("something jumps into the first 5 bytes");
      continue;
    }
    diag.clear();
    x86::LiftOptions lo;
    lo.emitStateWrapper = true;
    x86::ResolveOptions ro;
    ro.cancel = cancel;
    std::string name = "kw_f_" + hexs(a);
    auto fn = opts.resolve
                  ? x86::liftFunctionResolved(*module, image, a, name, lo, ro)
                  : [&]() {
                      lo.stubUntranslatable = true;
                      return x86::liftFunction(*module, image, a, name, lo);
                    }();
    if (failed(fn)) {
      pf.status = "failed: " + (diag.empty() ? std::string("lift failed") : diag);
      out.funcs.push_back(pf);
      // Remove whatever was created.
      if (auto f = module->lookupSymbol<func::FuncOp>(name))
        f.erase();
      if (auto w = module->lookupSymbol<func::FuncOp>(name + ".state"))
        w.erase();
      continue;
    }
    pf.status = "lifted";
    out.funcs.push_back(pf);
  }

  PassManager pm(&ctx);
  pm.addPass(createCanonicalizerPass());
  pm.addPass(createCSEPass());
  pm.addNestedPass<func::FuncOp>(x86::createFoldImageLoadsPass(image));
  pm.addPass(createCanonicalizerPass());
  pm.addPass(createCSEPass());
  if (failed(pm.run(*module)))
    return error = "simplification failed: " + diag, false;

  // Checks and exits.
  for (PatchedFunction &pf : out.funcs) {
    if (pf.status != "lifted")
      continue;
    std::string name = "kw_f_" + hexs(pf.addr);
    auto fn = module->lookupSymbol<func::FuncOp>(name);
    bool zeroed = false;
    if (!fn || !ymmhPassThrough(fn, zeroed)) {
      pf.status = "skipped: uses the upper halves of YMM registers (AVX "
                  "state is not carried yet)";
      if (fn)
        fn.erase();
      if (auto w = module->lookupSymbol<func::FuncOp>(name + ".state"))
        w.erase();
      continue;
    }
    if (zeroed)
      out.notes.push_back(formatv("{0}: reaches VEX code that zeroes upper YMM "
                                  "halves; the patched code leaves them unchanged",
                                  hexs(pf.addr)).str());
    std::vector<mach::JumpIndirectOp> exits;
    fn.walk([&](mach::JumpIndirectOp j) { exits.push_back(j); });
    FunctionExtent ext = session.disassembler().walk(image, pf.addr, 20000);
    for (mach::JumpIndirectOp j : exits) {
      IntegerAttr k;
      bool external = false;
      if (j->getAttr("kraftwerk.import"))
        external = true;
      else if (matchPattern(j.getTarget(), m_Constant(&k))) {
        uint64_t t = k.getValue().getZExtValue();
        external = t != pf.addr && !ext.instructions.count(t) &&
                   (t < pf.addr || t >= ext.end);
      }
      if (!external)
        out.exitsIntoSelf.insert(pf.addr);
    }
    for (mach::JumpIndirectOp j : exits) {
      OpBuilder b(j);
      func::CallOp::create(b, j.getLoc(), exitFn, ValueRange{j.getTarget()});
      func::ReturnOp::create(b, j.getLoc(), j.getState());
      j.erase();
    }
    out.lifted.push_back(pf.addr);
  }
  if (out.lifted.empty())
    return error = "no function could be prepared", false;

  PassManager lower(&ctx);
  ConvertMachToLLVMOptions lowerOpts;
  lowerOpts.callBridge = true;
  lower.addPass(createConvertMachToLLVM(lowerOpts));
  if (failed(lower.run(*module)))
    return error = "lowering failed: " + diag, false;

  out.ctx = std::make_unique<llvm::LLVMContext>();
  out.mod = translateModuleToLLVMIR(*module, *out.ctx, "kraftwerk-patch");
  if (!out.mod)
    return error = "translation to LLVM IR failed: " + diag, false;
  std::string tmErr;
  out.tm = patchTargetMachine(tmErr);
  if (!out.tm)
    return error = "no x86-64 target machine: " + tmErr, false;
  llvm::Module &m = *out.mod;
  m.setTargetTriple(llvm::Triple(kTriple));
  m.setDataLayout(out.tm->createDataLayout());

  // Names the runtime refers to; everything else is internal.
  std::vector<llvm::GlobalValue *> keep;
  for (llvm::Function &f : m) {
    if (f.isDeclaration())
      continue;
    llvm::StringRef n = f.getName();
    if (n.starts_with("kw_f_") && n.ends_with(".state")) {
      std::string hex = n.drop_front(5).drop_back(6).str();
      f.setName("kw_s_" + hex);
      f.setLinkage(llvm::GlobalValue::ExternalLinkage);
      f.setDSOLocal(true);
      keep.push_back(&f);
    } else {
      f.setLinkage(llvm::GlobalValue::InternalLinkage);
    }
  }
  llvm::appendToUsed(m, keep);
  for (llvm::Function &f : m)
    if (f.isDeclaration() && (f.getName() == "__kw_exit" ||
                              f.getName() == "__kraftwerk_call_state"))
      f.setDSOLocal(true);
  rebaseConstants(m, base, imageSize);
  defineIntrinsics(m);
  lowerWideDivisions(m);
  addIntrinsicTargetFeatures(m);
  m.setModuleInlineAsm(runtimeAsm(out.lifted, opts.stackGapKB * 1024));
  {
    std::string v;
    llvm::raw_string_ostream os(v);
    if (llvm::verifyModule(m, &os))
      return error = "invalid module: " + v.substr(0, 2000), false;
  }
  return true;
}

//===--- Linking the object into a new section ----------------------------===//

struct Linked {
  std::vector<uint8_t> bytes;
  std::map<std::string, uint32_t> symbols; // name -> RVA
  bool writable = false;
};

bool linkObject(llvm::StringRef obj, uint32_t sectionRva, Linked &out,
                std::string &error) {
  auto file = llvm::object::ObjectFile::createObjectFile(
      llvm::MemoryBufferRef(obj, "patch.obj"));
  if (!file)
    return error = llvm::toString(file.takeError()), false;
  auto *coff = llvm::dyn_cast<llvm::object::COFFObjectFile>(file->get());
  if (!coff)
    return error = "not a COFF object", false;
  auto include = [](llvm::StringRef n) {
    return n.starts_with(".text") || n.starts_with(".rdata") ||
           n.starts_with(".data") || n.starts_with(".bss");
  };
  std::map<uint64_t, uint32_t> secRva; // section index -> RVA
  std::map<uint64_t, size_t> secOff;   // section index -> offset in bytes
  for (const llvm::object::SectionRef &sec : coff->sections()) {
    auto name = sec.getName();
    if (!name) {
      llvm::consumeError(name.takeError());
      continue;
    }
    if (!include(*name))
      continue;
    uint64_t align = std::max<uint64_t>(sec.getAlignment().value(), 1);
    size_t off = alignUp(out.bytes.size(), align);
    out.bytes.resize(off, 0xcc);
    if (sec.isBSS()) {
      out.bytes.resize(off + sec.getSize(), 0);
    } else {
      auto data = sec.getContents();
      if (!data)
        return error = llvm::toString(data.takeError()), false;
      out.bytes.insert(out.bytes.end(), data->begin(), data->end());
    }
    if (name->starts_with(".data") || name->starts_with(".bss"))
      out.writable = true;
    secRva[sec.getIndex()] = sectionRva + uint32_t(off);
    secOff[sec.getIndex()] = off;
  }
  auto symbolRva = [&](const llvm::object::SymbolRef &sym,
                       std::string &name) -> std::optional<uint32_t> {
    auto n = sym.getName();
    name = n ? n->str() : std::string("?");
    if (!n)
      llvm::consumeError(n.takeError());
    llvm::object::COFFSymbolRef cs = coff->getCOFFSymbol(sym);
    int32_t secNum = cs.getSectionNumber();
    if (secNum > 0) {
      auto it = secRva.find(uint64_t(secNum - 1));
      if (it == secRva.end())
        return std::nullopt;
      return it->second + cs.getValue();
    }
    if (name == "__kw_image_base")
      return 0u;
    return std::nullopt;
  };
  for (const llvm::object::SymbolRef &sym : coff->symbols()) {
    std::string name;
    if (auto rva = symbolRva(sym, name))
      out.symbols[name] = *rva;
  }
  std::set<std::string> unresolved;
  for (const llvm::object::SectionRef &sec : coff->sections()) {
    auto it = secOff.find(sec.getIndex());
    if (it == secOff.end())
      continue;
    for (const llvm::object::RelocationRef &r : sec.relocations()) {
      std::string name;
      auto symIt = r.getSymbol();
      std::optional<uint32_t> s = symbolRva(*symIt, name);
      if (!s) {
        unresolved.insert(name);
        continue;
      }
      size_t at = it->second + r.getOffset();
      uint32_t p = secRva[sec.getIndex()] + uint32_t(r.getOffset());
      uint64_t type = r.getType();
      using namespace llvm::COFF;
      if (type == IMAGE_REL_AMD64_ADDR32NB) {
        uint32_t a;
        std::memcpy(&a, out.bytes.data() + at, 4);
        uint32_t v = *s + a;
        std::memcpy(out.bytes.data() + at, &v, 4);
      } else if (type >= IMAGE_REL_AMD64_REL32 &&
                 type <= IMAGE_REL_AMD64_REL32_5) {
        int32_t a;
        std::memcpy(&a, out.bytes.data() + at, 4);
        int64_t v = int64_t(*s) + a - int64_t(p + 4 + (type - IMAGE_REL_AMD64_REL32));
        int32_t v32 = int32_t(v);
        std::memcpy(out.bytes.data() + at, &v32, 4);
      } else {
        return error = formatv("relocation type {0} against {1} is not "
                               "supported (absolute address)",
                               type, name)
                           .str(),
               false;
      }
    }
  }
  if (!unresolved.empty()) {
    error = "unresolved symbols:";
    for (auto &n : unresolved)
      error += " " + n;
    return false;
  }
  return true;
}

//===--- Verification -----------------------------------------------------===//

std::string compareRuns(const EmulateResult &a, const EmulateResult &b,
                        const BinaryImage &image) {
  // Both crash on unmapped memory (the compiled code may order independent
  // accesses differently, or turn a read-modify-write into one access).
  if (!a.returned && !b.returned &&
      llvm::StringRef(a.stopReason).starts_with("unmapped") &&
      llvm::StringRef(b.stopReason).starts_with("unmapped"))
    return a.apiLog == b.apiLog ? "" : "different API calls before the fault";
  if (a.stopReason != b.stopReason)
    return "stop: original '" + a.stopReason + "', patched '" + b.stopReason + "'";
  // Both stopped the same way (a fault at the same address, an unknown
  // API): registers at that point come from different instructions.
  if (!a.returned)
    return a.apiLog == b.apiLog ? "" : "different API calls before the stop";
  for (unsigned i = 0; i < a.regs.size() && i < b.regs.size(); ++i) {
    if (a.regs[i].first == "rip")
      continue;
    uint64_t va = a.regs[i].second, vb = b.regs[i].second;
    if (a.regs[i].first == "rflags") {
      va &= 0x8d5;
      vb &= 0x8d5;
    }
    if (va != vb)
      return formatv("{0}: original {1:x}, patched {2:x}", a.regs[i].first, va, vb)
          .str();
  }
  if (a.apiLog != b.apiLog)
    return "different API calls";
  // Memory outside the stack, ignoring the TEB (the runtime's record
  // pointer lives there and is restored).
  auto filtered = [](const EmulateResult &r) {
    std::map<uint64_t, std::vector<uint8_t>> m;
    for (auto &w : r.writes) {
      if (w.addr >= 0x0000700000200000ull && w.addr < 0x0000700000210000ull)
        continue;
      for (uint64_t k = 0; k < w.bytes.size(); ++k)
        m[w.addr + k] = {w.bytes[k]};
    }
    return m;
  };
  // Compare final contents: an address one side did not write still holds
  // its initial value (the optimizer may drop a store of the value that is
  // already there).
  auto ma = filtered(a), mb = filtered(b);
  auto initial = [&](uint64_t addr) -> uint8_t {
    auto bytes = image.bytesAt(addr);
    return bytes.empty() ? 0 : bytes[0];
  };
  auto finalOf = [&](const std::map<uint64_t, std::vector<uint8_t>> &m,
                     uint64_t addr) {
    auto it = m.find(addr);
    return it == m.end() ? initial(addr) : it->second[0];
  };
  std::set<uint64_t> addrs;
  for (auto &[addr, v] : ma)
    addrs.insert(addr);
  for (auto &[addr, v] : mb)
    addrs.insert(addr);
  for (uint64_t addr : addrs)
    if (finalOf(ma, addr) != finalOf(mb, addr))
      return formatv("memory at {0:x} differs", addr).str();
  return "";
}

} // namespace

std::string service::exportPatchIR(Session &session, const PatchOptions &opts,
                                   std::string &error) {
  if (!session.isPE() || session.isAArch64()) {
    error = "only x86-64 PE images can be patched so far";
    return "";
  }
  const BinaryImage &img = session.originalImage();
  uint64_t base = img.segments().empty() ? 0 : img.segments().front().addr & ~0xFFFFull;
  uint64_t end = base;
  for (auto &s : img.segments())
    end = std::max<uint64_t>(end, s.addr + s.bytes.size());
  Built b;
  if (!buildModule(session, opts, base, end - base, b, error, nullptr))
    return "";
  std::string text;
  llvm::raw_string_ostream os(text);
  os << "; Kraftwerk patch module: " << b.lifted.size()
     << " functions in exact mode\n";
  for (auto &pf : b.funcs)
    os << ";   " << formatv("{0:x}", pf.addr) << " " << pf.name << ": "
       << pf.status << "\n";
  b.mod->print(os, nullptr);
  return text;
}

PatchResult service::buildPatchedBinary(Session &session,
                                        const PatchOptions &opts,
                                        const std::atomic<bool> *cancel) {
  auto t0 = std::chrono::steady_clock::now();
  PatchResult res;
  auto finish = [&]() -> PatchResult & {
    res.seconds = std::chrono::duration<double>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
    return res;
  };
  if (!session.isPE() || session.isAArch64()) {
    res.error = "only x86-64 PE images can be patched so far";
    return finish();
  }
  auto buf = llvm::MemoryBuffer::getFile(session.path(), false, false);
  if (!buf) {
    res.error = "cannot read " + session.path();
    return finish();
  }
  std::vector<uint8_t> file((*buf)->getBuffer().begin(),
                            (*buf)->getBuffer().end());
  PEInfo pe;
  if (!pe.parse(file, res.error))
    return finish();

  Built b;
  if (!buildModule(session, opts, pe.imageBase, pe.sizeOfImage, b, res.error,
                   cancel)) {
    res.functions = b.funcs;
    return finish();
  }
  res.functions = b.funcs;
  res.notes.insert(res.notes.end(), b.notes.begin(), b.notes.end());
  optimize(*b.mod, *b.tm);
  lowerWideDivisions(*b.mod);

  // Object code.
  llvm::SmallString<0> obj;
  {
    llvm::raw_svector_ostream os(obj);
    llvm::legacy::PassManager pm;
    if (b.tm->addPassesToEmitFile(pm, os, nullptr,
                                  llvm::CodeGenFileType::ObjectFile)) {
      res.error = "cannot emit an object file";
      return finish();
    }
    pm.run(*b.mod);
  }

  // New section after the last one.
  uint32_t lastEnd = 0;
  for (auto &s : pe.secs)
    lastEnd = std::max(lastEnd, s.va + std::max(s.vsize, s.rawSize));
  uint32_t secRva = uint32_t(alignUp(lastEnd, pe.sectionAlign));
  Linked linked;
  if (!linkObject(obj, secRva, linked, res.error))
    return finish();
  size_t hdrEnd = pe.secTableOff + 40 * (pe.numSections + 1);
  uint32_t firstRaw = ~0u;
  for (auto &s : pe.secs)
    if (s.rawSize)
      firstRaw = std::min(firstRaw, s.rawPtr);
  if (hdrEnd > pe.sizeOfHeaders || hdrEnd > firstRaw) {
    res.error = "no room for another section header";
    return finish();
  }
  uint32_t rawPtr = uint32_t(alignUp(file.size(), pe.fileAlign));
  uint32_t rawSize = uint32_t(alignUp(linked.bytes.size(), pe.fileAlign));
  uint32_t vsize = uint32_t(linked.bytes.size());

  // Entry patches.
  for (PatchedFunction &pf : res.functions) {
    if (pf.status != "lifted")
      continue;
    auto sym = linked.symbols.find("__kw_tramp_" + hexs(pf.addr));
    auto off = pe.fileOffset(uint32_t(pf.addr - pe.imageBase));
    if (sym == linked.symbols.end() || !off || *off + 5 > file.size()) {
      pf.status = "failed: no trampoline or entry not in the file";
      continue;
    }
    uint32_t entryRva = uint32_t(pf.addr - pe.imageBase);
    int32_t rel = int32_t(int64_t(sym->second) - int64_t(entryRva + 5));
    file[*off] = 0xe9;
    std::memcpy(file.data() + *off + 1, &rel, 4);
    pf.trampoline = pe.imageBase + sym->second;
    pf.patched = true;
    pf.status = "patched";
    if (opts.wipeOriginal) {
      FunctionExtent ext =
          session.disassembler().walk(session.originalImage(), pf.addr, 20000);
      bool shared = false;
      for (uint64_t ia : ext.instructions) {
        if (ia == pf.addr)
          continue;
        for (const Xref &x : session.xrefsTo(ia))
          if (!ext.instructions.count(x.from))
            shared = true;
      }
      if (b.exitsIntoSelf.count(pf.addr))
        shared = true;
      if (!shared && !ext.truncated) {
        for (uint64_t ia : ext.instructions) {
          Insn in = session.disassembler().decode(session.originalImage(), ia);
          for (unsigned k = 0; k < in.length; ++k) {
            uint64_t a = ia + k;
            if (a < pf.addr + 5)
              continue;
            if (auto o = pe.fileOffset(uint32_t(a - pe.imageBase)))
              file[*o] = 0xcc;
          }
        }
        pf.wiped = true;
      }
    }
  }

  // Section header, sizes, checksum; the signature no longer matches.
  size_t sh = pe.secTableOff + 40 * pe.numSections;
  std::memset(file.data() + sh, 0, 40);
  std::memcpy(file.data() + sh, ".kwtext", 7);
  wr<uint32_t>(file, sh + 8, vsize);
  wr<uint32_t>(file, sh + 12, secRva);
  wr<uint32_t>(file, sh + 16, rawSize);
  wr<uint32_t>(file, sh + 20, rawPtr);
  uint32_t ch = 0x00000020 | 0x20000000 | 0x40000000; // code, exec, read
  if (linked.writable)
    ch |= 0x80000000;
  wr<uint32_t>(file, sh + 36, ch);
  wr<uint16_t>(file, pe.coffOff + 2, uint16_t(pe.numSections + 1));
  wr<uint32_t>(file, pe.optOff + 56,
               uint32_t(alignUp(secRva + vsize, pe.sectionAlign)));
  uint32_t numDirs = rd<uint32_t>(file, pe.optOff + 108);
  if (numDirs > 4 && rd<uint32_t>(file, pe.optOff + 112 + 8 * 4)) {
    wr<uint64_t>(file, pe.optOff + 112 + 8 * 4, 0);
    res.notes.push_back("the Authenticode signature was removed (it no "
                        "longer matches)");
  }
  file.resize(rawPtr, 0);
  file.insert(file.end(), linked.bytes.begin(), linked.bytes.end());
  file.resize(rawPtr + rawSize, 0);
  wr<uint32_t>(file, pe.optOff + 64, 0);
  wr<uint32_t>(file, pe.optOff + 64, peChecksum(file, pe.optOff + 64));

  // Output.
  std::string outPath = opts.output;
  if (outPath.empty()) {
    llvm::SmallString<256> p(session.path());
    std::string ext = llvm::sys::path::extension(p).str();
    llvm::sys::path::replace_extension(p, "");
    outPath = (p + ".kraftwerk" + ext).str();
  }
  {
    std::error_code ec;
    llvm::raw_fd_ostream os(outPath, ec);
    if (ec) {
      res.error = "cannot write " + outPath + ": " + ec.message();
      return finish();
    }
    os.write(reinterpret_cast<const char *>(file.data()), file.size());
  }
  res.output = outPath;
  res.sectionAddr = pe.imageBase + secRva;
  res.sectionSize = vsize;
  res.notes.push_back(formatv("new section .kwtext at {0:x}, {1} bytes",
                              res.sectionAddr, vsize)
                          .str());

  // Verification in the emulator.
  if (opts.verify && !haveEmulator()) {
    res.notes.push_back("not verified: this build has no emulator");
  } else if (opts.verify) {
    auto patched = BinaryImage::load(outPath);
    if (!patched) {
      res.notes.push_back("verification skipped: cannot load the output: " +
                          llvm::toString(patched.takeError()));
    } else {
      std::mt19937_64 rng(0x6b77);
      for (PatchedFunction &pf : res.functions) {
        if (!pf.patched)
          continue;
        if (cancel && cancel->load())
          break;
        unsigned passed = 0, inconclusive = 0, faults = 0;
        std::string mismatch;
        for (unsigned t = 0; t < opts.verifyTrials && mismatch.empty(); ++t) {
          EmulateRequest rq;
          rq.addr = pf.addr;
          rq.windows = true;
          for (unsigned k = 0; k < 4; ++k)
            rq.args.push_back(t % 2 ? EmulateRequest::scratch() + 0x1000 * k
                                    : rng() % 1000);
          rq.maxInstructions = 2'000'000;
          auto orig = emulateFunction(session.originalImage(), rq);
          rq.maxInstructions = 200'000'000;
          auto mine = emulateFunction(*patched, rq);
          if (!orig || !mine) {
            if (!orig)
              llvm::consumeError(orig.takeError());
            if (!mine)
              llvm::consumeError(mine.takeError());
            mismatch = "emulator setup failed";
            break;
          }
          if (orig->stopReason == "instruction limit") {
            ++inconclusive;
            continue;
          }
          std::string d = compareRuns(*orig, *mine, session.originalImage());
          if (!d.empty())
            mismatch = formatv("trial {0}: {1}", t + 1, d).str();
          else if (orig->returned)
            ++passed;
          else
            ++faults;
        }
        if (!mismatch.empty()) {
          pf.verification = "mismatch: " + mismatch;
        } else {
          pf.verification =
              formatv("ok ({0} returned{1}{2})", passed,
                      faults ? formatv(", {0} same stop", faults).str() : std::string(),
                      inconclusive ? formatv(", {0} inconclusive", inconclusive).str()
                                   : std::string())
                  .str();
          pf.verified = passed + faults > 0;
        }
      }
    }
  }
  res.ok = true;
  return finish();
}
