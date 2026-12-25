//===- ImageMemory.cpp - What a load reads from the binary ----------------===//

#include "kraftwerk/Target/X86/ImageMemory.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdlib>

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Target/Common/ArchState.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MathExtras.h"

using namespace mlir;
using namespace kraftwerk;

namespace {

/// Applies `f` to every value flowing into a block argument; false if a
/// predecessor is unknown or `f` fails.
bool forIncoming(BlockArgument arg, llvm::function_ref<bool(Value)> f) {
  Block *blk = arg.getOwner();
  if (blk->hasNoPredecessors())
    return false;
  for (auto it = blk->pred_begin(); it != blk->pred_end(); ++it) {
    auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
    if (!br)
      return false;
    Value in =
        br.getSuccessorOperands(it.getSuccessorIndex())[arg.getArgNumber()];
    if (!in || !f(in))
      return false;
  }
  return true;
}

/// sp at entry plus or minus constants (also through block arguments all of
/// whose incoming values are).
bool isStack(Value v, int spIdx, llvm::DenseSet<Value> &seen) {
  for (unsigned depth = 0; depth < 64; ++depth) {
    APInt k;
    if (auto add = v.getDefiningOp<arith::AddIOp>()) {
      if (matchPattern(add.getRhs(), m_ConstantInt(&k)))
        v = add.getLhs();
      else if (matchPattern(add.getLhs(), m_ConstantInt(&k)))
        v = add.getRhs();
      else
        return false;
      continue;
    }
    if (auto sub = v.getDefiningOp<arith::SubIOp>()) {
      if (!matchPattern(sub.getRhs(), m_ConstantInt(&k)))
        return false;
      v = sub.getLhs();
      continue;
    }
    auto arg = dyn_cast<BlockArgument>(v);
    if (!arg)
      return false;
    if (arg.getOwner()->isEntryBlock())
      return int(arg.getArgNumber()) == spIdx;
    if (!seen.insert(v).second)
      return true; // a cycle adds no other source
    return forIncoming(arg, [&](Value in) { return isStack(in, spIdx, seen); });
  }
  return false;
}

} // namespace

x86::ChainWrites x86::writesOn(Value mem) {
  ChainWrites w;
  int spIdx = -1;
  Region *r = mem.getParentRegion();
  if (auto fn = r ? r->getParentOfType<func::FuncOp>() : nullptr)
    if (const common::ArchInfo *ai = common::archOf(fn))
      spIdx = int(ai->spIdx);
  llvm::DenseSet<Value> seen;
  llvm::SmallVector<Value> work{mem};
  while (!work.empty()) {
    Value m = work.pop_back_val();
    if (!seen.insert(m).second)
      continue;
    if (auto arg = dyn_cast<BlockArgument>(m)) {
      if (arg.getOwner()->isEntryBlock())
        continue; // the image's memory
      if (!forIncoming(arg, [&](Value in) {
            work.push_back(in);
            return true;
          }))
        w.unknown = true;
      continue;
    }
    auto st = m.getDefiningOp<mach::StoreOp>();
    if (!st) {
      // A call, a system call, ...: unknown writes; continue through the
      // memory it was given, for the known ones before it.
      w.unknown = true;
      if (Operation *d = m.getDefiningOp())
        for (Value o : d->getOperands())
          if (isa<mach::MemType>(o.getType()))
            work.push_back(o);
      continue;
    }
    APInt k;
    unsigned bytes = (st.getValue().getType().getIntOrFloatBitWidth() + 7) / 8;
    if (matchPattern(st.getAddr(), m_ConstantInt(&k))) {
      w.ranges.push_back({k.getZExtValue(), k.getZExtValue() + bytes});
    } else {
      llvm::DenseSet<Value> stackSeen;
      if (!isStack(st.getAddr(), spIdx, stackSeen))
        w.unknown = true;
    }
    work.push_back(st.getMem());
  }
  return w;
}

llvm::ArrayRef<uint8_t> x86::imageBytes(const BinaryImage &image,
                                        const ChainWrites *writes,
                                        uint64_t addr, size_t size) {
  llvm::ArrayRef<uint8_t> bytes = image.readOnlyBytes(addr, size);
  if (!bytes.empty() || !writes || !image.isSnapshot() ||
      writes->mayWrite(addr, addr + size, image.isExecutable(addr)))
    return bytes;
  llvm::ArrayRef<uint8_t> out = image.mappedBytes(addr, size);
  // KRAFTWERK_DEBUG_SNAPSHOT=1: every read of writable memory a snapshot
  // lift relies on (address, size, value).
  static const bool debug = getenv("KRAFTWERK_DEBUG_SNAPSHOT") != nullptr;
  if (debug && !out.empty()) {
    uint64_t v = 0;
    for (size_t i = 0; i < size && i < 8; ++i)
      v |= uint64_t(out[i]) << (8 * i);
    llvm::errs() << "snapshot read " << llvm::format_hex(addr, 12) << " size "
                 << size << " = " << llvm::format_hex(v, 18)
                 << (writes && writes->unknown ? " (unknown writes ignored)" : "")
                 << "\n";
  }
  return out;
}

llvm::ArrayRef<uint8_t> x86::codeTableBytes(const BinaryImage &image,
                                            const ChainWrites &writes,
                                            uint64_t addr, size_t size) {
  if (image.arch() != BinaryImage::Arch::AArch64 ||
      image.protectionsMayChange() ||
      (size >= 8 && !image.isExecutable(addr)) ||
      writes.mayWrite(addr, addr + size, /*exact=*/true))
    return {};
  return image.mappedBytes(addr, size);
}

llvm::ArrayRef<uint8_t> x86::literalPoolBytes(const BinaryImage &image,
                                              mach::LoadOp ld, uint64_t addr,
                                              size_t size) {
  if (image.arch() != BinaryImage::Arch::AArch64)
    return {};
  auto loc = dyn_cast<NameLoc>(ld.getLoc());
  if (!loc)
    return {};
  llvm::StringRef name = loc.getName().getValue();
  uint64_t pc;
  if (!name.consume_front("0x") || name.getAsInteger(16, pc))
    return {};
  llvm::ArrayRef<uint8_t> code = image.mappedBytes(pc, 4);
  if (code.size() != 4)
    return {};
  uint32_t w = llvm::support::endian::read32le(code.data());
  // LDR (literal), general and SIMD&FP: opc 011 V 00 imm19 Rt.
  if ((w & 0x3b000000) != 0x18000000 ||
      pc + uint64_t(llvm::SignExtend64<19>((w >> 5) & 0x7ffff) * 4) != addr)
    return {};
  llvm::ArrayRef<uint8_t> bytes =
      codeTableBytes(image, writesOn(ld.getMem()), addr, size);
  if (llvm::all_of(bytes, [](uint8_t b) { return b == 0; }))
    return {};
  return bytes;
}
