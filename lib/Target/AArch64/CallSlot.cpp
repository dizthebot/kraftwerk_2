//===- CallSlot.cpp - The slot an AArch64 call goes through --------------===//

#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/AArch64/Decoder.h"

#include "llvm/ADT/BitVector.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MathExtras.h"

using namespace kraftwerk;

namespace {

/// The instructions some b, b.cond, cbz or tbz of the image goes to.
struct BranchTargets {
  std::vector<std::pair<uint64_t, llvm::BitVector>> segments; // by word

  bool has(uint64_t a) const {
    for (auto &[start, words] : segments)
      if (a >= start && (a - start) / 4 < words.size())
        return words.test((a - start) / 4);
    return false;
  }
};

std::shared_ptr<BranchTargets> findBranchTargets(const BinaryImage &image) {
  auto out = std::make_shared<BranchTargets>();
  for (const BinaryImage::Segment &sg : image.segments())
    if (sg.executable)
      out->segments.push_back({(sg.addr + 3) & ~3ull, llvm::BitVector(sg.bytes.size() / 4)});
  for (const BinaryImage::Segment &sg : image.segments()) {
    if (!sg.executable)
      continue;
    for (size_t i = (4 - sg.addr % 4) % 4; i + 4 <= sg.bytes.size(); i += 4) {
      const uint32_t w = llvm::support::endian::read32le(sg.bytes.data() + i);
      int64_t words;
      if ((w & 0xfc000000) == 0x14000000) // b
        words = llvm::SignExtend64<26>(w & 0x3ffffff);
      else if ((w & 0xff000000) == 0x54000000 || (w & 0x7e000000) == 0x34000000)
        words = llvm::SignExtend64<19>(w >> 5 & 0x7ffff); // b.cond, cbz, cbnz
      else if ((w & 0x7e000000) == 0x36000000)
        words = llvm::SignExtend64<14>(w >> 5 & 0x3fff); // tbz, tbnz
      else
        continue;
      const uint64_t to = sg.addr + i + uint64_t(words * 4);
      for (auto &[start, bits] : out->segments)
        if (to >= start && (to - start) / 4 < bits.size())
          bits.set((to - start) / 4);
    }
  }
  return out;
}

constexpr unsigned kMaxBack = 64; // instructions looked at

} // namespace

std::optional<uint64_t> a64::callSlot(const BinaryImage &image, uint64_t addr) {
  using llvm::support::endian::read32le;
  llvm::ArrayRef<uint8_t> at = image.bytesAt(addr);
  if (at.size() < 4 || (addr & 3))
    return std::nullopt;
  const uint32_t branch = read32le(at.data());
  if ((branch & 0xffdffc1f) != 0xd61f0000) // br, blr
    return std::nullopt;
  Decoder &dec = Decoder::get();
  auto targets = image.analysis<BranchTargets>([&] { return findBranchTargets(image); });
  unsigned reg = branch >> 5 & 31;
  std::optional<uint64_t> offset; // of the load, once it is found
  uint64_t a = addr;
  for (unsigned n = 0; n < kMaxBack; ++n) {
    if (targets->has(a)) // another way here may bring another value
      return std::nullopt;
    a -= 4;
    llvm::ArrayRef<uint8_t> b = image.bytesAt(a);
    llvm::MCInst inst;
    if (!image.isExecutable(a) || b.size() < 4 || !dec.decode(b, a, inst))
      return std::nullopt;
    const uint32_t w = read32le(b.data());
    const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
    if (d.isCall()) {
      if (reg < 19 || reg == 30)
        return std::nullopt;
      continue;
    }
    if (d.isBarrier() || d.isReturn() || d.isIndirectBranch())
      return std::nullopt;
    bool writes = false;
    for (unsigned i = 0; i < d.getNumDefs() && i < inst.getNumOperands(); ++i) {
      if (!inst.getOperand(i).isReg())
        continue;
      const RegRef r = dec.reg(inst.getOperand(i).getReg());
      const bool pair = r.kind == RegRef::XPair || r.kind == RegRef::WPair;
      writes |= (r.kind == RegRef::X || r.kind == RegRef::W || pair) &&
                (r.idx == reg || (pair && r.idx + 1 == reg));
    }
    if (!writes)
      continue;
    if (!offset) {
      if ((w & 0xffc0001f) != (0xf9400000 | reg)) // ldr xreg, [xn, #offset]
        return std::nullopt;
      offset = (w >> 10 & 0xfff) * 8;
      reg = w >> 5 & 31;
      if (reg == 31)
        return std::nullopt;
      continue;
    }
    if ((w & 0x9f00001f) != (0x90000000 | reg)) // adrp xreg, page
      return std::nullopt;
    const int64_t pages = llvm::SignExtend64<21>((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3));
    const uint64_t slot = (a & ~0xfffull) + uint64_t(pages * 4096) + *offset;
    if (image.importAt(slot) || image.pltSlotTarget(slot))
      return slot;
    return std::nullopt;
  }
  return std::nullopt;
}
