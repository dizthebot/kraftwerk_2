//===- GPEntryA64.cpp - GlobalPlatform TA entry recogniser (AArch64) ------===//

#include "kraftwerk/Service/GPEntryA64.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"

#include <array>
#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::StringRef;

namespace {

/// A register's provenance, as this scorer tracks it forward through a body.
enum class Tag : uint8_t { None, ParamTypes, Params, CmdId };

/// The number of x0..x30 (with `w`, also w0..w30), else -1.
int regNo(StringRef r) {
  r = r.trim();
  unsigned n;
  if (r.size() < 2 || !(r[0] == 'x' || r[0] == 'w') ||
      r.drop_front().getAsInteger(10, n) || n > 30)
    return -1;
  return int(n);
}

llvm::SmallVector<StringRef, 6> operands(const Insn &in) {
  llvm::SmallVector<StringRef, 6> ops;
  StringRef(in.text).split(' ').second.split(ops, ',');
  for (StringRef &o : ops)
    o = o.trim();
  return ops;
}

bool imm(StringRef o, int64_t &v) {
  return o.consume_front("#") && !o.trim().getAsInteger(0, v);
}

/// The base register and byte offset of a `[base {, #off}]` memory operand.
/// Returns false for a pre/post-indexed or register-offset form (not a plain
/// field access into the params array).
bool memOperand(const Insn &in, int &base, int64_t &off) {
  StringRef t = in.text;
  size_t lb = t.find('['), rb = t.find(']', lb);
  if (lb == StringRef::npos || rb == StringRef::npos)
    return false;
  StringRef inside = t.slice(lb + 1, rb);
  if (t.contains('!') || t.slice(rb, StringRef::npos).contains(",")) // write-back / post-index
    return false;
  auto [b, rest] = inside.split(',');
  base = regNo(b.trim());
  if (base < 0)
    return false;
  off = 0;
  rest = rest.trim();
  if (rest.empty())
    return true;
  if (!imm(rest, off)) // a register or extended offset: not a plain field
    return false;
  return true;
}

struct Scorer {
  std::array<Tag, 31> tag{};
  std::set<int64_t> nibbleShifts; // 0,4,8,12: which type field was read
  std::set<int64_t> paramFields;  // byte offsets touched through params
  bool cmdSwitch = false;

  void set(int r, Tag t) {
    if (r >= 0)
      tag[r] = t;
  }
  Tag get(int r) const { return r >= 0 ? tag[r] : Tag::None; }

  void step(const Insn &in) {
    auto ops = operands(in);
    StringRef mn = in.mnemonic;
    int64_t k;

    // paramTypes: a 4-bit field extraction counts as one nibble read.
    if (mn == "ubfx" && ops.size() == 4 && get(regNo(ops[1])) == Tag::ParamTypes) {
      int64_t lsb, w;
      if (imm(ops[2], lsb) && imm(ops[3], w) && w <= 8)
        nibbleShifts.insert(lsb);
      set(regNo(ops[0]), Tag::None);
      return;
    }
    if (mn == "lsr" && ops.size() == 3 && get(regNo(ops[1])) == Tag::ParamTypes) {
      if (imm(ops[2], k) && k % 4 == 0)
        nibbleShifts.insert(k);
      set(regNo(ops[0]), Tag::ParamTypes); // still the (shifted) types word
      return;
    }
    if (mn == "and" && ops.size() == 3 && get(regNo(ops[1])) == Tag::ParamTypes &&
        imm(ops[2], k) && (k == 0xf || k == 7 || k == 3)) {
      nibbleShifts.insert(0); // low field masked out
      set(regNo(ops[0]), Tag::None);
      return;
    }

    // commandID used as a selector.
    if ((mn == "cmp" || mn == "subs" || mn.starts_with("ccmp")) &&
        get(regNo(ops.empty() ? StringRef() : ops[0])) == Tag::CmdId)
      cmdSwitch = true;
    if ((mn == "cbz" || mn == "cbnz") && !ops.empty() && get(regNo(ops[0])) == Tag::CmdId)
      cmdSwitch = true;
    if (mn.starts_with("tb") && !ops.empty() && get(regNo(ops[0])) == Tag::CmdId)
      cmdSwitch = true;

    // params[]: a plain field access through a params-derived base.
    if ((mn.starts_with("ldr") || mn.starts_with("ldp") || mn.starts_with("str") ||
         mn.starts_with("stp") || mn.starts_with("ldur") || mn.starts_with("stur")) &&
        !ops.empty()) {
      int base;
      int64_t off;
      if (memOperand(in, base, off) && get(base) == Tag::Params) {
        paramFields.insert(off);
        // A loaded register is a param value, not the array: forget it below.
      }
    }

    // Propagate / clobber. mov copies a tag; add #imm on a params base stays
    // in the array; everything else forgets the destination.
    if (mn == "mov" && ops.size() == 2) {
      set(regNo(ops[0]), get(regNo(ops[1])));
      return;
    }
    if (mn == "add" && ops.size() >= 3 && get(regNo(ops[1])) == Tag::Params) {
      set(regNo(ops[0]), Tag::Params);
      return;
    }
    // Default: the destination register(s) lose their tag.
    if (in.kind == Insn::Kind::Call || in.kind == Insn::Kind::IndirectCall) {
      for (int i = 0; i <= 18; ++i)
        tag[i] = Tag::None;
      tag[30] = Tag::None;
      return;
    }
    if (ops.empty() || in.kind != Insn::Kind::Other)
      return;
    if (mn.starts_with("cmp") || mn.starts_with("cmn") || mn.starts_with("tst") ||
        mn.starts_with("ccm") || mn == "msr")
      return; // read-only
    set(regNo(ops[0]), Tag::None);
    if (ops.size() > 1 && (mn.starts_with("ld") || mn.starts_with("swp") || mn.starts_with("cas")))
      set(regNo(ops[1]), Tag::None);
  }
};

GPEntryA64::Match scoreWith(const std::vector<Insn> &insns, int ptReg, int paramReg,
                            int cmdReg) {
  Scorer s;
  s.set(ptReg, Tag::ParamTypes);
  s.set(paramReg, Tag::Params);
  if (cmdReg >= 0)
    s.set(cmdReg, Tag::CmdId);
  for (const Insn &in : insns)
    s.step(in);

  GPEntryA64::Match m;
  m.nibbles = unsigned(s.nibbleShifts.size());
  m.paramFields = unsigned(s.paramFields.size());
  m.cmdSwitch = s.cmdSwitch;
  m.score = m.nibbles * 3 + m.paramFields * 2 + (m.cmdSwitch ? 2u : 0u);
  return m;
}

} // namespace

GPEntryA64::Match GPEntryA64::classify(const std::vector<Insn> &insns,
                                       const FunctionExtent &ext) {
  (void)ext;
  // Invoke: ctx=x0, commandID=w1, paramTypes=w2, params=x3.
  Match invoke = scoreWith(insns, /*ptReg=*/2, /*paramReg=*/3, /*cmdReg=*/1);
  invoke.role = Role::InvokeCommand;
  // Open session: paramTypes=w0, params=x1, &ctx=x2.
  Match open = scoreWith(insns, /*ptReg=*/0, /*paramReg=*/1, /*cmdReg=*/-1);
  open.role = Role::OpenSession;

  // Confident when the types word is split into fields AND the params array is
  // walked. Requiring both idioms keeps ordinary uint32-nibble code out. The
  // invoke handler is the one entry that dispatches on commandID, so require
  // that discriminator for the invoke role: a bare paramTypes/params walk with
  // no command switch (an unrolled block-move's aligned stride and alignment
  // mask can fake one) is not taken for an invoke handler.
  auto confident = [](const Match &m) {
    bool twoIdioms =
        m.nibbles >= 1 && m.paramFields >= 1 && (m.nibbles >= 2 || m.paramFields >= 2);
    if (m.role == Role::InvokeCommand)
      return m.cmdSwitch && (twoIdioms || m.nibbles >= 2);
    return twoIdioms;
  };

  Match best;
  if (confident(invoke))
    best = invoke;
  if (confident(open) && open.score > best.score)
    best = open;
  return best;
}
