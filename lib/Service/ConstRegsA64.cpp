//===- ConstRegsA64.cpp - Constant registers of an AArch64 function -------===//

#include "kraftwerk/Service/ConstRegsA64.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallVector.h"

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::StringRef;

using Value = ConstRegsA64::Value;
using State = ConstRegsA64::State;

namespace {

/// The number of x0 .. x30 (with `w`, also of w0 .. w30), else -1.
int regNo(StringRef r, bool w) {
  unsigned n;
  if (r.size() < 2 || !(r[0] == 'x' || (w && r[0] == 'w')) || r.drop_front().getAsInteger(10, n) || n > 30)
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

bool isImm(StringRef o, int64_t &v) {
  return o.consume_front("#") && !o.getAsInteger(0, v);
}

/// Forgets every register `in` writes.
void clobber(const Insn &in, llvm::ArrayRef<StringRef> ops, State &s) {
  auto kill = [&](StringRef r) {
    if (int n = regNo(r, true); n >= 0)
      s.regs[n] = {};
  };
  StringRef mn = in.mnemonic, t = in.text;
  if (in.kind == Insn::Kind::Call || in.kind == Insn::Kind::IndirectCall ||
      mn == "svc" || mn == "hvc" || mn == "smc") {
    for (int i = 0; i <= 18; ++i) // the caller-saved registers
      s.regs[i] = {};
    s.regs[30] = {};
    return;
  }
  // Pre- and post-indexed addresses write their base.
  if (t.contains('!') || t.contains("],"))
    for (StringRef o : ops)
      if (o.starts_with("[") || o.ends_with("!"))
        kill(o.trim("[]!"));
  if (ops.empty())
    return;
  if (mn.starts_with("st")) { // a store-exclusive writes its status
    if (mn.contains("xr") || mn.contains("xp"))
      kill(ops[0]);
    return;
  }
  // These only read. (Anything else that only reads loses a value: less is
  // known, nothing wrong.)
  if (in.kind != Insn::Kind::Other || mn.starts_with("cmp") || mn.starts_with("cmn") ||
      mn.starts_with("ccm") || mn.starts_with("tst") || mn == "msr")
    return;
  kill(ops[0]);
  // The second register of a pair, what an atomic returns.
  if (ops.size() > 1 && (mn.starts_with("ld") || mn.starts_with("swp") || mn.starts_with("cas")))
    kill(ops[1]);
}

/// `v` moved by `imm`.
Value plus(Value v, uint64_t imm) {
  for (unsigned i = 0; i < v.n; ++i)
    v.at[i] += imm;
  llvm::sort(v.at.begin(), v.at.begin() + v.n); // (in case one wrapped)
  return v;
}

/// The table `v` + an unknown index is in.
Value tableOf(const Value &v) {
  return v.single(Value::Kind::Address) ? Value::of(Value::Kind::Address, v.at[0], true) : Value{};
}

/// `a` + `b`, both registers: a table when one is an address and the other
/// is not known (`extended`: b is shifted or extended, so not the address).
Value sum(const Value &a, const Value &b, bool extended) {
  if (a.kind == Value::Kind::Address)
    return b.kind == Value::Kind::Address ? Value{} : tableOf(a);
  return extended ? Value{} : tableOf(b);
}

void step(const Insn &in, State &s) {
  auto ops = operands(in);
  StringRef mn = in.mnemonic;
  Value v;
  int64_t imm;
  if ((mn == "adr" || mn == "adrp") && (in.memRef || in.target)) {
    v = Value::of(Value::Kind::Address, in.memRef ? *in.memRef : *in.target);
  } else if (mn == "mov" && ops.size() == 2) {
    v = s.get(ops[1]);
  } else if (mn == "add" && ops.size() >= 3) {
    if (!isImm(ops[2], imm))
      v = sum(s.get(ops[1]), s.get(ops[2]), ops.size() > 3);
    else if (Value b = s.get(ops[1]); b.kind == Value::Kind::Address && (ops.size() == 3 || ops[3] == "lsl #12"))
      v = plus(b, uint64_t(imm) << (ops.size() == 3 ? 0 : 12));
  } else if ((mn == "madd" || mn == "umaddl" || mn == "smaddl") && ops.size() == 4) {
    v = tableOf(s.get(ops[3])); // an element of an array of structs
  } else if (mn == "csel" && ops.size() == 4) {
    v = Value::either(s.get(ops[1]), s.get(ops[2]));
  } else if (mn == "ldr" && ops.size() >= 2) {
    if (auto slot = ConstRegsA64::accessed(in, s))
      v = Value::of(Value::Kind::Loaded, slot->at, slot->indexed);
  }
  clobber(in, ops, s);
  if (v.kind != Value::Kind::Unknown)
    if (int n = regNo(ops[0], false); n >= 0) // a w register: not the address
      s.regs[n] = v;
}

} // namespace

Value State::get(StringRef reg) const {
  int n = regNo(reg, false);
  return n < 0 ? Value{} : regs[n];
}

Value Value::either(const Value &a, const Value &b) {
  if (a == b)
    return a;
  if (a.kind != Kind::Address || b.kind != Kind::Address || a.indexed || b.indexed)
    return {};
  llvm::SmallVector<uint64_t, 2 * MaxAddresses> all(a.at.begin(), a.at.begin() + a.n);
  all.append(b.at.begin(), b.at.begin() + b.n);
  llvm::sort(all);
  all.erase(std::unique(all.begin(), all.end()), all.end());
  if (all.size() > MaxAddresses)
    return {}; // (also ends a loop that steps an address)
  Value v{Kind::Address, false, uint8_t(all.size()), {}};
  llvm::copy(all, v.at.begin());
  return v;
}

std::optional<ConstRegsA64::Access> ConstRegsA64::accessed(const Insn &in, const State &s) {
  StringRef t = in.text;
  size_t lb = t.find('['), rb = t.find(']');
  if (lb == StringRef::npos || rb == StringRef::npos || rb < lb)
    return std::nullopt;
  // "[x0], #8" accesses x0, "[x0, #8]!" x0 + 8.
  auto [base, off] = t.slice(lb + 1, rb).split(',');
  Value b = s.get(base.trim());
  int64_t imm = 0;
  if (!off.empty() && !isImm(off.trim(), imm)) { // an index register
    auto [index, extend] = off.split(',');
    b = sum(b, s.get(index.trim()), !extend.empty());
  }
  if (!b.single(Value::Kind::Address))
    return std::nullopt;
  return Access{b.at[0] + uint64_t(imm), b.indexed};
}

void ConstRegsA64::run(const std::vector<Insn> &insns, const FunctionExtent &ext,
                       llvm::function_ref<void(const Insn &, const State &)> visit) {
  const size_t n = insns.size();
  auto indexOf = [&](uint64_t a) -> size_t {
    auto it = llvm::partition_point(insns, [&](const Insn &i) { return i.addr < a; });
    return it != insns.end() && it->addr == a ? size_t(it - insns.begin()) : n;
  };
  std::vector<char> own(n), leader(n);
  for (size_t i = 0; i < n; ++i)
    own[i] = ext.instructions.count(insns[i].addr);
  auto fallsInto = [&](size_t i) { // i to i + 1
    return i + 1 < n && !insns[i].endsFlow() && insns[i].addr + insns[i].length == insns[i + 1].addr;
  };
  for (size_t i = 0; i < n; ++i) {
    if (i == 0 || !fallsInto(i - 1) || own[i] != own[i - 1] || insns[i].addr == ext.entry)
      leader[i] = 1;
    if ((insns[i].kind == Insn::Kind::Jump || insns[i].kind == Insn::Kind::CondJump) && insns[i].target)
      if (size_t t = indexOf(*insns[i].target); t < n)
        leader[t] = 1;
  }
  for (auto &[from, to] : ext.tableEdges)
    if (size_t t = indexOf(to); t < n)
      leader[t] = 1;

  std::map<size_t, State> in; // of the leaders reached
  std::set<size_t> work;
  auto flow = [&](size_t from, size_t to, const State &s) {
    if (own[to] && !own[from])
      return; // not this function's flow
    const State given = own[to] == own[from] ? s : State{};
    auto [it, fresh] = in.try_emplace(to, given);
    bool changed = fresh;
    if (!fresh)
      for (size_t r = 0; r < given.regs.size(); ++r)
        if (Value &v = it->second.regs[r]; v.kind != Value::Kind::Unknown)
          if (Value both = Value::either(v, given.regs[r]); !(both == v))
            v = both, changed = true;
    if (changed)
      work.insert(to);
  };
  if (size_t e = indexOf(ext.entry); e < n) {
    in[e] = State{};
    work.insert(e);
  }
  while (!work.empty()) {
    size_t i = *work.begin();
    work.erase(work.begin());
    State s = in[i];
    for (;; ++i) {
      const Insn &x = insns[i];
      step(x, s);
      if ((x.kind == Insn::Kind::Jump || x.kind == Insn::Kind::CondJump) && x.target)
        if (size_t t = indexOf(*x.target); t < n)
          flow(i, t, s);
      if (x.kind == Insn::Kind::IndirectJump)
        for (auto e = ext.tableEdges.lower_bound({x.addr, 0}); e != ext.tableEdges.end() && e->first == x.addr; ++e)
          if (size_t t = indexOf(e->second); t < n)
            flow(i, t, s);
      if (!fallsInto(i))
        break;
      if (leader[i + 1]) {
        flow(i, i + 1, s);
        break;
      }
    }
  }
  // A block no known path reaches starts with nothing known.
  State s;
  for (size_t i = 0; i < n; ++i) {
    if (leader[i]) {
      auto it = in.find(i);
      s = it == in.end() ? State{} : it->second;
    }
    visit(insns[i], s);
    step(insns[i], s);
  }
}
