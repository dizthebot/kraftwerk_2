//===- CaseSplit.cpp - Values that junk choices do not change -------------===//

#include "CaseSplit.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/IR/Matchers.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/Hashing.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/TypeSwitch.h"
#include "llvm/Support/MathExtras.h"

using namespace mlir;

namespace kraftwerk::vm {

namespace {
uint64_t ones(unsigned bits) { return llvm::maskTrailingOnes<uint64_t>(bits); }
/// A choice of more values than that times those of the other operand is not
/// computed for each: it stays one operand, looked into when it is split on.
constexpr unsigned kEach = 4;
} // namespace

//===----------------------------------------------------------------------===//
// Terms
//===----------------------------------------------------------------------===//

CaseSplit::Term CaseSplit::make(Kind kind, unsigned width,
                                ArrayRef<uint64_t> of) {
  const uint64_t hash =
      uint64_t(llvm::hash_combine(unsigned(kind), width,
                                  llvm::hash_combine_range(of))) >>
      2; // off the map's own keys
  auto [it, fresh] = byHash.try_emplace(hash, unsigned(terms.size()));
  if (!fresh)
    for (Term t = it->second; t != kNoVar; t = terms[t].next)
      if (terms[t].kind == kind && terms[t].width == width && parts(t) == of)
        return t;
  if (terms.size() >= kMaxTerms)
    gaveUp = true;
  const Term out = terms.size();
  // `of` may be a view of `data`.
  SmallVector<uint64_t, 16> copy(of);
  terms.push_back({kind, uint8_t(width), uint32_t(data.size()),
                   uint32_t(copy.size()), fresh ? kNoVar : it->second});
  data.insert(data.end(), copy.begin(), copy.end());
  it->second = out;

  // What choices are in it: known now, as its parts are.
  unsigned first = kNoVar;
  std::array<uint64_t, kMaxVars / 64> all{};
  auto add = [&](uint64_t t) {
    first = std::min(first, outermost[t]);
    for (unsigned i = 0; i < all.size(); ++i)
      all[i] |= conditions[t][i];
  };
  switch (kind) {
  case Const:
  case Atom:
    break;
  case If:
    add(copy[1]);
    add(copy[2]);
    first = unsigned(copy[0]);
    all[first / 64] |= uint64_t(1) << first % 64;
    break;
  case Sums:
    for (size_t i = 1; i < copy.size(); i += 2)
      add(copy[i]);
    break;
  case Pieces:
    for (size_t i = 0; i < copy.size(); i += 3)
      if (copy[i] != kNone)
        add(copy[i]);
    break;
  case Xors:
  case Apply:
    for (size_t i = 1; i < copy.size(); ++i)
      add(copy[i]);
    break;
  }
  outermost.push_back(first);
  conditions.push_back(all);
  return out;
}

CaseSplit::Term CaseSplit::number(uint64_t k, unsigned width) {
  return make(Const, width, {k & ones(width)});
}

/// `t` as a sum; returns its constant.
uint64_t CaseSplit::addends(Term t, Addends &out) const {
  if (auto k = constant(t))
    return *k;
  if (terms[t].kind != Sums) {
    out.push_back({t, 1});
    return 0;
  }
  ArrayRef<uint64_t> p = parts(t);
  for (size_t i = 1; i < p.size(); i += 2)
    out.push_back({Term(p[i]), p[i + 1]});
  return p[0];
}

CaseSplit::Term CaseSplit::sum(Addends &of, uint64_t k, unsigned width) {
  const uint64_t mask = ones(width);
  llvm::sort(of);
  SmallVector<uint64_t, 16> out{k & mask};
  for (size_t i = 0; i < of.size();) {
    uint64_t times = 0;
    const Term t = of[i].first;
    for (; i < of.size() && of[i].first == t; ++i)
      times += of[i].second;
    if (times &= mask) {
      out.push_back(t);
      out.push_back(times);
    }
  }
  if (out.size() == 1)
    return number(k, width);
  if (out.size() == 3 && !out[0] && out[2] == 1)
    return Term(out[1]);
  return make(Sums, width, out);
}

CaseSplit::Term CaseSplit::exclusive(SmallVectorImpl<uint64_t> &of, uint64_t k,
                                     unsigned width) {
  llvm::sort(of);
  SmallVector<uint64_t, 16> out{k & ones(width)};
  for (size_t i = 0; i < of.size();) {
    size_t n = i;
    while (n < of.size() && of[n] == of[i])
      ++n;
    if ((n - i) & 1)
      out.push_back(of[i]);
    i = n;
  }
  if (out.size() == 1)
    return number(k, width);
  if (out.size() == 2 && !out[0])
    return Term(out[1]);
  return make(Xors, width, out);
}

CaseSplit::PieceList CaseSplit::piecesOf(Term t) const {
  if (auto k = constant(t))
    return {{kNone, *k, widthOf(t)}};
  if (terms[t].kind != Pieces)
    return {{t, 0, widthOf(t)}};
  PieceList out;
  ArrayRef<uint64_t> p = parts(t);
  for (size_t i = 0; i < p.size(); i += 3)
    out.push_back({p[i], p[i + 1], p[i + 2]});
  return out;
}

/// The bits [from, from + bits) of `of`, added to `out`.
void CaseSplit::cut(const PieceList &of, unsigned from, unsigned bits,
                    PieceList &out) {
  unsigned at = 0;
  for (const Piece &p : of) {
    const unsigned lo = std::max(from, at);
    const unsigned hi = std::min<unsigned>(from + bits, at + p.bits);
    if (lo < hi)
      out.push_back({p.of,
                     p.of == kNone ? (p.from >> (lo - at)) & ones(hi - lo)
                                   : p.from + (lo - at),
                     hi - lo});
    at += p.bits;
  }
}

CaseSplit::Term CaseSplit::join(ArrayRef<Piece> of, unsigned width) {
  PieceList out;
  for (const Piece &p : of) {
    if (!p.bits)
      continue;
    if (!out.empty()) {
      Piece &last = out.back();
      if (last.of == kNone && p.of == kNone) {
        last.from |= p.from << last.bits;
        last.bits += p.bits;
        continue;
      }
      if (last.of != kNone && last.of == p.of &&
          last.from + last.bits == p.from) {
        last.bits += p.bits;
        continue;
      }
    }
    out.push_back(p);
  }
  if (out.size() == 1) {
    if (out[0].of == kNone)
      return number(out[0].from, width);
    if (!out[0].from && widthOf(out[0].of) == width)
      return Term(out[0].of);
  }
  SmallVector<uint64_t, 16> list;
  for (const Piece &p : out)
    list.append({p.of, p.from, p.bits});
  return make(Pieces, width, list);
}

std::pair<unsigned, uint64_t> CaseSplit::lowBits(Term t) const {
  const unsigned w = widthOf(t);
  ArrayRef<uint64_t> p = parts(t);
  switch (terms[t].kind) {
  case Const:
    return {w, p[0]};
  case Atom:
    return atomLow[p[0]];
  case Pieces:
    if (p[0] == kNone)
      return {unsigned(p[2]), p[1]};
    return {0, 0};
  case Sums: {
    unsigned bits = w;
    uint64_t k = p[0];
    for (size_t i = 1; i < p.size() && bits; i += 2) {
      if (terms[p[i]].kind == Sums)
        return {0, 0};
      auto [n, low] = lowBits(Term(p[i]));
      bits = std::min(bits, n);
      k += low * p[i + 1];
    }
    return {bits, k & ones(bits)};
  }
  default:
    return {0, 0};
  }
}

/// One operation on terms that are no choices themselves.
CaseSplit::Term CaseSplit::simple(unsigned opcode, unsigned width,
                                  ArrayRef<Term> args) {
  const Op op = Op(opcode & 0xff);
  const uint64_t mask = ones(width);
  const Term a = args[0], b = args.size() > 1 ? args[1] : 0;
  const auto ka = constant(a),
             kb = args.size() > 1 ? constant(b) : std::nullopt;
  const unsigned from = widthOf(a);
  switch (op) {
  case Op::Add:
  case Op::Sub: {
    Addends all, other;
    uint64_t k = addends(a, all), l = addends(b, other);
    for (auto [t, times] : other)
      all.push_back({t, op == Op::Add ? times : 0 - times});
    return sum(all, op == Op::Add ? k + l : k - l, width);
  }
  case Op::Mul:
    if (ka || kb) {
      Addends all;
      const uint64_t by = ka ? *ka : *kb;
      const uint64_t k = addends(ka ? b : a, all);
      for (auto &x : all)
        x.second *= by;
      return sum(all, k * by, width);
    }
    break;
  case Op::Xor: {
    SmallVector<uint64_t, 16> all;
    uint64_t k = 0;
    for (Term t : args) {
      if (auto c = constant(t)) {
        k ^= *c;
      } else if (terms[t].kind == Xors) {
        ArrayRef<uint64_t> p = parts(t);
        k ^= p[0];
        all.append(p.begin() + 1, p.end());
      } else {
        all.push_back(t);
      }
    }
    return exclusive(all, k, width);
  }
  case Op::And:
  case Op::Or: {
    if (a == b)
      return a;
    if (op == Op::And && (ka || kb)) {
      // The known low bits of a sum, kept or cleared.
      const Term t = ka ? b : a;
      const uint64_t m = ka ? *ka : *kb;
      if (auto [n, low] = lowBits(t); n) {
        if (!(m & ~ones(n)))
          return number(low & m, width);
        if ((m | ones(n)) == mask) {
          Addends all;
          const uint64_t k = addends(t, all);
          return sum(all, k - (low & ~m), width);
        }
      }
    }
    const PieceList x = piecesOf(a), y = piecesOf(b);
    PieceList out;
    size_t i = 0, j = 0;
    unsigned inX = 0, inY = 0;
    bool all = true;
    while (i < x.size() && j < y.size() && all) {
      const unsigned n = std::min(x[i].bits - inX, y[j].bits - inY);
      auto part = [n](const Piece &p, unsigned at) {
        return Piece{p.of,
                     p.of == kNone ? (p.from >> at) & ones(n) : p.from + at, n};
      };
      Piece u = part(x[i], inX), v = part(y[j], inY);
      if (u.of != kNone)
        std::swap(u, v);
      const uint64_t neutral = op == Op::And ? ones(n) : 0;
      if (u.of == v.of && u.from == v.from)
        out.push_back(u);
      else if (u.of == kNone && v.of == kNone)
        out.push_back(
            {kNone, op == Op::And ? u.from & v.from : u.from | v.from, n});
      else if (u.of == kNone && u.from == neutral)
        out.push_back(v);
      else if (u.of == kNone && u.from == (neutral ^ ones(n)))
        out.push_back(u);
      else
        all = false;
      if ((inX += n) == x[i].bits)
        ++i, inX = 0;
      if ((inY += n) == y[j].bits)
        ++j, inY = 0;
    }
    if (all)
      return join(out, width);
    break;
  }
  case Op::Shl:
  case Op::Shr:
  case Op::Sar: {
    if (!kb || *kb >= width)
      break;
    if (!*kb)
      return a;
    if (op == Op::Sar) {
      if (ka)
        return number(uint64_t(llvm::SignExtend64(*ka, width) >> *kb), width);
      break;
    }
    const PieceList of = piecesOf(a);
    PieceList out;
    if (op == Op::Shl)
      out.push_back({kNone, 0, *kb});
    cut(of, op == Op::Shl ? 0 : unsigned(*kb), width - unsigned(*kb), out);
    if (op == Op::Shr)
      out.push_back({kNone, 0, *kb});
    return join(out, width);
  }
  case Op::Trunc: {
    PieceList out;
    cut(piecesOf(a), 0, width, out);
    return join(out, width);
  }
  case Op::Zext: {
    PieceList out = piecesOf(a);
    out.push_back({kNone, 0, width - from});
    return join(out, width);
  }
  case Op::Sext:
    if (ka)
      return number(uint64_t(llvm::SignExtend64(*ka, from)), width);
    break;
  case Op::UDiv:
  case Op::URem:
    if (ka && kb && *kb)
      return number(op == Op::UDiv ? *ka / *kb : *ka % *kb, width);
    break;
  case Op::Ones:
    if (ka)
      return number(llvm::popcount(*ka), width);
    break;
  case Op::Compare: {
    const auto pred = arith::CmpIPredicate(opcode >> 8);
    if (a == b)
      return number(arith::applyCmpPredicate(pred, llvm::APInt(1, 0),
                                             llvm::APInt(1, 0)),
                    1);
    if (ka && kb)
      return number(arith::applyCmpPredicate(pred, llvm::APInt(from, *ka),
                                             llvm::APInt(from, *kb)),
                    1);
    break;
  }
  }
  SmallVector<uint64_t, 4> of{opcode};
  of.append(args.begin(), args.end());
  if (op == Op::And || op == Op::Or || op == Op::Mul)
    llvm::sort(of.begin() + 1, of.end());
  return make(Apply, width, of);
}

//===----------------------------------------------------------------------===//
// Choices
//===----------------------------------------------------------------------===//

CaseSplit::Term CaseSplit::choose(unsigned var, Term yes, Term no) {
  return yes == no ? yes : make(If, widthOf(yes), {var, yes, no});
}

CaseSplit::Term CaseSplit::ifThenElse(unsigned var, Term yes, Term no) {
  const unsigned top = std::min({var, varOf(yes), varOf(no)});
  if (top == var)
    return choose(var, side(yes, var, true), side(no, var, false));
  const std::pair<uint64_t, uint64_t> key{var, uint64_t(yes) << 32 | no};
  if (auto it = chosen.find(key); it != chosen.end())
    return it->second;
  if (gaveUp)
    return yes;
  const Term t = ifThenElse(var, side(yes, top, true), side(no, top, true));
  const Term f = ifThenElse(var, side(yes, top, false), side(no, top, false));
  return chosen[key] = choose(top, t, f);
}

unsigned CaseSplit::leaves(Term t, unsigned most) {
  SmallVector<Term> work{t};
  llvm::SmallDenseSet<Term, 16> seen, out;
  while (!work.empty() && out.size() <= most && seen.size() <= 8 * most) {
    const Term x = work.pop_back_val();
    if (!seen.insert(x).second)
      continue;
    if (isIf(x)) {
      ArrayRef<uint64_t> p = parts(x);
      work.push_back(Term(p[1]));
      work.push_back(Term(p[2]));
    } else {
      out.insert(x);
    }
  }
  return work.empty() ? unsigned(out.size()) : most + 1;
}

CaseSplit::Term CaseSplit::applyEach(unsigned op, unsigned width,
                                     ArrayRef<Term> args) {
  unsigned top = kNoVar;
  for (Term t : args)
    top = std::min(top, varOf(t));
  if (top == kNoVar || gaveUp)
    return simple(op, width, args);
  SmallVector<Term, 2> yes, no;
  for (Term t : args) {
    yes.push_back(side(t, top, true));
    no.push_back(side(t, top, false));
  }
  const Term t = applyEach(op, width, yes);
  return choose(top, t, applyEach(op, width, no));
}

CaseSplit::Term CaseSplit::apply(unsigned op, unsigned width,
                                 ArrayRef<Term> args) {
  unsigned all = 1;
  for (Term t : args)
    all *= leaves(t, kEach);
  return all <= kEach ? applyEach(op, width, args) : simple(op, width, args);
}

CaseSplit::Term CaseSplit::under(Term t, unsigned var, bool taken,
                                 unsigned depth) {
  if (gaveUp || !dependsOn(t, var))
    return t;
  if (depth > kMaxDepth) {
    gaveUp = true;
    return t;
  }
  const std::pair<uint64_t, uint64_t> key{t, uint64_t(var) << 1 | taken};
  if (auto it = restricted.find(key); it != restricted.end())
    return it->second;
  const Node n = terms[t];
  const SmallVector<uint64_t, 16> p(parts(t));
  auto in = [&](uint64_t x) { return under(Term(x), var, taken, depth + 1); };
  Term out = t;
  switch (n.kind) {
  case Const:
  case Atom:
    break;
  case If:
    if (p[0] == var) {
      out = in(p[taken ? 1 : 2]);
    } else {
      const Term yes = in(p[1]);
      out = ifThenElse(unsigned(p[0]), yes, in(p[2]));
    }
    break;
  case Sums: {
    Addends all;
    uint64_t k = p[0];
    for (size_t i = 1; i < p.size(); i += 2) {
      Addends one;
      k += addends(in(p[i]), one) * p[i + 1];
      for (auto [x, times] : one)
        all.push_back({x, times * p[i + 1]});
    }
    out = sum(all, k, n.width);
    break;
  }
  case Xors: {
    SmallVector<Term, 8> all{number(p[0], n.width)};
    for (uint64_t x : ArrayRef<uint64_t>(p).drop_front())
      all.push_back(in(x));
    out = simple(unsigned(Op::Xor), n.width, all);
    break;
  }
  case Pieces: {
    PieceList all;
    for (size_t i = 0; i < p.size(); i += 3) {
      if (p[i] == kNone)
        all.push_back({p[i], p[i + 1], p[i + 2]});
      else
        cut(piecesOf(in(p[i])), unsigned(p[i + 1]), unsigned(p[i + 2]), all);
    }
    out = join(all, n.width);
    break;
  }
  case Apply: {
    SmallVector<Term, 2> args;
    for (uint64_t x : ArrayRef<uint64_t>(p).drop_front())
      args.push_back(in(x));
    out = simple(unsigned(p[0]), n.width, args);
    break;
  }
  }
  return restricted[key] = out;
}

//===----------------------------------------------------------------------===//
// Values
//===----------------------------------------------------------------------===//

void CaseSplit::input(Value v, unsigned bits, uint64_t low) {
  const unsigned w = v.getType().getIntOrFloatBitWidth();
  known[v] = make(Atom, w, {uint64_t(atoms.size())});
  atoms.push_back(v);
  atomLow.push_back({bits, low & ones(bits)});
}

std::optional<CaseSplit::Term> CaseSplit::ofOp(Operation *def) {
  const unsigned w = def->getResult(0).getType().getIntOrFloatBitWidth();
  SmallVector<Term, 3> args;
  for (Value v : def->getOperands())
    args.push_back(known.lookup(v));
  if (isa<arith::SelectOp>(def)) {
    Term c = args[0];
    if (isIf(c)) // a condition by conditions: one of its own
      ;
    else if (auto k = constant(c))
      return args[*k ? 1 : 2];
    else if (terms[c].kind == Xors && data[terms[c].at]) { // not: the other way
      c = apply(unsigned(Op::Xor), 1, {c, number(1, 1)});
      std::swap(args[1], args[2]);
    }
    const unsigned var = vars.try_emplace(c, vars.size()).first->second;
    if (var >= kMaxVars)
      return std::nullopt;
    return ifThenElse(var, args[1], args[2]);
  }
  std::optional<unsigned> op =
      llvm::TypeSwitch<Operation *, std::optional<unsigned>>(def)
          .Case([](arith::AddIOp) { return unsigned(Op::Add); })
          .Case([](arith::SubIOp) { return unsigned(Op::Sub); })
          .Case([](arith::MulIOp) { return unsigned(Op::Mul); })
          .Case([](arith::AndIOp) { return unsigned(Op::And); })
          .Case([](arith::OrIOp) { return unsigned(Op::Or); })
          .Case([](arith::XOrIOp) { return unsigned(Op::Xor); })
          .Case([](arith::ShLIOp) { return unsigned(Op::Shl); })
          .Case([](arith::ShRUIOp) { return unsigned(Op::Shr); })
          .Case([](arith::ShRSIOp) { return unsigned(Op::Sar); })
          .Case([](arith::ExtUIOp) { return unsigned(Op::Zext); })
          .Case([](arith::ExtSIOp) { return unsigned(Op::Sext); })
          .Case([](arith::TruncIOp) { return unsigned(Op::Trunc); })
          .Case([](arith::DivUIOp) { return unsigned(Op::UDiv); })
          .Case([](arith::RemUIOp) { return unsigned(Op::URem); })
          .Case([](arith::CmpIOp c) {
            return unsigned(Op::Compare) | unsigned(c.getPredicate()) << 8;
          })
          .Default([](Operation *def) -> std::optional<unsigned> {
            if (def->getName().getStringRef() == "math.ctpop")
              return unsigned(Op::Ones);
            return std::nullopt;
          });
  if (!op)
    return std::nullopt;
  return apply(*op, w, args);
}

CaseSplit::Term CaseSplit::termOf(Value root) {
  auto fits = [](Value v) {
    auto type = dyn_cast<IntegerType>(v.getType());
    return type && type.getWidth() <= 64;
  };
  SmallVector<Value> work{root};
  while (!work.empty()) {
    Value v = work.back();
    if (gaveUp)
      return 0;
    if (known.contains(v)) {
      work.pop_back();
      continue;
    }
    llvm::APInt k;
    if (matchPattern(v, m_ConstantInt(&k))) {
      known[v] = number(k.getZExtValue(), k.getBitWidth());
      continue;
    }
    Operation *def = v.getDefiningOp();
    if (!def || def->getBlock() != &block || def->getNumResults() != 1 ||
        !llvm::all_of(def->getOperands(), fits)) {
      input(v, 0, 0);
      continue;
    }
    bool open = false;
    for (Value x : def->getOperands())
      if (!known.contains(x)) {
        work.push_back(x);
        open = true;
      }
    if (open)
      continue;
    if (auto t = ofOp(def))
      known[v] = *t;
    else
      input(v, 0, 0);
  }
  return known.lookup(root);
}

std::optional<CaseSplit::Term> CaseSplit::oneOf(Value v) {
  auto type = dyn_cast<IntegerType>(v.getType());
  if (!type || type.getWidth() > 64)
    return std::nullopt;
  SmallVector<Term> work{termOf(v)};
  const size_t built = terms.size(); // TMPCONC
  llvm::DenseSet<Term> seen;
  std::optional<Term> only;
  unsigned splits = 0;
  while (!work.empty() && !gaveUp) {
    const Term t = work.pop_back_val();
    if (!seen.insert(t).second)
      continue;
    const unsigned var = splitOn(t);
    if (var == kNoVar) {
      if (only && *only != t)
        return why = "two: " + show(*only) + "\n   AND " + show(t), std::nullopt; // TMPCONC
      only = t;
      continue;
    }
    if (++splits > kMaxSplits)
      return why = "splits", std::nullopt; // TMPCONC
    work.push_back(under(t, var, true));
    work.push_back(under(t, var, false));
  }
  if (gaveUp || !only)
    return why = "gave up after " + std::to_string(splits) + " splits, built " + std::to_string(built) + " terms, vars " + std::to_string(vars.size()) + " restricted " + std::to_string(restricted.size()) + " chosen " + std::to_string(chosen.size()), std::nullopt; // TMPCONC
  return only;
}

std::optional<CaseSplit::Sum> CaseSplit::sumOf(Value v) {
  const std::optional<Term> only = oneOf(v);
  if (!only)
    return std::nullopt;
  Addends of;
  const uint64_t k = addends(*only, of);
  if (of.empty())
    return Sum{Value(), k};
  if (of.size() == 1 && of[0].second == 1 && terms[of[0].first].kind == Atom)
    return Sum{atoms[data[terms[of[0].first].at]], k};
  return why = "one: " + show(*only), std::nullopt; // TMPCONC
}

Value CaseSplit::simplified(Value v, OpBuilder &b, Location loc, unsigned most,
                            llvm::function_ref<Value(Value)> inputs) {
  const std::optional<Term> only = oneOf(v);
  if (!only)
    return {};
  // Its terms, parts first; whether it can be written down is known before
  // anything is made.
  SmallVector<Term> order, work{*only};
  llvm::DenseMap<Term, Value> made;
  llvm::DenseSet<Term> seen;
  unsigned ops = 0;
  while (!work.empty()) {
    const Term t = work.back();
    if (seen.contains(t)) {
      work.pop_back();
      continue;
    }
    ArrayRef<uint64_t> p = parts(t);
    SmallVector<Term, 8> of;
    switch (terms[t].kind) {
    case Const:
      break;
    case Atom: {
      Value in = inputs(atoms[p[0]]);
      if (!in)
        return {};
      made[t] = in;
      break;
    }
    case If:
      return {};
    case Sums:
      for (size_t i = 1; i < p.size(); i += 2)
        of.push_back(Term(p[i]));
      ops += 2 * of.size();
      break;
    case Pieces:
      for (size_t i = 0; i < p.size(); i += 3)
        if (p[i] != kNone)
          of.push_back(Term(p[i]));
      ops += of.size() + 1;
      break;
    case Apply:
      if (Op(p[0] & 0xff) == Op::Ones)
        return {};
      [[fallthrough]];
    case Xors:
      of.append(p.begin() + 1, p.end());
      ops += of.size();
      break;
    }
    if (ops > most)
      return {};
    const size_t before = work.size();
    for (Term x : of)
      if (!seen.contains(x))
        work.push_back(x);
    if (work.size() != before)
      continue;
    seen.insert(t);
    order.push_back(t);
    work.pop_back();
  }

  auto number = [&](uint64_t k, unsigned width) -> Value {
    return arith::ConstantOp::create(
        b, loc,
        b.getIntegerAttr(b.getIntegerType(width),
                         llvm::APInt(64, k).trunc(width)));
  };
  for (Term t : order) {
    if (made.contains(t))
      continue;
    const unsigned w = widthOf(t);
    const Type type = b.getIntegerType(w);
    ArrayRef<uint64_t> p = parts(t);
    auto with = [&](Value sum, Value x, bool minus) -> Value {
      if (!sum)
        return minus ? Value(arith::SubIOp::create(b, loc, number(0, w), x)) : x;
      return minus ? Value(arith::SubIOp::create(b, loc, sum, x))
                   : Value(arith::AddIOp::create(b, loc, sum, x));
    };
    Value out;
    switch (terms[t].kind) {
    case Atom:
    case If:
      break;
    case Const:
      out = number(p[0], w);
      break;
    case Sums:
      for (size_t i = 1; i < p.size(); i += 2) {
        Value x = made.lookup(Term(p[i]));
        const bool minus = p[i + 1] == ones(w);
        if (p[i + 1] != 1 && !minus)
          x = arith::MulIOp::create(b, loc, x, number(p[i + 1], w));
        out = with(out, x, minus);
      }
      if (p[0])
        out = with(out, number(p[0], w), false);
      break;
    case Xors:
      for (uint64_t x : p.drop_front())
        out = out ? Value(arith::XOrIOp::create(b, loc, out,
                                                made.lookup(Term(x))))
                  : made.lookup(Term(x));
      if (p[0])
        out = arith::XOrIOp::create(b, loc, out, number(p[0], w));
      break;
    case Pieces: {
      SmallVector<Value> all;
      for (size_t i = 0; i < p.size(); i += 3) {
        const unsigned bits = unsigned(p[i + 2]);
        if (p[i] == kNone)
          all.push_back(number(p[i + 1], bits));
        else if (Value x = made.lookup(Term(p[i]));
                 bits == x.getType().getIntOrFloatBitWidth())
          all.push_back(x);
        else
          all.push_back(mach::SliceOp::create(b, loc, b.getIntegerType(bits), x,
                                              unsigned(p[i + 1])));
      }
      if (all.size() == 1)
        out = all[0];
      else if (all.size() == 2 && p[3] == kNone && !p[4])
        out = arith::ExtUIOp::create(b, loc, type, all[0]);
      else
        out = mach::ConcatOp::create(b, loc, type, all);
      break;
    }
    case Apply: {
      const Value x = made.lookup(Term(p[1]));
      const Value y = p.size() > 2 ? made.lookup(Term(p[2])) : Value();
      switch (Op(p[0] & 0xff)) {
      case Op::Add:
      case Op::Sub:
      case Op::Xor:
      case Op::Ones:
        llvm_unreachable("has a normal form, or was refused");
      case Op::Mul:
        out = arith::MulIOp::create(b, loc, x, y);
        break;
      case Op::And:
        out = arith::AndIOp::create(b, loc, x, y);
        break;
      case Op::Or:
        out = arith::OrIOp::create(b, loc, x, y);
        break;
      case Op::Shl:
        out = arith::ShLIOp::create(b, loc, x, y);
        break;
      case Op::Shr:
        out = arith::ShRUIOp::create(b, loc, x, y);
        break;
      case Op::Sar:
        out = arith::ShRSIOp::create(b, loc, x, y);
        break;
      case Op::Zext:
        out = arith::ExtUIOp::create(b, loc, type, x);
        break;
      case Op::Sext:
        out = arith::ExtSIOp::create(b, loc, type, x);
        break;
      case Op::Trunc:
        out = arith::TruncIOp::create(b, loc, type, x);
        break;
      case Op::UDiv:
        out = arith::DivUIOp::create(b, loc, x, y);
        break;
      case Op::URem:
        out = arith::RemUIOp::create(b, loc, x, y);
        break;
      case Op::Compare:
        out = arith::CmpIOp::create(b, loc, arith::CmpIPredicate(p[0] >> 8), x,
                                    y);
        break;
      }
      break;
    }
    }
    made[t] = out;
  }
  return made.lookup(*only);
}

std::string CaseSplit::show(Term t, unsigned d) const { // TMPCONC
  static const char *names[] = {"add","sub","mul","and","or","xor","shl","shr","sar","zext","sext","trunc","udiv","urem","ones","cmp"};
  if (d > 12) return "t" + std::to_string(t);
  std::string o; ArrayRef<uint64_t> p = parts(t);
  auto hx = [](uint64_t x) { return int64_t(x) < 0 && int64_t(x) > -4096 ? std::to_string(int64_t(x)) : "0x" + llvm::utohexstr(x); };
  switch (terms[t].kind) {
  case Const: return hx(p[0]);
  case Atom: return "in" + std::to_string(p[0]) + ":" + std::to_string(terms[t].width);
  case If: return "If" + std::to_string(p[0]) + "(..)";
  case Sums: o = "("; for (size_t i = 1; i < p.size(); i += 2) o += (p[i+1] == 1 ? "" : hx(p[i+1]) + "*") + show(p[i], d+1) + " + "; return o + hx(p[0]) + ")";
  case Xors: o = "("; for (size_t i = 1; i < p.size(); ++i) o += show(p[i], d+1) + " ^ "; return o + hx(p[0]) + ")";
  case Pieces: o = "{"; for (size_t i = 0; i < p.size(); i += 3) o += (p[i] == kNone ? hx(p[i+1]) : show(p[i], d+1) + "[" + std::to_string(p[i+1])) + ":" + std::to_string(p[i+2]) + (p[i] == kNone ? " " : "] "); return o + "}";
  case Apply: o = std::string(names[p[0] & 0xff]) + (p[0] >> 8 ? std::to_string(p[0] >> 8) : "") + "("; for (size_t i = 1; i < p.size(); ++i) o += show(p[i], d+1) + ", "; return o + ")";
  }
  return "?";
} // TMPCONC

} // namespace kraftwerk::vm
