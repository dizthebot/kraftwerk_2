#include "kraftwerk/Support/CompilerBuiltins.h"
//===- LeanExport.cpp - Z3 proof steps as Lean theorems ---------------------===//
//
// Z3 terms map one to one onto Lean 4 core BitVec/Bool functions, with the
// SMT-LIB semantics kept where Lean's differ (division by zero:
// smtUDiv/smtSDiv unless the divisor is a nonzero numeral).
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/MBA/LeanExport.h"

#include "mlir/IR/BuiltinAttributes.h"
#include "mlir/IR/Location.h"

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FormatVariadic.h"

#include <algorithm>
#include <functional>
#include <map>

using namespace llvm;

namespace kraftwerk::lean {

namespace {

/// Expanded tree size above which shared subterms become binders (below
/// it the statement is written as one term, which bv_decide takes most
/// directly).
constexpr uint64_t kInlineLimit = 4000;

struct Translator {
  std::string why;
  DenseMap<unsigned, unsigned> refs;   // ast id -> parents
  DenseMap<unsigned, uint64_t> size;   // ast id -> expanded size
  DenseMap<unsigned, std::string> var; // free constant -> x<k>
  DenseMap<unsigned, std::string> done; // ast id -> text (or binder name)
  std::vector<std::string> binders;    // in order
  unsigned inputs = 0, inputBits = 0, temps = 0;
  bool hoist = false;

  static std::string sortOf(const z3::expr &e) {
    if (e.is_bool())
      return "Bool";
    return "(BitVec " + std::to_string(e.get_sort().bv_size()) + ")";
  }

  void count(const z3::expr &e) {
    unsigned id = e.id();
    if (refs[id]++ > 0)
      return;
    uint64_t s = 1;
    if (e.is_app())
      for (unsigned k = 0; k < e.num_args(); ++k) {
        z3::expr a = e.arg(k);
        count(a);
        s += size[a.id()];
      }
    size[id] = std::min<uint64_t>(s, uint64_t(1) << 40);
  }

  std::optional<std::string> text(const z3::expr &e) {
    unsigned id = e.id();
    if (auto it = done.find(id); it != done.end())
      return it->second;
    auto t = build(e);
    if (!t)
      return std::nullopt;
    bool leaf = !e.is_app() || e.num_args() == 0;
    if (hoist && !leaf && refs[id] > 1) {
      std::string name = "t" + std::to_string(temps++);
      binders.push_back("(" + name + " : " + sortOf(e) + ")");
      binders.push_back("(h_" + name + " : " + name + " = " + *t + ")");
      t = name;
    }
    done[id] = *t;
    return t;
  }

  std::optional<std::string> fail(const std::string &w) {
    if (why.empty())
      why = w;
    return std::nullopt;
  }

  std::optional<std::string> build(const z3::expr &e) {
    if (!e.is_app())
      return fail("a quantifier or variable");
    z3::func_decl d = e.decl();
    Z3_decl_kind k = d.decl_kind();
    unsigned n = e.num_args();
    std::vector<std::string> a;
    if (k != Z3_OP_UNINTERPRETED || n > 0)
      for (unsigned i = 0; i < n; ++i) {
        auto t = text(e.arg(i));
        if (!t)
          return std::nullopt;
        a.push_back(*t);
      }
    auto join = [&](const char *op) {
      std::string s = "(" + a[0];
      for (size_t i = 1; i < a.size(); ++i)
        s += std::string(" ") + op + " " + a[i];
      return s + ")";
    };
    auto call = [&](const std::string &f) {
      std::string s = "(" + f;
      for (const std::string &x : a)
        s += " " + x;
      return s + ")";
    };
    auto width = [&](unsigned i) { return e.arg(i).get_sort().bv_size(); };
    auto nonzeroNumeral = [&](unsigned i) {
      z3::expr x = e.arg(i);
      return x.is_numeral() && x.get_decimal_string(0) != "0";
    };
    switch (k) {
    case Z3_OP_TRUE: return std::string("true");
    case Z3_OP_FALSE: return std::string("false");
    case Z3_OP_UNINTERPRETED: {
      if (n != 0)
        return fail("an uninterpreted function");
      if (!e.is_bool() && !e.get_sort().is_bv())
        return fail("a constant that is no bit-vector");
      unsigned id = e.id();
      if (auto it = var.find(id); it != var.end())
        return it->second;
      std::string name = "x" + std::to_string(inputs++);
      if (e.is_bool())
        inputBits += 1;
      else
        inputBits += e.get_sort().bv_size();
      binders.push_back("(" + name + " : " + sortOf(e) + ")");
      var[id] = name;
      return name;
    }
    case Z3_OP_BNUM:
      return "(" + e.get_decimal_string(0) + "#" +
             std::to_string(e.get_sort().bv_size()) + ")";
    case Z3_OP_EQ:
    case Z3_OP_IFF:
      return "(" + a[0] + " == " + a[1] + ")";
    case Z3_OP_DISTINCT: {
      if (n == 2)
        return "(" + a[0] + " != " + a[1] + ")";
      std::string s = "(true";
      for (unsigned i = 0; i < n; ++i)
        for (unsigned j = i + 1; j < n; ++j)
          s += " && (" + a[i] + " != " + a[j] + ")";
      return s + ")";
    }
    case Z3_OP_ITE:
      return "(bif " + a[0] + " then " + a[1] + " else " + a[2] + ")";
    case Z3_OP_AND: return n ? join("&&") : std::string("true");
    case Z3_OP_OR: return n ? join("||") : std::string("false");
    case Z3_OP_NOT: return "(!" + a[0] + ")";
    case Z3_OP_XOR: return call("Bool.xor");
    case Z3_OP_IMPLIES: return "((!" + a[0] + ") || " + a[1] + ")";
    case Z3_OP_BNEG: return "(-" + a[0] + ")";
    case Z3_OP_BADD: return join("+");
    case Z3_OP_BSUB: return join("-");
    case Z3_OP_BMUL: return join("*");
    case Z3_OP_BAND: return join("&&&");
    case Z3_OP_BOR: return join("|||");
    case Z3_OP_BXOR: return join("^^^");
    case Z3_OP_BNOT: return "(~~~" + a[0] + ")";
    case Z3_OP_BNAND: return "(~~~" + join("&&&") + ")";
    case Z3_OP_BNOR: return "(~~~" + join("|||") + ")";
    case Z3_OP_BXNOR: return "(~~~" + join("^^^") + ")";
    // SMT-LIB: x / 0 = all ones (unsigned), x rem 0 = x. Lean's `/`
    // gives 0, so use smtUDiv unless the divisor cannot be 0.
    case Z3_OP_BUDIV:
    case Z3_OP_BUDIV_I:
      return nonzeroNumeral(1) ? join("/") : call("BitVec.smtUDiv");
    case Z3_OP_BUREM:
    case Z3_OP_BUREM_I:
      return join("%");
    case Z3_OP_BSDIV:
    case Z3_OP_BSDIV_I:
      return nonzeroNumeral(1) ? call("BitVec.sdiv") : call("BitVec.smtSDiv");
    case Z3_OP_BSREM:
    case Z3_OP_BSREM_I:
      return call("BitVec.srem");
    case Z3_OP_BSMOD:
    case Z3_OP_BSMOD_I:
      return call("BitVec.smod");
    case Z3_OP_BSHL: return "(" + a[0] + " <<< " + a[1] + ")";
    case Z3_OP_BLSHR: return "(" + a[0] + " >>> " + a[1] + ")";
    case Z3_OP_BASHR: return call("BitVec.sshiftRight'");
    case Z3_OP_ULEQ: return call("BitVec.ule");
    case Z3_OP_ULT: return call("BitVec.ult");
    case Z3_OP_UGEQ: return "(BitVec.ule " + a[1] + " " + a[0] + ")";
    case Z3_OP_UGT: return "(BitVec.ult " + a[1] + " " + a[0] + ")";
    case Z3_OP_SLEQ: return call("BitVec.sle");
    case Z3_OP_SLT: return call("BitVec.slt");
    case Z3_OP_SGEQ: return "(BitVec.sle " + a[1] + " " + a[0] + ")";
    case Z3_OP_SGT: return "(BitVec.slt " + a[1] + " " + a[0] + ")";
    case Z3_OP_CONCAT: return join("++");
    case Z3_OP_EXTRACT: {
      unsigned hi = Z3_get_decl_int_parameter(e.ctx(), d, 0);
      unsigned lo = Z3_get_decl_int_parameter(e.ctx(), d, 1);
      return formatv("(BitVec.extractLsb' {0} {1} {2})", lo, hi - lo + 1, a[0])
          .str();
    }
    case Z3_OP_ZERO_EXT: {
      unsigned by = Z3_get_decl_int_parameter(e.ctx(), d, 0);
      return formatv("(BitVec.setWidth {0} {1})", width(0) + by, a[0]).str();
    }
    case Z3_OP_SIGN_EXT: {
      unsigned by = Z3_get_decl_int_parameter(e.ctx(), d, 0);
      return formatv("(BitVec.signExtend {0} {1})", width(0) + by, a[0]).str();
    }
    case Z3_OP_ROTATE_LEFT: {
      unsigned by = Z3_get_decl_int_parameter(e.ctx(), d, 0);
      return formatv("(BitVec.rotateLeft {0} {1})", a[0], by).str();
    }
    case Z3_OP_ROTATE_RIGHT: {
      unsigned by = Z3_get_decl_int_parameter(e.ctx(), d, 0);
      return formatv("(BitVec.rotateRight {0} {1})", a[0], by).str();
    }
    case Z3_OP_BCOMP:
      return "(bif " + a[0] + " == " + a[1] + " then (1#1) else (0#1))";
    default:
      return fail("Z3 operator " + d.name().str() + " has no Lean counterpart here");
    }
  }
};

std::string decU(const APInt &v) {
  SmallString<64> s;
  v.toStringUnsigned(s, 10);
  return std::string(s);
}

bool isBitwise(Z3_decl_kind k) {
  return k == Z3_OP_BAND || k == Z3_OP_BOR || k == Z3_OP_BXOR ||
         k == Z3_OP_BNOT || k == Z3_OP_BNAND || k == Z3_OP_BNOR ||
         k == Z3_OP_BXNOR;
}

bool isZeroOrOnes(const z3::expr &e) {
  if (!e.is_numeral())
    return false;
  unsigned w = e.get_sort().bv_size();
  std::string d = e.get_decimal_string(0);
  if (d == "0")
    return true;
  return d == decU(APInt::getAllOnes(w));
}

/// A product of two non-constant terms somewhere in `e`.
bool hasNonlinearProduct(const z3::expr &e, DenseMap<unsigned, bool> &memo) {
  if (auto it = memo.find(e.id()); it != memo.end())
    return it->second;
  bool r = false;
  if (e.is_app()) {
    if (e.decl().decl_kind() == Z3_OP_BMUL) {
      unsigned nonConst = 0;
      for (unsigned i = 0; i < e.num_args(); ++i)
        nonConst += !e.arg(i).is_numeral();
      r = nonConst >= 2;
    }
    for (unsigned i = 0; i < e.num_args() && !r; ++i)
      r = hasNonlinearProduct(e.arg(i), memo);
  }
  memo[e.id()] = r;
  return r;
}

/// For MBA statements (polynomial ones SAT cannot decide at all: multiplier
/// equivalence; linear ones over 4-5 wide inputs take it minutes):
/// each maximal bitwise subterm t over inputs i_1..i_k (its non-bitwise
/// operands) equals sum_S c_S * AND(i in S) (the linear MBA basis, c_S by
/// Moebius inversion of t's truth table at 0 / all-ones), a linear lemma
/// bv_decide proves quickly; with those, `grind`'s commutative ring solver
/// decides the polynomial identity. The lemmas as `have` lines; empty if
/// the statement has no such product or a subterm does not fit.
std::vector<std::string> ringLemmas(Translator &t,
                                    const std::vector<z3::expr> &assertions) {
  // Mixed bitwise-arithmetic statements: products (which SAT cannot do)
  // and sums of bitwise terms (linear MBA, slow for SAT from 4-5 inputs).
  DenseMap<unsigned, bool> memo, arithMemo;
  std::function<bool(const z3::expr &)> hasArith = [&](const z3::expr &e) {
    if (auto it = arithMemo.find(e.id()); it != arithMemo.end())
      return it->second;
    bool r = false;
    if (e.is_app()) {
      Z3_decl_kind k = e.decl().decl_kind();
      r = k == Z3_OP_BADD || k == Z3_OP_BSUB || k == Z3_OP_BNEG ||
          k == Z3_OP_BMUL;
      for (unsigned i = 0; i < e.num_args() && !r; ++i)
        r = hasArith(e.arg(i));
    }
    arithMemo[e.id()] = r;
    return r;
  };
  bool mixed = false;
  for (const z3::expr &a : assertions)
    mixed |= hasNonlinearProduct(a, memo) || hasArith(a);
  if (!mixed || t.hoist)
    return {};
  // Maximal bitwise subterms.
  std::vector<z3::expr> roots;
  DenseMap<unsigned, bool> seen;
  std::function<void(const z3::expr &, bool)> walk = [&](const z3::expr &e,
                                                         bool parentBitwise) {
    bool bw = e.is_app() && e.get_sort().is_bv() &&
              isBitwise(e.decl().decl_kind());
    if (bw && !parentBitwise && !seen[e.id()]) {
      seen[e.id()] = true;
      roots.push_back(e);
    }
    if (!e.is_app())
      return;
    for (unsigned i = 0; i < e.num_args(); ++i)
      walk(e.arg(i), bw);
  };
  for (const z3::expr &a : assertions)
    walk(a, false);
  std::vector<std::string> lemmas;
  for (const z3::expr &r : roots) {
    // Inputs: the non-bitwise operands below r (numerals 0 / all-ones are
    // part of the function; other numerals do not fit).
    std::vector<z3::expr> inputs;
    DenseMap<unsigned, bool> in;
    bool ok = true;
    std::function<void(const z3::expr &)> collect = [&](const z3::expr &e) {
      if (!ok)
        return;
      if (e.is_app() && isBitwise(e.decl().decl_kind())) {
        for (unsigned i = 0; i < e.num_args(); ++i)
          collect(e.arg(i));
        return;
      }
      if (e.is_numeral()) {
        ok = isZeroOrOnes(e);
        return;
      }
      if (!in[e.id()]) {
        in[e.id()] = true;
        inputs.push_back(e);
      }
    };
    collect(r);
    if (!ok || inputs.empty() || inputs.size() > 5)
      return {};
    // Canonical order (by text): AND terms read the same in every lemma.
    std::vector<std::pair<std::string, z3::expr>> named;
    for (const z3::expr &i : inputs) {
      auto txt = t.text(i);
      if (!txt)
        return {};
      named.push_back({*txt, i});
    }
    std::sort(named.begin(), named.end(),
              [](auto &a, auto &b) { return a.first < b.first; });
    unsigned k = named.size(), w = r.get_sort().bv_size();
    z3::context &z = r.ctx();
    z3::expr zero = z.bv_val(0, w);
    z3::expr ones = (~zero).simplify();
    // Truth table: f[T] for inputs in T set to all-ones.
    std::vector<int64_t> f(1u << k);
    for (unsigned T = 0; T < (1u << k); ++T) {
      z3::expr_vector src(z), dst(z);
      for (unsigned j = 0; j < k; ++j) {
        src.push_back(named[j].second);
        unsigned wj = named[j].second.get_sort().bv_size();
        z3::expr zj = z.bv_val(0, wj);
        dst.push_back((T >> j) & 1 ? (~zj).simplify() : zj);
      }
      z3::expr v = z3::expr(r).substitute(src, dst).simplify();
      if (!v.is_numeral())
        return {};
      std::string d = v.get_decimal_string(0);
      if (d == "0")
        f[T] = 0;
      else if (d == decU(APInt::getAllOnes(w)))
        f[T] = 1;
      else
        return {};
    }
    // c_S = sum over T subset of S of (-1)^{|S|-|T|} f[T].
    std::string sum;
    auto num = [&](int64_t c) {
      APInt v = APInt(64, uint64_t(c), /*isSigned=*/true).sextOrTrunc(w);
      return "(" + decU(v) + "#" + std::to_string(w) + ")";
    };
    for (unsigned S = 0; S < (1u << k); ++S) {
      int64_t c = 0;
      for (unsigned T = S;; T = (T - 1) & S) {
        int sign = (__builtin_popcount(S) - __builtin_popcount(T)) & 1 ? -1 : 1;
        c += sign * f[T];
        if (T == 0)
          break;
      }
      if (c == 0)
        continue;
      std::string term;
      if (S == 0) {
        term = num(-c); // c * all-ones
      } else {
        std::string atom;
        unsigned n = 0;
        for (unsigned j = 0; j < k; ++j)
          if ((S >> j) & 1) {
            atom += (n++ ? " &&& " : "") + named[j].first;
          }
        if (n > 1)
          atom = "(" + atom + ")";
        // c * t as repeated additions (|c| <= 2^(k-1) <= 16): bv_decide
        // blasts a full multiplier for a constant factor other than +-1
        // (x^y = x+y-2(x&y) at 64 bits timed out), adders are cheap, and
        // grind reads sums as ring terms all the same.
        int64_t m = c < 0 ? -c : c;
        std::string rep;
        for (int64_t i = 0; i < m; ++i)
          rep += (i ? " + " : "") + atom;
        term = c < 0 ? "(-(" + rep + "))" : "(" + rep + ")";
      }
      sum += (sum.empty() ? "" : " + ") + term;
    }
    if (sum.empty())
      sum = num(0);
    auto lhs = t.text(r);
    if (!lhs)
      return {};
    // Kept even when t is itself an AND of its inputs (t = t): without it
    // grind's ring solver did not close the 64-bit product identity
    // (checked with Lean 4.36).
    lemmas.push_back("have e_" + std::to_string(lemmas.size()) + " : " + *lhs +
                     " = (" + sum + ") := by bv_decide");
  }
  return lemmas;
}

} // namespace

std::optional<std::string> unsatBody(const std::vector<z3::expr> &assertions,
                                     unsigned &inputs, unsigned &inputBits,
                                     std::string &why) {
  if (assertions.empty()) {
    why = "no assertions";
    return std::nullopt;
  }
  Translator t;
  uint64_t total = 0;
  for (const z3::expr &e : assertions) {
    if (!e.is_bool()) {
      why = "an assertion that is no Boolean";
      return std::nullopt;
    }
    t.count(e);
    total += t.size[e.id()];
  }
  t.hoist = total > kInlineLimit;
  std::vector<std::string> parts;
  for (const z3::expr &e : assertions) {
    auto s = t.text(e);
    if (!s) {
      why = t.why;
      return std::nullopt;
    }
    parts.push_back(*s);
  }
  std::string goal = parts[0];
  for (size_t i = 1; i < parts.size(); ++i)
    goal += " &&\n      " + parts[i];
  std::vector<std::string> lemmas = ringLemmas(t, assertions);
  std::string body;
  for (const std::string &b : t.binders)
    body += b + "\n    ";
  if (t.binders.empty())
    body += "\n    ";
  body += ": (" + goal + ") = false := by\n";
  if (lemmas.empty()) {
    body += "  bv_decide";
  } else {
    // The ring route first; bv_decide if it does not close the goal (and
    // to find a counterexample when the statement is false).
    body += "  first\n";
    for (size_t i = 0; i < lemmas.size(); ++i)
      body += std::string(i ? "      " : "    | ") + lemmas[i] + "\n";
    body += "      grind\n    | bv_decide";
  }
  inputs = t.inputs;
  inputBits = t.inputBits;
  return body;
}

uint64_t addrOf(mlir::Location loc) {
  if (auto nl = dyn_cast<mlir::NameLoc>(loc)) {
    StringRef n = nl.getName().getValue();
    uint64_t a;
    if (n.consume_front("0x") && !n.getAsInteger(16, a))
      return a;
    return addrOf(nl.getChildLoc());
  }
  if (auto fl = dyn_cast<mlir::FusedLoc>(loc))
    for (mlir::Location l : fl.getLocations())
      if (uint64_t a = addrOf(l))
        return a;
  if (auto cl = dyn_cast<mlir::CallSiteLoc>(loc))
    return addrOf(cl.getCallee());
  return 0;
}

void recordUnsat(StringRef kind, uint64_t addr, StringRef claim,
                 const std::vector<z3::expr> &assertions) {
  if (!active())
    return;
  unsigned inputs = 0, bits = 0;
  std::string why;
  auto body = unsatBody(assertions, inputs, bits, why);
  if (!body) {
    skip(formatv("{0} at {1:x}: {2}", kind, addr, why).str());
    return;
  }
  add(kind, addr, claim, *body, inputs, bits);
}

z3::check_result check(z3::solver &s, StringRef kind, uint64_t addr,
                       StringRef claim) {
  z3::check_result r = s.check();
  if (r == z3::unsat && active()) {
    std::vector<z3::expr> as;
    z3::expr_vector v = s.assertions();
    for (unsigned i = 0; i < v.size(); ++i)
      as.push_back(v[i]);
    recordUnsat(kind, addr, claim, as);
  }
  return r;
}

} // namespace kraftwerk::lean
