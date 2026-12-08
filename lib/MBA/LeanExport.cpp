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

#include "llvm/ADT/DenseMap.h"
#include "llvm/Support/FormatVariadic.h"

#include <functional>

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
  std::string body;
  for (const std::string &b : t.binders)
    body += b + "\n    ";
  if (t.binders.empty())
    body += "\n    ";
  body += ": (" + goal + ") = false := by\n  bv_decide";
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
