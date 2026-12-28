//===- PseudoC.cpp - Readable C from the C view's LLVM IR -----------------===//
//
// Based on remill-ir2c (remill's bin/ir2c/IR2C.cpp, Apache-2.0), the
// printer from the user's SICE work. Its original description follows; in
// Kraftwerk it prints the optimized C view (a plain function, not remill's
// flat ABI, whose paths are kept but never taken), and it was extended with
// calls to named or computed functions, the function's own stack (allocas),
// fields of the structs Kraftwerk names (`%_STARTUPINFOW.dwFlags`), and the
// instruction address of every printed line.
//
//===----------------------------------------------------------------------===//

/*
 * remill-ir2c: print a lifted LLVM function as readable C.
 *
 * Made for SICE's !LIFT (PLAN_LIFT_C.md in SICE): the input is one optimized,
 * flat-lifted function -- usually a single basic block of integer arithmetic,
 * loads and stores, ending in a tail call to __remill_flat_jump. The output
 * is compilable C99 that reads like the computation:
 *
 *   - the flat ABI's register arguments become `struct cpu` fields, copied
 *     into locals when read, and the __remill_flat_jump exit becomes
 *     assignments to the registers that changed;
 *   - remill's bookkeeping is dropped: the stores to %PC / %NEXT_PC and the
 *     memory token (a load from %PC is the entry rip);
 *   - memory reads as memory: *(uint32_t *)(rsp - 0x28);
 *   - a value used once is folded into its user (a load only if no write to
 *     memory lies between them, so memory order never changes);
 *   - LLVM's signless integers become unsigned C types, with casts where a
 *     signed operation needs them;
 *   - a vector is its bits (an XMM register: unsigned __int128); lanes are
 *     shifted and masked out of it, double / float bit casts go through
 *     memcpy, so scalar SSE math reads as C doubles;
 *   - a call SICE kept (a "sice.call" function of the whole register state,
 *     returning all of them) is `name(c);`: the registers that changed are
 *     stored to c first, and the results used are read back right after;
 *   - anything not understood is printed as UNSUPPORTED("<IR>"), which is
 *     left undefined so the C does not compile -- never silently wrong.
 *
 * Any other function (not the flat ABI) is printed as a plain C function of
 * its integer arguments.
 *
 *   remill-ir2c-21 --ir in.ll [--function NAME] [--out out.c]
 */

#include <llvm/ADT/APFloat.h>
#include "kraftwerk/Support/Copyright.h"
#include <llvm/Analysis/VectorUtils.h>
#include <llvm/ADT/BitVector.h>
#include <llvm/ADT/PostOrderIterator.h>
#include <functional>
#include <llvm/IR/CFG.h>
#include <llvm/IR/Dominators.h>
#include <llvm/Analysis/PostDominators.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/DataLayout.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Operator.h>
#include <llvm/IRReader/IRReader.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/raw_ostream.h>
#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Service/ArgNotes.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// remill's flat block ABI (remill/BC/ABI.h); Kraftwerk never prints that
// ABI (IsFlat() is false), the names only keep the original code intact.
namespace remill {
constexpr unsigned kFlatPCArgNum = 0, kFlatMemoryPointerArgNum = 1,
                   kFlatNextPCArgNum = 2, kFlatFirstRegArgNum = 3,
                   kFlatNumRegs = 17 + 4 + 7 + 8 + 16 + 8,
                   kNumFlatBlockArgs = kFlatFirstRegArgNum + kFlatNumRegs;
inline bool FlatRegIsFlag(size_t idx) { return idx >= 21 && idx < 28; }
inline bool FlatRegIsXMM(size_t idx) { return idx >= 36 && idx < 52; }
inline bool FlatRegIsX87(size_t idx) { return idx >= 52 && idx < 60; }
inline constexpr size_t kFlatRSPIndex = 6, kFlatRIPIndex = 16;
struct NoNames {
  const char *operator[](size_t) const { return ""; }
};
inline constexpr NoNames kFlatRegNames{};
} // namespace remill

namespace {

// C operator precedence, higher binds tighter.
enum Prec : int {
  kTernary = 3,
  kLogOr = 4,
  kLogAnd = 5,
  kBitOr = 6,
  kBitXor = 7,
  kBitAnd = 8,
  kEquality = 9,
  kRelational = 10,
  kShift = 11,
  kAdditive = 12,
  kMultiplicative = 13,
  kUnary = 15,
  kPrimary = 16,
};

struct Expr {
  std::string s;
  int prec = kPrimary;
};

std::string Paren(const Expr &e, int min_prec) {
  return e.prec >= min_prec ? e.s : "(" + e.s + ")";
}

Expr Bin(const Expr &a, const char *op, const Expr &b, int prec) {
  // inside a bitwise or shift operator, a different binary operator gets
  // parentheses even where C's precedence would do (x & 1 ^ 1 reads badly,
  // and is what -Wparentheses flags)
  const bool strict = prec == kBitAnd || prec == kBitXor || prec == kBitOr || prec == kShift;
  auto side = [&](const Expr &e, int min) {
    if (strict && e.prec < kUnary && e.prec != prec) {
      return "(" + e.s + ")";
    }
    return Paren(e, min);
  };
  return {side(a, prec) + " " + op + " " + side(b, prec + 1), prec};
}

std::string Hex(uint64_t v) {
  if (v < 10) {
    return std::to_string(v);
  }
  char buf[32];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string IRText(const llvm::Value *v) {
  std::string s;
  llvm::raw_string_ostream os(s);
  v->print(os);
  // trim, and make it safe inside a C string literal
  std::string out;
  for (char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
    }
    out += c == '\n' ? ' ' : c;
  }
  const auto b = out.find_first_not_of(' ');
  return b == std::string::npos ? out : out.substr(b);
}

/// A C string literal ("a\n\"b\"").
std::string CLiteral(llvm::StringRef s) {
  std::string out = "\"";
  for (char c : s) {
    switch (c) {
      case '\n': out += "\\n"; break;
      case '\t': out += "\\t"; break;
      case '\r': out += "\\r"; break;
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      default: out += c;
    }
  }
  return out + "\"";
}

class Printer {
 public:
  Printer(llvm::Function &F) : F(F), DL(F.getParent()->getDataLayout()) {}

  std::string Print();
  int unsupported = 0;
  uint64_t base = 0; // Kraftwerk: image base (debug line = address - base + 1)
  bool elide_temp_decls = false; // replace the SSA-temp decl block with a count
  std::string display_name; // Kraftwerk: the function's readable name
  std::vector<std::string> param_types; // Kraftwerk: prototype spellings
  // Kraftwerk: `this` of a C++ class (RTTI; kraftwerk.this_arg): accesses
  // through it print as fields, this->vftable first when it has one.
  const llvm::Argument *this_arg = nullptr;
  bool this_poly = false;
  // Kraftwerk: other objects whose class is known (kraftwerk.object).
  struct ObjectInfo {
    std::string cls; // its C name
    bool poly = false;
  };
  std::map<const llvm::Value *, ObjectInfo> objects;
  void FindObjects() {
    for (auto &a : F.args())
      if (auto at = F.getAttributes().getParamAttr(a.getArgNo(), "kraftwerk.object"); at.isValid() && &a != this_arg) {
        llvm::StringRef n = at.getValueAsString();
        const bool poly = n.consume_front("*");
        if (F.hasFnAttribute("kraftwerk.this_arg") && !this_arg &&
            F.getFnAttribute("kraftwerk.this_arg").getValueAsString() == std::to_string(a.getArgNo()))
          continue;
        // (a record the platform types know has named fields of its own)
        if (!types || a.getArgNo() >= param_types.size() || !types->recordForType(param_types[a.getArgNo()], true))
          objects[&a] = {n.str(), poly};
      }
    for (auto &bb : F)
      for (auto &i : bb)
        if (auto *md = i.getMetadata("kraftwerk.object"); md && md->getNumOperands() == 2)
          objects[&i] = {llvm::cast<llvm::MDString>(md->getOperand(0))->getString().str(),
                         !llvm::cast<llvm::MDString>(md->getOperand(1))->getString().empty()};
  }
  static const llvm::Value *StripPointerCasts(const llvm::Value *v) {
    while (auto *op = llvm::dyn_cast<llvm::Operator>(v)) {
      if (op->getOpcode() != llvm::Instruction::IntToPtr && op->getOpcode() != llvm::Instruction::PtrToInt)
        break;
      v = op->getOperand(0);
    }
    return v;
  }
  // The object an address is in, and where. `inside`: of an object that is
  // itself part of another (a second base, a member), the outer one.
  std::optional<std::pair<const llvm::Value *, int64_t>> ObjectOffset(const llvm::Value *v,
                                                                      bool inside = false) const {
    if (!this_arg && objects.empty())
      return std::nullopt;
    auto object = [&](const llvm::Value *x) { return x == this_arg || objects.count(x); };
    v = StripPointerCasts(v);
    if (object(v) && !inside)
      return std::make_pair(v, int64_t(0));
    const llvm::Value *base = nullptr;
    const llvm::ConstantInt *k = nullptr;
    if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(v); add && add->getOpcode() == llvm::Instruction::Add) {
      base = add->getOperand(0);
      k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1));
    } else if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(v);
               g && g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8)) {
      base = g->getPointerOperand();
      k = llvm::dyn_cast<llvm::ConstantInt>(*g->idx_begin());
    }
    if (!base || !k || k->getSExtValue() < 0)
      return std::nullopt;
    base = StripPointerCasts(base);
    if (!object(base))
      return std::nullopt;
    return std::make_pair(base, k->getSExtValue());
  }
  // Field addresses used as such only (not in further arithmetic, which goes
  // by bytes).
  std::set<const llvm::Value *> field_addresses;
  void FindFieldAddresses() {
    if (!this_arg && objects.empty())
      return;
    std::function<bool(const llvm::Value *)> address = [&](const llvm::Value *x) {
      for (const llvm::User *u : x->users()) {
        if (llvm::isa<llvm::CallBase, llvm::LoadInst, llvm::StoreInst>(u))
          continue;
        if (llvm::isa<llvm::IntToPtrInst, llvm::PtrToIntInst>(u) && address(u))
          continue;
        if (ObjectOffset(u, /*inside=*/true))
          continue; // (a field of its own: it does not print this one)
        return false;
      }
      return true;
    };
    for (auto &bb : F)
      for (auto &i : bb)
        if (llvm::isa<llvm::BinaryOperator, llvm::GetElementPtrInst>(i) && ObjectOffset(&i, true) && address(&i))
          field_addresses.insert(&i);
  }
  bool Poly(const llvm::Value *obj) const {
    if (obj == this_arg)
      return this_poly;
    auto it = objects.find(obj);
    return it != objects.end() && it->second.poly;
  }
  // "p" for an object declared with its class, else "((struct Foo *)p)".
  std::string ObjectName(const llvm::Value *obj) {
    if (obj == this_arg)
      return "this";
    const std::string n = Paren(Value(obj), kUnary);
    const std::string want = "struct " + objects.at(obj).cls + " *";
    if (auto *a = llvm::dyn_cast<llvm::Argument>(obj)) {
      if (a->getArgNo() < param_types.size() && llvm::StringRef(param_types[a->getArgNo()]).contains('*'))
        return n;
    } else if (auto it = var_types.find(obj); it != var_types.end() && it->second == want) {
      return n;
    }
    return "((" + want + ")" + n + ")";
  }
  // "p->"; "r." for a C++ reference.
  std::string ObjectAccess(const llvm::Value *obj) {
    if (auto *a = llvm::dyn_cast<llvm::Argument>(obj);
        a && a != this_arg && a->getArgNo() < param_types.size() &&
        llvm::StringRef(param_types[a->getArgNo()]).rtrim().ends_with("&"))
      return Value(obj).s + ".";
    return ObjectName(obj) + "->";
  }
  std::string ObjectField(const llvm::Value *obj, int64_t off) {
    if (off == 0 && Poly(obj))
      return ObjectAccess(obj) + "vftable";
    return ObjectAccess(obj) + "field_" + llvm::utohexstr(uint64_t(off), /*LowerCase=*/true);
  }
  // Kraftwerk: objects declared with their class, where every use of the
  // variable goes well with a pointer: fields, calls, tests.
  void TypeObjects() {
    for (auto &[v, o] : objects) {
      auto *i = llvm::dyn_cast<llvm::Instruction>(v);
      if (!i || i->use_empty() || var_types.count(i) || folded.count(i))
        continue;
      std::function<bool(const llvm::Value *)> fits = [&](const llvm::Value *x) {
        for (const llvm::User *u : x->users()) {
          if (llvm::isa<llvm::CallBase, llvm::LoadInst>(u))
            continue;
          if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u); st && st->getValueOperand() != x)
            continue;
          if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(u);
              cmp && cmp->isEquality() &&
              llvm::isa<llvm::Constant>(cmp->getOperand(1)) &&
              llvm::cast<llvm::Constant>(cmp->getOperand(1))->isNullValue())
            continue;
          if (ObjectOffset(u) && fits(u))
            continue;
          return false;
        }
        return true;
      };
      if (fits(i))
        var_types[i] = "struct " + o.cls + " *";
    }
  }
  std::vector<std::string> param_first_fields;
  const kraftwerk::service::PrototypeDB *types = nullptr; // Kraftwerk: platform types
  uint64_t entry_addr = 0; // Kraftwerk: the function's address (its applied locals)
  // Kraftwerk: the printed names of values (printPseudoC's `values`).
  const std::map<const llvm::Value *, std::string> &Names() const { return names; }
  std::vector<kraftwerk::service::FrameSlot> FrameSlots() const {
    std::vector<kraftwerk::service::FrameSlot> out;
    for (const auto &[off, sb] : stack_bufs)
      if (used_stack_bufs.count(off))
        out.push_back({off, sb.size, sb.name});
    for (const auto &[off, l] : locals)
      if (!l.mixed && l.loaded)
        out.push_back({off, l.size, l.name});
    return out;
  }
  const std::map<uint64_t, kraftwerk::service::ResolvedGlobal> &InferredGlobals() const {
    return inferred_globals;
  }
  kraftwerk::service::StringReader read_string;
  kraftwerk::service::NameReader name_of;
  bool uses_null = false;
  // Kraftwerk: induction variables of loops (header -> IV), detected before
  // naming; disabled_ivs are headers a goto reaches (the for's init and
  // step would be skipped): printPseudoC prints again without them.
  struct IV {
    const llvm::PHINode *phi;
    const llvm::Value *init;
    const llvm::Instruction *next; // phi's value from the latch
    int64_t step;                  // constant step (when stepVal is null)
    const llvm::Value *stepVal = nullptr;  // loop-invariant step
    bool down = false;             // stepVal subtracted
  };
  std::map<const llvm::BasicBlock *, std::vector<IV>> ivs;
  std::set<const llvm::BasicBlock *> disabled_ivs, iv_conflicts;
  const IV *IVOf(const llvm::PHINode *phi) const {
    auto it = ivs.find(phi->getParent());
    if (it == ivs.end())
      return nullptr;
    for (const IV &iv : it->second)
      if (iv.phi == phi)
        return &iv;
    return nullptr;
  }
  void FindIVs(llvm::LoopInfo &LI) {
    static const char *intNames[] = {"i", "j", "k", "l", "m", "n"};
    for (const llvm::Loop *L : LI.getLoopsInPreorder()) {
      const llvm::BasicBlock *H = L->getHeader(), *latch = L->getLoopLatch(),
                             *pre = L->getLoopPredecessor();
      if (!latch || !pre || disabled_ivs.count(H))
        continue;
      bool named = false;
      for (const llvm::PHINode &P : H->phis()) {
        if (!live.count(&P) || P.getNumIncomingValues() != 2 || CType(P.getType()).empty())
          continue;
        const llvm::Value *init = P.getIncomingValueForBlock(pre);
        auto *next = llvm::dyn_cast<llvm::Instruction>(P.getIncomingValueForBlock(latch));
        if (!next)
          continue;
        IV iv{&P, init, next, 0};
        bool ok = false;
        if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(next)) {
          const llvm::Value *other = nullptr;
          if (bo->getOpcode() == llvm::Instruction::Add)
            other = bo->getOperand(0) == &P ? bo->getOperand(1)
                    : bo->getOperand(1) == &P ? bo->getOperand(0) : nullptr;
          else if (bo->getOpcode() == llvm::Instruction::Sub && bo->getOperand(0) == &P)
            other = bo->getOperand(1);
          if (other) {
            if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(other); k && k->getBitWidth() <= 64) {
              iv.step = bo->getOpcode() == llvm::Instruction::Sub ? -k->getSExtValue() : k->getSExtValue();
              ok = iv.step != 0;
            } else if (L->isLoopInvariant(other)) {
              iv.stepVal = other;
              iv.down = bo->getOpcode() == llvm::Instruction::Sub;
              ok = true;
            }
          }
        } else if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(next);
                   g && g->getPointerOperand() == &P) {
          llvm::APInt off(64, 0);
          if (g->accumulateConstantOffset(DL, off)) {
            iv.step = off.getSExtValue();
            ok = iv.step != 0;
          }
        }
        if (!ok)
          continue;
        ivs[H].push_back(iv);
        // The first one with a constant step is i, j, k by nesting depth
        // (p, q, r when it is dereferenced: a pointer).
        if (!named && !iv.stepVal) {
          named = true;
          auto deref = [&](const llvm::Value *v) {
            for (const llvm::User *u : v->users())
              if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(u))
                for (const llvm::User *w : ip->users())
                  if (llvm::isa<llvm::LoadInst, llvm::StoreInst>(w))
                    return true;
            return false;
          };
          bool ptr = P.getType()->isPointerTy() || deref(&P);
          for (const llvm::User *u : P.users())
            if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(u);
                add && add->getOpcode() == llvm::Instruction::Add &&
                llvm::isa<llvm::ConstantInt>(add->getOperand(1)) && deref(add))
              ptr = true;
          static const char *ptrNames[] = {"p", "q", "r", "s"};
          std::string base = ptr ? ptrNames[std::min<unsigned>(L->getLoopDepth() - 1, 3)]
                                 : intNames[std::min<unsigned>(L->getLoopDepth() - 1, 5)];
          std::string name = base;
          for (int n = 2; taken.count(name); ++n)
            name = base + std::to_string(n);
          taken.insert(name);
          names[&P] = name;
        }
      }
      // Next values nothing else reads are the steps only.
      for (const IV &iv : ivs[H]) {
        bool other = false;
        for (const llvm::User *u : iv.next->users())
          other |= u != iv.phi;
        if (!other)
          live.erase(iv.next);
      }
      if (ivs[H].empty())
        ivs.erase(H);
    }
  }
  std::string StepText(const IV &iv) {
    if (!names.count(iv.phi))
      names[iv.phi] = NewName(iv.phi);
    const std::string &n = names[iv.phi];
    if (iv.stepVal)
      return n + (iv.down ? " -= " : " += ") + Value(iv.stepVal).s;
    if (iv.step == 1)
      return n + "++";
    if (iv.step == -1)
      return n + "--";
    return iv.step > 0 ? n + " += " + Hex(uint64_t(iv.step)) : n + " -= " + Hex(uint64_t(-iv.step));
  }
  // "for (i = 0, p = a; COND; i++, p += 4) {"
  std::string ForHeader(const std::vector<IV> &list, const std::string &cond) {
    std::string init, step;
    for (const IV &iv : list) {
      if (!names.count(iv.phi))
        names[iv.phi] = NewName(iv.phi);
      init += (init.empty() ? "" : ", ") + names[iv.phi] + " = " + Value(iv.init).s;
      step += (step.empty() ? "" : ", ") + StepText(iv);
    }
    return "for (" + init + "; " + cond + "; " + step + ") {";
  }
  std::string ret_type;

 private:
  // ---- types
  static unsigned Width(llvm::Type *t) {
    if (t->isPointerTy()) {
      return 64;
    }
    if (auto *v = llvm::dyn_cast<llvm::FixedVectorType>(t)) {  // a vector is its bits
      const unsigned b = static_cast<unsigned>(v->getPrimitiveSizeInBits().getFixedValue());
      // Kraftwerk: 256- and 512-bit vectors (ymm, zmm, or what LLVM forms
      // from two halves) as unsigned _BitInt(N).
      return b == 8 || b == 16 || b == 32 || b == 64 || b == 128 || b == 256 || b == 512 ? b : 0;
    }
    return t->isIntegerTy() ? t->getIntegerBitWidth() : 0;
  }
  static bool IsFP(llvm::Type *t) {
    return t->isDoubleTy() || t->isFloatTy() || t->isX86_FP80Ty() || t->isHalfTy();
  }
  // a vector's lane: its type and width
  static llvm::Type *Lane(llvm::Type *t) { return llvm::cast<llvm::FixedVectorType>(t)->getElementType(); }
  static unsigned LaneWidth(llvm::Type *t) {
    return static_cast<unsigned>(Lane(t)->getPrimitiveSizeInBits().getFixedValue());
  }
  // Kraftwerk: the machine state (calls of unknown functions that keep
  // all of it): a struct with one field per register, flag and vector.
  static bool IsState(llvm::Type *t) {
    auto *st = llvm::dyn_cast<llvm::StructType>(t);
    return st && st->getNumElements() == 57;
  }
  static std::string StateField(unsigned i) {
    static const char *gprs[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    static const char *flags[] = {"cf", "pf", "af", "zf", "sf", "of"};
    if (i < 16) return gprs[i];
    if (i < 22) return flags[i - 16];
    if (i < 38) return "xmm" + std::to_string(i - 22);
    if (i == 38) return "fsbase";
    if (i == 39) return "gsbase";
    if (i < 56) return "ymmh" + std::to_string(i - 40);
    return "mem";
  }
  bool uses_state = false;
  // Kraftwerk: a result in several registers, 2 to 4 scalars: its struct's
  // name ("f64x2", "u64_f64"), empty for other types.
  static std::string ResultTag(llvm::Type *t) {
    auto *st = llvm::dyn_cast<llvm::StructType>(t);
    if (!st || !st->isLiteral() || st->getNumElements() < 2 || st->getNumElements() > 4)
      return "";
    std::string tag;
    bool same = true;
    for (llvm::Type *e : st->elements()) {
      if (!e->isDoubleTy() && !e->isFloatTy() && !e->isIntegerTy(64))
        return "";
      same &= e == st->getElementType(0);
      tag += (tag.empty() ? "" : "_") + std::string(e->isDoubleTy() ? "f64" : e->isFloatTy() ? "f32" : "u64");
    }
    return same ? tag.substr(0, 3) + "x" + std::to_string(st->getNumElements()) : tag;
  }
  void NeedResult(llvm::Type *t) {
    std::string tag = ResultTag(t);
    if (tag.empty())
      return;
    std::string def = "struct " + tag + " {";
    unsigned k = 0;
    for (llvm::Type *e : llvm::cast<llvm::StructType>(t)->elements())
      def += " " + CType(e) + " f" + std::to_string(k++) + ";";
    Need(tag, def + " };");
  }
  static std::string CType(llvm::Type *t) {
    if (IsState(t))
      return "struct state";
    if (t->isDoubleTy()) {
      return "double";
    }
    if (t->isFloatTy()) {
      return "float";
    }
    if (t->isX86_FP80Ty()) {
      return "long double"; // x87 (i386 st0)
    }
    if (t->isHalfTy())
      return "_Float16";  // Kraftwerk: F16C / AVX-512 FP16 lanes
    if (std::string tag = ResultTag(t); !tag.empty())
      return "struct " + tag;
    // Kraftwerk: a literal struct (two-register returns, {value, flag}):
    // its fields f0, f1, ... (extractvalue reads them).
    if (auto *st = llvm::dyn_cast<llvm::StructType>(t); st && st->isLiteral()) {
      std::string r = "struct {";
      for (unsigned k = 0; k < st->getNumElements(); ++k) {
        const std::string ft = CType(st->getElementType(k));
        if (ft.empty())
          return "";
        r += " " + ft + (ft.back() == '*' ? "" : " ") + "f" + std::to_string(k) + ";";
      }
      return r + " }";
    }
    switch (Width(t)) {
      case 1: return "bool";
      case 8: return "uint8_t";
      case 16: return "uint16_t";
      case 32: return "uint32_t";
      case 64: return "uint64_t";
      case 128: return "unsigned __int128";
      default: return BitIntType(Width(t), false);
    }
  }
  // Kraftwerk: other widths (i65 trip counts, 256-bit vectors) as C23
  // _BitInt(N), which clang and gcc support.
  static std::string BitIntType(unsigned w, bool isSigned) {
    if (w < 2 || w > 65535)
      return "";
    return (isSigned ? "_BitInt(" : "unsigned _BitInt(") + std::to_string(w) + ")";
  }
  static std::string SType(unsigned w) {
    switch (w) {
      case 8: return "int8_t";
      case 16: return "int16_t";
      case 32: return "int32_t";
      case 64: return "int64_t";
      case 128: return "__int128";
      default: return BitIntType(w, true);
    }
  }
  static std::string UType(unsigned w) {
    switch (w) {
      case 1: return "bool";
      case 8: return "uint8_t";
      case 16: return "uint16_t";
      case 32: return "uint32_t";
      case 64: return "uint64_t";
      case 128: return "unsigned __int128";
      default: return BitIntType(w, false);
    }
  }

  // ---- the flat ABI
  bool IsFlat() const {
    if (true || F.arg_size() != remill::kNumFlatBlockArgs) {  // Kraftwerk: never
      return false;
    }
    return F.getArg(remill::kFlatPCArgNum)->getType()->isPointerTy() &&
           F.getArg(remill::kFlatNextPCArgNum)->getType()->isPointerTy();
  }
  // the register index of a flat argument, or -1
  int RegIndex(const llvm::Value *v) const {
    auto *a = llvm::dyn_cast<llvm::Argument>(v);
    if (!flat || !a || a->getParent() != &F) {
      return -1;
    }
    const int i = static_cast<int>(a->getArgNo()) - remill::kFlatFirstRegArgNum;
    return i >= 0 && i < static_cast<int>(remill::kFlatNumRegs) ? i : -1;
  }
  static std::string RegName(int i) {
    std::string s = remill::kFlatRegNames[i];
    for (auto &c : s) {
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
  }
  static std::string RegCType(int i) {
    if (remill::FlatRegIsFlag(i)) {
      return "uint8_t";
    }
    if (remill::FlatRegIsXMM(i) || remill::FlatRegIsX87(i)) {
      return "unsigned __int128";
    }
    return "uint64_t";
  }
  bool IsPCPointer(const llvm::Value *p) const {
    return flat && (p == F.getArg(remill::kFlatPCArgNum) ||
                    p == F.getArg(remill::kFlatNextPCArgNum));
  }
  // A seeded input (SICE !LIFT renames it X.in and records its live value as
  // the "sice.seed" parameter attribute): an output still equal to that
  // value is unchanged, not a write.
  bool EqualsSeed(const llvm::Value *v, const llvm::Argument *in) const {
    const auto a = F.getAttributes().getParamAttr(in->getArgNo(), "sice.seed");
    if (!a.isStringAttribute()) {
      return false;
    }
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
        ce && (ce->getOpcode() == llvm::Instruction::PtrToInt || ce->getOpcode() == llvm::Instruction::IntToPtr)) {
      v = ce->getOperand(0);
    }
    const std::string seed = a.getValueAsString().str();
    if (v->getType()->isVectorTy()) {  // an XMM register: "low,high"
      const auto bits = VectorBits(llvm::dyn_cast<llvm::Constant>(v));
      if (!bits || bits->getBitWidth() != 128) {
        return false;
      }
      return std::to_string(bits->trunc(64).getZExtValue()) + "," +
                 std::to_string(bits->lshr(64).trunc(64).getZExtValue()) ==
             seed;
    }
    auto *c = llvm::dyn_cast<llvm::ConstantInt>(v);
    if (!c || c->getBitWidth() > 64) {
      return false;
    }
    return std::to_string(c->getZExtValue()) == seed;
  }
  // A vector constant's bits (undef / poison lanes as 0), or nothing.
  static std::optional<llvm::APInt> VectorBits(const llvm::Constant *c) {
    auto *vt = c ? llvm::dyn_cast<llvm::FixedVectorType>(c->getType()) : nullptr;
    if (!vt) {
      return std::nullopt;
    }
    const unsigned ew = LaneWidth(vt), n = vt->getNumElements();
    llvm::APInt bits(ew * n, 0);
    for (unsigned k = 0; k < n; ++k) {
      const llvm::Constant *e = c->getAggregateElement(k);
      llvm::APInt lane(ew, 0);
      if (auto *ci = llvm::dyn_cast_or_null<llvm::ConstantInt>(e)) {
        lane = ci->getValue();
      } else if (auto *cf = llvm::dyn_cast_or_null<llvm::ConstantFP>(e)) {
        lane = cf->getValueAPF().bitcastToAPInt();
      } else if (!e || !llvm::isa<llvm::UndefValue>(e)) {
        return std::nullopt;
      }
      bits.insertBits(lane, k * ew);
    }
    return bits;
  }
  static const llvm::Function *Callee(const llvm::CallBase *c) {
    // match through the operand: getCalledFunction() is not reliable here
    return llvm::dyn_cast<llvm::Function>(c->getCalledOperand()->stripPointerCasts());
  }
  // a call SICE's !LIFT kept: an opaque function of all registers
  static const llvm::CallBase *KeptCall(const llvm::Value *v) {
    auto *c = llvm::dyn_cast<llvm::CallBase>(v);
    auto *f = c ? Callee(c) : nullptr;
    return f && f->hasFnAttribute("sice.call") && c->getType()->isStructTy() ? c : nullptr;
  }
  // its result for register r (what c->r holds after it)
  static bool IsKeptResult(const llvm::Value *v, int r) {
    auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(v);
    return e && KeptCall(e->getAggregateOperand()) && e->getNumIndices() == 1 &&
           e->getIndices()[0] == static_cast<unsigned>(r);
  }
  // what c->r already holds: the input (or its seed), or a kept call's result
  bool InCpu(const llvm::Value *v, int r) const {
    const unsigned an = remill::kFlatFirstRegArgNum + r;
    const llvm::Value *stripped = v;
    if (auto *fr = llvm::dyn_cast<llvm::FreezeInst>(stripped)) {  // freeze(x) is x
      stripped = fr->getOperand(0);
    }
    if (auto *p = llvm::dyn_cast<llvm::PtrToIntOperator>(stripped)) {  // RSP/RBP
      stripped = p->getPointerOperand();
    }
    if (auto it = holds.find(r); it != holds.end() && (it->second == v || it->second == stripped)) {
      return true;
    }
    return stripped == F.getArg(an) || EqualsSeed(v, F.getArg(an)) || IsKeptResult(stripped, r);
  }
  // after a kept call, c holds what it got for each register it didn't
  // change (SICE passes those by it unchanged)
  std::map<int, const llvm::Value *> holds;
  // (the call's "sice.changed" attribute lists the registers it returns
  // changed; without it, every register is its result)
  static std::set<int> Changed(const llvm::CallBase *kc) {
    std::set<int> changed;
    const auto attr = kc->getFnAttr("sice.changed");
    if (!attr.isStringAttribute()) {
      for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
        changed.insert(r);
      }
    } else {
      std::istringstream list(attr.getValueAsString().str());
      for (std::string n; std::getline(list, n, ',');) {
        if (!n.empty()) {
          changed.insert(std::atoi(n.c_str()));
        }
      }
    }
    return changed;
  }
  void PassedBy(const llvm::CallBase *kc) {
    const std::set<int> changed = Changed(kc);
    for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
      const unsigned an = remill::kFlatFirstRegArgNum + r;
      if (an < kc->arg_size() && !changed.count(r)) {
        holds[r] = kc->getArgOperand(an);
      } else {
        holds.erase(r);
      }
    }
  }
  std::set<std::string> kept_calls;  // their prototypes

  // ---- a kept call SICE knew the callee's prototype of: a typed call
  // (call-site attributes: "sice.fn", "sice.ret", "sice.args" =
  // "type@where;..." with where a register or "rsp+0x8", the stack at the
  // call; "sice.header" or "sice.decl"; "sice.str" = "arg:addr:hex;..."
  // the text of const char * arguments as the call ran)
  static std::string Attr(const llvm::CallBase *kc, const char *name) {
    const auto a = kc->getFnAttr(name);
    return a.isStringAttribute() ? a.getValueAsString().str() : "";
  }
  static int RegByName(const std::string &n) {
    for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
      if (RegName(r) == n) {
        return r;
      }
    }
    return -1;
  }
  struct TypedArg {
    std::string type;
    int reg = -1;         // in this register, else
    uint64_t stack = 0;   // at rsp + stack
    std::optional<std::pair<uint64_t, std::string>> text;
  };
  // its arguments; nullopt when it isn't typed (or the attribute is off)
  static std::optional<std::vector<TypedArg>> TypedArgs(const llvm::CallBase *kc) {
    if (Attr(kc, "sice.fn").empty()) {
      return std::nullopt;
    }
    std::vector<TypedArg> out;
    std::istringstream list(Attr(kc, "sice.args"));
    for (std::string a; std::getline(list, a, ';');) {
      const size_t at = a.rfind('@');
      if (at == std::string::npos) {
        return std::nullopt;
      }
      TypedArg t;
      t.type = a.substr(0, at);
      const std::string where = a.substr(at + 1);
      if (where.rfind("rsp+", 0) == 0) {
        t.stack = std::strtoull(where.c_str() + 4, nullptr, 16);
      } else if ((t.reg = RegByName(where)) < 0) {
        return std::nullopt;
      }
      out.push_back(t);
    }
    std::istringstream strs(Attr(kc, "sice.str"));
    for (std::string e; std::getline(strs, e, ';');) {
      const size_t c1 = e.find(':'), c2 = e.find(':', c1 + 1);
      if (c1 == std::string::npos || c2 == std::string::npos) {
        continue;
      }
      const size_t k = std::strtoull(e.c_str(), nullptr, 10);
      std::string text;
      for (size_t i = c2 + 1; i + 1 < e.size(); i += 2) {
        text += static_cast<char>(std::strtoul(e.substr(i, 2).c_str(), nullptr, 16));
      }
      if (k < out.size()) {
        out[k].text = std::pair{std::strtoull(e.c_str() + c1 + 1, nullptr, 16), text};
      }
    }
    return out;
  }
  // A value known to be a constant: a literal, or a seeded input's seed.
  std::optional<uint64_t> ConstOf(const llvm::Value *v) const {
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
        ce && (ce->getOpcode() == llvm::Instruction::PtrToInt || ce->getOpcode() == llvm::Instruction::IntToPtr)) {
      v = ce->getOperand(0);
    }
    if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(v); c && c->getBitWidth() <= 64) {
      return c->getZExtValue();
    }
    if (auto *a = llvm::dyn_cast<llvm::Argument>(v); a && a->getParent() == &F) {
      const auto seed = F.getAttributes().getParamAttr(a->getArgNo(), "sice.seed");
      if (seed.isStringAttribute() && !a->getType()->isVectorTy()) {
        return std::strtoull(seed.getValueAsString().str().c_str(), nullptr, 10);
      }
    }
    return std::nullopt;
  }
  static std::string CString(const std::string &s) {
    std::string out = "\"";
    for (const char ch : s) {
      const auto u = static_cast<unsigned char>(ch);
      switch (ch) {
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        case '\r': out += "\\r"; break;
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        default:
          if (u < 0x20 || u >= 0x7f) {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\%03o", u);
            out += buf;
          } else {
            out += ch;
          }
      }
    }
    return out + "\"";
  }
  // register r's value going into kc: c->r when c holds it (and it isn't
  // just a name or a literal), else the value
  Expr RegArg(const llvm::CallBase *kc, int r, const std::set<int> &stored, unsigned bits = 64) {
    const llvm::Value *v = kc->getArgOperand(remill::kFlatFirstRegArgNum + r);
    // for a narrower argument, the bits above it don't matter: x & 0xffffffff, zext x
    for (bool more = bits < 64; more;) {
      more = false;
      if (auto *a = llvm::dyn_cast<llvm::BinaryOperator>(v); a && a->getOpcode() == llvm::Instruction::And) {
        auto *m = llvm::dyn_cast<llvm::ConstantInt>(a->getOperand(1));
        if (m && m->getValue().countr_one() >= bits && (folded.count(a) || !live.count(a))) {
          v = a->getOperand(0);
          more = true;
        }
      } else if (auto *z = llvm::dyn_cast<llvm::ZExtInst>(v);
                 z && Width(z->getSrcTy()) >= bits && (folded.count(z) || !live.count(z))) {
        v = z->getOperand(0);
        more = true;
      }
    }
    if (llvm::isa<llvm::ConstantInt>(v)) {
      return Value(v);
    }
    auto *in = llvm::dyn_cast<llvm::Instruction>(v);
    if (stored.count(r) && in && !folded.count(in)) {
      return Value(v);  // its name
    }
    if (v == kc->getArgOperand(remill::kFlatFirstRegArgNum + r) && (stored.count(r) || InCpu(v, r))) {
      regs_written.insert(r);  // a field of struct cpu
      return {"c->" + RegName(r), kPrimary};
    }
    return Value(v);
  }
  // the index of the parenthesis closing the one at `open`
  static size_t Closes(const std::string &s, size_t open) {
    int depth = 0;
    for (size_t k = open; k < s.size(); ++k) {
      depth += s[k] == '(' ? 1 : s[k] == ')' ? -1 : 0;
      if (depth == 0) {
        return k;
      }
    }
    return std::string::npos;
  }
  // an integer C type's width (0: not one we know)
  static unsigned IntBits(const std::string &t) {
    static const std::map<std::string, unsigned> w = {
        {"char", 8}, {"signed char", 8}, {"unsigned char", 8}, {"_Bool", 8}, {"short", 16},
        {"unsigned short", 16}, {"int", 32}, {"unsigned int", 32}, {"long", 64}, {"unsigned long", 64},
        {"long long", 64}, {"unsigned long long", 64}, {"size_t", 64}, {"ssize_t", 64}, {"int8_t", 8},
        {"uint8_t", 8}, {"int16_t", 16}, {"uint16_t", 16}, {"int32_t", 32}, {"uint32_t", 32},
        {"int64_t", 64}, {"uint64_t", 64}, {"time_t", 64}, {"off_t", 64}, {"pid_t", 32}};
    const auto it = w.find(t);
    return it == w.end() ? 0 : it->second;
  }
  // the typed call: its value, the C expression of the call itself
  Expr TypedCall(const llvm::CallBase *kc, const std::vector<TypedArg> &args, const std::set<int> &stored) {
    std::string call = Attr(kc, "sice.fn") + "(";
    for (size_t k = 0; k < args.size(); ++k) {
      const TypedArg &a = args[k];
      const bool fp = a.type == "double" || a.type == "float";
      Expr e;
      if (a.reg < 0) {  // on the stack
        const Expr rsp = RegArg(kc, static_cast<int>(remill::kFlatRSPIndex), stored);
        e = {"*(" + a.type + (!a.type.empty() && a.type.back() == '*' ? "" : " ") + "*)(" + Bin(rsp, "+", {Hex(a.stack), kPrimary}, kAdditive).s + ")", kUnary};
      } else if (fp) {
        const Expr bits = RegArg(kc, a.reg, stored);
        // a value just made from a double's bits: the double
        const std::string from = a.type == "double" ? "(unsigned __int128)bits_f64(" : "(unsigned __int128)bits_f32(";
        if (bits.s.rfind(from, 0) == 0 && Closes(bits.s, from.size() - 1) == bits.s.size() - 1) {
          e = {bits.s.substr(from.size(), bits.s.size() - from.size() - 1), kTernary};
        } else {
          e = a.type == "double" ? FromBits(llvm::Type::getDoubleTy(F.getContext()), Cast("uint64_t", bits))
                                 : FromBits(llvm::Type::getFloatTy(F.getContext()), Cast("uint32_t", bits));
        }
      } else {
        const llvm::Value *v = kc->getArgOperand(remill::kFlatFirstRegArgNum + a.reg);
        const auto c = ConstOf(v);
        const unsigned bits = IntBits(a.type);
        if (a.text && c && *c == a.text->first) {
          e = {CString(a.text->second), kPrimary};  // the string itself
        } else if (llvm::isa<llvm::ConstantInt>(v) && !a.type.empty() && a.type.back() != '*' && bits) {
          // a literal: as the parameter's type takes it (-1 for an int's 0xffffffff)
          const uint64_t low = bits == 64 ? *c : *c & ((uint64_t(1) << bits) - 1);
          const bool neg = a.type.rfind("unsigned", 0) != 0 && a.type.rfind("uint", 0) != 0 && a.type != "size_t" &&
                           a.type != "_Bool" && low >> (bits - 1);
          e = neg ? Expr{"-" + Hex((bits == 64 ? 0 : uint64_t(1) << bits) - low), kUnary} : Expr{Hex(low), kPrimary};
          if (neg && bits == 64 && low == uint64_t(1) << 63) {
            e = Cast(a.type, Value(v));  // (no literal for INT64_MIN)
          }
        } else {
          e = Cast(a.type, RegArg(kc, a.reg, stored, bits ? bits : 64));
          if (a.text) {
            std::string t = CString(a.text->second.size() > 40 ? a.text->second.substr(0, 40) + "..." : a.text->second);
            for (size_t p = t.find("*/"); p != std::string::npos; p = t.find("*/", p)) {
              t.replace(p, 2, "*\\/");  // (it can't end the comment)
            }
            e.s += " /* " + t + " */";
          }
        }
      }
      call += (k ? ", " : "") + e.s;
    }
    return {call + ")", kPrimary};
  }
  std::set<std::string> c_headers, c_decls;  // what the typed calls need
  static bool IsFlatJump(const llvm::Instruction *i) {
    auto *c = llvm::dyn_cast<llvm::CallBase>(i);
    auto *f = c ? Callee(c) : nullptr;
    return f && f->getName() == "__remill_flat_jump";
  }

  // ---- values
  Expr Value(const llvm::Value *v);
  Expr Constant(const llvm::ConstantInt *c);
  Expr Constant(const llvm::APInt &v);
  Expr Float(const llvm::ConstantFP *c);
  Expr FCompare(const llvm::FCmpInst *c);
  /// A float compare's predicate on the given operands (a lane's).
  Expr FCompareOf(const llvm::FCmpInst *c, const Expr &a, const Expr &b);
  /// Lane k of a vector of bools (compares, and/or/xor/not of them,
  /// constants) as a C condition.
  std::optional<Expr> LaneCond(const llvm::Value *v, unsigned k);
  Expr Vector(const llvm::Instruction *i);
  std::optional<Expr> TableLoad(const llvm::LoadInst *l);
  // a vector value's lane k, as its C type (FP lanes as double / float)
  Expr LaneOf(const llvm::Value *v, unsigned k);
  std::optional<Expr> LaneCompare(const llvm::ICmpInst *c, unsigned k);
  // bits as the lane type, and back: double <-> uint64_t through memcpy
  Expr FromBits(llvm::Type *t, const Expr &bits);
  Expr ToBits(llvm::Type *t, const Expr &v);
  void Need(const std::string &name, const std::string &def) {
    if (helpers_needed.insert(name).second) {
      helper_defs.push_back(def);
    }
  }
  Expr Compute(const llvm::Instruction *i);
  Expr Compare(const llvm::ICmpInst *c, llvm::CmpInst::Predicate pred);
  Expr Negate(const llvm::Value *cond);
  const llvm::Instruction *computing = nullptr;  // the sext being printed (Signed)
  Expr Unsupported(const llvm::Value *v) {
    ++unsupported;
    return {"UNSUPPORTED(\"" + IRText(v) + "\")", kPrimary};
  }
  Expr Address(const llvm::Value *ptr) { return Value(ptr); }
  // Kraftwerk: an element of an array field at a variable index, of a
  // record behind a pointer parameter (inttoptr(add(add(ptrtoint p, C),
  // idx * size)) -> p->arr[idx]), of a global record object
  // (inttoptr(add(idx * size, A)) -> g.arr[idx]) or of a stack record object
  // (gep(gep(stack, idx * size), C) -> o.arr[idx]); C (A) at the array or
  // one of its elements, size the access's. `parts` gets the address
  // computation (folded away when nothing else uses it).
  struct ElemBase {
    std::string text;  // "p->", "g.", "o."
    const kraftwerk::service::RecordType *rec;
    int64_t c;               // offset in the record
    const llvm::Value *x;    // the scaled index
    std::vector<const llvm::Instruction *> parts;
  };
  // The record objects (kraftwerk.record): globals by address, stack
  // objects by their offset in the frame.
  struct RecObj {
    const llvm::Value *v;
    const kraftwerk::service::RecordType *rec;
    const llvm::Value *frame;  // the stack (null for a global)
    int64_t at;                // address or frame offset
  };
  const std::vector<RecObj> &RecordObjects() {
    if (rec_objs_built)
      return rec_objs;
    rec_objs_built = true;
    auto add = [&](const llvm::Value *v, const llvm::MDNode *md, const llvm::Value *frame, int64_t at) {
      auto *n = md && md->getNumOperands() ? llvm::dyn_cast<llvm::MDString>(md->getOperand(0)) : nullptr;
      if (!n || !v->hasName())
        return;
      if (const kraftwerk::service::RecordType *rec = types->record(n->getString()); rec && !rec->fields.empty())
        rec_objs.push_back({v, rec, frame, at});
    };
    for (const llvm::GlobalVariable &g : F.getParent()->globals())
      if (const llvm::MDNode *md = g.getMetadata("kraftwerk.record"); md && md->getNumOperands() == 2)
        if (auto *k = llvm::mdconst::dyn_extract<llvm::ConstantInt>(md->getOperand(1)))
          add(&g, md, nullptr, k->getSExtValue());
    for (const auto &bb : F)
      for (const auto &i : bb)
        if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(&i))
          if (const llvm::MDNode *md = gep->getMetadata("kraftwerk.record"))
            if (auto *k = gep->getNumIndices() == 1 ? llvm::dyn_cast<llvm::ConstantInt>(gep->getOperand(1)) : nullptr;
                k && gep->getSourceElementType()->isIntegerTy(8))
              add(gep, md, gep->getPointerOperand(), k->getSExtValue());
    return rec_objs;
  }
  std::vector<RecObj> rec_objs;
  bool rec_objs_built = false;
  std::vector<ElemBase> ElemBases(const llvm::Value *ptr) {
    std::vector<ElemBase> out;
    auto objAt = [&](const llvm::Value *frame, int64_t a, const llvm::Value *x,
                     std::vector<const llvm::Instruction *> parts) {
      for (const RecObj &o : RecordObjects())
        if (o.frame == frame && a >= o.at && a < o.at + int64_t(o.rec->size))
          out.push_back({(names.count(o.v) ? names[o.v] : o.v->getName().str()) + Member(o.v), o.rec, a - o.at, x, parts});
    };
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(ptr)) {
      auto *sum = llvm::dyn_cast<llvm::BinaryOperator>(ip->getOperand(0));
      if (!sum || sum->getOpcode() != llvm::Instruction::Add)
        return out;
      for (int swap = 0; swap < 2; ++swap) {
        const llvm::Value *b = sum->getOperand(swap), *x = sum->getOperand(1 - swap);
        // A global object: idx * size + A.
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(b)) {
          objAt(nullptr, k->getSExtValue(), x, {ip, sum});
          continue;
        }
        // A pointer parameter: ptrtoint p (+ C).
        int64_t c = 0;
        const llvm::Instruction *bi = nullptr;
        if (auto *ba = llvm::dyn_cast<llvm::BinaryOperator>(b); ba && ba->getOpcode() == llvm::Instruction::Add)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(ba->getOperand(1))) {
            c = k->getSExtValue();
            bi = ba;
            b = ba->getOperand(0);
          }
        auto *pt = llvm::dyn_cast<llvm::PtrToIntInst>(b);
        auto *a = pt ? llvm::dyn_cast<llvm::Argument>(pt->getOperand(0)) : nullptr;
        if (!a || a->getArgNo() >= param_types.size())
          continue;
        if (const kraftwerk::service::RecordType *rec = types->recordForType(param_types[a->getArgNo()], true)) {
          std::vector<const llvm::Instruction *> parts{ip, sum};
          if (bi)
            parts.push_back(bi);
          out.push_back({names[a] + "->", rec, c, x, parts});
        }
      }
      return out;
    }
    // A stack object: gep(gep(frame, idx * size), C), or gep(frame, idx *
    // size) at C = 0.
    auto *outer = llvm::dyn_cast<llvm::GetElementPtrInst>(ptr);
    if (!outer || outer->getNumIndices() != 1 || !outer->getSourceElementType()->isIntegerTy(8))
      return out;
    int64_t c = 0;
    const llvm::GetElementPtrInst *inner = outer;
    std::vector<const llvm::Instruction *> parts{outer};
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(outer->getOperand(1))) {
      c = k->getSExtValue();
      inner = llvm::dyn_cast<llvm::GetElementPtrInst>(outer->getPointerOperand());
      if (!inner || inner->getNumIndices() != 1 || !inner->getSourceElementType()->isIntegerTy(8))
        return out;
      parts.push_back(inner);
    }
    const llvm::Value *x = inner->getOperand(1);
    if (llvm::isa<llvm::Constant>(x) || !llvm::isa<llvm::AllocaInst>(inner->getPointerOperand()))
      return out;
    objAt(inner->getPointerOperand(), c, x, parts);
    return out;
  }
  std::optional<std::string> ArrayElement(llvm::Type *t, const llvm::Value *ptr,
                                          std::vector<const llvm::Instruction *> *parts = nullptr) {
    if (!types)
      return std::nullopt;
    uint64_t es = DL.getTypeStoreSize(t).getFixedValue();
    for (const ElemBase &eb : ElemBases(ptr)) {
      const kraftwerk::service::RecordType *rec = eb.rec;
      int64_t c = eb.c;
      const llvm::Value *x = eb.x;
      // The index, scaled by the element size: idx << k, idx * size,
      // (idx << k) & mask, or idx (size 1).
      auto *xo = llvm::dyn_cast<llvm::BinaryOperator>(x);
      auto index = [&](uint64_t scale) -> std::optional<std::string> {
        auto shiftOf = [&](const llvm::BinaryOperator *o) -> const llvm::Value * {
          auto *k = o ? llvm::dyn_cast<llvm::ConstantInt>(o->getOperand(1)) : nullptr;
          if (!k)
            return nullptr;
          if (o->getOpcode() == llvm::Instruction::Shl && k->getZExtValue() < 64 &&
              (uint64_t(1) << k->getZExtValue()) == scale)
            return o->getOperand(0);
          if (o->getOpcode() == llvm::Instruction::Mul && k->getZExtValue() == scale)
            return o->getOperand(0);
          return nullptr;
        };
        if (const llvm::Value *v = shiftOf(xo))
          return Value(v).s;
        if (xo && xo->getOpcode() == llvm::Instruction::And && llvm::isa<llvm::ConstantInt>(xo->getOperand(1))) {
          uint64_t mask = llvm::cast<llvm::ConstantInt>(xo->getOperand(1))->getZExtValue();
          const llvm::Value *v = shiftOf(llvm::dyn_cast<llvm::BinaryOperator>(xo->getOperand(0)));
          if (v && mask % scale == 0)
            return Paren(Value(v), kBitAnd) + " & " + Hex(mask / scale);
          if (scale == 1)
            return Value(x).s;  // bytes: the masked index itself
          return std::nullopt;
        }
        if (scale == 1)
          return Value(x).s;
        return std::nullopt;
      };
      for (const kraftwerk::service::RecordField &f : rec->fields) {
        if (!f.count || !f.elemSize || f.bitOffset < 0 || f.bitOffset % 8)
          continue;
        int64_t rel = c - f.bitOffset / 8, scale = f.elemSize;
        if (rel < 0 || rel >= scale * f.count)
          continue;
        // The element itself (its size the access's) or a field in it.
        std::string member;
        if (f.elemFields.empty()) {
          if (rel % scale || uint64_t(scale) != es)
            continue;
        } else {
          member = kraftwerk::service::RecordType::fieldAt(f.elemFields, rel % scale);
          bool fits = false;  // a field of the access's size
          for (const kraftwerk::service::RecordField &ef : f.elemFields)
            fits |= ef.name == member && ef.type.size == es;
          if (!fits)
            continue;
        }
        auto idx = index(uint64_t(scale));
        if (!idx)
          continue;
        if (rel / scale)
          *idx += " + " + std::to_string(rel / scale);
        if (parts)
          parts->insert(parts->end(), eb.parts.begin(), eb.parts.end());
        return eb.text + f.name + "[" + *idx + "]" + (member.empty() ? "" : "." + member);
      }
    }
    return std::nullopt;
  }
  // Kraftwerk: the address computations of array elements nothing else
  // uses, folded (they print as p->arr[i] at their loads and stores).
  void FoldArrayAddresses() {
    std::set<const llvm::Instruction *> parts, accesses;
    for (auto &bb : F)
      for (auto &i : bb) {
        const llvm::Value *ptr = nullptr;
        llvm::Type *t = nullptr;
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i))
          ptr = ld->getPointerOperand(), t = ld->getType();
        else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
          ptr = st->getPointerOperand(), t = st->getValueOperand()->getType();
        std::vector<const llvm::Instruction *> ps;
        if (ptr && ArrayElement(t, ptr, &ps)) {
          parts.insert(ps.begin(), ps.end());
          accesses.insert(&i);
        }
      }
    // Innermost first: an address part is folded when every user is an
    // access through it or a folded part.
    for (bool more = true; more;) {
      more = false;
      for (const llvm::Instruction *p : parts) {
        if (folded.count(p))
          continue;
        bool only = true;
        for (const llvm::User *u : p->users()) {
          auto *ui = llvm::dyn_cast<llvm::Instruction>(u);
          bool asPointer = ui && accesses.count(ui) &&
                           (llvm::isa<llvm::LoadInst>(ui) || llvm::cast<llvm::StoreInst>(ui)->getValueOperand() != p);
          only &= asPointer || (ui && folded.count(ui) && parts.count(ui));
        }
        if (only) {
          folded.insert(p);
          more = true;
        }
      }
    }
  }
  Expr Deref(llvm::Type *t, const llvm::Value *ptr, bool lvalue = false) {
    // (Debug info knows the field's real name.)
    if (auto f = StructName(ptr); f && IsField(*f))
      return {*f, kPrimary};
    if (auto at = ObjectOffset(ptr))
      return {ObjectField(at->first, at->second), kPrimary};
    // Kraftwerk: a slot of an object's vftable: this->vftable[i].
    if (this_arg || !objects.empty()) {
      const llvm::Value *x = StripPointerCasts(ptr);
      int64_t off = 0;
      if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x); add && add->getOpcode() == llvm::Instruction::Add) {
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
          off = k->getSExtValue();
          x = add->getOperand(0);
        }
      } else if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(x);
                 g && g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8)) {
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(*g->idx_begin())) {
          off = k->getSExtValue();
          x = StripPointerCasts(g->getPointerOperand());
        }
      }
      const uint64_t width = DL.getTypeStoreSize(t).getFixedValue();
      if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(x);
          ld && width == DL.getTypeStoreSize(ld->getType()).getFixedValue() && off >= 0 &&
          off % int64_t(width) == 0)
        if (auto o = ObjectOffset(ld->getPointerOperand()); o && o->second == 0 && Poly(o->first))
          return {ObjectAccess(o->first) + "vftable[" + std::to_string(off / int64_t(width)) + "]", kPrimary};
    }
    if (auto e = ArrayElement(t, ptr))
      return {*e, kPrimary};
    if (auto e = PointerArgElement(t, ptr))
      return {*e, kPrimary};
    // Kraftwerk: a named struct field is an lvalue of its own.
    if (auto f = StructName(ptr); f && IsField(*f))
      return {*f, kPrimary};
    if (auto f = StructName(ptr); f && !FirstField(ptr).empty())
      return {*f + Member(ptr) + FirstField(ptr), kPrimary};  // offset 0: the first field
    // Kraftwerk: a declared scalar on the stack, accessed as a whole.
    if (auto sc = Scalar(ptr); sc && sc->second == DL.getTypeStoreSize(t).getFixedValue())
      return {*StructName(ptr), kPrimary};
    if (auto *a = llvm::dyn_cast<llvm::Argument>(ptr);
        a && a->getArgNo() < param_first_fields.size() && !param_first_fields[a->getArgNo()].empty())
      return {names[a] + "->" + param_first_fields[a->getArgNo()], kPrimary};
    // Kraftwerk: a slot of the own stack that is a local.
    if (const Local *l = LocalAt(ptr); l && l->type == t)
      return {l->name, kPrimary};
    // Kraftwerk: Win64 stack-passed arguments (rsp + 0x28, +0x30, ...) and
    // PDB-declared struct locals/arrays on the rsp frame.
    if (auto roff = RspOff(ptr)) {
      if (!lvalue) {
        if (auto it = rsp_stack_args.find(*roff); it != rsp_stack_args.end())
          return {it->second.second, kPrimary};
      }
      for (const RspStruct &rs : rsp_structs) {
        if (*roff >= rs.off && *roff < rs.off + int64_t(rs.totalSize)) {
          uint64_t rel = uint64_t(*roff - rs.off);
          uint64_t idx = rs.elemSize ? rel / rs.elemSize : 0;
          uint64_t foff = rs.elemSize ? rel % rs.elemSize : rel;
          std::string field = rs.rec->fieldAt(foff);
          if (!field.empty()) {
            if (rs.totalSize > rs.elemSize)
              return {rs.name + "[" + std::to_string(idx) + "]." + field, kPrimary};
            return {rs.name + "." + field, kPrimary};
          }
        }
      }
    }
    // Kraftwerk: a global declared with a type (apply_type, debug info),
    // accessed as a whole: its name (or the address as that type).
    if (const auto *v = AppliedGlobal(ptr, t)) {
      if (!v->var.empty())
        return {v->var, kPrimary};
      return {"*(" + v->type + " *)" + Paren(Address(ptr), kUnary), kUnary};
    }
    // Kraftwerk: a global slot whose dynamic API pointer was resolved in this
    // function (`g_1433cc5b8 = GetProcAddress(..., "QueryApiImpl")` -> `pfn_QueryApiImpl`).
    if (auto a = ConstDataAddr(ptr))
      if (auto it = inferred_globals.find(*a); it != inferred_globals.end())
        return {it->second.name, kPrimary};
    // Kraftwerk: a global accessed as its own type is just its name.
    if (auto *g = llvm::dyn_cast<llvm::GlobalVariable>(ptr);
        g && g->getValueType() == t && !StructName(g))
      return {GlobalName(g), kPrimary};
    if (auto e = TableElement(t, ptr, lvalue))
      return *e;
    const Expr a = Address(ptr);
    return {"*(" + CType(t) + " *)" + Paren(a, kUnary), kUnary};
  }
  // Kraftwerk: the terms of a folded address sum (constants added up).
  void AddrTerms(const llvm::Value *v, std::vector<const llvm::Value *> &terms, int64_t &c) {
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v); ip && folded.count(ip))
      return AddrTerms(ip->getOperand(0), terms, c);
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(v); k && k->getBitWidth() <= 64) {
      c += k->getSExtValue();
      return;
    }
    if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(v);
        b && b->getOpcode() == llvm::Instruction::Add && folded.count(b)) {
      AddrTerms(b->getOperand(0), terms, c);
      AddrTerms(b->getOperand(1), terms, c);
      return;
    }
    terms.push_back(v);
  }
  // A folded term divided by 2^k (x << s, x * m), or nothing; dry: only
  // whether it can.
  std::optional<Expr> ScaledTerm(const llvm::Value *v, unsigned k, bool dry) {
    if (k == 0)
      return dry ? Expr{} : Value(v);
    auto *b = llvm::dyn_cast<llvm::BinaryOperator>(v);
    auto *kc = b && folded.count(b) ? llvm::dyn_cast<llvm::ConstantInt>(b->getOperand(1)) : nullptr;
    if (!kc || kc->getBitWidth() > 64)
      return std::nullopt;
    const uint64_t n = kc->getZExtValue(), W = uint64_t(1) << k;
    uint64_t factor = 0;
    if (b->getOpcode() == llvm::Instruction::Shl && n >= k && n < 64)
      factor = uint64_t(1) << (n - k);
    else if (b->getOpcode() == llvm::Instruction::Mul && n && n % W == 0)
      factor = n / W;
    if (!factor)
      return std::nullopt;
    if (dry)
      return Expr{};
    if (factor == 1)
      return Value(b->getOperand(0));
    return Bin(Value(b->getOperand(0)), "*", {std::to_string(factor), kPrimary}, kMultiplicative);
  }
  // p[index] for an access through a parameter inferred as an element
  // pointer (ptr_args); dry: only whether it is one.
  std::optional<std::string> PointerArgElement(llvm::Type *t, const llvm::Value *ptr, bool dry = false) {
    if (ptr_args.empty())
      return std::nullopt;
    std::vector<const llvm::Value *> terms;
    int64_t c = 0;
    AddrTerms(ptr, terms, c);
    const llvm::Argument *arg = nullptr;
    for (const llvm::Value *v : terms)
      if (auto *a = llvm::dyn_cast<llvm::Argument>(v); a && ptr_args.count(a)) {
        if (arg)
          return std::nullopt;
        arg = a;
      }
    if (!arg)
      return std::nullopt;
    const uint64_t W = ptr_args[arg];
    if (DL.getTypeStoreSize(t).getFixedValue() != W || c % int64_t(W))
      return std::nullopt;
    const unsigned k = llvm::countr_zero(W);
    std::string idx;
    for (const llvm::Value *v : terms) {
      if (v == arg)
        continue;
      auto e = ScaledTerm(v, k, dry);
      if (!e)
        return std::nullopt;
      if (!dry)
        idx += (idx.empty() ? "" : " + ") + Paren(*e, kAdditive);
    }
    if (dry)
      return std::string();
    const int64_t ci = c / int64_t(W);
    if (idx.empty())
      idx = std::to_string(ci);
    else if (ci)
      idx += (ci < 0 ? " - " : " + ") + std::to_string(ci < 0 ? -ci : ci);
    return names[arg] + "[" + idx + "]";
  }
  // Kraftwerk: an element of a table at a constant address, C + idx * size
  // (idx << k, idx * size, or (y >> s) & mask / (y << s) & mask with the
  // scale taken out of the shift and the mask): g_C[idx]. A narrower read
  // whose index strides wider (a byte of a dword table, read at C + 1) is
  // that part of the element: (uint8_t)(g_C[idx] >> 8).
  std::optional<Expr> TableElement(llvm::Type *t, const llvm::Value *ptr, bool lvalue) {
    const uint64_t es = DL.getTypeStoreSize(t).getFixedValue();
    if (!es || (es & (es - 1)) || !t->isIntegerTy())
      return std::nullopt;
    const llvm::Value *x = ptr;
    if (auto *c = llvm::dyn_cast<llvm::IntToPtrInst>(x))
      x = c->getOperand(0);
    auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x);
    if (!add || (add->getOpcode() != llvm::Instruction::Add &&
                 add->getOpcode() != llvm::Instruction::Or))
      return std::nullopt;
    const llvm::Value *base = add->getOperand(1), *off = add->getOperand(0);
    if (!llvm::isa<llvm::ConstantInt>(base))
      std::swap(base, off);
    auto *bc = llvm::dyn_cast<llvm::ConstantInt>(base);
    if (!bc || bc->getBitWidth() > 64 || bc->getZExtValue() < 0x100 || llvm::isa<llvm::Constant>(off))
      return std::nullopt;
    // Negative displacements like `rsp - 0x30` (0xffffffffffffffd0) are offsets
    // from a pointer, never global table base addresses.
    int64_t sbase = bc->getSExtValue();
    if (sbase < 0 && sbase >= -0x10000000LL)
      return std::nullopt;
    if (auto *z = llvm::dyn_cast<llvm::ZExtInst>(off))
      off = z->getOperand(0);
    // Stack pointers and known pointer values are bases, not table indices.
    if (off->hasName()) {
      llvm::StringRef on = off->getName();
      if (on == "rsp" || on == "esp" || on == "sp" || on == "stack")
        return std::nullopt;
    }
    if (pointer_vars.count(off))
      return std::nullopt;
    auto constOp = [](const llvm::BinaryOperator *o) -> std::optional<uint64_t> {
      auto *kc = o ? llvm::dyn_cast<llvm::ConstantInt>(o->getOperand(1)) : nullptr;
      if (!kc || kc->getBitWidth() > 64)
        return std::nullopt;
      return kc->getZExtValue();
    };
    auto num = [](uint64_t n) { return Expr{std::to_string(n), kPrimary}; };
    auto *o = llvm::dyn_cast<llvm::BinaryOperator>(off);
    // The stride: the access size, or wider for narrow reads when the
    // index says so.
    uint64_t S = es;
    if (!lvalue && es < 8 && o) {
      uint64_t natural = 0;
      if (o->getOpcode() == llvm::Instruction::And && constOp(o) && *constOp(o))
        natural = uint64_t(1) << std::min<unsigned>(3, llvm::countr_zero(*constOp(o)));
      else if (o->getOpcode() == llvm::Instruction::Shl && constOp(o) && *constOp(o) <= 3)
        natural = uint64_t(1) << *constOp(o);
      if (natural > es)
        S = natural;
    }
    const unsigned k = llvm::countr_zero(S);
    std::optional<Expr> idx;
    if (k == 0) {
      idx = Value(off);
    } else if (o && o->getOpcode() == llvm::Instruction::Shl && constOp(o) == k) {
      idx = Value(o->getOperand(0));
    } else if (o && o->getOpcode() == llvm::Instruction::Mul && constOp(o) == S) {
      idx = Value(o->getOperand(0));
    } else if (o && o->getOpcode() == llvm::Instruction::And && constOp(o)) {
      const uint64_t mask = *constOp(o);
      auto *in = llvm::dyn_cast<llvm::BinaryOperator>(o->getOperand(0));
      auto s = constOp(in);
      if (mask & (S - 1) || !s)
        return std::nullopt;
      const Expr m{Hex(mask >> k), kPrimary};
      const unsigned w = in->getType()->getIntegerBitWidth();
      std::optional<Expr> y;
      if (in->getOpcode() == llvm::Instruction::LShr && *s + k < w)
        y = Bin(Value(in->getOperand(0)), ">>", num(*s + k), kShift);
      else if (in->getOpcode() == llvm::Instruction::Shl && *s == k)
        y = Value(in->getOperand(0));
      else if (in->getOpcode() == llvm::Instruction::Shl && *s > k && *s < w)
        y = Bin(Value(in->getOperand(0)), "<<", num(*s - k), kShift);
      if (y)
        idx = Bin(*y, "&", m, kBitAnd);
    }
    if (!idx)
      return std::nullopt;
    uint64_t addr = bc->getZExtValue(), part = 0;
    if (S != es) {
      part = addr & (S - 1);
      addr -= part;
      if (part % es)
        return std::nullopt;
    }
    // Use the user's/symbol's name for the table when available, else g_<ADDR>
    // (both are linked to data by Studio).
    std::string tname = name_of ? name_of(addr) : std::string();
    if (tname.empty() && addr < 0x10000)
      return std::nullopt;
    if (tname.empty())
      tname = "g_" + llvm::utohexstr(addr, true);
    Expr elem{tname + "[" + idx->s + "]", kPrimary};
    if (S == es)
      return elem;
    if (part)
      elem = Bin(elem, ">>", num(part * 8), kShift);
    return Expr{"(" + CType(t) + ")" + Paren(elem, kUnary), kUnary};
  }
  static std::string GlobalName(const llvm::GlobalValue *g) {
    std::string n;
    for (char c : g->getName())
      n += std::isalnum(static_cast<unsigned char>(c)) ? c : '_';
    return n;
  }
  // A parameter printed with a pointer type (its arithmetic needs casts).
  bool TypedPointerArg(const llvm::Value *v) const {
    auto *a = llvm::dyn_cast<llvm::Argument>(v);
    return a && a->getType()->isPointerTy();
  }
  // Kraftwerk: how a record object's fields are named: "->" for one
  // reached through a pointer (kraftwerk.pointer_object, SharedUserData).
  static const char *Member(const llvm::Value *v) {
    auto *g = llvm::dyn_cast<llvm::GlobalVariable>(v);
    return g && g->getMetadata("kraftwerk.pointer_object") ? "->" : ".";
  }
  static std::string FirstField(const llvm::Value *v) {
    const llvm::MDNode *md = nullptr;
    if (auto *i = llvm::dyn_cast<llvm::Instruction>(v))
      md = i->getMetadata("kraftwerk.struct");
    else if (auto *g = llvm::dyn_cast<llvm::GlobalVariable>(v))
      md = g->getMetadata("kraftwerk.struct");
    if (md && md->getNumOperands() == 1)
      if (auto *s = llvm::dyn_cast<llvm::MDString>(md->getOperand(0)))
        return s->getString().str();
    return "";
  }
  // Kraftwerk: a declared scalar stack variable (kraftwerk.scalar on its
  // address): its type and size.
  static std::optional<std::pair<std::string, uint64_t>> Scalar(const llvm::Value *v) {
    auto *i = llvm::dyn_cast<llvm::Instruction>(v);
    const llvm::MDNode *md = i ? i->getMetadata("kraftwerk.scalar") : nullptr;
    if (!md || md->getNumOperands() != 2 || !v->hasName())
      return std::nullopt;
    auto *t = llvm::dyn_cast<llvm::MDString>(md->getOperand(0));
    auto *k = llvm::mdconst::dyn_extract<llvm::ConstantInt>(md->getOperand(1));
    if (!t || !k)
      return std::nullopt;
    return std::make_pair(t->getString().str(), k->getZExtValue());
  }
  static bool IsField(const std::string &n) {
    return n.find('.') != std::string::npos || n.find("->") != std::string::npos;
  }
  // Kraftwerk: a struct object or field it named (`kraftwerk.struct`
  // metadata on the address): "_STARTUPINFOW" or "_STARTUPINFOW.dwFlags".
  static std::optional<std::string> StructName(const llvm::Value *v) {
    const llvm::MDNode *md = nullptr;
    if (auto *i = llvm::dyn_cast<llvm::Instruction>(v))
      md = i->getMetadata("kraftwerk.struct");
    else if (auto *g = llvm::dyn_cast<llvm::GlobalVariable>(v))
      md = g->getMetadata("kraftwerk.struct");
    if (!md || !v->hasName())
      return std::nullopt;
    return v->getName().str();
  }
  // Kraftwerk: the platform types' entry of a call's function ("kernel32.dll!
  // Sleep", "__imp_Sleep", "_Sleep@4" -> Sleep), or of a dynamically resolved
  // function pointer (GetProcAddress / dlsym -> F_VirtualAlloc); null if none.
  const llvm::json::Object *LibFunc(const llvm::CallBase *c) const {
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    const llvm::Function *f = Callee(c);
    if (!f) {
      const llvm::Value *t = c->getCalledOperand();
      while (auto *ci = llvm::dyn_cast<llvm::CastInst>(t)) {
        if (!ci->isNoopCast(DL))
          break;
        t = ci->getOperand(0);
      }
      auto it = resolved_proc.find(t);
      return it != resolved_proc.end() ? it->second : nullptr;
    }
    if (!lib)
      return nullptr;
    llvm::StringRef plain = f->getName();
    if (plain.contains('!'))
      plain = plain.rsplit('!').second;
    plain.consume_front("__imp_");
    const llvm::json::Object *e = lib->entry(kraftwerk::service::TypeLibrary::Func, plain);
    if (!e && (plain.starts_with("_") || plain.starts_with("@")) && plain.contains('@'))
      e = lib->entry(kraftwerk::service::TypeLibrary::Func, plain.drop_front(1).split('@').first);
    // The binary's own function with a prototype of its own (a C++
    // mangling): the lift keeps it on the declaration.
    if (!e && f->hasFnAttribute("kraftwerk.proto")) {
      auto it = own_protos.find(f);
      if (it == own_protos.end()) {
        auto v = llvm::json::parse(f->getFnAttribute("kraftwerk.proto").getValueAsString());
        if (!v) {
          llvm::consumeError(v.takeError());
          return nullptr;
        }
        it = own_protos.emplace(f, std::move(*v)).first;
      }
      e = it->second.getAsObject();
    }
    return e;
  }
  mutable std::map<const llvm::Function *, llvm::json::Value> own_protos;
  // Kraftwerk: a constant stored to a struct field (kraftwerk.field
  // metadata: record, field) whose record gives the field a constant set.
  std::optional<std::string> FieldConstant(const llvm::StoreInst *store, const llvm::Value *ptr,
                                          const llvm::Value *val) const {
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    auto *k = llvm::dyn_cast<llvm::ConstantInt>(val);
    auto *i = llvm::dyn_cast<llvm::Instruction>(ptr);
    const llvm::MDNode *md = store->getMetadata("kraftwerk.field");
    if (!md)
      md = i ? i->getMetadata("kraftwerk.field") : nullptr;
    if (!lib || !k || !md || md->getNumOperands() != 2 || k->getBitWidth() > 64)
      return std::nullopt;
    auto *field = llvm::dyn_cast<llvm::MDString>(md->getOperand(1));
    // A store of the field's size only (one at offset 0 may be wider).
    if (const llvm::json::Value *t = FieldType(md); !t || lib->layout(*t).size * 8 != k->getBitWidth())
      return std::nullopt;
    const llvm::json::Object *body = RecordBody(md);
    const llvm::json::Object *consts = body ? body->getObject("consts") : nullptr;
    if (auto set = consts && field ? consts->getString(field->getString()) : std::nullopt) {
      std::string n = lib->constantName(*set, k->getSExtValue());
      if (!n.empty())
        return n;
    }
    return std::nullopt;
  }
  // Kraftwerk: the body ({"size","fields",...}) of the record a
  // kraftwerk.field node names (tried as a typedef, struct and union tag).
  const llvm::json::Object *RecordBody(const llvm::MDNode *md) const {
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    auto *rec = md && md->getNumOperands() == 2 ? llvm::dyn_cast<llvm::MDString>(md->getOperand(0)) : nullptr;
    if (!lib || !rec)
      return nullptr;
    for (std::string cand : {rec->getString().str(), "struct " + rec->getString().str(),
                             "union " + rec->getString().str()}) {
      if (!lib->definition(cand))
        continue;
      const llvm::json::Value *r = lib->resolve(llvm::json::Value(cand));
      const llvm::json::Object *o = r ? r->getAsObject() : nullptr;
      return o ? (o->getObject("struct") ? o->getObject("struct") : o->getObject("union")) : nullptr;
    }
    return nullptr;
  }
  // Kraftwerk: the type of the field a kraftwerk.field node names, through
  // inline records ("Misc.VirtualSize"); null if unknown.
  const llvm::json::Value *FieldType(const llvm::MDNode *md) const {
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    const llvm::json::Object *body = RecordBody(md);
    auto *field = body ? llvm::dyn_cast<llvm::MDString>(md->getOperand(1)) : nullptr;
    if (!field)
      return nullptr;
    llvm::StringRef rest = field->getString();
    while (body) {
      auto [head, tail] = rest.split('.');
      // "szName[3]": the element of an array field.
      bool element = head.ends_with("]") && head.contains('[');
      if (element)
        head = head.split('[').first;
      const llvm::json::Array *fs = body->getArray("fields");
      const llvm::json::Value *t = nullptr;
      for (size_t k = 0; fs && k < fs->size() && !t; ++k)
        if (const llvm::json::Array *f = (*fs)[k].getAsArray(); f && f->size() >= 3)
          if (auto n = (*f)[0].getAsString(); n && *n == head)
            t = &(*f)[1];
      if (t && element) {
        const llvm::json::Object *a = t->getAsObject();
        t = a ? a->get("array") : nullptr;
      }
      if (!t)
        return nullptr;
      if (tail.empty())
        return t;
      // Into an inline or named record.
      const llvm::json::Value *r = lib->resolve(*t);
      const llvm::json::Object *o = r ? r->getAsObject() : nullptr;
      body = o ? (o->getObject("struct") ? o->getObject("struct") : o->getObject("union")) : nullptr;
      rest = tail;
    }
    return nullptr;
  }
  // Kraftwerk: a constant compared with the result of a call whose return
  // value has a constant set (GetLastError() == ERROR_ALREADY_EXISTS).
  std::optional<Expr> NamedResultCompare(const llvm::Value *l, const llvm::Value *r, const char *op) {
    auto call = [&](const llvm::Value *v) -> const llvm::CallBase * {
      while (auto *ci = llvm::dyn_cast<llvm::CastInst>(v))
        v = ci->getOperand(0);
      return llvm::dyn_cast<llvm::CallBase>(v);
    };
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    for (int swap = 0; swap < 2 && lib; ++swap) {
      const llvm::Value *a = swap ? r : l, *b = swap ? l : r;
      auto *k = llvm::dyn_cast<llvm::ConstantInt>(b);
      const llvm::CallBase *c = call(a);
      if (!k || !c || k->getBitWidth() > 64)
        continue;
      const llvm::json::Object *e = LibFunc(c);
      auto set = e ? e->getString("ret_consts") : std::nullopt;
      if (!set)
        continue;
      std::string n = lib->constantName(*set, k->getSExtValue());
      if (n.empty())
        continue;
      Expr named{n.find(' ') == std::string::npos ? n : "(" + n + ")", kPrimary};
      return swap ? Bin(named, op, Value(a), kEquality) : Bin(Value(a), op, named, kEquality);
    }
    return std::nullopt;
  }
  // Kraftwerk: calls of named functions (imports, its own functions under
  // their readable names) and through pointers (a vftable slot named
  // "vfn.Class::method" prints as that method).
  Expr GenericCall(const llvm::CallBase *c) {
    // An indirect jump the lift could not resolve: its target only.
    if (const llvm::Function *f = Callee(c);
        f && f->getName() == "__kraftwerk_jump_indirect" && c->arg_size() > 0)
      return {"jump_indirect(" + Value(c->getArgOperand(0)).s + ") /* unresolved */", kPrimary};
    // A call that keeps the whole state: call_state(target).
    if (const llvm::Function *f = Callee(c);
        f && f->getName().starts_with("__kraftwerk_call") && c->arg_size() > 0)
      return {"call_state(" + Value(c->getArgOperand(0)).s + ")", kPrimary};
    std::string callee;
    bool method_call = false; // the object is in front, no argument
    if (const llvm::Function *f = Callee(c)) {
      callee = f->getName().str();
    } else {
      const llvm::Value *t = c->getCalledOperand();
      // A virtual call RTTI resolved: {label, name of the function}.
      const llvm::MDNode *vc = c->getMetadata("kraftwerk.vcall");
      // One of several functions: object->method(...).
      if (vc && vc->getNumOperands() == 3 && c->arg_size()) {
        auto text = [&](unsigned k) { return llvm::cast<llvm::MDString>(vc->getOperand(k))->getString().str(); };
        if (text(1).empty()) {
          std::string obj;
          const llvm::Value *self = StripPointerCasts(c->getArgOperand(0));
          if (self == this_arg || objects.count(self))
            obj = ObjectAccess(self);
          else
            // (A parameter with its declared record is a pointer already.)
            obj = Paren(Value(llvm::isa<llvm::Argument>(self) && self->getType()->isPointerTy()
                                  ? self
                                  : c->getArgOperand(0)),
                        kPrimary) +
                  "->";
          callee = "/* virtual " + text(0) + " */ " + obj + text(2);
          method_call = true;
        } else {
          callee = "/* virtual " + text(0) + " */ " + text(1);
        }
      } else
      if (vc && vc->getNumOperands() == 2)
        callee = "/* virtual " + llvm::cast<llvm::MDString>(vc->getOperand(0))->getString().str() +
                 " */ " + llvm::cast<llvm::MDString>(vc->getOperand(1))->getString().str();
      else if (t->hasName() && t->getName().starts_with("vfn."))
        callee = "/* virtual */ " + t->getName().drop_front(4).str();
      else if (t->hasName() && t->getName().starts_with("env->"))
        callee = "(*env)->" + t->getName().drop_front(5).str(); // JNI
      else if ([&]() {
        const llvm::Value *r = t;
        while (auto *ci = llvm::dyn_cast<llvm::CastInst>(r)) {
          if (!ci->isNoopCast(DL))
            break;
          r = ci->getOperand(0);
        }
        return resolved_proc.count(r) && var_types.count(r);
      }()) {
        // Already declared with its exact C function-pointer type (e.g. from GetProcAddress/dlsym).
        callee = Value(t).s;
      } else {
        // Kraftwerk: the pointer typed as the call is made (its result and
        // arguments), so it compiles (C23 reads () as no parameters).
        llvm::FunctionType *ft = c->getFunctionType();
        std::string ret = ft->getReturnType()->isVoidTy() ? "void" : CType(ft->getReturnType());
        std::string ps;
        bool ok = !ret.empty();
        for (llvm::Type *pt : ft->params()) {
          const std::string t2 = pt->isPointerTy() ? "void *" : CType(pt);
          ok = ok && !t2.empty();
          ps += (ps.empty() ? "" : ", ") + t2;
        }
        if (ft->isVarArg())
          ps += ps.empty() ? "..." : ", ...";
        if (ps.empty())
          ps = "void";
        callee = ok ? "(*(" + ret + " (*)(" + ps + "))" + Paren(Value(t), kUnary) + ")"
                    : "(*(void (*)())" + Paren(Value(t), kUnary) + ")";
      }
    }
    // A function the platform types declare: its header, and constant
    // arguments by name (the parameter's constant set, NULL, TRUE/FALSE).
    const llvm::json::Array *params = nullptr;
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    unsigned first = 0;
    const llvm::json::Object *entry = LibFunc(c);
    {
      if (entry) {
        if (auto h = entry->getString("header"))
          c_headers.insert(lib->includeFor(*h));
        params = entry->getArray("params");
        // A hidden result pointer comes first.
        if (params && c->arg_size() == params->size() + 1 && !entry->getBoolean("variadic").value_or(false))
          first = 1;
      }
    }
    // Pre-scan string arguments so a companion end-pointer (begin + len,
    // e.g. std::string(begin, end)) prints as `"/path" + 21` instead of &g_...
    struct StrArg {
      uint64_t addr;
      size_t byteLen;
      size_t charLen;
      std::string lit;
    };
    std::vector<StrArg> strArgs;
    if (read_string) {
      for (unsigned k = 0; k < c->arg_size(); ++k) {
        if (auto a = ConstDataAddr(c->getArgOperand(k))) {
          if (auto ws = read_string(*a, 4))
            strArgs.push_back({*a, ws->size() * 2, ws->size(), "L" + CLiteral(*ws)});
          else if (auto ns = read_string(*a, 3))
            strArgs.push_back({*a, ns->size(), ns->size(), CLiteral(*ns)});
        }
      }
    }
    std::string s = callee + "(";
    for (unsigned k = method_call ? 1 : 0; k < c->arg_size(); ++k) {
      const llvm::Value *a = c->getArgOperand(k);
      std::string text;
      const llvm::json::Object *param =
          params && k >= first && k - first < params->size() ? (*params)[k - first].getAsObject() : nullptr;
      if (param) {
        if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(a)) {
          if (auto set = param->getString("consts"))
            text = lib->constantName(*set, ci->getSExtValue());
          if (text.empty() && ci->getBitWidth() <= 64 && ci->getZExtValue() <= 1)
            if (const llvm::json::Value *t = param->get("type"))
              if (auto sp = t->getAsString(); sp && (*sp == "BOOL" || *sp == "BOOLEAN"))
                text = ci->isZero() ? "FALSE" : "TRUE";
          // A negative value of a signed parameter (fd = -1).
          if (text.empty() && ci->isNegative())
            if (const llvm::json::Value *t = param->get("type"))
              if (lib->layout(*t).isSigned)
                text = std::to_string(ci->getSExtValue());
        } else if (llvm::isa<llvm::ConstantPointerNull>(a)) {
          text = "NULL";
          uses_null = true;
        }
        if (text.empty())
          if (const llvm::json::Value *t = param->get("type"))
            if (unsigned unit = kraftwerk::service::argnotes::charPointer(lib, lib->spell(*t)))
              if (auto str = StringLiteral(a, unit))
                text = str->s;
      }
      if (text.empty())
        if (auto str = StringLiteral(a))
          text = str->s;
      if (text.empty() && !strArgs.empty())
        if (auto ea = ConstDataAddr(a))
          for (const StrArg &sa : strArgs)
            if (*ea == sa.addr + sa.byteLen) {
              text = sa.lit + " + " + std::to_string(sa.charLen);
              break;
            }
      s += (k > (method_call ? 1u : 0u) ? ", " : "") + (text.empty() ? Value(a).s : text);
    }
    return {s + ")", kPrimary};
  }
  // Kraftwerk: raw (unquoted) C string at a constant data address, for
  // dynamic API & module resolution (GetProcAddress / dlsym / LoadLibrary*).
  std::optional<std::string> RawCString(const llvm::Value *v, unsigned unit = 1) const {
    if (!read_string || !v)
      return std::nullopt;
    while (auto *ci = llvm::dyn_cast<llvm::CastInst>(v)) {
      if (!ci->isNoopCast(DL) && !llvm::isa<llvm::IntToPtrInst>(ci) &&
          !llvm::isa<llvm::PtrToIntInst>(ci))
        break;
      v = ci->getOperand(0);
    }
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
        ce && (ce->getOpcode() == llvm::Instruction::IntToPtr ||
               ce->getOpcode() == llvm::Instruction::PtrToInt))
      v = ce->getOperand(0);
    uint64_t addr = 0;
    if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(v)) {
      if (ci->getBitWidth() != 32 && ci->getBitWidth() != 64)
        return std::nullopt;
      addr = ci->getZExtValue();
    } else if (auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(v)) {
      if (!gv->getName().starts_with("g_"))
        return std::nullopt;
      if (auto *md = gv->getMetadata("kraftwerk.data_addr"); md && md->getNumOperands() == 1)
        if (auto *cm = llvm::dyn_cast<llvm::ConstantAsMetadata>(md->getOperand(0)))
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(cm->getValue()))
            addr = k->getZExtValue();
    } else {
      return std::nullopt;
    }
    if (addr < 0x100)
      return std::nullopt;
    if (unit == 2) {
      if (auto s = read_string(addr, 2))
        return s;
      return read_string(addr, 4);
    }
    if (auto s = read_string(addr, 1))
      return s;
    return read_string(addr, 3);
  }
  // If `c` loads or looks up a module (`LoadLibraryA/W`, `LoadLibraryExA/W`,
  // `GetModuleHandleA/W`, `dlopen`), returns a clean identifier stem for the
  // library ("xgameruntime.dll" -> "xgameruntime").
  std::string DynamicModuleStem(const llvm::CallBase *c) const {
    const llvm::Function *f = Callee(c);
    if (!f || c->arg_size() == 0)
      return {};
    llvm::StringRef plain = f->getName();
    if (plain.contains('!'))
      plain = plain.rsplit('!').second;
    plain.consume_front("__imp_");
    if ((plain.starts_with("_") || plain.starts_with("@")) && plain.contains('@'))
      plain = plain.drop_front(1).split('@').first;
    unsigned unit = 0;
    if (plain == "LoadLibraryA" || plain == "LoadLibraryExA" ||
        plain == "GetModuleHandleA" || plain == "dlopen")
      unit = 1;
    else if (plain == "LoadLibraryW" || plain == "LoadLibraryExW" ||
             plain == "GetModuleHandleW")
      unit = 2;
    if (!unit)
      return {};
    auto raw = RawCString(c->getArgOperand(0), unit);
    if (!raw || raw->empty())
      return {};
    llvm::StringRef s(*raw);
    if (size_t slash = s.find_last_of("/\\"); slash != llvm::StringRef::npos)
      s = s.drop_front(slash + 1);
    // Strip common shared-library / executable extensions (case-insensitive).
    std::string low = s.lower();
    if (size_t soPos = low.find(".so."); soPos != std::string::npos)
      s = s.take_front(soPos);
    else {
      for (llvm::StringRef ext : {".dll", ".exe", ".drv", ".ocx", ".sys", ".dylib", ".so"}) {
        if (llvm::StringRef(low).ends_with(ext)) {
          s = s.drop_back(ext.size());
          break;
        }
      }
    }
    std::string stem;
    for (char ch : s) {
      if (std::isalnum(static_cast<unsigned char>(ch)))
        stem.push_back(ch);
      else if (!stem.empty() && stem.back() != '_')
        stem.push_back('_');
    }
    while (!stem.empty() && stem.back() == '_')
      stem.pop_back();
    if (stem.empty() || stem.size() > 48 ||
        std::isdigit(static_cast<unsigned char>(stem[0])))
      return {};
    return stem;
  }
  // If `c` is a dynamic symbol lookup (`GetProcAddress(hMod, "Name")`,
  // `dlsym(h, "Name")`, `wglGetProcAddress("Name")`, ...), returns the valid
  // identifier symbol name ("Name").
  std::string DynamicProcSymbol(const llvm::CallBase *c) const {
    const llvm::Function *f = Callee(c);
    if (!f)
      return {};
    llvm::StringRef plain = f->getName();
    if (plain.contains('!'))
      plain = plain.rsplit('!').second;
    plain.consume_front("__imp_");
    if ((plain.starts_with("_") || plain.starts_with("@")) && plain.contains('@'))
      plain = plain.drop_front(1).split('@').first;
    int argIdx = -1;
    if (plain == "GetProcAddress" || plain == "GetProcAddressForCaller" ||
        plain == "dlsym" || plain == "dlvsym")
      argIdx = 1;
    else if (plain == "wglGetProcAddress" || plain == "glXGetProcAddress" ||
             plain == "glXGetProcAddressARB" || plain == "eglGetProcAddress")
      argIdx = 0;
    if (argIdx < 0 || unsigned(argIdx) >= c->arg_size())
      return {};
    auto raw = RawCString(c->getArgOperand(unsigned(argIdx)));
    if (!raw || raw->empty() || raw->size() > 80)
      return {};
    if (!std::isalpha(static_cast<unsigned char>((*raw)[0])) && (*raw)[0] != '_')
      return {};
    for (char ch : *raw)
      if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '_')
        return {};
    return *raw;
  }
  // Spell a TypeLibrary Func entry as a C function-pointer type
  // ("LPVOID (*)(LPVOID, SIZE_T, DWORD, DWORD)"); empty if complex/invalid.
  static std::string FnPtrSpell(const kraftwerk::service::TypeLibrary *lib,
                                const llvm::json::Object *e) {
    if (!lib || !e)
      return {};
    auto okType = [](const std::string &s) {
      if (s.empty())
        return false;
      for (char ch : s)
        if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '_' &&
            ch != ' ' && ch != '*')
          return false;
      return true;
    };
    std::string ret = "void";
    if (const llvm::json::Value *r = e->get("ret")) {
      ret = lib->spell(*r);
      if (!okType(ret))
        return {};
    }
    std::string ps;
    if (const llvm::json::Array *params = e->getArray("params")) {
      for (const llvm::json::Value &pv : *params) {
        const llvm::json::Object *po = pv.getAsObject();
        const llvm::json::Value *pt = po ? po->get("type") : nullptr;
        if (!pt)
          return {};
        std::string sp = lib->spell(*pt);
        if (!okType(sp))
          return {};
        ps += (ps.empty() ? "" : ", ") + sp;
      }
    }
    if (e->getBoolean("variadic").value_or(false))
      ps += ps.empty() ? "..." : ", ...";
    if (ps.empty())
      ps = "void";
    return ret + " (*)(" + ps + ")";
  }
  // Kraftwerk: a constant address pointing at a string in read-only data
  // prints as a C string literal ("..." or L"..."). When forcedUnit is 1 or
  // 2 (a known char/wchar_t pointer), uses that width directly; otherwise
  // auto-detects UTF-16LE first, then narrow ASCII.
  std::optional<Expr> StringLiteral(const llvm::Value *v, unsigned forcedUnit = 0) {
    if (!read_string || !v)
      return std::nullopt;
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
        ce && (ce->getOpcode() == llvm::Instruction::IntToPtr ||
               ce->getOpcode() == llvm::Instruction::PtrToInt))
      v = ce->getOperand(0);
    else if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v))
      v = ip->getOperand(0);
    uint64_t addr = 0;
    if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(v)) {
      if (ci->getBitWidth() != 32 && ci->getBitWidth() != 64)
        return std::nullopt;
      addr = ci->getZExtValue();
    } else if (auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(v)) {
      // A global at a data address (&g_<addr>, or named after a symbol such
      // as a function's static string) whose address points to a string.
      if (auto *md = gv->getMetadata("kraftwerk.data_addr"); md && md->getNumOperands() == 1)
        if (auto *cm = llvm::dyn_cast<llvm::ConstantAsMetadata>(md->getOperand(0)))
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(cm->getValue()))
            addr = k->getZExtValue();
    } else {
      return std::nullopt;
    }
    if (addr < 0x100)
      return std::nullopt;
    if (forcedUnit == 1 || forcedUnit == 2) {
      if (auto str = read_string(addr, forcedUnit))
        return Expr{(forcedUnit == 2 ? "L" : "") + CLiteral(*str), kPrimary};
      return std::nullopt;
    }
    if (auto str = read_string(addr, 4))
      return Expr{"L" + CLiteral(*str), kPrimary};
    if (auto str = read_string(addr, 3))
      return Expr{CLiteral(*str), kPrimary};
    return std::nullopt;
  }
  std::vector<std::string> alloca_decls; // other allocas
  std::string stack_alloca_decl;         // uint8_t stack[N]; (emitted only if used)
  bool uses_raw_stack = false;
  // Kraftwerk: slots of the own stack as locals. stack_base is the alloca,
  // entry_rsp the offset of the entry rsp in it; a local is a slot below
  // every escaping address, accessed with one type only; one never read is
  // dead (its stores are not printed).
  const llvm::AllocaInst *stack_base = nullptr;
  int64_t entry_rsp = 0;
  struct Local {
    llvm::Type *type = nullptr;
    unsigned size = 0;
    bool loaded = false, mixed = false;
    std::string name;
  };
  std::map<int64_t, Local> locals;
  std::optional<int64_t> StackOff(const llvm::Value *p) const {
    if (!stack_base)
      return std::nullopt;
    if (p == stack_base)
      return 0;
    if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(p)) {
      llvm::APInt off(64, 0);
      if (g->getPointerOperand() == stack_base && g->accumulateConstantOffset(DL, off))
        return off.getSExtValue();
      return std::nullopt;
    }
    const llvm::Value *x = nullptr;
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(p))
      x = ip->getOperand(0);
    else if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(p);
             ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
      x = ce->getOperand(0);
    if (!x)
      return std::nullopt;
    int64_t off = 0;
    if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x);
        add && add->getOpcode() == llvm::Instruction::Add)
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
        off = k->getSExtValue();
        x = add->getOperand(0);
      }
    if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(x)) {
      if (pi->getOperand(0) == stack_base)
        return off;
      // ptrtoint(gep(stack, C)): a named object's address (nameStructArgs).
      if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(pi->getOperand(0))) {
        llvm::APInt go(64, 0);
        if (g->getPointerOperand() == stack_base && g->accumulateConstantOffset(DL, go))
          return off + go.getSExtValue();
      }
    }
    return std::nullopt;
  }
  // A stack address as an integer: ptrtoint(stack) [+ C].
  std::optional<int64_t> IntOff(const llvm::Value *x) const {
    if (!stack_base)
      return std::nullopt;
    int64_t off = 0;
    if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x);
        add && add->getOpcode() == llvm::Instruction::Add)
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
        if (!k->getValue().isSignedIntN(64)) // i128: x + 2^63
          return std::nullopt;
        off = k->getSExtValue();
        x = add->getOperand(0);
      }
    if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(x)) {
      if (pi->getOperand(0) == stack_base)
        return off;
      // ptrtoint(gep(stack, C)): a named object's address (nameStructArgs).
      if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(pi->getOperand(0))) {
        llvm::APInt go(64, 0);
        if (g->getPointerOperand() == stack_base && g->accumulateConstantOffset(DL, go))
          return off + go.getSExtValue();
      }
    }
    return std::nullopt;
  }
  const Local *LocalAt(const llvm::Value *p) const {
    auto off = StackOff(p);
    if (!off)
      return nullptr;
    auto it = locals.find(*off);
    return it != locals.end() && !it->second.mixed ? &it->second : nullptr;
  }
  bool DeadStore(const llvm::StoreInst *s) const {
    const Local *l = LocalAt(s->getPointerOperand());
    return l && !l->loaded;
  }
  void FindLocals() {
    for (auto &i : F.getEntryBlock())
      if (auto *a = llvm::dyn_cast<llvm::AllocaInst>(&i)) {
        stack_base = a;
        break;
      }
    if (!stack_base)
      return;
    uint64_t size = DL.getTypeAllocSize(stack_base->getAllocatedType()).getFixedValue();
    entry_rsp = int64_t(size) - 72;  // the C view's own stack (addCWrapper)
    // Kraftwerk: as LiftPipeline put it (the return address pushed or not).
    if (llvm::Attribute a = F.getFnAttribute("kraftwerk.entry_sp"); a.isStringAttribute())
      llvm::StringRef(a.getValueAsString()).getAsInteger(10, entry_rsp);
    // AArch64's va_list {stack, gr_top, vr_top, gr_offs, vr_offs} points at the
    // ends of the save areas; what va_arg reads lies below (PromoteStack.cpp).
    std::map<int64_t, int32_t> words;
    if (F.getParent()->getNamedGlobal("va_v7") || F.getParent()->getNamedGlobal("va_x7"))
      for (auto &bb : F)
        for (auto &i : bb)
          if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i))
            if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(st->getValueOperand()))
              if (auto at = StackOff(st->getPointerOperand()))
                for (unsigned bit = 0; bit + 32 <= k->getBitWidth(); bit += 32) {
                  int32_t &w = words[*at + bit / 8];
                  w = std::min(w, int32_t(k->getValue().extractBitsAsZExtValue(32, bit)));
                }
    auto savedBelow = [&](const llvm::Instruction *user) -> int64_t {
      auto *st = llvm::dyn_cast<llvm::StoreInst>(user);
      auto slot = st && !words.empty() ? StackOff(st->getPointerOperand()) : std::nullopt;
      int64_t below = 0;
      if (!slot)
        return below;
      if (auto gr = words.find(*slot + 16); gr != words.end())
        if (gr->second < 0 && gr->second >= -64 && gr->second % 8 == 0)
          below = gr->second;
      if (auto vr = words.find(*slot + 12); vr != words.end())
        if (vr->second < 0 && vr->second >= -128 && vr->second % 16 == 0)
          below = std::min<int64_t>(below, vr->second);
      return below;
    };
    // Escapes: any use of a stack address but as the address of a load or
    // store makes what lies at and above it reachable from outside.
    int64_t floor = INT64_MAX;
    std::vector<const llvm::Value *> work{stack_base};
    std::set<const llvm::Value *> seen;
    while (!work.empty()) {
      const llvm::Value *v = work.back();
      work.pop_back();
      if (!seen.insert(v).second)
        continue;
      for (const llvm::User *u : v->users()) {
        auto *ui = llvm::dyn_cast<llvm::Instruction>(u);
        if (!ui)
          continue;
        auto off = StackOff(ui);
        if (off) {  // another address into the stack
          work.push_back(ui);
          continue;
        }
        if (llvm::isa<llvm::PtrToIntInst>(ui) ||
            (llvm::isa<llvm::BinaryOperator>(ui) &&
             llvm::cast<llvm::BinaryOperator>(ui)->getOpcode() == llvm::Instruction::Add &&
             llvm::isa<llvm::ConstantInt>(ui->getOperand(1)))) {
          work.push_back(ui);  // part of an address computation
          continue;
        }
        auto vo = StackOff(v);
        if (!vo)
          vo = IntOff(v);
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(ui); ld && vo && ld->getPointerOperand() == v)
          continue;
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(ui);
            st && vo && st->getPointerOperand() == v && st->getValueOperand() != v)
          continue;
        floor = std::min(floor, vo ? *vo + savedBelow(ui) : INT64_MIN);
      }
    }
    for (auto &bb : F)
      for (auto &i : bb) {
        const llvm::Value *ptr = nullptr;
        llvm::Type *t = nullptr;
        bool load = false;
        if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i)) {
          ptr = ld->getPointerOperand();
          t = ld->getType();
          load = true;
        } else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i)) {
          ptr = st->getPointerOperand();
          t = st->getValueOperand()->getType();
        }
        auto off = ptr ? StackOff(ptr) : std::nullopt;
        if (!off || *off >= floor || CType(t).empty())
          continue;
        Local &l = locals[*off];
        if (l.type && l.type != t)
          l.mixed = true;
        l.type = t;
        l.size = unsigned(DL.getTypeStoreSize(t).getFixedValue());
        l.loaded |= load;
      }
    // Overlapping slots stay memory.
    for (auto it = locals.begin(); it != locals.end(); ++it) {
      auto next = std::next(it);
      if (next != locals.end() && it->first + int64_t(it->second.size) > next->first)
        it->second.mixed = next->second.mixed = true;
      if (it->first + int64_t(it->second.size) > floor)
        it->second.mixed = true;
    }
    for (auto &[off, l] : locals) {
      int64_t rel = entry_rsp - off;
      l.name = rel > 0 ? "local_" + llvm::utohexstr(uint64_t(rel), true)
               : rel == 0 ? "retaddr"
                          : "arg_" + llvm::utohexstr(uint64_t(-rel), true);
    }
  }
  // Kraftwerk: MSVC /GS stack canary (__security_cookie / __security_check_cookie),
  // separate local stack buffers (buf_XX), and inline strcpy from constant strings.
  struct StackBuf {
    int64_t off = 0;
    uint64_t size = 0;
    std::string name;
  };
  struct InlineStrcpy {
    enum Kind { Strcpy, Wcscpy, MemsetZero, MemcpyConst } kind = Strcpy;
    const llvm::Value *dst = nullptr;
    std::string text;   // string literal (Strcpy/Wcscpy) or source symbol (MemcpyConst)
    uint64_t size = 0;  // byte count (MemsetZero/MemcpyConst)
  };
  std::set<const llvm::Instruction *> hidden_insts;
  std::map<const llvm::ReturnInst *, const llvm::Value *> ret_override;
  std::set<int64_t> canary_slots;
  std::map<int64_t, StackBuf> stack_bufs;
  std::set<int64_t> used_stack_bufs;
  std::map<const llvm::StoreInst *, InlineStrcpy> inline_strcpys;
  const llvm::Argument *rsp_arg = nullptr;
  std::map<int64_t, std::pair<std::string, std::string>> rsp_stack_args; // off -> (type, name)
  struct RspStruct {
    int64_t off = 0;
    uint64_t elemSize = 0;
    uint64_t totalSize = 0;
    const kraftwerk::service::RecordType *rec = nullptr;
    std::string name;
  };
  std::vector<RspStruct> rsp_structs;

  // Constant byte offset from an `rsp` parameter (inttoptr(rsp + C) / inttoptr(rsp - C)).
  std::optional<int64_t> RspOff(const llvm::Value *p) const {
    if (!rsp_arg)
      return std::nullopt;
    const llvm::Value *x = p;
    if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(x))
      x = ip->getOperand(0);
    else if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(x);
             ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
      x = ce->getOperand(0);
    int64_t off = 0;
    for (int d = 0; d < 4; ++d) {
      if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(x)) {
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(bo->getOperand(1))) {
          if (bo->getOpcode() == llvm::Instruction::Add) {
            off += k->getSExtValue();
            x = bo->getOperand(0);
            continue;
          }
          if (bo->getOpcode() == llvm::Instruction::Sub) {
            off -= k->getSExtValue();
            x = bo->getOperand(0);
            continue;
          }
        }
      }
      break;
    }
    if (x == rsp_arg)
      return off;
    return std::nullopt;
  }

  // Name Win64 stack-passed parameters (rsp + 0x28, +0x30, ...), hide pushed
  // return addresses (&sub_...) stored right before calls, and map PDB struct
  // locals/arrays on the rsp frame.
  void FindRspCleanup() {
    if (flat)
      return;
    for (const auto &a : F.args()) {
      if (a.getName() == "rsp" && a.getType()->isIntegerTy(64)) {
        rsp_arg = &a;
        break;
      }
    }
    if (!rsp_arg)
      return;

    // 1. Collect positive rsp offsets that are written (not pure stack args)
    std::set<int64_t> writtenPos;
    for (const auto &bb : F) {
      for (const auto &inst : bb) {
        auto *st = llvm::dyn_cast<llvm::StoreInst>(&inst);
        if (!st)
          continue;
        auto roff = RspOff(st->getPointerOperand());
        if (!roff)
          continue;
        if (*roff >= 0x28) {
          writtenPos.insert(*roff);
          continue;
        }
        // 2. Hide pushed return address stores: *(uint64_t *)(rsp - N) = &sub_...
        // immediately preceding a CallInst in the same block.
        if (*roff < 0 && st->getValueOperand()->getType()->isIntegerTy(64)) {
          const llvm::Value *v = st->getValueOperand();
          if (auto *pi = llvm::dyn_cast<llvm::PtrToIntInst>(v))
            v = pi->getOperand(0);
          else if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
                   ce && ce->getOpcode() == llvm::Instruction::PtrToInt)
            v = ce->getOperand(0);
          if (llvm::isa<llvm::GlobalValue>(v)) {
            bool beforeCall = false;
            const llvm::Instruction *nxt = st->getNextNode();
            for (int steps = 0; nxt && steps < 4; ++steps, nxt = nxt->getNextNode()) {
              if (llvm::isa<llvm::CallInst>(nxt)) {
                beforeCall = true;
                break;
              }
              if (llvm::isa<llvm::StoreInst>(nxt))
                break;
            }
            if (beforeCall)
              hidden_insts.insert(st);
          }
        }
      }
    }

    // 3. Name Win64 stack-passed arguments at rsp + 0x28, +0x30, +0x38, ...
    for (const auto &bb : F) {
      for (const auto &inst : bb) {
        auto *ld = llvm::dyn_cast<llvm::LoadInst>(&inst);
        if (!ld)
          continue;
        auto roff = RspOff(ld->getPointerOperand());
        if (!roff || *roff < 0x28 || ((*roff - 0x28) % 8) != 0)
          continue;
        if (writtenPos.count(*roff))
          continue;
        unsigned argIdx = static_cast<unsigned>(5 + (*roff - 0x28) / 8);
        if (!rsp_stack_args.count(*roff)) {
          std::string t = CType(ld->getType());
          if (t.empty())
            t = "uint64_t";
          rsp_stack_args[*roff] = {t, "arg" + std::to_string(argIdx)};
        }
      }
    }

    // 4. Map PDB-declared struct locals / arrays on the rsp frame
    if (types && entry_addr) {
      for (const auto &v : types->appliedLocals(entry_addr)) {
        const kraftwerk::service::RecordType *rec =
            v.rec ? v.rec : types->recordForType(v.type, false);
        if (!rec || rec->fields.empty() || rec->size == 0)
          continue;
        RspStruct rs;
        rs.off = v.offset;
        rs.elemSize = rec->size;
        rs.totalSize = std::max<uint64_t>(v.size, rec->size);
        rs.rec = rec;
        rs.name = !v.var.empty() ? v.var : ("local_" + std::to_string(v.offset < 0 ? -v.offset : v.offset));
        rsp_structs.push_back(std::move(rs));
      }
    }
  }

  // Constant data address of a GlobalVariable (g_<addr> via metadata) or
  // constant integer/inttoptr pointer, for canary & inline-strcpy detection.
  static std::optional<uint64_t> ConstDataAddr(const llvm::Value *v) {
    if (!v)
      return std::nullopt;
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v);
        ce && (ce->getOpcode() == llvm::Instruction::IntToPtr ||
               ce->getOpcode() == llvm::Instruction::PtrToInt))
      v = ce->getOperand(0);
    else if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(v))
      v = ip->getOperand(0);
    if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(v);
        ci && (ci->getBitWidth() == 32 || ci->getBitWidth() == 64) && ci->getZExtValue() >= 0x100)
      return ci->getZExtValue();
    if (auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(v)) {
      if (auto *md = gv->getMetadata("kraftwerk.data_addr"); md && md->getNumOperands() == 1)
        if (auto *cm = llvm::dyn_cast<llvm::ConstantAsMetadata>(md->getOperand(0)))
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(cm->getValue()))
            return k->getZExtValue();
    }
    return std::nullopt;
  }

  // Hide MSVC /GS stack cookie prologue/epilogue:
  //   *(uint64_t *)(stack + slot) = (stack + frame) ^ cookie;
  //   ...
  //   __security_check_cookie(*(uint64_t *)(stack + slot) ^ (stack + frame));
  void FindStackCanary() {
    if (flat)
      return;
    // Always hide named __security_check_cookie calls (even when stack_base is
    // null because rsp is a parameter, or when the prologue store was folded).
    bool sawNamedCheck = false;
    for (const auto &bb : F) {
      for (const auto &inst : bb) {
        auto *cc = llvm::dyn_cast<llvm::CallInst>(&inst);
        if (!cc || hidden_insts.count(cc) || !cc->use_empty())
          continue;
        const llvm::Function *callee = Callee(cc);
        if (!callee)
          continue;
        llvm::StringRef n = callee->getName();
        if (n == "__security_check_cookie" || n == "_security_check_cookie" ||
            n.ends_with(".__security_check_cookie")) {
          hidden_insts.insert(cc);
          sawNamedCheck = true;
        }
      }
    }
    if (sawNamedCheck) {
      // Hide MSVC default cookie prologue stores: *(uint64_t *)(...) = ... ^ 0x2b992ddfa232
      for (const auto &inst : F.getEntryBlock()) {
        auto *st = llvm::dyn_cast<llvm::StoreInst>(&inst);
        if (!st || !st->getValueOperand()->getType()->isIntegerTy(64))
          continue;
        auto *xr = llvm::dyn_cast<llvm::BinaryOperator>(st->getValueOperand());
        if (!xr || xr->getOpcode() != llvm::Instruction::Xor)
          continue;
        for (int side = 0; side < 2; ++side) {
          if (auto *ci = llvm::dyn_cast<llvm::ConstantInt>(xr->getOperand(side));
              ci && ci->getZExtValue() == 0x00002B992DDFA232ULL) {
            hidden_insts.insert(st);
            break;
          }
        }
      }
    }
    if (!stack_base)
      return;
    for (auto &inst : F.getEntryBlock()) {
      auto *st = llvm::dyn_cast<llvm::StoreInst>(&inst);
      if (!st || !st->getValueOperand()->getType()->isIntegerTy(64))
        continue;
      auto slotOff = StackOff(st->getPointerOperand());
      if (!slotOff || *slotOff >= entry_rsp)
        continue;
      auto *xr = llvm::dyn_cast<llvm::BinaryOperator>(st->getValueOperand());
      if (!xr || xr->getOpcode() != llvm::Instruction::Xor)
        continue;
      std::optional<int64_t> frameOff;
      bool hasCookieSrc = false;
      for (int side = 0; side < 2; ++side) {
        auto fo = IntOff(xr->getOperand(side));
        const llvm::Value *other = xr->getOperand(1 - side);
        auto *ld = llvm::dyn_cast<llvm::LoadInst>(other);
        auto *ci = llvm::dyn_cast<llvm::ConstantInt>(other);
        bool isCookie = (ld && ld->getType()->isIntegerTy(64)) ||
                        (ci && ci->getZExtValue() == 0x00002B992DDFA232ULL);
        if (fo && *fo < *slotOff && isCookie) {
          frameOff = *fo;
          hasCookieSrc = true;
          break;
        }
      }
      if (!frameOff || !hasCookieSrc)
        continue;
      // Verify every other access to slotOff is a load XORed with frameOff
      // and passed as the sole argument to a 1-arg check call.
      bool ok = true;
      std::vector<const llvm::CallInst *> checks;
      for (auto &bb : F) {
        for (auto &i : bb) {
          if (&i == st)
            continue;
          if (auto *s2 = llvm::dyn_cast<llvm::StoreInst>(&i)) {
            if (auto o = StackOff(s2->getPointerOperand()); o && *o == *slotOff)
              ok = false;
          } else if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i)) {
            auto o = StackOff(ld->getPointerOperand());
            if (!o || *o != *slotOff)
              continue;
            if (!ld->hasOneUse()) {
              ok = false;
              continue;
            }
            auto *x2 = llvm::dyn_cast<llvm::BinaryOperator>(*ld->user_begin());
            if (!x2 || x2->getOpcode() != llvm::Instruction::Xor || !x2->hasOneUse()) {
              ok = false;
              continue;
            }
            const llvm::Value *other = x2->getOperand(0) == ld ? x2->getOperand(1) : x2->getOperand(0);
            auto fo2 = IntOff(other);
            auto *cc = llvm::dyn_cast<llvm::CallInst>(*x2->user_begin());
            if (!fo2 || *fo2 != *frameOff || !cc || cc->arg_size() != 1 || cc->getArgOperand(0) != x2) {
              ok = false;
              continue;
            }
            // Only hide if check call is unused or directly returned.
            if (!cc->use_empty()) {
              if (!cc->hasOneUse() || !llvm::isa<llvm::ReturnInst>(*cc->user_begin())) {
                ok = false;
                continue;
              }
            }
            checks.push_back(cc);
          }
        }
      }
      if (!ok || checks.empty())
        continue;
      canary_slots.insert(*slotOff);
      hidden_insts.insert(st);
      for (const llvm::CallInst *cc : checks) {
        hidden_insts.insert(cc);
        if (cc->hasOneUse()) {
          auto *rt = llvm::cast<llvm::ReturnInst>(*cc->user_begin());
          // __security_check_cookie preserves rax: if there was a call right
          // before the cookie load in this block, return its value instead.
          const llvm::Value *prevRet = nullptr;
          for (const llvm::Instruction *p = cc->getPrevNode(); p; p = p->getPrevNode()) {
            if (auto *pc = llvm::dyn_cast<llvm::CallInst>(p);
                pc && pc != cc && !pc->getType()->isVoidTy() && !hidden_insts.count(pc)) {
              if (const llvm::Function *f = Callee(pc); !f || !f->isIntrinsic()) {
                prevRet = pc;
                break;
              }
            }
          }
          ret_override[rt] = prevRet;
        }
      }
      break;
    }
  }

  // Split unnamed stack buffer addresses passed to calls into distinct local
  // byte arrays (buf_XX[N]) instead of raw `stack + 0xff..` offsets.
  void FindStackBufs() {
    if (flat || !stack_base)
      return;
    std::set<int64_t> starts, bounds;
    bounds.insert(entry_rsp);
    for (int64_t cs : canary_slots)
      bounds.insert(cs);
    for (auto &[off, l] : locals)
      if (!l.mixed)
        bounds.insert(off);
    for (auto &bb : F) {
      for (auto &i : bb) {
        if (hidden_insts.count(&i))
          continue;
        if (StructName(&i)) {
          auto o = StackOff(&i);
          if (!o)
            o = IntOff(&i);
          if (o)
            bounds.insert(*o);
          continue;
        }
        if (auto *c = llvm::dyn_cast<llvm::CallBase>(&i)) {
          for (const llvm::Value *a : c->args()) {
            if (StructName(a) || LocalAt(a))
              continue;
            auto o = StackOff(a);
            if (!o)
              o = IntOff(a);
            if (o && *o < entry_rsp && !canary_slots.count(*o)) {
              starts.insert(*o);
              bounds.insert(*o);
            }
          }
        }
      }
    }
    for (int64_t off : starts) {
      auto next = bounds.upper_bound(off);
      if (next == bounds.end() || *next <= off)
        continue;
      uint64_t sz = uint64_t(*next - off);
      if (!sz || sz > 65536)
        continue;
      std::string name = "buf_" + llvm::utohexstr(uint64_t(entry_rsp - off), true);
      stack_bufs[off] = {off, sz, std::move(name)};
    }
  }

  std::optional<Expr> StackBufExpr(const llvm::Value *v, bool recordUse = false) {
    if (stack_bufs.empty() || !v || v == stack_base || StructName(v))
      return std::nullopt;
    if (!llvm::isa<llvm::Instruction>(v) && !llvm::isa<llvm::GEPOperator>(v))
      return std::nullopt;
    auto off = StackOff(v);
    if (!off)
      off = IntOff(v);
    if (!off)
      return std::nullopt;
    auto it = stack_bufs.upper_bound(*off);
    if (it == stack_bufs.begin())
      return std::nullopt;
    --it;
    if (*off < it->second.off || *off >= it->second.off + int64_t(it->second.size))
      return std::nullopt;
    if (recordUse)
      used_stack_bufs.insert(it->first);
    const int64_t d = *off - it->second.off;
    if (d == 0)
      return Expr{it->second.name, kPrimary};
    return Bin({it->second.name, kPrimary}, "+", {Hex(uint64_t(d)), kPrimary}, kAdditive);
  }

  // Collapse consecutive stores copying a constant string into a buffer
  // (e.g. `*(uint64_t *)dst = g_...; *(uint32_t *)(dst + 8) = g_...;` or
  // inline integer literals) into `strcpy(dst, "...")` / `wcscpy(dst, L"...")`.
  void FindInlineStrcpy() {
    if (flat)
      return;
    // Decompose a store destination into (base, constant byte offset).
    auto dstBaseOff = [&](const llvm::Value *ptr) -> std::pair<const llvm::Value *, int64_t> {
      if (auto o = StackOff(ptr))
        return {stack_base, *o};
      const llvm::Value *x = ptr;
      if (auto *ip = llvm::dyn_cast<llvm::IntToPtrInst>(x))
        x = ip->getOperand(0);
      int64_t off = 0;
      if (auto *add = llvm::dyn_cast<llvm::BinaryOperator>(x);
          add && add->getOpcode() == llvm::Instruction::Add)
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1))) {
          off = k->getSExtValue();
          x = add->getOperand(0);
        }
      return {x, off};
    };
    for (auto &bb : F) {
      std::vector<const llvm::StoreInst *> stores;
      for (auto &i : bb) {
        if (hidden_insts.count(&i))
          continue;
        if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&i);
            s && !DeadStore(s) && !IsPCPointer(s->getPointerOperand()))
          stores.push_back(s);
        else if (i.mayWriteToMemory()) {
          // A call or unknown store breaks a contiguous run.
          stores.push_back(nullptr);
        }
      }
      for (size_t k = 0; k < stores.size(); ++k) {
        const llvm::StoreInst *s0 = stores[k];
        if (!s0)
          continue;
        auto [base0, off0] = dstBaseOff(s0->getPointerOperand());
        // Case A: loads from consecutive constant addresses of a string.
        auto srcAddrOf = [&](const llvm::StoreInst *s) -> std::optional<uint64_t> {
          auto *ld = llvm::dyn_cast<llvm::LoadInst>(s->getValueOperand());
          if (!ld || !ld->getType()->isIntegerTy())
            return std::nullopt;
          return ConstDataAddr(ld->getPointerOperand());
        };
        if (read_string) {
          if (auto src0 = srcAddrOf(s0)) {
            uint64_t w0 = DL.getTypeStoreSize(s0->getValueOperand()->getType()).getFixedValue();
            uint64_t total = w0;
            size_t end = k + 1;
            while (end < stores.size() && stores[end]) {
              auto [b, o] = dstBaseOff(stores[end]->getPointerOperand());
              auto sa = srcAddrOf(stores[end]);
              if (b != base0 || o != off0 + int64_t(total) || !sa || *sa != *src0 + total)
                break;
              total += DL.getTypeStoreSize(stores[end]->getValueOperand()->getType()).getFixedValue();
              ++end;
            }
            if (total >= 4) {
              if (auto ws = read_string(*src0, 4); ws && (ws->size() + 1) * 2 == total) {
                inline_strcpys[s0] = {InlineStrcpy::Wcscpy, s0->getPointerOperand(), *ws, total};
                for (size_t j = k + 1; j < end; ++j)
                  hidden_insts.insert(stores[j]);
                k = end - 1;
                continue;
              }
              if (auto ns = read_string(*src0, 3); ns && ns->size() + 1 == total) {
                inline_strcpys[s0] = {InlineStrcpy::Strcpy, s0->getPointerOperand(), *ns, total};
                for (size_t j = k + 1; j < end; ++j)
                  hidden_insts.insert(stores[j]);
                k = end - 1;
                continue;
              }
              if (end > k + 1 && total >= 16) {
                std::string sname = name_of ? name_of(*src0) : std::string();
                if (sname.empty())
                  sname = "g_" + llvm::utohexstr(*src0, true);
                inline_strcpys[s0] = {InlineStrcpy::MemcpyConst, s0->getPointerOperand(), "&" + sname, total};
                for (size_t j = k + 1; j < end; ++j)
                  hidden_insts.insert(stores[j]);
                k = end - 1;
                continue;
              }
            }
          }
        }
        // Case B0: 2+ consecutive stores of zero (i32/i64/i128/vector zero)
        // totaling >= 16 bytes -> memset(dst, 0, total).
        auto isZeroConst = [](const llvm::Value *v) {
          if (auto *c = llvm::dyn_cast<llvm::Constant>(v))
            return c->isNullValue();
          return false;
        };
        if (isZeroConst(s0->getValueOperand())) {
          uint64_t total = DL.getTypeStoreSize(s0->getValueOperand()->getType()).getFixedValue();
          size_t end = k + 1;
          while (end < stores.size() && stores[end] && isZeroConst(stores[end]->getValueOperand())) {
            auto [b, o] = dstBaseOff(stores[end]->getPointerOperand());
            if (b != base0 || o != off0 + int64_t(total))
              break;
            total += DL.getTypeStoreSize(stores[end]->getValueOperand()->getType()).getFixedValue();
            ++end;
          }
          if (end > k + 1 && total >= 16) {
            inline_strcpys[s0] = {InlineStrcpy::MemsetZero, s0->getPointerOperand(), "", total};
            for (size_t j = k + 1; j < end; ++j)
              hidden_insts.insert(stores[j]);
            k = end - 1;
            continue;
          }
        }
        // Case B: consecutive stores of ConstantInt whose little-endian bytes
        // form a NUL-terminated printable ASCII string of length >= 3.
        if (auto *c0 = llvm::dyn_cast<llvm::ConstantInt>(s0->getValueOperand());
            c0 && c0->getBitWidth() <= 64 && c0->getBitWidth() % 8 == 0) {
          std::vector<uint8_t> bytes;
          auto appendConst = [&](const llvm::ConstantInt *ci) {
            uint64_t v = ci->getZExtValue();
            unsigned n = ci->getBitWidth() / 8;
            for (unsigned b = 0; b < n; ++b)
              bytes.push_back(uint8_t((v >> (b * 8)) & 0xff));
          };
          appendConst(c0);
          size_t end = k + 1;
          while (end < stores.size() && stores[end]) {
            auto [b, o] = dstBaseOff(stores[end]->getPointerOperand());
            auto *ci = llvm::dyn_cast<llvm::ConstantInt>(stores[end]->getValueOperand());
            if (b != base0 || o != off0 + int64_t(bytes.size()) || !ci ||
                ci->getBitWidth() > 64 || ci->getBitWidth() % 8 != 0)
              break;
            appendConst(ci);
            ++end;
          }
          if (bytes.size() >= 4 && bytes.back() == 0) {
            bool printable = true;
            for (size_t j = 0; j + 1 < bytes.size(); ++j) {
              uint8_t ch = bytes[j];
              if (ch >= 0x80 || (ch < 0x20 && ch != '\n' && ch != '\t' && ch != '\r')) {
                printable = false;
                break;
              }
            }
            if (printable && (end > k + 1 || bytes.size() >= 5)) {
              std::string text(bytes.begin(), bytes.end() - 1);
              inline_strcpys[s0] = {InlineStrcpy::Strcpy, s0->getPointerOperand(), std::move(text), bytes.size()};
              for (size_t j = k + 1; j < end; ++j)
                hidden_insts.insert(stores[j]);
              k = end - 1;
              continue;
            }
          }
        }
      }
    }
  }
  // Kraftwerk: the instruction a printed line comes from (its address).
  const llvm::Instruction *current = nullptr;
  Expr Cast(const std::string &type, const Expr &e) {
    return {"(" + type + ")" + Paren(e, kUnary), kUnary};
  }
  // a narrow (< 32 bit) arithmetic result, truncated back to its type
  Expr Narrow(llvm::Type *t, Expr e) {
    const unsigned w = Width(t);
    return w > 1 && w < 32 ? Cast(CType(t), e) : e;
  }
  Expr Signed(const llvm::Value *v) {
    if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(v); c && c->getBitWidth() <= 64 && c->getBitWidth() > 1) {
      const int64_t s = c->getSExtValue();  // a literal needs no cast
      return s < 0 ? Expr{"-" + Hex(uint64_t(-(s + 1)) + 1), kUnary} : Expr{Hex(uint64_t(s)), kPrimary};
    }
    if (auto *x = llvm::dyn_cast<llvm::SExtInst>(v);
        x && (folded.count(x) || computing == x) && Width(x->getSrcTy()) > 1) {
      return Cast(SType(Width(v->getType())), Signed(x->getOperand(0)));  // (int64_t)(int32_t)d
    }
    return Cast(SType(Width(v->getType())), Value(v));
  }
  Expr Helper(const std::string &name, unsigned w, std::vector<Expr> args);
  Expr Intrinsic(const llvm::CallBase *c, const llvm::Function *f);
  /// An intrinsic's operand: its C expression (a lane's, for lane-wise
  /// vector intrinsics), type, the IR value (identity checks) and constant.
  struct IArg {
    Expr e;
    llvm::Type *t;
    const llvm::Value *v;
    const llvm::Constant *k;
  };
  Expr IntrinsicOf(llvm::Intrinsic::ID id, llvm::Type *rt, const std::vector<IArg> &a, const llvm::CallBase *c);
  std::optional<Expr> Reduction(const llvm::CallBase *c, llvm::Intrinsic::ID id);
  Expr VectorIntrinsic(const llvm::CallBase *c, const llvm::Function *f);

  // ---- naming and folding
  void DecideFolding();
  void DecideLiveness();
  std::set<const llvm::Instruction *> live;
  std::map<const llvm::AtomicCmpXchgInst *, std::pair<std::string, std::string>> cmpxchg_names;  // old, ok
  std::string NewName(const llvm::Value *v);
  // Kraftwerk: a declaration ("uint64_t x", "char *s", "LPVOID (*f)(SIZE_T)"),
  // and the lines declaring `ns` (pointer types one per line: "char *a, b" would not be).
  static std::string Decl(const std::string &t, const std::string &n) {
    if (size_t pos = t.find("(*)"); pos != std::string::npos)
      return t.substr(0, pos + 2) + n + t.substr(pos + 2);
    return t + (!t.empty() && t.back() == '*' ? "" : " ") + n;
  }
  static std::string DeclList(const std::string &t, const std::vector<std::string> &ns) {
    std::string out;
    if (t.find('*') != std::string::npos) {
      for (const std::string &n : ns)
        out += "    " + Decl(t, n) + ";\n";
      return out;
    }
    // One statement, but wrapped: a function with thousands of temporaries
    // otherwise emits a single multi-kilobyte line that is slow to transfer
    // and unreadable. Keep ~12 names per line, continuation lines indented.
    constexpr size_t kPerLine = 12;
    out = "    " + t + " ";
    for (size_t k = 0; k < ns.size(); ++k) {
      if (k)
        out += (k % kPerLine == 0) ? ",\n        " : ", ";
      out += ns[k];
    }
    return out + ";\n";
  }
  // Kraftwerk: types and names of values from the platform types (see
  // InferTypes); VarType is the declared type of a printed value.
  std::map<const llvm::Value *, std::string> var_types, name_hints;
  std::map<const llvm::Value *, const llvm::json::Object *> resolved_proc;
  std::map<uint64_t, kraftwerk::service::ResolvedGlobal> inferred_globals;
  std::map<const llvm::Argument *, std::string> arg_types; // Kraftwerk: from library calls
  // Kraftwerk: parameters only ever dereferenced at one width: printed
  // as uintW_t * and indexed (p[i]); the element size.
  std::map<const llvm::Argument *, uint64_t> ptr_args;
  void InferPointerArgs();
  void FoldAddresses();
  std::string inferred_ret; // Kraftwerk: the return values' one type
  std::set<const llvm::Value *> signed_vars, pointer_vars;
  std::map<const void *, std::string> local_types;
  // Kraftwerk: a typed value whose only use is a phi of another block,
  // printed as that phi's variable (no copy on the edge).
  std::map<const llvm::Value *, const llvm::PHINode *> coalesced;
  void Coalesce() {
    auto reaches = [](const llvm::BasicBlock *from, const llvm::BasicBlock *to) {
      std::vector<const llvm::BasicBlock *> work{from};
      std::set<const llvm::BasicBlock *> seen;
      while (!work.empty()) {
        const llvm::BasicBlock *b = work.back();
        work.pop_back();
        if (b == to)
          return true;
        if (seen.insert(b).second)
          for (const llvm::BasicBlock *n : llvm::successors(b))
            work.push_back(n);
      }
      return false;
    };
    for (auto &bb : F)
      for (auto &phi : bb.phis()) {
        if (!var_types.count(&phi) || !live.count(&phi) || IVOf(&phi))
          continue;
        // No phi of the block reads it (the copies stay parallel).
        bool readByPhi = false;
        for (const llvm::User *u : phi.users())
          readByPhi |= llvm::isa<llvm::PHINode>(u) && llvm::cast<llvm::PHINode>(u)->getParent() == &bb;
        if (readByPhi)
          continue;
        for (unsigned k = 0; k < phi.getNumIncomingValues(); ++k) {
          auto *v = llvm::dyn_cast<llvm::Instruction>(phi.getIncomingValue(k));
          const llvm::BasicBlock *from = phi.getIncomingBlock(k);
          if (!v || llvm::isa<llvm::PHINode>(v) || !v->hasOneUse() || v->getParent() != from ||
              folded.count(v) || !live.count(v) || var_types.count(v) == 0 ||
              var_types[v] != var_types[&phi] || coalesced.count(v))
            continue;
          bool readThere = false;
          for (const llvm::User *u : phi.users())
            if (auto *ui = llvm::dyn_cast<llvm::Instruction>(u))
              readThere |= ui->getParent() == from;
          if (readThere || reaches(&bb, from))
            continue;
          coalesced[v] = &phi;
        }
      }
  }
  void InferTypes();
  void ApplyDeclaredLocals();
  // Kraftwerk: globals the user (or debug info) declared with a type that
  // is not a record (records are objects of LiftPipeline's): by address.
  std::map<uint64_t, kraftwerk::service::PrototypeDB::AppliedVar> applied_globals;
  bool applied_globals_built = false;
  const kraftwerk::service::PrototypeDB::AppliedVar *AppliedGlobal(const llvm::Value *ptr, llvm::Type *t) {
    if (!types)
      return nullptr;
    if (!applied_globals_built) {
      applied_globals_built = true;
      for (auto &v : types->appliedGlobals())
        if (!v.rec)
          applied_globals[v.addr] = v;
    }
    if (applied_globals.empty())
      return nullptr;
    auto addr = ConstDataAddr(ptr);
    if (!addr)
      return nullptr;
    auto it = applied_globals.find(*addr);
    if (it == applied_globals.end() || it->second.size != DL.getTypeStoreSize(t).getFixedValue())
      return nullptr;
    return &it->second;
  }
  std::string VarType(const llvm::Value *v) const {
    // Kraftwerk: a type the user applied to the variable (kraftwerk.ctype).
    if (auto *i = llvm::dyn_cast<llvm::Instruction>(v))
      if (auto *md = i->getMetadata("kraftwerk.ctype"))
        if (md->getNumOperands())
          if (auto *s = llvm::dyn_cast<llvm::MDString>(md->getOperand(0)))
            return s->getString().str();
    auto it = var_types.find(v);
    return it != var_types.end() ? it->second : CType(v->getType());
  }

  llvm::Function &F;
  const llvm::DataLayout &DL;
  bool flat = false;
  std::map<const llvm::Value *, std::string> names;
  std::set<const llvm::Instruction *> folded;
  std::set<std::string> taken;
  std::set<std::string> helpers_needed;
  std::vector<std::string> helper_defs;
  std::set<int> regs_read, regs_written;
  bool reads_rip = false;
  // the last value remill's bookkeeping stored to %PC / %NEXT_PC
  std::map<const llvm::Value *, const llvm::Value *> pc_store;
  int temps = 0;
};

Expr Printer::Constant(const llvm::ConstantInt *c) { return Constant(c->getValue()); }

Expr Printer::Constant(const llvm::APInt &v) {
  const unsigned w = v.getBitWidth();
  if (w == 1) {
    return {v.isZero() ? "0" : "1", kPrimary};
  }
  if (w <= 64) {
    return {Hex(v.getZExtValue()), kPrimary};
  }
  if (w > 128) {  // Kraftwerk: _BitInt(N), from 64-bit pieces
    const std::string t = "(" + UType(w) + ")";
    std::string out;
    for (int k = int((w + 63) / 64) - 1; k >= 0; --k) {
      const uint64_t piece = v.lshr(unsigned(k) * 64).trunc(64).getZExtValue();
      if (!piece)
        continue;
      std::string p = k ? t + Hex(piece) + " << " + std::to_string(k * 64) : Hex(piece);
      out = out.empty() ? p : out + " | " + p;
    }
    return out.empty() ? Expr{"0", kPrimary} : Expr{"(" + out + ")", kPrimary};
  }
  if (v.getActiveBits() <= 64) {
    return {"(unsigned __int128)" + Hex(v.getZExtValue()), kUnary};
  }
  const uint64_t hi = v.lshr(64).trunc(64).getZExtValue(), lo = v.trunc(64).getZExtValue();
  if (!lo) {
    return {"((unsigned __int128)" + Hex(hi) + " << 64)", kPrimary};
  }
  return {"((unsigned __int128)" + Hex(hi) + " << 64 | " + Hex(lo) + ")", kPrimary};
}

// A double / float literal: the shortest decimal that reads back exactly.
Expr Printer::Float(const llvm::ConstantFP *c) {
  const bool f32 = c->getType()->isFloatTy();
  if (c->getType()->isX86_FP80Ty()) {
    // Exactly, with all 64 mantissa bits.
    const llvm::APFloat &a = c->getValueAPF();
    if (a.isNaN())
      return {"__builtin_nanl(\"\")", kPrimary};
    if (a.isInfinity())
      return a.isNegative() ? Expr{"-__builtin_infl()", kUnary} : Expr{"__builtin_infl()", kPrimary};
    llvm::SmallString<40> str;
    a.toString(str, /*FormatPrecision=*/0, /*FormatMaxPadding=*/0);
    std::string t = str.str().str();
    if (t.find_first_of(".eE") == std::string::npos)
      t += ".0";
    return {t + "L", t[0] == '-' ? kUnary : kPrimary};
  }
  if (c->getType()->isHalfTy()) {  // Kraftwerk: exactly representable as a float
    bool lost = false;
    llvm::APFloat a = c->getValueAPF();
    a.convert(llvm::APFloat::IEEEsingle(), llvm::APFloat::rmNearestTiesToEven, &lost);
    const Expr f = Float(llvm::ConstantFP::get(c->getContext(), a));
    return Cast("_Float16", f);
  }
  if (!f32 && !c->getType()->isDoubleTy()) {
    return Unsupported(c);
  }
  const llvm::APFloat &a = c->getValueAPF();
  const std::string sfx = f32 ? "f" : "";
  if (a.isNaN()) {
    return {"__builtin_nan" + sfx + "(\"\")", kPrimary};
  }
  if (a.isInfinity()) {
    return a.isNegative() ? Expr{"-__builtin_inf" + sfx + "()", kUnary} : Expr{"__builtin_inf" + sfx + "()", kPrimary};
  }
  const double d = f32 ? static_cast<double>(a.convertToFloat()) : a.convertToDouble();
  char buf[64] = {};
  for (int prec = 1; prec <= 17; ++prec) {
    std::snprintf(buf, sizeof buf, "%.*g", prec, d);
    if (f32 ? std::strtof(buf, nullptr) == static_cast<float>(d) : std::strtod(buf, nullptr) == d) {
      break;
    }
  }
  std::string s = buf;
  if (s.find_first_of(".en") == std::string::npos) {
    s += ".0";
  }
  return {s + sfx, s[0] == '-' ? kUnary : kPrimary};
}

Expr Printer::FromBits(llvm::Type *t, const Expr &bits) {
  if (t->isDoubleTy()) {
    Need("f64_bits", "static inline double f64_bits(uint64_t x) { double d; __builtin_memcpy(&d, &x, 8); return d; }");
    return {"f64_bits(" + bits.s + ")", kPrimary};
  }
  if (t->isFloatTy()) {
    Need("f32_bits", "static inline float f32_bits(uint32_t x) { float f; __builtin_memcpy(&f, &x, 4); return f; }");
    return {"f32_bits(" + bits.s + ")", kPrimary};
  }
  if (t->isX86_FP80Ty()) {
    Need("f80_bits", "static inline long double f80_bits(unsigned __int128 x) { long double d = 0; __builtin_memcpy(&d, &x, 10); return d; }");
    return {"f80_bits(" + bits.s + ")", kPrimary};
  }
  if (t->isHalfTy()) {
    Need("f16_bits", "static inline _Float16 f16_bits(uint16_t x) { _Float16 h; __builtin_memcpy(&h, &x, 2); return h; }");
    return {"f16_bits(" + bits.s + ")", kPrimary};
  }
  return Cast(CType(t), bits);
}

Expr Printer::ToBits(llvm::Type *t, const Expr &v) {
  if (t->isDoubleTy()) {
    Need("bits_f64", "static inline uint64_t bits_f64(double d) { uint64_t x; __builtin_memcpy(&x, &d, 8); return x; }");
    return {"bits_f64(" + v.s + ")", kPrimary};
  }
  if (t->isFloatTy()) {
    Need("bits_f32", "static inline uint32_t bits_f32(float f) { uint32_t x; __builtin_memcpy(&x, &f, 4); return x; }");
    return {"bits_f32(" + v.s + ")", kPrimary};
  }
  if (t->isX86_FP80Ty()) {
    Need("bits_f80", "static inline unsigned __int128 bits_f80(long double d) { unsigned __int128 x = 0; __builtin_memcpy(&x, &d, 10); return x; }");
    return {"bits_f80(" + v.s + ")", kPrimary};
  }
  if (t->isHalfTy()) {
    Need("bits_f16", "static inline uint16_t bits_f16(_Float16 h) { uint16_t x; __builtin_memcpy(&x, &h, 2); return x; }");
    return {"bits_f16(" + v.s + ")", kPrimary};
  }
  return v;
}

Expr Printer::LaneOf(const llvm::Value *v, unsigned k) {
  llvm::Type *lt = Lane(v->getType());
  const unsigned ew = LaneWidth(v->getType());
  // Kraftwerk: a constant's lane is a constant.
  if (auto *kc = llvm::dyn_cast<llvm::Constant>(v); kc && lt->isIntegerTy())
    if (auto bits = VectorBits(kc))
      return Constant(bits->extractBits(ew, k * ew));
  if (auto *kc = llvm::dyn_cast<llvm::Constant>(v))
    if (auto *cf = llvm::dyn_cast_or_null<llvm::ConstantFP>(kc->getAggregateElement(k)))
      return Float(cf);
  // Kraftwerk: a lane-wise operation printed in place (no variable of its
  // own): lane k of it from lane k of its operands, not the whole vector
  // rebuilt and shifted.
  if (auto *in = llvm::dyn_cast<llvm::Instruction>(v); in && !names.count(in) &&
      in->getType()->isVectorTy()) {
    if (auto *c = llvm::dyn_cast<llvm::CastInst>(in); c && c->getOperand(0)->getType()->isVectorTy() &&
        llvm::cast<llvm::FixedVectorType>(c->getOperand(0)->getType())->getNumElements() ==
            llvm::cast<llvm::FixedVectorType>(in->getType())->getNumElements()) {
      llvm::Type *st = Lane(c->getOperand(0)->getType());
      const unsigned sw = st->getPrimitiveSizeInBits();
      const bool ok = (st->isIntegerTy() ? UType(sw).size() : CType(st).size()) && CType(lt).size() && sw > 1;
      switch (c->getOpcode()) {
        case llvm::Instruction::SIToFP:
          if (ok) return Cast(CType(lt), Cast(SType(sw), LaneOf(c->getOperand(0), k)));
          break;
        case llvm::Instruction::UIToFP: case llvm::Instruction::FPToUI:
        case llvm::Instruction::FPExt: case llvm::Instruction::FPTrunc:
          if (ok) return Cast(CType(lt), LaneOf(c->getOperand(0), k));
          break;
        case llvm::Instruction::FPToSI:
          if (ok) return Cast(UType(ew), Cast(SType(ew), LaneOf(c->getOperand(0), k)));
          break;
        case llvm::Instruction::ZExt: case llvm::Instruction::Trunc:
          if (ok) return Cast(UType(ew), LaneOf(c->getOperand(0), k));
          break;
        case llvm::Instruction::SExt:
          if (ok) return Cast(UType(ew), Cast(SType(sw), LaneOf(c->getOperand(0), k)));
          break;
        default: break;
      }
    }
    if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(in); b && !lt->isIntegerTy()) {
      const char *op = nullptr;
      int prec = kAdditive;
      switch (b->getOpcode()) {
        case llvm::Instruction::FAdd: op = "+"; break;
        case llvm::Instruction::FSub: op = "-"; break;
        case llvm::Instruction::FMul: op = "*"; prec = kMultiplicative; break;
        case llvm::Instruction::FDiv: op = "/"; prec = kMultiplicative; break;
        default: break;
      }
      if (op && CType(lt).size())
        return Bin(LaneOf(b->getOperand(0), k), op, LaneOf(b->getOperand(1), k), prec);
    }
  }
  const Expr whole = Value(v);
  const Expr bits = k == 0 ? Cast(UType(ew), whole)
                           : Cast(UType(ew), Bin(whole, ">>", {std::to_string(k * ew), kPrimary}, kShift));
  return lt->isIntegerTy() ? bits : FromBits(lt, bits);
}

// A load from a constant integer table (LLVM's switch.table globals):
// ((const T[]){a, b, ...})[index].
std::optional<Expr> Printer::TableLoad(const llvm::LoadInst *l) {
  auto *g = llvm::dyn_cast<llvm::GEPOperator>(l->getPointerOperand());
  if (!g || g->getNumIndices() != 2) {
    return std::nullopt;
  }
  auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(g->getPointerOperand());
  auto *z = llvm::dyn_cast<llvm::ConstantInt>(g->getOperand(1));
  if (!gv || !gv->isConstant() || !gv->hasDefinitiveInitializer() || !z || !z->isZero()) {
    return std::nullopt;
  }
  // integer elements (poison reads as 0), loaded whole -- as an integer or as a vector's bits
  auto *at = llvm::dyn_cast<llvm::ArrayType>(gv->getValueType());
  llvm::Type *et = at ? at->getElementType() : nullptr;
  if (!et || !et->isIntegerTy() || Width(et) > 64 || Width(et) != Width(l->getType()) ||
      !UType(Width(et)).size()) {
    return std::nullopt;
  }
  std::string s = "((const " + UType(Width(et)) + "[]){";
  for (unsigned k = 0; k < at->getNumElements(); ++k) {
    auto *e = llvm::dyn_cast_or_null<llvm::ConstantInt>(gv->getInitializer()->getAggregateElement(k));
    s += (k ? ", " : "") + (e ? Hex(e->getZExtValue()) : std::string("0"));
  }
  return Expr{s + "})[" + Value(g->getOperand(2)).s + "]", kPrimary};
}

// Vector instructions, on the vector's bits: lanes in and out by shifts.
Expr Printer::Vector(const llvm::Instruction *i) {
  using llvm::Instruction;
  llvm::Type *t = i->getType();
  const unsigned W = Width(t);
  auto *vt = llvm::dyn_cast<llvm::FixedVectorType>(t);
  if (!W || !vt || !UType(LaneWidth(t)).size() || !CType(Lane(t)).size()) {
    return Unsupported(i);
  }
  const unsigned ew = LaneWidth(t), n = vt->getNumElements();
  llvm::Type *lt = Lane(t);
  // Kraftwerk: intrinsics of vectors (lane-wise, extract/insert of parts).
  if (auto *cb = llvm::dyn_cast<llvm::CallBase>(i))
    if (const llvm::Function *f = Callee(cb); f && f->isIntrinsic())
      return VectorIntrinsic(cb, f);
  // lane k's value (a C expression of the lane type) placed at its bits
  auto place = [&](const Expr &lane, unsigned k) {
    const Expr bits = Cast(UType(W), lt->isIntegerTy() ? lane : ToBits(lt, lane));  // unsigned: zero-extends
    return k == 0 ? bits : Bin(bits, "<<", {std::to_string(k * ew), kPrimary}, kShift);
  };
  auto pack = [&](const std::vector<std::optional<Expr>> &lanes) {
    std::optional<Expr> out;
    for (unsigned k = 0; k < lanes.size(); ++k) {
      if (lanes[k]) {
        const Expr p = place(*lanes[k], k);
        out = out ? Bin(*out, "|", p, kBitOr) : p;
      }
    }
    return out ? *out : Expr{"0", kPrimary};
  };
  if (auto *ie = llvm::dyn_cast<llvm::InsertElementInst>(i)) {
    auto *idx = llvm::dyn_cast<llvm::ConstantInt>(ie->getOperand(2));
    if (!idx) {  // Kraftwerk: a variable lane: mask and shift by index * lane width
      const Expr sh = Bin(Value(ie->getOperand(2)), "*", {std::to_string(ew), kPrimary}, kMultiplicative);
      const Expr lane = Bin(Cast(UType(W), lt->isIntegerTy() ? Value(ie->getOperand(1)) : ToBits(lt, Value(ie->getOperand(1)))),
                            "<<", sh, kShift);
      const Expr mask = Bin(Constant(llvm::APInt::getLowBitsSet(W, ew)), "<<", sh, kShift);
      return Bin(Bin(Value(ie->getOperand(0)), "&", {"~" + Paren(mask, kUnary), kUnary}, kBitAnd), "|", lane, kBitOr);
    }
    if (idx->getZExtValue() >= n) {
      return Unsupported(i);
    }
    const unsigned k = static_cast<unsigned>(idx->getZExtValue());
    const Expr lane = place(Value(ie->getOperand(1)), k);
    const llvm::Value *base = ie->getOperand(0);
    if (auto *bc = llvm::dyn_cast<llvm::Constant>(base)) {
      if (auto bits = VectorBits(bc)) {
        bits->insertBits(llvm::APInt(ew, 0), k * ew);  // the lane being replaced
        return bits->isZero() ? lane : Bin(Constant(*bits), "|", lane, kBitOr);
      }
    }
    llvm::APInt keep = ~llvm::APInt::getBitsSet(W, k * ew, k * ew + ew);
    return Bin(Bin(Value(base), "&", Constant(keep), kBitAnd), "|", lane, kBitOr);
  }
  if (auto *sv = llvm::dyn_cast<llvm::ShuffleVectorInst>(i)) {
    const unsigned in_n = llvm::cast<llvm::FixedVectorType>(sv->getOperand(0)->getType())->getNumElements();
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      const int m = sv->getMaskValue(k);
      if (m < 0) {
        continue;  // undef lane: 0
      }
      const llvm::Value *src = sv->getOperand(static_cast<unsigned>(m) < in_n ? 0 : 1);
      if (auto *sc = llvm::dyn_cast<llvm::Constant>(src); sc && VectorBits(sc) && VectorBits(sc)->isZero()) {
        continue;
      }
      lanes[k] = LaneOf(src, static_cast<unsigned>(m) % in_n);
    }
    return pack(lanes);
  }
  if (auto *u = llvm::dyn_cast<llvm::UnaryOperator>(i); u && u->getOpcode() == Instruction::FNeg) {
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k)
      lanes[k] = Expr{"-" + Paren(LaneOf(u->getOperand(0), k), kUnary), kUnary};
    return pack(lanes);
  }
  if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(i);
      b && (b->getOpcode() == Instruction::UDiv || b->getOpcode() == Instruction::SDiv ||
            b->getOpcode() == Instruction::URem || b->getOpcode() == Instruction::SRem ||
            b->getOpcode() == Instruction::FRem)) {
    // Kraftwerk: lane-wise division and remainder (in the lane's type,
    // signed lanes as signed).
    const auto op = b->getOpcode();
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      Expr l = LaneOf(b->getOperand(0), k), r = LaneOf(b->getOperand(1), k);
      if (op == Instruction::FRem) {
        lanes[k] = Expr{std::string(lt->isFloatTy() ? "__builtin_fmodf(" : "__builtin_fmod(") + l.s + ", " + r.s + ")", kPrimary};
        continue;
      }
      const bool sg = op == Instruction::SDiv || op == Instruction::SRem;
      if (sg)
        l = Cast(SType(ew), l), r = Cast(SType(ew), r);
      const Expr q = Bin(l, op == Instruction::UDiv || op == Instruction::SDiv ? "/" : "%", r, kMultiplicative);
      lanes[k] = sg ? Cast(UType(ew), q) : q;
    }
    return pack(lanes);
  }
  if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(i)) {
    switch (b->getOpcode()) {  // bitwise: on the whole vector
      case Instruction::And: return Bin(Value(b->getOperand(0)), "&", Value(b->getOperand(1)), kBitAnd);
      case Instruction::Or: return Bin(Value(b->getOperand(0)), "|", Value(b->getOperand(1)), kBitOr);
      case Instruction::Xor: return Bin(Value(b->getOperand(0)), "^", Value(b->getOperand(1)), kBitXor);
      default: break;
    }
    const char *op = nullptr;
    int prec = kAdditive;
    switch (b->getOpcode()) {  // lane by lane
      case Instruction::Add: case Instruction::FAdd: op = "+"; break;
      case Instruction::Sub: case Instruction::FSub: op = "-"; break;
      case Instruction::Mul: case Instruction::FMul: op = "*"; prec = kMultiplicative; break;
      case Instruction::FDiv: op = "/"; prec = kMultiplicative; break;
      case Instruction::Shl: case Instruction::LShr: case Instruction::AShr: {  // lane by lane, in the lane type
        if (!lt->isIntegerTy()) {
          return Unsupported(i);
        }
        std::vector<std::optional<Expr>> lanes(n);
        for (unsigned k = 0; k < n; ++k) {
          const Expr cnt = LaneOf(b->getOperand(1), k);
          Expr l = LaneOf(b->getOperand(0), k);
          if (b->getOpcode() == Instruction::AShr) {
            l = Cast("int" + std::to_string(ew) + "_t", l);
          } else if (ew < 32) {
            l = Cast("uint32_t", l);
          }
          lanes[k] = Cast(CType(lt), Bin(l, b->getOpcode() == Instruction::Shl ? "<<" : ">>", cnt, kShift));
        }
        return pack(lanes);
      }
      default: return Unsupported(i);
    }
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      Expr l = LaneOf(b->getOperand(0), k);
      if (lt->isIntegerTy() && ew < 32) {
        l = Cast("uint32_t", l);
      }
      lanes[k] = Bin(l, op, LaneOf(b->getOperand(1), k), prec);
      // Kraftwerk: a narrow lane's result in its own width (a carry or
      // borrow must not reach the next lane).
      if (lt->isIntegerTy() && ew < 32)
        lanes[k] = Cast(UType(ew), *lanes[k]);
    }
    return pack(lanes);
  }
  if (auto *c = llvm::dyn_cast<llvm::CastInst>(i); c && c->getOpcode() == Instruction::BitCast) {
    llvm::Type *from = c->getOperand(0)->getType();
    if (Width(from) == W) {
      return Value(c->getOperand(0));  // vector <-> vector / integer: the same bits
    }
    if (IsFP(from) && from->getPrimitiveSizeInBits() == W) {
      return Cast(UType(W), ToBits(from, Value(c->getOperand(0))));
    }
  }
  // Kraftwerk: lane-wise compares (pcmpeqb & co.: a mask of bools) and
  // integer casts of the lanes (the compare's sext to all ones).
  if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(i)) {
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k)
      if (auto l = LaneCompare(cmp, k))
        lanes[k] = *l;
      else
        return Unsupported(i);
    return pack(lanes);
  }
  if (auto *c = llvm::dyn_cast<llvm::CastInst>(i);
      c && (c->getOpcode() == Instruction::SExt || c->getOpcode() == Instruction::ZExt ||
            c->getOpcode() == Instruction::Trunc) &&
      lt->isIntegerTy() && c->getOperand(0)->getType()->isVectorTy()) {
    const llvm::Value *src = c->getOperand(0);
    const unsigned sw = LaneWidth(src->getType());
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      if (sw == 1) {  // a bool lane: all ones (sext) or 1 (zext)
        std::optional<Expr> b = LaneCond(src, k);
        if (!b)
          return Unsupported(i);
        const Expr one = c->getOpcode() == Instruction::SExt
                             ? Constant(llvm::APInt::getAllOnes(ew))
                             : Expr{"1", kPrimary};
        lanes[k] = Expr{Paren(*b, kTernary + 1) + " ? " + one.s + " : 0", kTernary};
        continue;
      }
      if (!UType(sw).size())
        return Unsupported(i);
      Expr l = LaneOf(src, k);
      if (c->getOpcode() == Instruction::SExt)
        l = Cast(SType(sw), l);
      lanes[k] = Cast(UType(ew), l);
    }
    return pack(lanes);
  }
  // Kraftwerk: a lane-wise select (blendv, the saturation of cvttps2dq):
  // each lane its own ?:.
  if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(i); sel && sel->getCondition()->getType()->isVectorTy()) {
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      auto cond = LaneCond(sel->getCondition(), k);
      if (!cond)
        return Unsupported(i);
      const Expr a = LaneOf(sel->getTrueValue(), k), b = LaneOf(sel->getFalseValue(), k);
      lanes[k] = Expr{Paren(*cond, kTernary + 1) + " ? " + Paren(a, kTernary + 1) + " : " + Paren(b, kTernary), kTernary};
    }
    return pack(lanes);
  }
  // Kraftwerk: lane-wise conversions between integers and floating point
  // (cvtdq2ps & co., and the uitofp LLVM forms from zero-extended lanes).
  if (auto *c = llvm::dyn_cast<llvm::CastInst>(i); c && c->getOperand(0)->getType()->isVectorTy()) {
    const auto op = c->getOpcode();
    if (op == Instruction::SIToFP || op == Instruction::UIToFP || op == Instruction::FPToSI ||
        op == Instruction::FPToUI || op == Instruction::FPExt || op == Instruction::FPTrunc) {
      const llvm::Value *src = c->getOperand(0);
      llvm::Type *st = Lane(src->getType());
      const unsigned sw = st->getPrimitiveSizeInBits();
      if ((st->isIntegerTy() && !UType(sw).size()) || (!st->isIntegerTy() && !CType(st).size()))
        return Unsupported(i);
      std::vector<std::optional<Expr>> lanes(n);
      for (unsigned k = 0; k < n; ++k) {
        Expr l = LaneOf(src, k);
        if (op == Instruction::SIToFP)
          l = Cast(SType(sw), l);
        if (op == Instruction::FPToSI)
          lanes[k] = Cast(UType(ew), Cast(SType(ew), l));
        else
          lanes[k] = Cast(CType(lt), l);
      }
      return pack(lanes);
    }
  }
  return Unsupported(i);
}

// Kraftwerk: lane k of a vector of bools as a C condition.
std::optional<Expr> Printer::LaneCond(const llvm::Value *v, unsigned k) {
  if (auto *c = llvm::dyn_cast<llvm::ICmpInst>(v))
    return LaneCompare(c, k);
  if (auto *c = llvm::dyn_cast<llvm::FCmpInst>(v)) {
    llvm::Type *t = c->getOperand(0)->getType();
    if (!t->isVectorTy() || !CType(Lane(t)).size())
      return std::nullopt;
    return FCompareOf(c, LaneOf(c->getOperand(0), k), LaneOf(c->getOperand(1), k));
  }
  if (auto *cv = llvm::dyn_cast<llvm::Constant>(v)) {
    if (auto *e = llvm::dyn_cast_or_null<llvm::ConstantInt>(cv->getAggregateElement(k)))
      return Expr{e->isZero() ? "0" : "1", kPrimary};
    return std::nullopt;
  }
  if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(v)) {
    const char *op = nullptr;
    int prec = 0;
    switch (b->getOpcode()) {
      case llvm::Instruction::And: op = "&&"; prec = kLogAnd; break;
      case llvm::Instruction::Or: op = "||"; prec = kLogOr; break;
      case llvm::Instruction::Xor: op = "!="; prec = kEquality; break;
      default: return std::nullopt;
    }
    // xor with all ones: not
    if (b->getOpcode() == llvm::Instruction::Xor)
      if (auto *k1 = llvm::dyn_cast<llvm::Constant>(b->getOperand(1)); k1 && k1->isAllOnesValue()) {
        auto x = LaneCond(b->getOperand(0), k);
        if (!x)
          return std::nullopt;
        return Expr{"!" + Paren(*x, kUnary), kUnary};
      }
    auto l = LaneCond(b->getOperand(0), k), r = LaneCond(b->getOperand(1), k);
    if (!l || !r)
      return std::nullopt;
    return Bin(*l, op, *r, prec);
  }
  if (Width(v->getType()))  // a mask computed otherwise: its bit k
    return Bin(Bin(Value(v), ">>", {std::to_string(k), kPrimary}, kShift), "&", {"1", kPrimary}, kBitAnd);
  return std::nullopt;
}

// Kraftwerk: lane k of a vector compare as a C condition.
std::optional<Expr> Printer::LaneCompare(const llvm::ICmpInst *c, unsigned k) {
  using P = llvm::CmpInst::Predicate;
  llvm::Type *t = c->getOperand(0)->getType();
  const unsigned ew = LaneWidth(t);
  if (!t->isVectorTy() || !Lane(t)->isIntegerTy() || !UType(ew).size() || ew == 1)
    return std::nullopt;
  const char *op = nullptr;
  bool sgn = false;
  switch (c->getPredicate()) {
    case P::ICMP_EQ: op = "=="; break;
    case P::ICMP_NE: op = "!="; break;
    case P::ICMP_UGT: op = ">"; break;
    case P::ICMP_UGE: op = ">="; break;
    case P::ICMP_ULT: op = "<"; break;
    case P::ICMP_ULE: op = "<="; break;
    case P::ICMP_SGT: op = ">", sgn = true; break;
    case P::ICMP_SGE: op = ">=", sgn = true; break;
    case P::ICMP_SLT: op = "<", sgn = true; break;
    case P::ICMP_SLE: op = "<=", sgn = true; break;
    default: return std::nullopt;
  }
  Expr a = LaneOf(c->getOperand(0), k), b = LaneOf(c->getOperand(1), k);
  if (sgn)
    a = Cast(SType(ew), a), b = Cast(SType(ew), b);
  return Bin(a, op, b, std::string(op) == "==" || std::string(op) == "!=" ? kEquality : kRelational);
}

Expr Printer::FCompare(const llvm::FCmpInst *c) {
  return FCompareOf(c, Value(c->getOperand(0)), Value(c->getOperand(1)));
}

Expr Printer::FCompareOf(const llvm::FCmpInst *c, const Expr &a, const Expr &b) {
  auto call = [&](const char *fn) { return Expr{std::string(fn) + "(" + a.s + ", " + b.s + ")", kPrimary}; };
  auto not_ = [&](const Expr &e) { return Expr{"!" + Paren(e, kUnary), kUnary}; };
  switch (c->getPredicate()) {
    case llvm::CmpInst::FCMP_FALSE: return {"0", kPrimary};
    case llvm::CmpInst::FCMP_TRUE: return {"1", kPrimary};
    case llvm::CmpInst::FCMP_OEQ: return Bin(a, "==", b, kEquality);
    case llvm::CmpInst::FCMP_OGT: return Bin(a, ">", b, kRelational);
    case llvm::CmpInst::FCMP_OGE: return Bin(a, ">=", b, kRelational);
    case llvm::CmpInst::FCMP_OLT: return Bin(a, "<", b, kRelational);
    case llvm::CmpInst::FCMP_OLE: return Bin(a, "<=", b, kRelational);
    case llvm::CmpInst::FCMP_ONE: return call("__builtin_islessgreater");
    case llvm::CmpInst::FCMP_ORD: return not_(call("__builtin_isunordered"));
    case llvm::CmpInst::FCMP_UNO: return call("__builtin_isunordered");
    case llvm::CmpInst::FCMP_UEQ: return not_(call("__builtin_islessgreater"));
    case llvm::CmpInst::FCMP_UGT: return not_(Bin(a, "<=", b, kRelational));
    case llvm::CmpInst::FCMP_UGE: return not_(Bin(a, "<", b, kRelational));
    case llvm::CmpInst::FCMP_ULT: return not_(Bin(a, ">=", b, kRelational));
    case llvm::CmpInst::FCMP_ULE: return not_(Bin(a, ">", b, kRelational));
    case llvm::CmpInst::FCMP_UNE: return Bin(a, "!=", b, kEquality);
    default: return Unsupported(c);
  }
}

// Kraftwerk: a value's type from the functions of the platform types it
// comes from and goes to: a call's result has the return type, an argument
// the parameter's type (through casts of the same width). Evidence must
// agree (the result type wins over its uses); the type is a typedef or
// builtin name of the value's size; a pointer type only for a value never
// used in arithmetic. A value passed as one parameter name only is named
// after it (hFile).
void Printer::InferTypes() {
  const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
  if (!lib)
    return;
  auto root = [](const llvm::Value *v) {
    while (auto *c = llvm::dyn_cast<llvm::CastInst>(v)) {
      if (!c->isNoopCast(c->getModule()->getDataLayout()))
        break;
      v = c->getOperand(0);
    }
    return v;
  };
  struct Evidence {
    std::string def;           // the return type of the call it is
    std::set<std::string> use; // parameter types it is passed as
    std::set<std::string> names;
    std::set<std::string> procSyms; // GetProcAddress / dlsym resolved symbol names
    std::set<std::string> modStems; // LoadLibrary / dlopen resolved module stems
    const llvm::json::Value *defType = nullptr, *useType = nullptr;
  };
  // (In program order, as the groups below: an order by address would
  // change from run to run which of two groups gets a name.)
  llvm::MapVector<const llvm::Value *, Evidence> ev;
  // (The access itself carries it for the first field, at offset 0.)
  auto fieldOf = [&](const llvm::Instruction *access,
                     const llvm::Value *ptr) -> std::pair<const llvm::json::Value *, std::string> {
    auto *pi = llvm::dyn_cast<llvm::Instruction>(ptr);
    const llvm::MDNode *md = access->getMetadata("kraftwerk.field");
    if (!md)
      md = pi ? pi->getMetadata("kraftwerk.field") : nullptr;
    const llvm::json::Value *t = md ? FieldType(md) : nullptr;
    if (!t)
      return {nullptr, ""};
    llvm::StringRef f = llvm::cast<llvm::MDString>(md->getOperand(1))->getString();
    return {t, f.rsplit('.').second.empty() ? f.str() : f.rsplit('.').second.str()};
  };
  for (auto &bb : F)
    for (auto &i : bb) {
      // A field's value: loaded (defined with the field's type, named after
      // it) or stored (a use of the type).
      if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i)) {
        if (auto [t, n] = fieldOf(ld, ld->getPointerOperand()); t) {
          ev[ld].def = lib->spell(*t);
          ev[ld].defType = t;
          ev[ld].names.insert(n);
        } else if (const auto *ag = AppliedGlobal(ld->getPointerOperand(), ld->getType())) {
          // A loaded global function pointer (e.g. `pfn_VirtualAlloc` from a
          // prior GetProcAddress lift): propagate its API signature and name.
          llvm::StringRef vname(ag->var);
          if (vname.starts_with("pfn_") && vname.size() > 4) {
            ev[ld].procSyms.insert(vname.drop_front(4).str());
          } else if (!ag->type.empty() && !ag->var.empty()) {
            ev[ld].names.insert(ag->var);
          }
        }
        continue;
      }
      if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i)) {
        const llvm::Value *v = root(st->getValueOperand());
        if (auto [t, n] = fieldOf(st, st->getPointerOperand()); t && llvm::isa<llvm::Instruction>(v)) {
          ev[v].use.insert(lib->spell(*t));
          ev[v].useType = t;
          ev[v].names.insert(n);
        }
        continue;
      }
      auto *c = llvm::dyn_cast<llvm::CallBase>(&i);
      if (c && !c->getType()->isVoidTy()) {
        if (std::string sym = DynamicProcSymbol(c); !sym.empty())
          ev[c].procSyms.insert(sym);
        else if (std::string mod = DynamicModuleStem(c); !mod.empty())
          ev[c].modStems.insert(mod);
      }
      const llvm::json::Object *e = c ? LibFunc(c) : nullptr;
      if (!e)
        continue;
      if (const llvm::json::Value *r = e->get("ret"); r && !c->getType()->isVoidTy()) {
        ev[c].def = lib->spell(*r);
        ev[c].defType = r;
      }
      const llvm::json::Array *ps = e->getArray("params");
      if (!ps)
        continue;
      for (unsigned k = 0; k < c->arg_size() && k < ps->size(); ++k) {
        const llvm::json::Object *p = (*ps)[k].getAsObject();
        const llvm::json::Value *t = p ? p->get("type") : nullptr;
        const llvm::Value *a = root(c->getArgOperand(k));
        if (!t || !llvm::isa<llvm::Instruction>(a))
          continue;
        Evidence &x = ev[a];
        x.use.insert(lib->spell(*t));
        x.useType = t;
        if (auto n = p->getString("name"); n && !n->empty())
          x.names.insert(n->str());
      }
    }
  auto arithmeticFree = [&](const llvm::Value *v, auto &self, int depth) -> bool {
    for (const llvm::User *u : v->users()) {
      if (llvm::isa<llvm::CallBase, llvm::ReturnInst, llvm::PHINode, llvm::SelectInst>(u))
        continue;
      if (auto *st = llvm::dyn_cast<llvm::StoreInst>(u); st && st->getValueOperand() == v)
        continue;
      if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(u); cmp && cmp->isEquality())
        continue;
      if (auto *c = llvm::dyn_cast<llvm::CastInst>(u);
          c && c->isNoopCast(c->getModule()->getDataLayout()) && depth < 4 && self(c, self, depth + 1))
        continue;
      return false;
    }
    return true;
  };
  // Values that are one variable: a phi or select and its operands, a no-op
  // cast and its source, a stack local and the values stored to and loaded
  // from it (keys: values, or the Local).
  std::map<const void *, const void *> parent;
  std::function<const void *(const void *)> find = [&](const void *k) -> const void * {
    auto it = parent.find(k);
    if (it == parent.end() || it->second == k)
      return parent[k] = k;
    return it->second = find(it->second);
  };
  auto unite = [&](const void *a, const void *b) { parent[find(a)] = find(b); };
  std::set<const llvm::Instruction *> members;
  for (auto &bb : F)
    for (auto &i : bb) {
      if (folded.count(&i) && !llvm::isa<llvm::CastInst>(i))
        continue;
      auto join = [&](const llvm::Value *o) {
        if (auto *oi = llvm::dyn_cast<llvm::Instruction>(o)) {
          unite(&i, oi);
          members.insert(oi);
          members.insert(&i);
        }
      };
      if (auto *phi = llvm::dyn_cast<llvm::PHINode>(&i)) {
        for (const llvm::Value *o : phi->incoming_values())
          join(o);
      } else if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(&i)) {
        join(sel->getTrueValue());
        join(sel->getFalseValue());
      } else if (auto *c = llvm::dyn_cast<llvm::CastInst>(&i)) {
        if (c->isNoopCast(DL))
          join(c->getOperand(0));
      } else if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i)) {
        if (const Local *l = LocalAt(ld->getPointerOperand()); l && l->type == ld->getType()) {
          unite(&i, l);
          members.insert(&i);
        }
      } else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i)) {
        const Local *l = LocalAt(st->getPointerOperand());
        auto *vi = llvm::dyn_cast<llvm::Instruction>(st->getValueOperand());
        if (l && vi && l->type == vi->getType()) {
          unite(vi, l);
          members.insert(vi);
        }
      }
    }
  for (auto &[v, x] : ev)
    if (auto *vi = llvm::dyn_cast<llvm::Instruction>(v))
      members.insert(vi);
  // The evidence of each group.
  llvm::MapVector<const void *, Evidence> group;
  for (auto &[v, x] : ev) {
    Evidence &g = group[find(v)];
    if (!x.def.empty()) {
      if (!g.def.empty() && g.def != x.def)
        g.def = "\x01";  // results of different types: none
      else if (g.def.empty())
        g.def = x.def, g.defType = x.defType;
    }
    g.use.insert(x.use.begin(), x.use.end());
    if (x.useType)
      g.useType = x.useType;
    g.names.insert(x.names.begin(), x.names.end());
    g.procSyms.insert(x.procSyms.begin(), x.procSyms.end());
    g.modStems.insert(x.modStems.begin(), x.modStems.end());
  }
  auto signedOk = [](const llvm::Value *v) {
    for (const llvm::User *u : v->users()) {
      if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(u)) {
        if (b->getOpcode() == llvm::Instruction::LShr || b->getOpcode() == llvm::Instruction::UDiv ||
            b->getOpcode() == llvm::Instruction::URem)
          return false;
      } else if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(u)) {
        if (cmp->isUnsigned())
          return false;
      } else if (llvm::isa<llvm::UIToFPInst>(u) || llvm::isa<llvm::IntrinsicInst>(u)) {
        return false;
      }
    }
    return true;
  };
  std::map<const void *, std::vector<const llvm::Instruction *>> byGroup;
  for (const llvm::Instruction *m : members)
    byGroup[find(m)].push_back(m);
  // Helper: record any unnamed global data slot that receives a resolved
  // dynamic API pointer (`g_1433cc5b8 = F_QueryApiImpl` -> `pfn_QueryApiImpl`)
  // or module handle (`g_1433cc5b0 = hMod_xgameruntime` -> `g_hMod_xgameruntime`).
  auto recordGlobalStores = [&](const std::vector<const llvm::Instruction *> &ms,
                                const std::string &sym,
                                const std::string &globalName,
                                const std::string &gtype) {
    std::set<const llvm::Instruction *> mset(ms.begin(), ms.end());
    for (auto &bb : F)
      for (auto &ins : bb) {
        auto *st = llvm::dyn_cast<llvm::StoreInst>(&ins);
        if (!st)
          continue;
        auto *val = llvm::dyn_cast<llvm::Instruction>(root(st->getValueOperand()));
        if (!val || !mset.count(val))
          continue;
        const llvm::Value *ptr = st->getPointerOperand();
        auto addr = ConstDataAddr(ptr);
        if (!addr || *addr < 0x1000)
          continue;
        // Never overwrite an explicitly named global or already-typed global.
        if (auto *gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr);
            gv && !gv->getName().starts_with("g_"))
          continue;
        if (AppliedGlobal(ptr, st->getValueOperand()->getType()))
          continue;
        inferred_globals[*addr] =
            kraftwerk::service::ResolvedGlobal{*addr, sym, globalName, gtype};
      }
  };
  for (auto &[root, x] : group) {
    std::vector<const llvm::Instruction *> &ms = byGroup[root];
    if (x.procSyms.size() == 1) {
      const std::string &sym = *x.procSyms.begin();
      std::string hint = "F_" + sym;
      for (const llvm::Instruction *m : ms)
        name_hints[m] = hint;
      if (const llvm::json::Object *se = lib->entry(kraftwerk::service::TypeLibrary::Func, sym)) {
        std::string fnType = FnPtrSpell(lib, se);
        unsigned ptrBits = DL.getPointerSizeInBits();
        bool ok = !fnType.empty() && !ms.empty();
        for (const llvm::Instruction *m : ms) {
          ok &= Width(m->getType()) == ptrBits;
          ok &= arithmeticFree(m, arithmeticFree, 0);
        }
        if (ok) {
          if (auto h = se->getString("header"))
            c_headers.insert(lib->includeFor(*h));
          for (const llvm::Instruction *m : ms) {
            pointer_vars.insert(m);
            var_types[m] = fnType;
            resolved_proc[m] = se;
          }
          for (auto &[off, l] : locals)
            if (find(&l) == root && !l.mixed && l.loaded) {
              local_types[&l] = fnType;
              if (!taken.count(hint)) {
                l.name = hint;
                taken.insert(l.name);
              }
            }
          recordGlobalStores(ms, sym, "pfn_" + sym, fnType);
          continue;
        }
      }
      // Symbol not in TypeLibrary: keep `F_<sym>` name and fall through to
      // assign `FARPROC` / `void *` from GetProcAddress / dlsym.
      std::string fallbackType = (!x.def.empty() && x.def != "\x01") ? x.def : "void *";
      recordGlobalStores(ms, sym, "pfn_" + sym, fallbackType);
      for (auto &[off, l] : locals)
        if (find(&l) == root && !l.mixed && l.loaded && !taken.count(hint)) {
          l.name = hint;
          taken.insert(l.name);
        }
    } else if (x.modStems.size() == 1) {
      const std::string &stem = *x.modStems.begin();
      std::string hint = "hMod_" + stem;
      for (const llvm::Instruction *m : ms)
        name_hints[m] = hint;
      std::string modType = (!x.def.empty() && x.def != "\x01") ? x.def : "void *";
      recordGlobalStores(ms, stem, "g_hMod_" + stem, modType);
      for (auto &[off, l] : locals)
        if (find(&l) == root && !l.mixed && l.loaded && !taken.count(hint)) {
          l.name = hint;
          taken.insert(l.name);
        }
    } else if (x.names.size() == 1) {
      for (const llvm::Instruction *m : ms)
        name_hints[m] = *x.names.begin();
    }
    std::string t;
    const llvm::json::Value *jt = nullptr;
    if (!x.def.empty() && x.def != "\x01") {
      t = x.def;
      jt = x.defType;
    } else if (x.def.empty() && x.use.size() == 1) {
      t = *x.use.begin();
      jt = x.useType;
    }
    if (t.empty() || !jt)
      continue;
    // A name, or a pointer to one ("HANDLE", "int", "char *", "struct
    // stat *"): no arrays or function types (declarators around the name).
    bool ident = std::isalpha((unsigned char)t[0]) || t[0] == '_';
    for (char ch : t)
      ident = ident && (std::isalnum((unsigned char)ch) || ch == '_' || ch == ' ' || ch == '*');
    if (!ident || t == "void")
      continue;
    auto lay = lib->layout(*jt);
    if (!(lay.cls == lay.Int || lay.cls == lay.Pointer))
      continue;
    // Every member: the type's size; a pointer never in arithmetic; a signed
    // type never read as unsigned (a zext prints through the unsigned type).
    bool ok = !ms.empty();
    for (const llvm::Instruction *m : ms) {
      ok &= lay.size * 8 == Width(m->getType());
      if (lay.cls == lay.Pointer)
        ok &= arithmeticFree(m, arithmeticFree, 0);
      if (lay.cls == lay.Int && lay.isSigned)
        ok &= signedOk(m);
    }
    if (!ok)
      continue;
    for (const llvm::Instruction *m : ms) {
      if (lay.cls == lay.Int && lay.isSigned)
        signed_vars.insert(m);
      if (lay.cls == lay.Pointer)
        pointer_vars.insert(m);
      var_types[m] = t;
    }
    // A local of the group: typed, and named after the parameter.
    for (auto &[off, l] : locals)
      if (find(&l) == root && !l.mixed && l.loaded) {
        local_types[&l] = t;
        if (x.names.size() == 1 && !taken.count(*x.names.begin())) {
          l.name = *x.names.begin();
          taken.insert(l.name);
        }
      }
  }
  // Kraftwerk: parameters without a prototype type that are passed as
  // library parameters of one type only (SetEvent(rcx) -> HANDLE rcx).
  std::map<const llvm::Argument *, std::pair<std::set<std::string>, const llvm::json::Value *>> argUse;
  for (auto &bb : F)
    for (auto &i : bb) {
      auto *c = llvm::dyn_cast<llvm::CallBase>(&i);
      const llvm::json::Object *e = c ? LibFunc(c) : nullptr;
      const llvm::json::Array *ps = e ? e->getArray("params") : nullptr;
      if (!ps)
        continue;
      for (unsigned k = 0; k < c->arg_size() && k < ps->size(); ++k) {
        const llvm::json::Object *p = (*ps)[k].getAsObject();
        const llvm::json::Value *t = p ? p->get("type") : nullptr;
        auto *a = llvm::dyn_cast<llvm::Argument>(root(c->getArgOperand(k)));
        if (!t || !a)
          continue;
        argUse[a].first.insert(lib->spell(*t));
        argUse[a].second = t;
      }
    }
  for (auto &[a, u] : argUse) {
    if (a->getArgNo() < param_types.size() && !param_types[a->getArgNo()].empty())
      continue;
    if (u.first.size() != 1)
      continue;
    std::string t = *u.first.begin();
    // A top-level const ("const char *const") means nothing by value.
    if (llvm::StringRef(t).ends_with(" const"))
      t = llvm::StringRef(t).drop_back(6).rtrim().str();
    else if (llvm::StringRef(t).ends_with("*const"))
      t = llvm::StringRef(t).drop_back(5).str();
    bool ident = std::isalpha((unsigned char)t[0]) || t[0] == '_';
    for (char ch : t)
      ident = ident && (std::isalnum((unsigned char)ch) || ch == '_' || ch == ' ' || ch == '*');
    auto lay = lib->layout(*u.second);
    if (!ident || t == "void" || !(lay.cls == lay.Int || lay.cls == lay.Pointer))
      continue;
    // The register holds the whole value: a 64-bit argument for a 32-bit
    // type is fine only if every use truncates it (the type's width).
    unsigned w = Width(a->getType());
    if (lay.size * 8 != w) {
      bool truncOnly = lay.size * 8 < w && !a->use_empty();
      for (const llvm::User *us : a->users()) {
        auto *tr = llvm::dyn_cast<llvm::TruncInst>(us);
        truncOnly &= tr && Width(tr->getType()) == lay.size * 8;
      }
      if (!truncOnly)
        continue;
    }
    if (lay.cls == lay.Pointer && !arithmeticFree(a, arithmeticFree, 0))
      continue;
    if (lay.cls == lay.Int && lay.isSigned && !signedOk(a))
      continue;
    arg_types[a] = t;
  }
  // Kraftwerk: the return type, when every return gives a value of one
  // inferred type (possibly widened to the return register).
  if (ret_type.empty() && !F.getReturnType()->isVoidTy()) {
    std::set<std::string> rts;
    bool all = true;
    for (auto &bb : F)
      if (auto *r = llvm::dyn_cast<llvm::ReturnInst>(bb.getTerminator())) {
        const llvm::Value *v = r->getReturnValue();
        if (auto *z = llvm::dyn_cast_or_null<llvm::CastInst>(v);
            z && (llvm::isa<llvm::ZExtInst>(z) || llvm::isa<llvm::SExtInst>(z)))
          v = z->getOperand(0);
        else if (v)
          v = root(v);
        auto it = v ? var_types.find(v) : var_types.end();
        if (it == var_types.end()) {
          all = false;
          break;
        }
        rts.insert(it->second);
      }
    if (all && rts.size() == 1)
      inferred_ret = *rts.begin();
  }
}

// Kraftwerk: stack variables declared with a type that is not a record
// (apply_type on a local_N, debug info): the slot of that size takes the
// type and the name. Offsets are from the entry stack pointer, as local_N.
void Printer::ApplyDeclaredLocals() {
  if (!types || !entry_addr || !stack_base)
    return;
  for (const auto &v : types->appliedLocals(entry_addr)) {
    if (v.rec || v.type.empty())
      continue;
    auto it = locals.find(entry_rsp + v.offset);
    if (it == locals.end())
      continue;
    Local &l = it->second;
    if (l.mixed || l.size != v.size || !(l.type->isIntegerTy() || l.type->isPointerTy() || l.type->isFloatingPointTy()))
      continue;
    // A name or a pointer to one (no array or function declarators).
    bool ident = std::isalpha((unsigned char)v.type[0]) || v.type[0] == '_';
    for (char ch : v.type)
      ident = ident && (std::isalnum((unsigned char)ch) || ch == '_' || ch == ' ' || ch == '*');
    if (!ident)
      continue;
    local_types[&l] = v.type;
    if (!v.var.empty() && v.var != l.name && !taken.count(v.var)) {
      taken.erase(l.name);
      l.name = v.var;
      taken.insert(l.name);
    }
  }
}

std::string Printer::NewName(const llvm::Value *v) {
  // a short, meaningful LLVM name is kept (v.i -> v_i); the rest are tN
  std::string base;
  // Kraftwerk: parameters keep their names (xmm0, this).
  if (llvm::isa<llvm::Argument>(v) && v->hasName()) {
    for (char c : v->getName())
      base += std::isalnum(static_cast<unsigned char>(c)) ? c : '_';
    if (!base.empty() && !std::isdigit(static_cast<unsigned char>(base[0])) &&
        !taken.count(base)) {
      taken.insert(base);
      return base;
    }
    base.clear();
  }
  if (auto h = name_hints.find(v); h != name_hints.end())
    base = h->second;  // Kraftwerk: the parameter it is passed as
  else if (v->hasName()) {
    for (char c : v->getName()) {
      base += std::isalnum(static_cast<unsigned char>(c)) ? c : '_';
    }
    for (bool more = true; more;) {
      more = false;
      while (base.size() > 1 && std::isdigit(static_cast<unsigned char>(base.back()))) {
        base.pop_back();  // rsp_slot248 -> rsp_slot (LLVM's numbering)
      }
      if (base.size() > 2 && base.compare(base.size() - 2, 2, "_i") == 0) {
        base.resize(base.size() - 2);  // rsp_next.i -> rsp_next (the inliner's suffix)
        more = true;
      }
    }
    while (!base.empty() && base.back() == '_') {
      base.pop_back();
    }
    if (base.size() > 40 || base.find("sroa") != std::string::npos ||
        base.find("insert") != std::string::npos || base.find("extract") != std::string::npos ||
        std::isdigit(static_cast<unsigned char>(base[0]))) {
      base.clear();
    }
  }
  // Kraftwerk: a hint can be a field expression ("ProcessorFeatures[16]",
  // "u.s"): only identifier characters in a variable's name.
  for (char &c : base)
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
      c = '_';
  while (!base.empty() && base.back() == '_')
    base.pop_back();
  if (!base.empty() && std::isdigit(static_cast<unsigned char>(base[0])))
    base.clear();
  if (flat && base == "c") {
    base.clear();  // the struct cpu pointer
  }
  static const std::set<std::string> reserved = {
      "cpu", "bool", "int", "char", "long", "short", "unsigned", "signed", "if", "else", "for",
      "while", "do", "return", "goto", "switch", "case", "default", "break", "continue", "struct",
      "union", "enum", "void", "const", "static", "inline", "sizeof", "true", "false"};
  std::string name = base.empty() ? "t" + std::to_string(++temps) : base;
  for (int n = 2; taken.count(name) || reserved.count(name); ++n) {
    name = (base.empty() ? "t" + std::to_string(++temps) : base + "_" + std::to_string(n));
  }
  taken.insert(name);
  return name;
}

Expr Printer::Value(const llvm::Value *v) {
  // Kraftwerk: this + N: a field's address.
  if (field_addresses.count(v) && !names.count(v) && !StructName(v))
    if (auto at = ObjectOffset(v, /*inside=*/true))
      return {"&" + ObjectField(at->first, at->second), kUnary};
  if (auto f = StructName(v))
    return {"&" + *f, kUnary};
  if (auto b = StackBufExpr(v, /*recordUse=*/true))
    return *b;
  if (auto *g = llvm::dyn_cast<llvm::GlobalValue>(v))  // Kraftwerk: globals by name
    return {"&" + GlobalName(g), kUnary};
  if (auto *i = llvm::dyn_cast<llvm::Instruction>(v)) {
    if (folded.count(i)) {
      return Compute(i);
    }
    if (i == stack_base)
      uses_raw_stack = true;
    auto it = names.find(i);
    return it != names.end() ? Expr{it->second, kPrimary} : Unsupported(v);
  }
  if (auto *a = llvm::dyn_cast<llvm::Argument>(v)) {
    const int r = RegIndex(a);
    if (r >= 0) {
      regs_read.insert(r);
      return {RegName(r), kPrimary};
    }
    auto it = names.find(a);
    if (it != names.end()) {
      return {it->second, kPrimary};
    }
    if (flat && a == F.getArg(remill::kFlatMemoryPointerArgNum)) {
      return {"0 /* memory */", kPrimary};
    }
    return Unsupported(v);
  }
  if (auto *k = llvm::dyn_cast<llvm::Constant>(v); k && v->getType()->isVectorTy()) {
    if (const auto bits = VectorBits(k); bits && Width(v->getType())) {
      return Constant(*bits);
    }
    return Unsupported(v);
  }
  if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(v)) {
    return Constant(c);
  }
  if (auto *f = llvm::dyn_cast<llvm::ConstantFP>(v)) {
    return Float(f);
  }
  if (llvm::isa<llvm::ConstantPointerNull>(v)) {
    return {"0", kPrimary};
  }
  if (llvm::isa<llvm::UndefValue>(v)) {  // undef and poison
    return {"0 /* undef */", kPrimary};
  }
  if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v)) {
    switch (ce->getOpcode()) {
      case llvm::Instruction::IntToPtr:
      case llvm::Instruction::PtrToInt:
      case llvm::Instruction::BitCast:
      case llvm::Instruction::AddrSpaceCast:
        return Value(ce->getOperand(0));
      case llvm::Instruction::GetElementPtr: {
        llvm::APInt off(64, 0);
        auto *gep = llvm::cast<llvm::GEPOperator>(ce);
        if (gep->accumulateConstantOffset(DL, off)) {
          const Expr base = Value(gep->getPointerOperand());
          if (off.isZero()) {
            return base;
          }
          const int64_t s = off.getSExtValue();
          return s < 0 ? Bin(base, "-", {Hex(uint64_t(-s)), kPrimary}, kAdditive)
                       : Bin(base, "+", {Hex(uint64_t(s)), kPrimary}, kAdditive);
        }
        break;
      }
      default:
        break;
    }
  }
  return Unsupported(v);
}

Expr Printer::Helper(const std::string &name, unsigned w, std::vector<Expr> args) {
  const std::string fn = name + std::to_string(w);
  if (!helpers_needed.count(fn)) {
    helpers_needed.insert(fn);
    const std::string u = UType(w), s = SType(w), W = std::to_string(w);
    std::string body;
    if (name == "rotl" || name == "fshl") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b, " + u + " n) {\n"
             "    n %= " + W + "; return n ? (" + u + ")(a << n | b >> (" + W + " - n)) : a;\n}";
    } else if (name == "fshr") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b, " + u + " n) {\n"
             "    n %= " + W + "; return n ? (" + u + ")(a << (" + W + " - n) | b >> n) : b;\n}";
    } else if (name == "umin" || name == "umax") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b) { return a " +
             (name == "umin" ? "<" : ">") + " b ? a : b; }";
    } else if (name == "smin" || name == "smax") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b) { return (" + s +
             ")a " + (name == "smin" ? "<" : ">") + " (" + s + ")b ? a : b; }";
    } else if (name == "abs") {
      body = "static inline " + u + " " + fn + "(" + u + " a) { return (" + s +
             ")a < 0 ? (" + u + ")-a : a; }";
    } else if (name == "ctlz") {  // w <= 64; the width for 0 (LLVM's non-poison result)
      const std::string clz = w == 64 ? "__builtin_clzll(a)"
                                      : "(__builtin_clzll(a) - " + std::to_string(64 - w) + ")";
      body = "static inline " + u + " " + fn + "(" + u + " a) { return a ? (" + u + ")" + clz +
             " : " + W + "; }";
    } else if (name == "cttz") {
      body = "static inline " + u + " " + fn + "(" + u + " a) { return a ? (" + u +
             ")__builtin_ctzll(a) : " + W + "; }";
    } else if (name == "uadd_sat") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b) { " + u +
             " r = a + b; return r < a ? (" + u + ")-1 : r; }";
    } else if (name == "usub_sat") {
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b) { return a > b ? a - b : 0; }";
    } else if (name == "sadd_sat" || name == "ssub_sat") {
      const std::string op = name == "sadd_sat" ? "add" : "sub";
      const std::string smin = "(" + u + ")((" + u + ")1 << " + std::to_string(w - 1) + ")";
      body = "static inline " + u + " " + fn + "(" + u + " a, " + u + " b) {\n"
             "    " + s + " r;\n"
             "    if (__builtin_" + op + "_overflow((" + s + ")a, (" + s + ")b, &r))\n"
             "        return (" + s + ")a < 0 ? " + smin + " : (" + u + ")(" + smin + " - 1);\n"
             "    return (" + u + ")r;\n}";
    } else {  // the overflow bits: uadd_ov, sadd_ov, usub_ov, ssub_ov, umul_ov, smul_ov
      const bool sgn = name[0] == 's';
      const std::string op = name.substr(1, 3), t = sgn ? s : u;
      body = "static inline bool " + fn + "(" + u + " a, " + u + " b) { " + t + " r; return __builtin_" +
             op + "_overflow((" + t + ")a, (" + t + ")b, &r); }";
    }
    helper_defs.push_back(body);
  }
  std::string s = fn + "(";
  for (size_t i = 0; i < args.size(); ++i) {
    s += (i ? ", " : "") + args[i].s;
  }
  return {s + ")", kPrimary};
}

Expr Printer::Intrinsic(const llvm::CallBase *c, const llvm::Function *f) {
  const auto id = f->getIntrinsicID();
  llvm::Type *rt = c->getType();
  // Kraftwerk: lane-wise intrinsics of vectors (pminsd, pabsb, paddusb,
  // sqrtps, roundps, ...): each lane printed as the scalar intrinsic on the
  // operands' lanes; scalar operands (ctlz's flag, powi's exponent) stay.
  if (auto *vt = llvm::dyn_cast<llvm::FixedVectorType>(rt); vt && llvm::isTriviallyVectorizable(id)) {
    const unsigned n = vt->getNumElements();
    llvm::Type *lt = vt->getElementType();
    const unsigned ew = LaneWidth(rt);
    if (!Width(rt) || !(lt->isIntegerTy() ? UType(ew).size() : CType(lt).size()))
      return Unsupported(c);
    std::vector<std::optional<Expr>> lanes(n);
    for (unsigned k = 0; k < n; ++k) {
      std::vector<IArg> args;
      for (unsigned a = 0; a < c->arg_size(); ++a) {
        const llvm::Value *v = c->getArgOperand(a);
        if (llvm::isVectorIntrinsicWithScalarOpAtArg(id, a, nullptr) || !v->getType()->isVectorTy()) {
          args.push_back({Value(v), v->getType(), v, llvm::dyn_cast<llvm::Constant>(v)});
        } else {
          auto *kc = llvm::dyn_cast<llvm::Constant>(v);
          args.push_back({LaneOf(v, k), Lane(v->getType()), v, kc ? kc->getAggregateElement(k) : nullptr});
        }
      }
      Expr e = IntrinsicOf(id, lt, args, c);
      if (e.s.rfind("UNSUPPORTED(", 0) == 0)
        return e;
      lanes[k] = e;
    }
    std::optional<Expr> out;
    for (unsigned k = 0; k < n; ++k) {
      const Expr bits = Cast(UType(Width(rt)), lt->isIntegerTy() ? *lanes[k] : ToBits(lt, *lanes[k]));
      const Expr p = k == 0 ? bits : Bin(bits, "<<", {std::to_string(k * ew), kPrimary}, kShift);
      out = out ? Bin(*out, "|", p, kBitOr) : p;
    }
    return *out;
  }
  // Kraftwerk: reductions (psadbw sums, horizontal min/max, phaddd chains):
  // the lanes folded left to right.
  if (auto red = Reduction(c, id))
    return *red;
  std::vector<IArg> args;
  for (unsigned a = 0; a < c->arg_size(); ++a) {
    const llvm::Value *v = c->getArgOperand(a);
    args.push_back({Value(v), v->getType(), v, llvm::dyn_cast<llvm::Constant>(v)});
  }
  return IntrinsicOf(id, rt, args, c);
}

// Kraftwerk: intrinsics with a vector result.
Expr Printer::VectorIntrinsic(const llvm::CallBase *c, const llvm::Function *f) {
  const auto id = f->getIntrinsicID();
  const unsigned W = Width(c->getType());
  if (id == llvm::Intrinsic::vector_extract || id == llvm::Intrinsic::vector_insert) {
    // A part of a wider vector (ymm halves): its bits.
    const llvm::Value *whole = c->getArgOperand(0);
    const llvm::Value *part = id == llvm::Intrinsic::vector_insert ? c->getArgOperand(1) : c;
    auto *idx = llvm::dyn_cast<llvm::ConstantInt>(c->getArgOperand(id == llvm::Intrinsic::vector_insert ? 2 : 1));
    const unsigned pw = Width(part->getType()), ww = Width(whole->getType());
    if (!idx || !pw || !ww || !UType(pw).size() || !UType(ww).size())
      return Unsupported(c);
    const unsigned sh = static_cast<unsigned>(idx->getZExtValue()) * LaneWidth(part->getType());
    if (id == llvm::Intrinsic::vector_extract)
      return Cast(UType(pw), sh ? Bin(Value(whole), ">>", {std::to_string(sh), kPrimary}, kShift) : Value(whole));
    const Expr p = Cast(UType(ww), Value(part));
    const Expr placed = sh ? Bin(p, "<<", {std::to_string(sh), kPrimary}, kShift) : p;
    llvm::APInt keep = ~llvm::APInt::getBitsSet(ww, sh, sh + pw);
    return Bin(Bin(Value(whole), "&", Constant(keep), kBitAnd), "|", placed, kBitOr);
  }
  (void)W;
  return Intrinsic(c, f);
}

std::optional<Expr> Printer::Reduction(const llvm::CallBase *c, llvm::Intrinsic::ID id) {
  using I = llvm::Intrinsic::ID;
  const char *op = nullptr, *helper = nullptr, *fpfn = nullptr;
  int prec = kAdditive;
  bool start = false;  // fadd/fmul: a start value first
  switch (id) {
    case llvm::Intrinsic::vector_reduce_add: op = "+"; break;
    case llvm::Intrinsic::vector_reduce_mul: op = "*"; prec = kMultiplicative; break;
    case llvm::Intrinsic::vector_reduce_and: op = "&"; prec = kBitAnd; break;
    case llvm::Intrinsic::vector_reduce_or: op = "|"; prec = kBitOr; break;
    case llvm::Intrinsic::vector_reduce_xor: op = "^"; prec = kBitXor; break;
    case llvm::Intrinsic::vector_reduce_smax: helper = "smax"; break;
    case llvm::Intrinsic::vector_reduce_smin: helper = "smin"; break;
    case llvm::Intrinsic::vector_reduce_umax: helper = "umax"; break;
    case llvm::Intrinsic::vector_reduce_umin: helper = "umin"; break;
    case llvm::Intrinsic::vector_reduce_fadd: op = "+"; start = true; break;
    case llvm::Intrinsic::vector_reduce_fmul: op = "*"; prec = kMultiplicative; start = true; break;
    case llvm::Intrinsic::vector_reduce_fmax: fpfn = "fmax"; break;
    case llvm::Intrinsic::vector_reduce_fmin: fpfn = "fmin"; break;
    case llvm::Intrinsic::vector_reduce_fmaximum: fpfn = "elementwise_maximum"; break;
    case llvm::Intrinsic::vector_reduce_fminimum: fpfn = "elementwise_minimum"; break;
    default: return std::nullopt;
  }
  (void)I{};
  const llvm::Value *v = c->getArgOperand(start ? 1 : 0);
  auto *vt = llvm::dyn_cast<llvm::FixedVectorType>(v->getType());
  llvm::Type *lt = vt ? vt->getElementType() : nullptr;
  if (!vt || !Width(vt) || !(lt->isIntegerTy() ? UType(LaneWidth(vt)).size() : CType(lt).size()))
    return std::nullopt;
  const unsigned ew = LaneWidth(vt);
  std::optional<Expr> acc;
  if (start) {
    auto *k0 = llvm::dyn_cast<llvm::ConstantFP>(c->getArgOperand(0));
    if (!(k0 && k0->isZero() && op[0] == '+') && !(k0 && k0->isExactlyValue(1.0) && op[0] == '*'))
      acc = Value(c->getArgOperand(0));
  }
  const std::string sfx = lt->isFloatTy() ? "f" : lt->isX86_FP80Ty() ? "l" : "";
  for (unsigned k = 0; k < vt->getNumElements(); ++k) {
    Expr l = LaneOf(v, k);
    if (op && lt->isIntegerTy() && ew < 32)
      l = Cast("uint32_t", l);
    if (!acc) {
      acc = l;
    } else if (op) {
      acc = Bin(*acc, op, l, prec);
    } else if (helper) {
      acc = Helper(helper, ew, {*acc, l});
    } else {
      acc = Expr{"__builtin_" + std::string(fpfn) + (std::string(fpfn).rfind("elementwise", 0) == 0 ? "" : sfx) + "(" +
                     acc->s + ", " + l.s + ")",
                 kPrimary};
    }
  }
  if (op && lt->isIntegerTy() && ew < 32)
    acc = Cast(UType(ew), *acc);
  return acc;
}

Expr Printer::IntrinsicOf(llvm::Intrinsic::ID id, llvm::Type *rt, const std::vector<IArg> &a,
                          const llvm::CallBase *c) {
  const unsigned w = Width(rt);
  auto arg = [&](unsigned n) {
    auto *k = llvm::dyn_cast_or_null<llvm::ConstantInt>(a[n].k);
    if (n == 2 && k && k->getBitWidth() <= 64) {  // a funnel shift / rotate count
      return Expr{std::to_string(k->getZExtValue()), kPrimary};
    }
    return a[n].e;
  };
  auto call = [&](const std::string &fn, unsigned nargs) {
    std::string s = fn + "(";
    for (unsigned k = 0; k < nargs && k < a.size(); ++k)
      s += (k ? ", " : "") + a[k].e.s;
    return Expr{s + ")", kPrimary};
  };
  switch (id) {
    case llvm::Intrinsic::scmp:  // Kraftwerk: three-way compares
    case llvm::Intrinsic::ucmp: {
      const bool sg = id == llvm::Intrinsic::scmp;
      const std::string t = sg ? SType(Width(a[0].t)) : CType(a[0].t);
      const std::string x = "(" + t + ")" + Paren(a[0].e, kUnary);
      const std::string y = "(" + t + ")" + Paren(a[1].e, kUnary);
      return Cast(CType(rt), {"(" + x + " > " + y + ") - (" + x + " < " + y + ")", kAdditive});
    }
    case llvm::Intrinsic::ctpop:
      return Cast(CType(rt), {"__builtin_popcountll(" + arg(0).s + ")", kPrimary});
    case llvm::Intrinsic::bswap:
      if (w == 16 || w == 32 || w == 64) {
        return {"__builtin_bswap" + std::to_string(w) + "(" + arg(0).s + ")", kPrimary};
      }
      break;
    case llvm::Intrinsic::fshl:
      if (a[0].v == a[1].v) {
        return Helper("rotl", w, {arg(0), arg(1), arg(2)});
      }
      return Helper("fshl", w, {arg(0), arg(1), arg(2)});
    case llvm::Intrinsic::fshr:
      return Helper("fshr", w, {arg(0), arg(1), arg(2)});
    case llvm::Intrinsic::umin: return Helper("umin", w, {arg(0), arg(1)});
    case llvm::Intrinsic::umax: return Helper("umax", w, {arg(0), arg(1)});
    case llvm::Intrinsic::smin: return Helper("smin", w, {arg(0), arg(1)});
    case llvm::Intrinsic::smax: return Helper("smax", w, {arg(0), arg(1)});
    case llvm::Intrinsic::abs: return Helper("abs", w, {arg(0)});
    case llvm::Intrinsic::uadd_sat:
    case llvm::Intrinsic::usub_sat:
    case llvm::Intrinsic::sadd_sat:
    case llvm::Intrinsic::ssub_sat:
      if (w >= 8 && !UType(w).empty()) {
        const char *n = id == llvm::Intrinsic::uadd_sat   ? "uadd_sat"
                        : id == llvm::Intrinsic::usub_sat ? "usub_sat"
                        : id == llvm::Intrinsic::sadd_sat ? "sadd_sat"
                                                          : "ssub_sat";
        return Helper(n, w, {arg(0), arg(1)});
      }
      break;
    case llvm::Intrinsic::ctlz:
    case llvm::Intrinsic::cttz:
      if (w >= 8 && w <= 64) {
        return Helper(id == llvm::Intrinsic::ctlz ? "ctlz" : "cttz", w, {arg(0)});
      }
      break;
    case llvm::Intrinsic::bitreverse:
      if (w == 8 || w == 16 || w == 32 || w == 64) {
        return {"__builtin_bitreverse" + std::to_string(w) + "(" + arg(0).s + ")", kPrimary};
      }
      break;
    // Kraftwerk: values passed on unchanged.
    case llvm::Intrinsic::expect:
    case llvm::Intrinsic::expect_with_probability:
    case llvm::Intrinsic::canonicalize:
    case llvm::Intrinsic::arithmetic_fence:
    case llvm::Intrinsic::ssa_copy:
      return a[0].e;
    case llvm::Intrinsic::ptrmask:
      return Bin(a[0].e, "&", a[1].e, kBitAnd);
    case llvm::Intrinsic::readcyclecounter: return {"__builtin_readcyclecounter()", kPrimary};
    case llvm::Intrinsic::debugtrap: return {"__builtin_debugtrap()", kPrimary};
    case llvm::Intrinsic::frameaddress: return Cast("uint64_t", call("__builtin_frame_address", 1));
    case llvm::Intrinsic::returnaddress: return Cast("uint64_t", call("__builtin_return_address", 1));
    case llvm::Intrinsic::is_fpclass:
      return call("__builtin_isfpclass", 2);
    case llvm::Intrinsic::fptosi_sat:
    case llvm::Intrinsic::fptoui_sat: {
      // Saturating conversion: NaN is 0, out of range the nearest limit.
      const bool sg = id == llvm::Intrinsic::fptosi_sat;
      if (!IsFP(a[0].t) || !UType(w).size())
        break;
      const std::string fn = std::string(sg ? "fptosi_sat" : "fptoui_sat") + std::to_string(w) + "_" + CType(a[0].t).substr(0, 1) + std::to_string(a[0].t->getPrimitiveSizeInBits());
      const std::string it = sg ? SType(w) : UType(w), ft = CType(a[0].t);
      const std::string lo = sg ? "(" + ft + ")(" + it + ")((" + UType(w) + ")1 << " + std::to_string(w - 1) + ")" : "0";
      const std::string hi = sg ? "-(" + lo + ")" : "(" + ft + ")(" + UType(w) + ")-1 + 1";
      Need(fn, "static inline " + UType(w) + " " + fn + "(" + ft + " x) { if (x != x) return 0; if (x <= " + lo +
                   ") return (" + UType(w) + ")(" + it + ")" + (sg ? lo : "0") + "; if (x >= " + hi + ") return (" +
                   UType(w) + ")" + (sg ? "(" + it + ")((" + UType(w) + ")-1 >> 1)" : "-1") + "; return (" + UType(w) +
                   ")(" + it + ")x; }");
      return {fn + "(" + a[0].e.s + ")", kPrimary};
    }
    case llvm::Intrinsic::lrint:
    case llvm::Intrinsic::llrint:
    case llvm::Intrinsic::lround:
    case llvm::Intrinsic::llround: {
      if (!IsFP(a[0].t))
        break;
      const std::string sfx = a[0].t->isFloatTy() ? "f" : a[0].t->isX86_FP80Ty() ? "l" : "";
      const char *fn = id == llvm::Intrinsic::lrint ? "lrint" : id == llvm::Intrinsic::llrint ? "llrint"
                       : id == llvm::Intrinsic::lround ? "lround" : "llround";
      return Cast(CType(rt), {"__builtin_" + std::string(fn) + sfx + "(" + a[0].e.s + ")", kPrimary});
    }
    default:
      break;
  }
  if (IsFP(rt)) {  // the libm-like intrinsics: a builtin each
    const std::string f32 = rt->isFloatTy()      ? "f"
                            : rt->isX86_FP80Ty() ? "l"
                            : rt->isHalfTy()     ? "f16"
                                                 : "";
    const char *fn = nullptr;
    switch (id) {
      case llvm::Intrinsic::fabs: fn = "fabs"; break;
      case llvm::Intrinsic::sqrt: fn = "sqrt"; break;
      case llvm::Intrinsic::floor: fn = "floor"; break;
      case llvm::Intrinsic::ceil: fn = "ceil"; break;
      case llvm::Intrinsic::trunc: fn = "trunc"; break;
      case llvm::Intrinsic::round: fn = "round"; break;
      case llvm::Intrinsic::roundeven: fn = "roundeven"; break;
      case llvm::Intrinsic::rint: fn = "rint"; break;
      case llvm::Intrinsic::nearbyint: fn = "nearbyint"; break;
      case llvm::Intrinsic::minnum: fn = "fmin"; break;
      case llvm::Intrinsic::maxnum: fn = "fmax"; break;
      case llvm::Intrinsic::minimum:  // NaN and -0 < +0 propagate (C23 fminimum)
        return {"__builtin_elementwise_minimum(" + a[0].e.s + ", " + a[1].e.s + ")", kPrimary};
      case llvm::Intrinsic::maximum:
        return {"__builtin_elementwise_maximum(" + a[0].e.s + ", " + a[1].e.s + ")", kPrimary};
      case llvm::Intrinsic::minimumnum: fn = "fminimum_num"; break;
      case llvm::Intrinsic::maximumnum: fn = "fmaximum_num"; break;
      case llvm::Intrinsic::copysign: fn = "copysign"; break;
      case llvm::Intrinsic::fma: fn = "fma"; break;
      case llvm::Intrinsic::fmuladd:  // fused or not, as the compiler likes: the plain form
        return Bin(Bin(a[0].e, "*", a[1].e, kMultiplicative), "+", a[2].e, kAdditive);
      case llvm::Intrinsic::sin: fn = "sin"; break;
      case llvm::Intrinsic::cos: fn = "cos"; break;
      case llvm::Intrinsic::tan: fn = "tan"; break;
      case llvm::Intrinsic::asin: fn = "asin"; break;
      case llvm::Intrinsic::acos: fn = "acos"; break;
      case llvm::Intrinsic::atan: fn = "atan"; break;
      case llvm::Intrinsic::atan2: fn = "atan2"; break;
      case llvm::Intrinsic::sinh: fn = "sinh"; break;
      case llvm::Intrinsic::cosh: fn = "cosh"; break;
      case llvm::Intrinsic::tanh: fn = "tanh"; break;
      case llvm::Intrinsic::exp: fn = "exp"; break;
      case llvm::Intrinsic::exp2: fn = "exp2"; break;
      case llvm::Intrinsic::exp10: fn = "exp10"; break;
      case llvm::Intrinsic::log: fn = "log"; break;
      case llvm::Intrinsic::log2: fn = "log2"; break;
      case llvm::Intrinsic::log10: fn = "log10"; break;
      case llvm::Intrinsic::pow: fn = "pow"; break;
      case llvm::Intrinsic::ldexp: fn = "ldexp"; break;
      case llvm::Intrinsic::powi: fn = "powi"; break;
      default: break;
    }
    if (fn) {
      std::string s = "__builtin_" + std::string(fn) + f32 + "(";
      for (unsigned k = 0; k < a.size(); ++k) {
        s += (k ? ", " : "") + a[k].e.s;
      }
      return {s + ")", kPrimary};
    }
  }
  // Kraftwerk: any other intrinsic as a call of its LLVM name, when its
  // operands print (the reader sees what it is; better than the raw IR).
  if (c && !c->getType()->isVectorTy() && !c->getType()->isStructTy()) {
    const llvm::Function *f = Callee(c);
    bool ok = f != nullptr;
    for (const IArg &x : a)
      ok = ok && !x.t->isVectorTy() && x.e.s.rfind("UNSUPPORTED(", 0) != 0;
    if (ok) {
      std::string n = "__" + f->getName().str();
      for (char &ch : n)
        if (ch == '.')
          ch = '_';
      // declared, so the text compiles; the name says which intrinsic
      std::string decl = (c->getType()->isVoidTy() ? std::string("void") : CType(c->getType())) + " " + n + "(";
      for (unsigned k = 0; k < a.size(); ++k)
        decl += (k ? ", " : "") + (a[k].t->isPointerTy() ? std::string("void *") : CType(a[k].t));
      if (!c->getType()->isVoidTy() && CType(c->getType()).empty())
        return Unsupported(c);
      Need(n, decl + (a.empty() ? "void" : "") + ");  /* LLVM " + f->getName().str() + " */");
      return call(n, a.size());
    }
  }
  return c ? Unsupported(c) : Expr{"UNSUPPORTED(\"intrinsic\")", kPrimary};
}

Expr Printer::Compare(const llvm::ICmpInst *c, llvm::CmpInst::Predicate pred) {
  const llvm::Value *l = c->getOperand(0), *r = c->getOperand(1);
  if (!CType(l->getType()).size()) {
    return Unsupported(c);
  }
  if (pred == llvm::CmpInst::ICMP_EQ || pred == llvm::CmpInst::ICMP_NE) {
    const char *op = pred == llvm::CmpInst::ICMP_EQ ? "==" : "!=";
    if (auto e = NamedResultCompare(l, r, op))
      return *e;
    // A pointer variable against 0 (NULL) or a HANDLE against -1
    // (INVALID_HANDLE_VALUE).
    auto src = [&](const llvm::Value *v) {
      for (auto *c = llvm::dyn_cast<llvm::CastInst>(v); c && folded.count(c); c = llvm::dyn_cast<llvm::CastInst>(v))
        v = c->getOperand(0);
      return v;
    };
    const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
    for (int swap = 0; swap < 2 && lib; ++swap) {
      const llvm::Value *a = swap ? r : l, *b = swap ? l : r;
      const llvm::Value *v = src(a);
      auto *k = llvm::dyn_cast<llvm::ConstantInt>(b);
      if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(b); ce && ce->getOpcode() == llvm::Instruction::IntToPtr)
        k = llvm::dyn_cast<llvm::ConstantInt>(ce->getOperand(0));
      if (!pointer_vars.count(v) || !(k || llvm::isa<llvm::ConstantPointerNull>(b)))
        continue;
      std::string name;
      if (!k || k->isZero()) {
        name = "NULL";
        uses_null = true;
      } else if (k->isAllOnesValue() && var_types[v] == "HANDLE" &&
                 lib->entry(kraftwerk::service::TypeLibrary::Const, "INVALID_HANDLE_VALUE")) {
        name = "INVALID_HANDLE_VALUE";
      }
      if (name.empty())
        continue;
      Expr ve{names.count(v) ? names[v] : Value(v).s, kPrimary};
      return Bin(ve, op, {name, kPrimary}, kEquality);
    }
  }
  switch (pred) {
    case llvm::CmpInst::ICMP_EQ: return Bin(Value(l), "==", Value(r), kEquality);
    case llvm::CmpInst::ICMP_NE: return Bin(Value(l), "!=", Value(r), kEquality);
    case llvm::CmpInst::ICMP_ULT: return Bin(Value(l), "<", Value(r), kRelational);
    case llvm::CmpInst::ICMP_ULE: return Bin(Value(l), "<=", Value(r), kRelational);
    case llvm::CmpInst::ICMP_UGT: return Bin(Value(l), ">", Value(r), kRelational);
    case llvm::CmpInst::ICMP_UGE: return Bin(Value(l), ">=", Value(r), kRelational);
    case llvm::CmpInst::ICMP_SLT: return Bin(Signed(l), "<", Signed(r), kRelational);
    case llvm::CmpInst::ICMP_SLE: return Bin(Signed(l), "<=", Signed(r), kRelational);
    case llvm::CmpInst::ICMP_SGT: return Bin(Signed(l), ">", Signed(r), kRelational);
    case llvm::CmpInst::ICMP_SGE: return Bin(Signed(l), ">=", Signed(r), kRelational);
    default: return Unsupported(c);
  }
}

// The condition, negated: a folded comparison flips its operator.
Expr Printer::Negate(const llvm::Value *cond) {
  if (auto *c = llvm::dyn_cast<llvm::ICmpInst>(cond); c && folded.count(c)) {
    return Compare(c, c->getInversePredicate());
  }
  return {"!" + Paren(Value(cond), kUnary), kUnary};
}

Expr Printer::Compute(const llvm::Instruction *i) {
  using llvm::Instruction;
  const unsigned w = Width(i->getType());
  if (i->getType()->isVectorTy() && !llvm::isa<llvm::LoadInst>(i) && !llvm::isa<llvm::FreezeInst>(i) &&
      !llvm::isa<llvm::SelectInst>(i) && !llvm::isa<llvm::PHINode>(i)) {
    return Vector(i);
  }
  if (auto *s = llvm::dyn_cast<llvm::SelectInst>(i); s && s->getCondition()->getType()->isVectorTy()) {
    return Vector(i);  // a lane-wise select
  }
  if (auto *e = llvm::dyn_cast<llvm::ExtractElementInst>(i)) {
    auto *idx = llvm::dyn_cast<llvm::ConstantInt>(e->getIndexOperand());
    if (!Width(e->getVectorOperandType())) {
      return Unsupported(i);
    }
    if (!idx) {  // Kraftwerk: a variable lane: shift by index * lane width
      const unsigned ew = LaneWidth(e->getVectorOperandType());
      llvm::Type *lt = Lane(e->getVectorOperandType());
      const Expr bits = Cast(UType(ew), Bin(Value(e->getVectorOperand()), ">>",
                                            Bin(Value(e->getIndexOperand()), "*", {std::to_string(ew), kPrimary}, kMultiplicative),
                                            kShift));
      return lt->isIntegerTy() ? bits : FromBits(lt, bits);
    }
    return LaneOf(e->getVectorOperand(), static_cast<unsigned>(idx->getZExtValue()));
  }
  if (auto *c = llvm::dyn_cast<llvm::FCmpInst>(i)) {
    return FCompare(c);
  }
  if (auto *u = llvm::dyn_cast<llvm::UnaryOperator>(i); u && u->getOpcode() == Instruction::FNeg) {
    return {"-" + Paren(Value(u->getOperand(0)), kUnary), kUnary};
  }
  if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(i); b && IsFP(i->getType())) {
    const Expr l = Value(b->getOperand(0)), r = Value(b->getOperand(1));
    switch (b->getOpcode()) {
      case Instruction::FAdd: return Bin(l, "+", r, kAdditive);
      case Instruction::FSub: return Bin(l, "-", r, kAdditive);
      case Instruction::FMul: return Bin(l, "*", r, kMultiplicative);
      case Instruction::FDiv: return Bin(l, "/", r, kMultiplicative);
      case Instruction::FRem:
        return {std::string(i->getType()->isFloatTy() ? "__builtin_fmodf(" : "__builtin_fmod(") + l.s + ", " + r.s +
                    ")",
                kPrimary};
      default: return Unsupported(i);
    }
  }
  if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(i)) {
    const llvm::Value *l = b->getOperand(0), *r = b->getOperand(1);
    auto rc = llvm::dyn_cast<llvm::ConstantInt>(r);
    // x + -8 reads better as x - 8 (and x - -8 as x + 8)
    const bool neg = rc && w <= 64 && w > 1 && rc->getValue().isNegative() &&
                     !rc->getValue().isMinSignedValue();
    // Kraftwerk: small constants of data arithmetic read best in decimal
    // (x * 10 - 48); offsets added to addresses stay hex.
    auto addressy = [&]() {
      for (const llvm::User *u : i->users())
        if (llvm::isa<llvm::IntToPtrInst>(u))
          return true;
      for (const llvm::Value *o : {l, r})
        if (llvm::isa<llvm::PtrToIntInst>(o) || o->getType()->isPointerTy() || StackOff(o) ||
            IntOff(o))
          return true;
      return false;
    };
    const bool data = b->getOpcode() == Instruction::Mul || b->getOpcode() == Instruction::UDiv ||
                      b->getOpcode() == Instruction::URem || b->getOpcode() == Instruction::SDiv ||
                      b->getOpcode() == Instruction::SRem ||
                      ((b->getOpcode() == Instruction::Add || b->getOpcode() == Instruction::Sub) &&
                       !addressy());
    auto dec = [&](uint64_t v) -> Expr {
      return data && v < 0x10000 ? Expr{std::to_string(v), kPrimary} : Expr{Hex(v), kPrimary};
    };
    auto absc = [&] { return dec(rc->getValue().abs().getZExtValue()); };
    auto Value = [&](const llvm::Value *v) -> Expr {
      if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(v); k && data && k->getBitWidth() <= 64 && v == r)
        return dec(k->getZExtValue());
      return this->Value(v);
    };
    // a constant shift count reads best in decimal
    auto count = [&] {
      return rc && rc->getValue().getActiveBits() <= 64 ? Expr{std::to_string(rc->getZExtValue()), kPrimary}
                                                         : Value(r);
    };
    // narrow multiply / shift: compute in 32 bits (int promotion could overflow)
    auto wide = [&](const llvm::Value *v) {
      return w > 1 && w < 32 ? Cast("uint32_t", Value(v)) : Value(v);
    };
    switch (b->getOpcode()) {
      case Instruction::Add:
        return Narrow(i->getType(), neg ? Bin(Value(l), "-", absc(), kAdditive)
                                        : Bin(Value(l), "+", Value(r), kAdditive));
      case Instruction::Sub:
        return Narrow(i->getType(), neg ? Bin(Value(l), "+", absc(), kAdditive)
                                        : Bin(Value(l), "-", Value(r), kAdditive));
      case Instruction::Mul: return Narrow(i->getType(), Bin(wide(l), "*", Value(r), kMultiplicative));
      case Instruction::UDiv: return Narrow(i->getType(), Bin(Value(l), "/", Value(r), kMultiplicative));
      case Instruction::URem: return Narrow(i->getType(), Bin(Value(l), "%", Value(r), kMultiplicative));
      case Instruction::SDiv:
        return Cast(CType(i->getType()), Bin(Signed(l), "/", Signed(r), kMultiplicative));
      case Instruction::SRem:
        return Cast(CType(i->getType()), Bin(Signed(l), "%", Signed(r), kMultiplicative));
      case Instruction::Shl: return Narrow(i->getType(), Bin(wide(l), "<<", count(), kShift));
      case Instruction::LShr: return Narrow(i->getType(), Bin(Value(l), ">>", count(), kShift));
      case Instruction::AShr:
        return Cast(CType(i->getType()), Bin(Signed(l), ">>", count(), kShift));
      case Instruction::And: return Bin(Value(l), "&", Value(r), kBitAnd);
      case Instruction::Or: return Bin(Value(l), "|", Value(r), kBitOr);
      case Instruction::Xor:
        if (rc && rc->isAllOnesValue() && w > 1) {  // ~x
          return Narrow(i->getType(), {"~" + Paren(Value(l), kUnary), kUnary});
        }
        if (rc && rc->isOne() && w == 1) {
          return {"!" + Paren(Value(l), kUnary), kUnary};
        }
        return Bin(Value(l), "^", Value(r), kBitXor);
      default:
        return Unsupported(i);
    }
  }
  if (auto *c = llvm::dyn_cast<llvm::ICmpInst>(i)) {
    return Compare(c, c->getPredicate());
  }
  if (auto *s = llvm::dyn_cast<llvm::SelectInst>(i)) {
    if (!CType(i->getType()).size()) {
      return Unsupported(i);
    }
    const Expr tv = StringLiteral(s->getTrueValue()).value_or(Value(s->getTrueValue()));
    const Expr fv = StringLiteral(s->getFalseValue()).value_or(Value(s->getFalseValue()));
    return {Paren(Value(s->getCondition()), kLogOr) + " ? " + Paren(tv, kLogOr) +
                " : " + Paren(fv, kTernary),
            kTernary};
  }
  if (auto *c = llvm::dyn_cast<llvm::CastInst>(i)) {
    const llvm::Value *o = c->getOperand(0);
    const unsigned from = Width(o->getType());
    switch (c->getOpcode()) {
      case Instruction::ZExt:
        if (signed_vars.count(o))  // Kraftwerk: an int variable, zero-extended
          return Cast(CType(i->getType()), Cast(CType(o->getType()), Value(o)));
        return Cast(CType(i->getType()), Value(o));
      case Instruction::SExt:
        computing = i;
        if (from == 1) {  // i1 -1 / 0
          return Cast(CType(i->getType()), {"-" + Paren(Cast(SType(w), Value(o)), kUnary), kUnary});
        }
        return Cast(CType(i->getType()), Signed(i));
      case Instruction::Trunc:
        if (w == 1) {
          return Cast("bool", Bin(Value(o), "&", {"1", kPrimary}, kBitAnd));
        }
        return Cast(CType(i->getType()), Value(o));
      case Instruction::PtrToInt: {
        // Kraftwerk: a typed pointer parameter, stack alloca, global, or
        // function in integer arithmetic needs an explicit cast to compile as C.
        if (TypedPointerArg(o))
          return Cast("uintptr_t", Value(o));
        if (o->getType()->getPointerAddressSpace() != 0)  // Kraftwerk: a segment pointer's offset
          return Cast(CType(i->getType()), Value(o));
        const llvm::Value *base = o->stripPointerCasts();
        if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(base))
          base = gep->getPointerOperand()->stripPointerCasts();
        if (llvm::isa<llvm::AllocaInst, llvm::GlobalVariable, llvm::Function>(base) ||
            TypedPointerArg(base))
          return Cast(w == 64 ? "uintptr_t" : CType(i->getType()), Value(o));
        return w == 64 ? Value(o) : Cast(CType(i->getType()), Value(o));
      }
      case Instruction::IntToPtr:
        return w == 64 ? Value(o) : Cast(CType(i->getType()), Value(o));
      case Instruction::AddrSpaceCast: {
        // Kraftwerk: x86 segments (256 gs, 257 fs) as clang's qualifiers.
        const unsigned as = i->getType()->getPointerAddressSpace();
        const char *q = as == 256 ? "__seg_gs " : as == 257 ? "__seg_fs " : as == 258 ? "__seg_ss " : "";
        return Cast(std::string(q) + "void *", Value(o));
      }
      case Instruction::BitCast:
        // Kraftwerk: a mask of bools to an integer (movmskps, pmovmskb, the
        // AVX-512 k registers): bit k is lane k's condition.
        if (auto *mv = llvm::dyn_cast<llvm::FixedVectorType>(o->getType());
            mv && mv->getElementType()->isIntegerTy(1) && i->getType()->isIntegerTy() && UType(w).size()) {
          std::optional<Expr> out;
          for (unsigned k = 0; k < mv->getNumElements(); ++k) {
            auto cond = LaneCond(o, k);
            if (!cond)
              return Unsupported(i);
            const Expr bit = k == 0 ? Cast(UType(w), *cond)
                                    : Bin(Cast(UType(w), *cond), "<<", {std::to_string(k), kPrimary}, kShift);
            out = out ? Bin(*out, "|", bit, kBitOr) : bit;
          }
          return *out;
        }
        if (from && from == w) {
          return Value(o);
        }
        if (IsFP(i->getType()) && from == i->getType()->getPrimitiveSizeInBits()) {
          return FromBits(i->getType(), Value(o));  // the bits as a double / float
        }
        if (IsFP(o->getType()) && w == o->getType()->getPrimitiveSizeInBits()) {
          return ToBits(o->getType(), Value(o));
        }
        return Unsupported(i);
      case Instruction::SIToFP:
        return Cast(CType(i->getType()), from == 1 ? Cast("int", Value(o)) : Signed(o));
      case Instruction::UIToFP:
      case Instruction::FPExt:
      case Instruction::FPTrunc:
        return Cast(CType(i->getType()), Value(o));
      case Instruction::FPToSI:
        return Cast(CType(i->getType()), Cast(SType(w), Value(o)));
      case Instruction::FPToUI:
        return Cast(CType(i->getType()), Value(o));
      default:
        return Unsupported(i);
    }
  }
  if (auto *a = llvm::dyn_cast<llvm::AtomicRMWInst>(i)) {
    const char *fn = nullptr;
    switch (a->getOperation()) {
      case llvm::AtomicRMWInst::Xchg: fn = "__atomic_exchange_n"; break;
      case llvm::AtomicRMWInst::Add: fn = "__atomic_fetch_add"; break;
      case llvm::AtomicRMWInst::Sub: fn = "__atomic_fetch_sub"; break;
      case llvm::AtomicRMWInst::And: fn = "__atomic_fetch_and"; break;
      case llvm::AtomicRMWInst::Or: fn = "__atomic_fetch_or"; break;
      case llvm::AtomicRMWInst::Xor: fn = "__atomic_fetch_xor"; break;
      case llvm::AtomicRMWInst::Nand: fn = "__atomic_fetch_nand"; break;
      // Kraftwerk: min/max (clang's __atomic_fetch_min/max; signedness from
      // the pointer type) and floating add/sub.
      case llvm::AtomicRMWInst::Max:
      case llvm::AtomicRMWInst::Min:
        if (!SType(Width(i->getType())).size())
          return Unsupported(i);
        return {std::string(a->getOperation() == llvm::AtomicRMWInst::Max ? "__atomic_fetch_max" : "__atomic_fetch_min") +
                    "((" + SType(Width(i->getType())) + " *)" + Paren(Address(a->getPointerOperand()), kUnary) + ", (" +
                    SType(Width(i->getType())) + ")" + Paren(Value(a->getValOperand()), kUnary) + ", __ATOMIC_SEQ_CST)",
                kPrimary};
      case llvm::AtomicRMWInst::UMax: fn = "__atomic_fetch_max"; break;
      case llvm::AtomicRMWInst::UMin: fn = "__atomic_fetch_min"; break;
      case llvm::AtomicRMWInst::FAdd: fn = "__atomic_fetch_add"; break;
      case llvm::AtomicRMWInst::FSub: fn = "__atomic_fetch_sub"; break;
      default: {
        // The rest (fmax, uinc_wrap, usub_sat, ...): a call named after the
        // operation, the old value as its result.
        std::string op = llvm::AtomicRMWInst::getOperationName(a->getOperation()).str();
        if (!CType(i->getType()).size())
          return Unsupported(i);
        Need("atomic_fetch_" + op, CType(i->getType()) + " atomic_fetch_" + op + "(" + CType(i->getType()) + " *, " +
                                       CType(i->getType()) + ");  /* LLVM atomicrmw " + op + ", returns the old value */");
        return {"atomic_fetch_" + op + "((" + CType(i->getType()) + " *)" + Paren(Address(a->getPointerOperand()), kUnary) +
                    ", " + Value(a->getValOperand()).s + ")",
                kPrimary};
      }
    }
    return {std::string(fn) + "((" + CType(i->getType()) + " *)" + Paren(Address(a->getPointerOperand()), kUnary) +
                ", " + Value(a->getValOperand()).s + ", __ATOMIC_SEQ_CST)",
            kPrimary};
  }
  if (auto *f = llvm::dyn_cast<llvm::FreezeInst>(i)) {
    return Value(f->getOperand(0));
  }
  if (auto *l = llvm::dyn_cast<llvm::LoadInst>(i)) {
    if (IsPCPointer(l->getPointerOperand())) {  // remill's PC: the entry rip, or what was stored
      auto it = pc_store.find(l->getPointerOperand());
      if (it != pc_store.end()) {
        return Value(it->second);
      }
      reads_rip = true;
      return {"rip", kPrimary};
    }
    if (!CType(i->getType()).size()) {
      return Unsupported(i);
    }
    if (auto t = TableLoad(l)) {
      return *t;
    }
    return Deref(i->getType(), l->getPointerOperand());
  }
  if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(i)) {
    llvm::APInt off(64, 0);
    // Kraftwerk: byte offsets from a typed pointer parameter.
    const Expr base = TypedPointerArg(g->getPointerOperand())
                          ? Cast("uint8_t *", Value(g->getPointerOperand()))
                          : Value(g->getPointerOperand());
    if (g->accumulateConstantOffset(DL, off)) {
      if (off.isZero()) {
        return base;
      }
      const int64_t s = off.getSExtValue();
      return s < 0 ? Bin(base, "-", {Hex(uint64_t(-s)), kPrimary}, kAdditive)
                   : Bin(base, "+", {Hex(uint64_t(s)), kPrimary}, kAdditive);
    }
    if (g->getNumIndices() == 1) {  // base + index * element size
      const uint64_t size = DL.getTypeAllocSize(g->getSourceElementType());
      Expr idx = Value(g->getOperand(1));
      if (size != 1) {
        idx = Bin(idx, "*", {Hex(size), kPrimary}, kMultiplicative);
      }
      return Bin(base, "+", idx, kAdditive);
    }
    // Kraftwerk: any other GEP as bytes: each variable index times its
    // element size, plus the constant (struct field) offsets.
    {
      llvm::SmallMapVector<llvm::Value *, llvm::APInt, 4> vars;
      llvm::APInt k(64, 0);
      if (g->collectOffset(DL, 64, vars, k)) {
        Expr e = base;
        for (auto &[v, scale] : vars) {
          Expr idx = Value(v);
          if (!scale.isOne())
            idx = Bin(idx, "*", {Hex(scale.getZExtValue()), kPrimary}, kMultiplicative);
          e = Bin(e, "+", idx, kAdditive);
        }
        if (!k.isZero()) {
          const int64_t sk = k.getSExtValue();
          e = sk < 0 ? Bin(e, "-", {Hex(uint64_t(-sk)), kPrimary}, kAdditive)
                     : Bin(e, "+", {Hex(uint64_t(sk)), kPrimary}, kAdditive);
        }
        return e;
      }
    }
    return Unsupported(i);
  }
  if (auto *c = llvm::dyn_cast<llvm::CallBase>(i)) {
    if (auto *f = Callee(c); f && f->isIntrinsic()) {
      return Intrinsic(c, f);
    }
    if (auto *f = Callee(c); f && f->getName().starts_with("__remill_undefined_")) {
      return {"0 /* undefined */", kPrimary};
    }
    return GenericCall(c);
  }
  if (auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(i);
      e && IsState(e->getAggregateOperand()->getType()) && e->getNumIndices() == 1)
    return {Paren(Value(e->getAggregateOperand()), kPrimary) + "." + StateField(e->getIndices()[0]),
            kPrimary};
  if (auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(i)) {
    if (auto *cx = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(e->getAggregateOperand());
        cx && e->getNumIndices() == 1 && cmpxchg_names.count(cx)) {  // {old value, success}
      return {e->getIndices()[0] == 0 ? cmpxchg_names[cx].first : cmpxchg_names[cx].second, kPrimary};
    }
    // {result, overflow} of an *.with.overflow intrinsic
    auto *c = llvm::dyn_cast<llvm::CallBase>(e->getAggregateOperand());
    auto *f = c ? Callee(c) : nullptr;
    if (f && f->isIntrinsic() && e->getNumIndices() == 1) {
      const unsigned ow = Width(c->getArgOperand(0)->getType());
      const auto a = Value(c->getArgOperand(0)), b = Value(c->getArgOperand(1));
      struct Ov {
        llvm::Intrinsic::ID id;
        const char *helper, *op;
        int prec;
      };
      static const Ov ovs[] = {
          {llvm::Intrinsic::uadd_with_overflow, "uadd_ov", "+", kAdditive},
          {llvm::Intrinsic::sadd_with_overflow, "sadd_ov", "+", kAdditive},
          {llvm::Intrinsic::usub_with_overflow, "usub_ov", "-", kAdditive},
          {llvm::Intrinsic::ssub_with_overflow, "ssub_ov", "-", kAdditive},
          {llvm::Intrinsic::umul_with_overflow, "umul_ov", "*", kMultiplicative},
          {llvm::Intrinsic::smul_with_overflow, "smul_ov", "*", kMultiplicative}};
      for (const auto &o : ovs) {
        if (f->getIntrinsicID() != o.id) {
          continue;
        }
        if (e->getIndices()[0] == 0) {
          const Expr l = std::string(o.op) == "*" && ow < 32 ? Cast("uint32_t", a) : a;
          return Narrow(c->getArgOperand(0)->getType(), Bin(l, o.op, b, o.prec));
        }
        return Helper(o.helper, ow, {a, b});
      }
    }
    // Kraftwerk: a field of a literal struct value (a parameter, a call's
    // two-register result): .fN.
    if (auto *st = llvm::dyn_cast<llvm::StructType>(e->getAggregateOperand()->getType());
        st && st->isLiteral() && !CType(st).empty() &&
        (!c || (!(f && f->isIntrinsic()) && !ResultTag(st).empty()))) {
      std::string r = Paren(Value(e->getAggregateOperand()), kPrimary);
      llvm::Type *t = st;
      for (unsigned idx : e->getIndices()) {
        auto *sub = llvm::dyn_cast<llvm::StructType>(t);
        if (!sub)
          return Unsupported(i);
        r += ".f" + std::to_string(idx);
        t = sub->getElementType(idx);
      }
      return {r, kPrimary};
    }
    return Unsupported(i);
  }
  // Kraftwerk: a result in several registers: (struct f64x2){a, b}.
  if (auto *iv = llvm::dyn_cast<llvm::InsertValueInst>(i); iv && !ResultTag(iv->getType()).empty()) {
    std::vector<std::string> parts(llvm::cast<llvm::StructType>(iv->getType())->getNumElements());
    const llvm::Value *v = iv;
    while (auto *x = llvm::dyn_cast<llvm::InsertValueInst>(v)) {
      if (std::string &p = parts[x->getIndices()[0]]; p.empty())
        p = Value(x->getInsertedValueOperand()).s;
      v = x->getAggregateOperand();
    }
    std::string s;
    for (unsigned k = 0; k < parts.size(); ++k) {
      if (parts[k].empty())
        parts[k] = llvm::isa<llvm::UndefValue>(v) ? "0" : Paren(Value(v), kPrimary) + ".f" + std::to_string(k);
      s += (k ? ", " : "") + parts[k];
    }
    return {"(" + CType(iv->getType()) + "){" + s + "}", kPrimary};
  }
  return Unsupported(i);
}

// Which values fold into their user: a single use in the same block, pure --
// or a load with no write to memory between it and where it is printed.
void Printer::DecideFolding() {
  std::map<const llvm::Instruction *, size_t> pos;
  size_t n = 0;
  for (auto &bb : F) {
    for (auto &i : bb) {
      pos[&i] = n++;
    }
  }
  auto pure = [&](const llvm::Instruction &i) {
    if (llvm::isa<llvm::LoadInst>(i)) {
      return true;  // checked below
    }
    if (auto *c = llvm::dyn_cast<llvm::CallBase>(&i)) {
      auto *f = Callee(c);
      return f && (f->isIntrinsic() || f->getName().starts_with("__remill_undefined_")) &&
             !i.mayHaveSideEffects();
    }
    return !i.mayHaveSideEffects() && !i.mayReadOrWriteMemory() && !llvm::isa<llvm::PHINode>(i) &&
           !i.isTerminator() && !llvm::isa<llvm::AllocaInst>(i);
  };
  // Kraftwerk: an induction variable's next value used by its phi is the
  // for's step, not a printed use.
  auto ivUse = [&](const llvm::User *u, const llvm::Instruction *v) {
    auto *phi = llvm::dyn_cast<llvm::PHINode>(u);
    const IV *iv = phi ? IVOf(phi) : nullptr;
    return iv && iv->next == v;
  };
  for (auto &bb : F) {
    for (auto &i : bb) {
      const llvm::User *only = nullptr;
      unsigned uses = 0;
      for (const llvm::User *u : i.users())
        if (!ivUse(u, &i)) {
          ++uses;
          only = u;
        }
      if (i.getType()->isVoidTy() || uses != 1 || !pure(i)) {
        continue;
      }
      if (auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(&i); e && KeptCall(e->getAggregateOperand())) {
        continue;  // read from c right after the call, before anything overwrites it
      }
      auto *user = llvm::dyn_cast<llvm::Instruction>(only);
      // Kraftwerk: a pure value whose one use is the copy into a phi on its
      // own block's exit edge folds into that copy (printed at the end of
      // the block), unless memory is written after it in the block.
      if (auto *phi = llvm::dyn_cast_or_null<llvm::PHINode>(user);
          phi && !llvm::isa<llvm::LoadInst>(i) && phi->getBasicBlockIndex(&bb) >= 0 &&
          phi->getIncomingValueForBlock(&bb) == &i) {
        bool writes = false;
        for (const llvm::Instruction *j = i.getNextNode(); j && !j->isTerminator(); j = j->getNextNode())
          writes |= j->mayWriteToMemory();
        if (!writes) {
          folded.insert(&i);
          continue;
        }
      }
      // Kraftwerk: a load of memory that never changes (invariant: the
      // wrapper's va_ values) prints as itself wherever it is used.
      const bool invariant = llvm::isa<llvm::LoadInst>(i) && i.hasMetadata(llvm::LLVMContext::MD_invariant_load);
      if (!user || (user->getParent() != &bb && !invariant) || llvm::isa<llvm::PHINode>(user)) {
        continue;
      }
      // a load from remill's PC is folded wherever it is (it reads the entry
      // rip or a stored value); an aggregate (overflow intrinsics) always folds
      folded.insert(&i);
    }
  }
  // Kraftwerk: a result put together from several registers prints whole.
  for (auto &bb : F)
    for (auto &i : bb)
      if (llvm::isa<llvm::InsertValueInst>(i) && !ResultTag(i.getType()).empty())
        folded.insert(&i);
  FoldAddresses();
  // keep folded expressions readable: a tree of more than 8 operations
  // (casts are free) is cut -- its root gets a local instead
  {
    std::map<const llvm::Instruction *, int> size;
    for (auto &bb : F) {
      for (auto &i : bb) {
        int s = llvm::isa<llvm::CastInst>(i) || llvm::isa<llvm::FreezeInst>(i) ? 0 : 1;
        // Kraftwerk: a load is one operation: its address prints as an
        // element (g_T[i], p[i]), not as arithmetic.
        for (auto &op : i.operands()) {
          if (llvm::isa<llvm::LoadInst>(i))
            break;
          if (auto *oi = llvm::dyn_cast<llvm::Instruction>(op.get()); oi && folded.count(oi)) {
            s += size[oi];
          }
        }
        if (s > 8 && folded.count(&i) && !llvm::isa<llvm::InsertValueInst>(i)) {
          folded.erase(&i);
        }
        size[&i] = folded.count(&i) ? s : 0;
      }
    }
  }
  // a no-op cast prints as its operand: fold it at every use, unless its
  // operand is itself folded (that would duplicate a computation or a read)
  for (auto &bb : F) {
    for (auto &i : bb) {
      const bool noop = llvm::isa<llvm::FreezeInst>(i) ||
                        ((llvm::isa<llvm::PtrToIntInst>(i) || llvm::isa<llvm::IntToPtrInst>(i)) &&
                         Width(i.getType()) == 64) ||
                        (llvm::isa<llvm::BitCastInst>(i) && Width(i.getType()) &&
                         Width(i.getType()) == Width(i.getOperand(0)->getType()));
      if (!noop) {
        continue;  // (and fence / unreachable have no operand 0)
      }
      auto *op = llvm::dyn_cast<llvm::Instruction>(i.getOperand(0));
      if (!i.hasOneUse() && !(op && folded.count(op))) {
        folded.insert(&i);
      }
    }
  }
  // un-fold a load whose value would be printed after a write to memory
  auto writes = [&](size_t from, size_t to) {
    for (auto &bb : F) {
      for (auto &i : bb) {
        const size_t p = pos[&i];
        if (p > from && p < to && i.mayWriteToMemory() && !IsFlatJump(&i)) {
          // the bookkeeping stores to %PC / %NEXT_PC are not printed
          if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&i); s && IsPCPointer(s->getPointerOperand())) {
            continue;
          }
          return true;
        }
      }
    }
    return false;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (auto &bb : F) {
      for (auto &i : bb) {
        if (!folded.count(&i) || !llvm::isa<llvm::LoadInst>(i) ||
            i.hasMetadata(llvm::LLVMContext::MD_invariant_load)) {
          continue;
        }
        // where it is printed: the unfolded users up the chains (folded
        // addresses can have several), the last of them
        size_t last = 0;
        std::vector<const llvm::Instruction *> work{&i};
        std::set<const llvm::Instruction *> seen;
        while (!work.empty()) {
          const llvm::Instruction *at = work.back();
          work.pop_back();
          if (!seen.insert(at).second)
            continue;
          if (!folded.count(at)) {
            last = std::max(last, pos[at]);
            continue;
          }
          for (const llvm::User *u : at->users())
            if (auto *ui = llvm::dyn_cast<llvm::Instruction>(u))
              work.push_back(ui);
        }
        if (writes(pos[&i], last)) {
          folded.erase(&i);
          changed = true;
        }
      }
    }
  }
}

// Kraftwerk: address arithmetic (add, scaling by a constant, extension,
// inttoptr) whose every use ends in the address of a load or store prints
// inside those accesses, also when several share it: key + 0x2c, state + 4
// get no variable of their own. Elsewhere than in its own block only when
// it depends on nothing but parameters and constants (a variable could
// have changed by then).
void Printer::FoldAddresses() {
  if (flat)
    return;
  auto candidate = [](const llvm::Instruction &i) {
    if (llvm::isa<llvm::IntToPtrInst>(i) || llvm::isa<llvm::ZExtInst>(i))
      return true;
    auto *b = llvm::dyn_cast<llvm::BinaryOperator>(&i);
    if (!b || !b->getType()->isIntegerTy(64))
      return false;
    if (b->getOpcode() == llvm::Instruction::Add)
      return true;
    return (b->getOpcode() == llvm::Instruction::Shl || b->getOpcode() == llvm::Instruction::Mul) &&
           llvm::isa<llvm::ConstantInt>(b->getOperand(1));
  };
  std::set<const llvm::Instruction *> addr;
  for (auto &bb : F)
    for (auto &i : bb)
      if (candidate(i) && !i.use_empty())
        addr.insert(&i);
  auto access = [](const llvm::User *u, const llvm::Value *v) {
    if (auto *l = llvm::dyn_cast<llvm::LoadInst>(u))
      return l->getPointerOperand() == v;
    if (auto *s = llvm::dyn_cast<llvm::StoreInst>(u))
      return s->getPointerOperand() == v && s->getValueOperand() != v;
    return false;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (auto it = addr.begin(); it != addr.end();) {
      bool ok = true;
      for (const llvm::User *u : (*it)->users()) {
        auto *ui = llvm::dyn_cast<llvm::Instruction>(u);
        ok &= ui && (access(ui, *it) || addr.count(ui));
      }
      if (ok) {
        ++it;
      } else {
        it = addr.erase(it);
        changed = true;
      }
    }
  }
  for (const llvm::Instruction *i : addr) {
    if (folded.count(i))
      continue;
    // its leaves and the accesses it ends in
    bool plain = true, local = true;
    std::vector<const llvm::Instruction *> work{i};
    std::set<const llvm::Instruction *> seen;
    while (!work.empty()) {
      const llvm::Instruction *x = work.back();
      work.pop_back();
      if (!seen.insert(x).second)
        continue;
      for (const llvm::Value *op : x->operands()) {
        if (auto *oi = llvm::dyn_cast<llvm::Instruction>(op); oi && addr.count(oi))
          work.push_back(oi);
        else if (!llvm::isa<llvm::Argument>(op) && !llvm::isa<llvm::Constant>(op))
          plain = false;
      }
    }
    seen.clear();
    work = {i};
    while (!work.empty() && local) {
      const llvm::Instruction *x = work.back();
      work.pop_back();
      if (!seen.insert(x).second)
        continue;
      for (const llvm::User *u : x->users()) {
        auto *ui = llvm::cast<llvm::Instruction>(u);
        if (addr.count(ui))
          work.push_back(ui);
        else
          local &= ui->getParent() == i->getParent();
      }
    }
    if (plain || local)
      folded.insert(i);
  }
  // Kraftwerk: a field's address prints where it is used.
  if (this_arg || !objects.empty())
    for (auto &bb : F)
      for (auto &i : bb)
        if (!folded.count(&i) && field_addresses.count(&i) && !StructName(&i))
          folded.insert(&i);
  // Also fold stack buffer address computations (they print as `buf_XX`).
  if (!stack_bufs.empty())
    for (auto &bb : F)
      for (auto &i : bb)
        if (!folded.count(&i) && !StructName(&i) && StackBufExpr(&i))
          folded.insert(&i);
}

// Kraftwerk: a parameter used only as the base of loads and stores of one
// width W, each at an offset the element index scales to (p + C + i * n *
// W): the parameter is a uintW_t * and the accesses p[...].
void Printer::InferPointerArgs() {
  if (flat)
    return;
  for (auto &a : F.args()) {
    if (!a.getType()->isIntegerTy(64) || a.use_empty() || arg_types.count(&a) ||
        (a.getArgNo() < param_types.size() && !param_types[a.getArgNo()].empty()))
      continue;
    // the stack pointer (stack arguments) is no array
    if (a.getName() == "rsp" || a.getName() == "esp" || a.getName() == "sp")
      continue;
    uint64_t W = 0;
    bool ok = true;
    std::vector<const llvm::Value *> work{&a};
    std::set<const llvm::Value *> seen;
    std::vector<std::pair<llvm::Type *, const llvm::Value *>> accesses;
    while (!work.empty() && ok) {
      const llvm::Value *v = work.back();
      work.pop_back();
      if (!seen.insert(v).second)
        continue;
      for (const llvm::User *u : v->users()) {
        auto *ui = llvm::dyn_cast<llvm::Instruction>(u);
        if (!ui) {
          ok = false;
        } else if (auto *l = llvm::dyn_cast<llvm::LoadInst>(ui); l && l->getPointerOperand() == v) {
          accesses.push_back({l->getType(), v});
        } else if (auto *s = llvm::dyn_cast<llvm::StoreInst>(ui);
                   s && s->getPointerOperand() == v && s->getValueOperand() != v) {
          accesses.push_back({s->getValueOperand()->getType(), v});
        } else if (folded.count(ui) && (llvm::isa<llvm::IntToPtrInst>(ui) ||
                                        (llvm::isa<llvm::BinaryOperator>(ui) &&
                                         llvm::cast<llvm::BinaryOperator>(ui)->getOpcode() == llvm::Instruction::Add))) {
          work.push_back(ui);
        } else {
          ok = false;
        }
      }
    }
    if (!ok || accesses.empty())
      continue;
    for (auto &[t, p] : accesses) {
      const uint64_t w = t->isIntegerTy() ? DL.getTypeStoreSize(t).getFixedValue() : 0;
      if (!w || (w & (w - 1)) || w > 8 || (W && w != W)) {
        ok = false;
        break;
      }
      W = w;
    }
    if (!ok)
      continue;
    ptr_args[&a] = W;
    for (auto &[t, p] : accesses)
      ok &= PointerArgElement(t, p, true).has_value();
    if (!ok) {
      ptr_args.erase(&a);
      continue;
    }
    arg_types[&a] = "uint" + std::to_string(W * 8) + "_t *";
  }
}

// What is printed, and everything it needs: stores (but remill's bookkeeping
// to %PC / %NEXT_PC), the changed registers at the exit, the return value,
// and the effects that aren't plain values. A load from %PC needs the value
// last stored to it.
void Printer::DecideLiveness() {
  std::vector<const llvm::Value *> work;
  auto need = [&](const llvm::Value *v) { work.push_back(v); };
  holds.clear();  // (in program order, as Print goes)
  for (auto &bb : F) {
    for (auto &i : bb) {
      if (hidden_insts.count(&i))
        continue;
      if (auto *kc = KeptCall(&i)) {
        need(&i);
        // typed: what goes into c is what it passes by; the arguments are its own
        const auto typed = TypedArgs(kc);
        const std::set<int> changed = typed ? Changed(kc) : std::set<int>{};
        std::set<int> args;
        for (const auto &a : typed ? *typed : std::vector<TypedArg>{}) {
          args.insert(a.reg < 0 ? static_cast<int>(remill::kFlatRSPIndex) : a.reg);
        }
        for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
          const unsigned an = remill::kFlatFirstRegArgNum + r;
          if (r != static_cast<int>(remill::kFlatRIPIndex) && an < kc->arg_size() &&
              !InCpu(kc->getArgOperand(an), r) && (!changed.count(r) || args.count(r))) {
            need(kc->getArgOperand(an));
          }
        }
        PassedBy(kc);
        continue;
      }
      if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&i)) {
        if (!IsPCPointer(s->getPointerOperand()) && !DeadStore(s)) {
          if (auto it = inline_strcpys.find(s); it != inline_strcpys.end()) {
            live.insert(s);
            need(it->second.dst);
          } else {
            need(&i);
          }
        }
      } else if (IsFlatJump(&i)) {
        auto *c = llvm::cast<llvm::CallBase>(&i);
        for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
          const unsigned an = remill::kFlatFirstRegArgNum + r;
          if (r != static_cast<int>(remill::kFlatRIPIndex) && an < c->arg_size() &&
              !InCpu(c->getArgOperand(an), r)) {
            need(c->getArgOperand(an));  // (one already in c isn't printed)
          }
        }
      } else if (auto *rt = llvm::dyn_cast<llvm::ReturnInst>(&i)) {
        if (auto it = ret_override.find(rt); it != ret_override.end()) {
          if (!flat && it->second)
            need(it->second);
        } else if (!flat && rt->getReturnValue()) {
          need(rt->getReturnValue());
        }
      } else if (auto *br = llvm::dyn_cast<llvm::BranchInst>(&i)) {
        if (br->isConditional()) {
          need(br->getCondition());
        }
      } else if (auto *sw = llvm::dyn_cast<llvm::SwitchInst>(&i)) {
        need(sw->getCondition());
      } else if (i.mayHaveSideEffects() && !llvm::isa<llvm::LoadInst>(i)) {
        need(&i);
      }
    }
  }
  while (!work.empty()) {
    auto *i = llvm::dyn_cast<llvm::Instruction>(work.back());
    work.pop_back();
    if (!i || !live.insert(i).second) {
      continue;
    }
    if (KeptCall(i)) {
      continue;  // its arguments: decided above, in order
    }
    if (auto *l = llvm::dyn_cast<llvm::LoadInst>(i); l && IsPCPointer(l->getPointerOperand())) {
      // the value last stored to that pointer before the load, if any
      const llvm::Value *stored = nullptr;
      for (auto &bb : F) {
        for (auto &j : bb) {
          if (&j == i) {
            goto found;
          }
          if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&j); s && s->getPointerOperand() == l->getPointerOperand()) {
            stored = s->getValueOperand();
          }
        }
      }
    found:
      if (stored) {
        need(stored);
      }
      continue;
    }
    // Kraftwerk: a resolved virtual call names its method, not the pointer it
    // goes through.
    if (auto *c = llvm::dyn_cast<llvm::CallBase>(i); c && c->getMetadata("kraftwerk.vcall")) {
      for (const llvm::Use &a : c->args())
        need(a.get());
      continue;
    }
    // Kraftwerk: an unresolved jump or a whole-state call prints only its
    // target, so only that is needed.
    if (auto *c = llvm::dyn_cast<llvm::CallBase>(i))
      if (const llvm::Function *f = Callee(c);
          f && c->arg_size() > 0 &&
          (f->getName() == "__kraftwerk_jump_indirect" ||
           f->getName().starts_with("__kraftwerk_call"))) {
        need(c->getArgOperand(0));
        continue;
      }
    for (auto &op : i->operands()) {
      need(op.get());
    }
  }
}

std::string Printer::Print() {
  flat = IsFlat();
  const bool multi = F.size() > 1;
  FindLocals();
  FindStackCanary();
  FindRspCleanup();
  FindStackBufs();
  FindInlineStrcpy();
  // Kraftwerk: loops and their induction variables before folding (the
  // back-edge use of an induction variable's next value is the for's step).
  llvm::DominatorTree DT(F);
  llvm::PostDominatorTree PDT(F);
  llvm::LoopInfo LI(DT);
  DecideLiveness();
  FindIVs(LI);
  DecideFolding();
  for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
    taken.insert(RegName(r));
  }
  if (!flat) {  // a plain function's parameters, before anything refers to them
    int k = 0;
    for (auto &a : F.args()) {
      names[&a] = a.hasName() ? NewName(&a) : "a" + std::to_string(k);
      ++k;
    }
  }
  InferTypes();
  TypeObjects();
  InferPointerArgs();
  ApplyDeclaredLocals();
  Coalesce();
  FoldArrayAddresses();
  // every printed value's name, up front: an edge may assign a phi of a later
  // block. In a function with several blocks they are declared at the top
  // (C99 has no declaration right after a label).
  std::map<std::string, std::vector<std::string>> decls;  // type -> names
  for (auto &bb : F) {
    for (auto &i : bb) {
      if (folded.count(&i) || !live.count(&i) || i.getType()->isVoidTy()) {
        continue;
      }
      if (auto *cx = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&i)) {
        const std::string base = NewName(&i);
        cmpxchg_names[cx] = {base + "_old", base + "_ok"};
        decls[CType(cx->getCompareOperand()->getType())].push_back(base + "_old");
        decls["bool"].push_back(base + "_ok");
        continue;
      }
      if (i.getType()->isStructTy() && !IsState(i.getType()) &&
          !(llvm::isa<llvm::CallBase>(i) && !ResultTag(i.getType()).empty())) {
        continue;  // read through extractvalue (folded)
      }
      NeedResult(i.getType());
      if (IsState(i.getType()))
        uses_state = true;
      if (auto *al = llvm::dyn_cast<llvm::AllocaInst>(&i)) {  // Kraftwerk: the own stack
        names[&i] = NewName(&i);
        uint64_t size = DL.getTypeAllocSize(al->getAllocatedType()).getFixedValue();
        std::string decl = "uint8_t " + names[&i] + "[" + std::to_string(size) + "];";
        if (al == stack_base)
          stack_alloca_decl = std::move(decl);
        else
          alloca_decls.push_back(std::move(decl));
        continue;
      }
      if (StructName(&i))
        continue;  // printed by name
      if (coalesced.count(&i))
        continue;  // Kraftwerk: the phi's variable (named below)
      if (!names.count(&i))  // (induction variables are named already)
        names[&i] = NewName(&i);
      const std::string t = VarType(&i);
      decls[t.empty() ? "UNSUPPORTED_TYPE" : t].push_back(names[&i]);
    }
  }
  for (auto &[v, phi] : coalesced)
    names[v] = names[phi];
  std::map<const llvm::BasicBlock *, std::string> label;
  {
    int n = 0;
    for (auto &bb : F) {
      if (&bb != &F.front()) {
        label[&bb] = "bb" + std::to_string(++n);
      }
    }
  }
  holds.clear();
  std::ostringstream body;
  std::string indent;  // Kraftwerk: nesting of the structured statements
  bool last_jump = false;  // the last statement does not fall through
  // Removes the last printed line if it is `text` at the current nesting
  // (a continue at the end of a loop body).
  auto dropTrailing = [&](const std::string &text) {
    std::string b = body.str();
    if (b.empty() || b.back() != '\n')
      return;
    size_t start = b.rfind('\n', b.size() - 2);
    start = start == std::string::npos ? 0 : start + 1;
    llvm::StringRef line(b.data() + start, b.size() - 1 - start);
    size_t mark = line.find('\x02');
    llvm::StringRef rest = mark == llvm::StringRef::npos ? line : line.substr(mark + 1);
    if (rest.trim() != text)
      return;
    b.resize(start);
    body.str(b);
    body.seekp(0, std::ios_base::end);
  };
  std::set<std::string> jumped;  // labels a goto / case refers to
  // Kraftwerk: each line starts with the address of its instruction
  // ("\x01ADDR\x02"), taken out again by printPseudoC.
  auto stmt = [&](const std::string &s) {
    uint64_t at = 0;
    if (current)
      if (const llvm::DebugLoc &dl = current->getDebugLoc(); dl && dl.getLine())
        at = base + dl.getLine() - 1;
    body << "\x01" << at << "\x02" << "    " << indent << s << "\n";
    llvm::StringRef t(s);
    last_jump = t.starts_with("goto ") || t.starts_with("return") || t == "continue;" ||
                t == "break;" || t.starts_with("__builtin_unreachable") || t.starts_with("__builtin_trap");
  };
  // define (one block) or assign (several) a printed value
  auto define = [&](const llvm::Instruction *i, const std::string &name, const std::string &expr) {
    const std::string t = VarType(i);
    if (multi) {
      stmt(name + " = " + expr + ";");
    } else {
      stmt(Decl(t.empty() ? "UNSUPPORTED_TYPE" : t, name) + " = " + expr + ";");
    }
    if (t.empty()) {
      ++unsupported;
    }
  };
  // the phi assignments on the edge from -> to (through temporaries when one
  // incoming value is itself a phi of `to`: the copies are parallel)
  auto edge = [&](const llvm::BasicBlock *from, const llvm::BasicBlock *to) {
    std::vector<std::pair<const llvm::PHINode *, const llvm::Value *>> copies;
    bool clash = false;
    for (auto &phi : to->phis()) {
      if (!live.count(&phi)) {
        continue;
      }
      if (IVOf(&phi)) {
        continue;  // Kraftwerk: the for's init / step
      }
      const llvm::Value *v = phi.getIncomingValueForBlock(from);
      if (v == &phi) {
        continue;  // p = p
      }
      if (auto c = coalesced.find(v); c != coalesced.end() && c->second == &phi)
        continue;  // Kraftwerk: computed into the phi's variable
      copies.push_back({&phi, v});
    }
    // Kraftwerk: the copies are parallel; print them in an order where no
    // copy overwrites a variable a later one still reads (the phis of `to`
    // a source reads, directly or inside a folded expression). Only a cycle
    // (a swap) needs temporaries.
    auto reads = [&](const llvm::Value *v) {
      std::set<const llvm::PHINode *> r;
      std::vector<const llvm::Value *> work{v};
      std::set<const llvm::Value *> seen;
      while (!work.empty()) {
        const llvm::Value *x = work.back();
        work.pop_back();
        if (!seen.insert(x).second)
          continue;
        if (auto *p = llvm::dyn_cast<llvm::PHINode>(x); p && p->getParent() == to)
          r.insert(p);
        else if (auto *i = llvm::dyn_cast<llvm::Instruction>(x); i && folded.count(i))
          for (const llvm::Value *op : i->operands())
            work.push_back(op);
      }
      return r;
    };
    std::vector<std::string> out;
    {
      std::vector<std::pair<const llvm::PHINode *, std::set<const llvm::PHINode *>>> pending;
      for (auto &[phi, v] : copies)
        pending.push_back({phi, reads(v)});
      std::vector<size_t> order;
      std::vector<bool> done(copies.size(), false);
      for (size_t round = 0; round < copies.size(); ++round) {
        bool found = false;
        for (size_t c = 0; c < copies.size() && !found; ++c) {
          if (done[c])
            continue;
          bool readLater = false;
          for (size_t d = 0; d < copies.size(); ++d)
            if (d != c && !done[d] && pending[d].second.count(copies[c].first))
              readLater = true;
          if (!readLater) {
            done[c] = true;
            order.push_back(c);
            found = true;
          }
        }
        if (!found)
          break;  // a cycle
      }
      clash = order.size() != copies.size();
      if (!clash) {
        for (size_t c : order) {
          const Expr rhs = StringLiteral(copies[c].second).value_or(Value(copies[c].second));
          out.push_back(names[copies[c].first] + " = " + rhs.s + ";");
        }
        return out;
      }
    }
    std::string a = "{ ", b;
    int k = 0;
    for (auto &[phi, v] : copies) {
      const std::string tmp = "phi_" + std::to_string(k++);
      const Expr rhs = StringLiteral(v).value_or(Value(v));
      a += CType(phi->getType()) + " " + tmp + " = " + rhs.s + "; ";
      b += names[phi] + " = " + tmp + "; ";
    }
    out.push_back(a + b + "}");
    return out;
  };
  auto jump = [&](const llvm::BasicBlock *from, const llvm::BasicBlock *to, const llvm::BasicBlock *next,
                  const std::string &indent) {
    for (auto &c : edge(from, to)) {
      stmt(indent + c);
    }
    if (to != next) {
      stmt(indent + "goto " + label[to] + ";");
      jumped.insert(label[to]);
    }
  };

  // Kraftwerk: a block's statements (its branch or switch is printed by
  // the structurer below).
  auto emitBlock = [&](const llvm::BasicBlock &bb) {
    for (auto &i : bb) {
      current = &i;
      if (hidden_insts.count(&i) || folded.count(&i) || llvm::isa<llvm::PHINode>(i) || llvm::isa<llvm::AllocaInst>(i) ||
          StructName(&i)) {
        continue;
      }
      if (auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(&i); e && KeptCall(e->getAggregateOperand())) {
        continue;  // printed with its call
      }
      if (auto *kc = KeptCall(&i)) {  // registers into c, the call, the results used out of c
        // typed: only the registers it passes by go into c (the others it
        // changed: its arguments, and what it clobbers)
        const auto typed = TypedArgs(kc);
        const std::set<int> changed = typed ? Changed(kc) : std::set<int>{};
        std::set<int> stored;
        for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
          const unsigned an = remill::kFlatFirstRegArgNum + r;
          if (r == static_cast<int>(remill::kFlatRIPIndex) || an >= kc->arg_size() ||
              InCpu(kc->getArgOperand(an), r) || changed.count(r)) {
            continue;
          }
          regs_written.insert(r);
          stored.insert(r);
          stmt("c->" + RegName(r) + " = " + Value(kc->getArgOperand(an)).s + ";");
        }
        const llvm::Function *f = Callee(kc);
        std::string at = Attr(kc, "sice.target");
        if (at.empty()) {  // (older SICE: on the declaration)
          at = f->getFnAttribute("sice.call").getValueAsString().str();
        }
        if (at.empty()) {
          at = "0";
        }
        if (typed) {
          const std::string ret = Attr(kc, "sice.ret");
          const Expr call = TypedCall(kc, *typed, stored);
          const std::string note = at == "0" || at == "0x0" ? "" : "  // call " + at;
          if (const std::string h = Attr(kc, "sice.header"); !h.empty()) {
            c_headers.insert(h);
          } else if (const std::string d = Attr(kc, "sice.decl"); !d.empty()) {
            c_decls.insert(d + ";");
          }
          if (ret == "void" || ret.empty()) {
            stmt(call.s + ";" + note);
          } else if (ret == "double" || ret == "float") {
            const int x0 = RegByName("xmm0");
            regs_written.insert(x0);
            stmt("c->xmm0 = " + ToBits(ret == "double" ? llvm::Type::getDoubleTy(F.getContext())
                                                       : llvm::Type::getFloatTy(F.getContext()), call).s + ";" + note);
          } else {
            regs_written.insert(0);
            stmt("c->rax = " + (!ret.empty() && ret.back() == '*' ? Cast("uint64_t", call).s : call.s) + ";" + note);
          }
        } else {
          const std::string name = f->getName().str();
          kept_calls.insert(name);
          stmt(name + "(c, " + at + ");");
        }
        PassedBy(kc);
        std::map<unsigned, const llvm::ExtractValueInst *> results;
        for (auto *u : kc->users()) {
          if (auto *e = llvm::dyn_cast<llvm::ExtractValueInst>(u); e && live.count(e) && e->getNumIndices() == 1) {
            results[e->getIndices()[0]] = e;
          }
        }
        for (auto &[r, e] : results) {
          regs_written.insert(static_cast<int>(r));  // a field of struct cpu
          define(e, names[e], "c->" + RegName(static_cast<int>(r)));
        }
        continue;
      }
      if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&i); s && DeadStore(s)) {
        continue;  // Kraftwerk: a local nothing reads
      }
      if (auto *s = llvm::dyn_cast<llvm::StoreInst>(&i)) {
        if (IsPCPointer(s->getPointerOperand())) {  // remill's bookkeeping: not printed
          pc_store[s->getPointerOperand()] = s->getValueOperand();
          continue;
        }
        if (auto it = inline_strcpys.find(s); it != inline_strcpys.end()) {
          const InlineStrcpy &op = it->second;
          if (op.kind == InlineStrcpy::MemsetZero) {
            c_headers.insert("string.h");
            stmt("memset(" + Value(op.dst).s + ", 0, " + Hex(op.size) + ");");
          } else if (op.kind == InlineStrcpy::MemcpyConst) {
            c_headers.insert("string.h");
            stmt("memcpy(" + Value(op.dst).s + ", " + op.text + ", " + Hex(op.size) + ");");
          } else {
            const bool wide = op.kind == InlineStrcpy::Wcscpy;
            c_headers.insert(wide ? "wchar.h" : "string.h");
            stmt(std::string(wide ? "wcscpy(" : "strcpy(") + Value(op.dst).s + ", " +
                 (wide ? "L" : "") + CLiteral(op.text) + ");");
          }
          continue;
        }
        Expr v = Value(s->getValueOperand());
        // A field with a constant set: the value by name (dwFlags =
        // STARTF_USESHOWWINDOW).
        if (auto named = FieldConstant(s, s->getPointerOperand(), s->getValueOperand()))
          v = {*named, kPrimary};
        else if (auto str = StringLiteral(s->getValueOperand()))
          v = *str;
        stmt(Deref(s->getValueOperand()->getType(), s->getPointerOperand(), true).s + " = " + v.s + ";");
        continue;
      }
      if (IsFlatJump(&i)) {  // the exit: the registers that changed
        auto *c = llvm::cast<llvm::CallBase>(&i);
        for (int r = 0; r < static_cast<int>(remill::kFlatNumRegs); ++r) {
          if (r == static_cast<int>(remill::kFlatRIPIndex)) {
            continue;  // remill's synthetic next pc, not the real one
          }
          const unsigned an = remill::kFlatFirstRegArgNum + r;
          if (an >= c->arg_size()) {
            break;
          }
          const llvm::Value *v = c->getArgOperand(an);
          if (InCpu(v, r)) {
            continue;  // unchanged, or already there (a kept call's result)
          }
          regs_written.insert(r);
          stmt("c->" + RegName(r) + " = " + Value(v).s + ";");
        }
        if (multi) {
          stmt("return;");
        }
        continue;
      }
      if (auto *rt = llvm::dyn_cast<llvm::ReturnInst>(&i)) {
        const llvm::Value *rv = rt->getReturnValue();
        if (auto it = ret_override.find(rt); it != ret_override.end())
          rv = it->second;
        if (!flat && rv) {
          Expr e = StringLiteral(rv).value_or(Value(rv));
          const llvm::Value *src = rv;  // Kraftwerk: a pointer variable as the integer result
          for (auto *c = llvm::dyn_cast<llvm::CastInst>(src); c && folded.count(c);
               c = llvm::dyn_cast<llvm::CastInst>(src))
            src = c->getOperand(0);
          if (pointer_vars.count(src))
            e = Cast(CType(rv->getType()), e);
          // Kraftwerk: an inferred return type: the value itself, without
          // the widening to the return register.
          if (!inferred_ret.empty()) {
            const llvm::Value *v = rv;
            while (auto *c = llvm::dyn_cast<llvm::CastInst>(v)) {
              auto it = var_types.find(v);
              if (it != var_types.end() && it->second == inferred_ret)
                break;
              v = c->getOperand(0);
            }
            auto it = var_types.find(v);
            if (it != var_types.end() && it->second == inferred_ret)
              e = Value(v);
          }
          stmt("return " + e.s + ";");
        } else if (multi && !flat) {
          stmt("return;");
        }
        continue;
      }
      if (llvm::isa<llvm::BranchInst>(i) || llvm::isa<llvm::SwitchInst>(i)) {
        continue;  // the structurer's
      }
      if (llvm::isa<llvm::UnreachableInst>(i)) {
        stmt("__builtin_unreachable();");
        continue;
      }
      if (llvm::isa<llvm::FenceInst>(i)) {
        stmt("__atomic_thread_fence(__ATOMIC_SEQ_CST);");
        continue;
      }
      if (auto *cx = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&i)) {
        // *expected = old (C's builtin writes the current value back on failure)
        const auto &[old, ok] = cmpxchg_names[cx];
        const std::string t = CType(cx->getCompareOperand()->getType());
        const std::string call = "__atomic_compare_exchange_n((" + t + " *)" +
                                 Paren(Address(cx->getPointerOperand()), kUnary) + ", &" + old + ", " +
                                 Value(cx->getNewValOperand()).s + ", 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);";
        if (multi) {
          stmt(old + " = " + Value(cx->getCompareOperand()).s + ";");
          stmt(ok + " = " + call);
        } else {
          stmt(t + " " + old + " = " + Value(cx->getCompareOperand()).s + ";");
          stmt("bool " + ok + " = " + call);
        }
        continue;
      }
      if (i.getType()->isVoidTy()) {
        auto *c = llvm::dyn_cast<llvm::CallBase>(&i);
        auto *f = c ? Callee(c) : nullptr;
        if (f && (f->getIntrinsicID() == llvm::Intrinsic::trap || f->getIntrinsicID() == llvm::Intrinsic::ubsantrap)) {
          stmt("__builtin_trap();");  // e.g. #DE: remill's __remill_error, defined as a trap
          continue;
        }
        if (auto *ms = llvm::dyn_cast<llvm::MemSetInst>(&i)) {  // opt merges adjacent stores into these
          stmt("__builtin_memset((void *)" + Paren(Address(ms->getDest()), kUnary) + ", " +
               Value(ms->getValue()).s + ", " + Value(ms->getLength()).s + ");");
          continue;
        }
        if (auto *mt = llvm::dyn_cast<llvm::MemTransferInst>(&i)) {
          const char *fn = llvm::isa<llvm::MemMoveInst>(mt) ? "__builtin_memmove" : "__builtin_memcpy";
          stmt(std::string(fn) + "((void *)" + Paren(Address(mt->getDest()), kUnary) + ", (const void *)" +
               Paren(Address(mt->getSource()), kUnary) + ", " + Value(mt->getLength()).s + ");");
          continue;
        }
        if (f && f->isIntrinsic()) {
          switch (f->getIntrinsicID()) {
            case llvm::Intrinsic::assume:
            case llvm::Intrinsic::lifetime_start:
            case llvm::Intrinsic::lifetime_end:
            case llvm::Intrinsic::dbg_declare:
            case llvm::Intrinsic::dbg_value:
            case llvm::Intrinsic::dbg_assign:
            case llvm::Intrinsic::dbg_label:
            case llvm::Intrinsic::experimental_noalias_scope_decl:
            case llvm::Intrinsic::donothing:
            case llvm::Intrinsic::sideeffect:
            case llvm::Intrinsic::pseudoprobe: continue;  // no effect on the state
            default: break;  // anything else must not vanish
          }
        }
        if (c && !(f && f->isIntrinsic())) {  // Kraftwerk: a call of a function
          stmt(GenericCall(c).s + ";");
          continue;
        }
        if (c && f && f->isIntrinsic() && c->getType()->isVoidTy()) {  // debugtrap & co.
          stmt(Intrinsic(c, f).s + ";");
          continue;
        }
        stmt(Unsupported(&i).s + ";");
        continue;
      }
      if (!live.count(&i) || (i.getType()->isStructTy() && !IsState(i.getType()) &&
                              !(llvm::isa<llvm::CallBase>(i) && !ResultTag(i.getType()).empty()))) {
        continue;  // dead, or feeding only remill's bookkeeping; aggregates via extractvalue
      }
      if (i.use_empty()) {  // kept for its effect (an atomic)
        stmt(Compute(&i).s + ";");
        continue;
      }
      define(&i, names[&i], Compute(&i).s);
    }
  };

  // Kraftwerk: structured control flow. Natural loops become for (;;)
  // (back edges continue, the exit breaks), conditional branches if/else
  // joining at the immediate post-dominator, switches cases joining there;
  // what does not fit (several loop exits, irreducible flow) keeps a goto
  // to a labeled block printed afterwards.
  std::set<const llvm::BasicBlock *> emitted;
  std::vector<const llvm::BasicBlock *> pending;
  struct LoopCtx {
    const llvm::BasicBlock *header, *exit;
    int switches; // inside a switch, break leaves the switch: goto the exit
    const llvm::BasicBlock *doLatch = nullptr;  // do { } while: its test
    mutable std::string doCond;
  };
  auto join_of = [&](const llvm::BasicBlock *bb) -> const llvm::BasicBlock * {
    auto *n = PDT.getNode(bb);
    return n && n->getIDom() ? n->getIDom()->getBlock() : nullptr;
  };
  std::map<const llvm::BasicBlock *, unsigned> rpo;
  for (const llvm::BasicBlock *b : llvm::ReversePostOrderTraversal<const llvm::Function *>(&F))
    rpo.emplace(b, unsigned(rpo.size()));
  // Where the sides of a branch in `bb` meet again, as C sees it: post-
  // dominance on the blocks `bb` dominates (inside the current loop), where
  // a back edge goes to a "continue" sink, an edge out of the region falls
  // through to the outer join ("out"), and a side that returns or leaves
  // the loop constrains nothing. Result: a block, `out` (nullptr, outer
  // join), or nullptr with *none set (the sides never meet).
  enum JoinKind { kBlock, kOut, kNone };
  auto localJoin = [&](const llvm::BasicBlock *bb, const llvm::Loop *L,
                       const llvm::BasicBlock *&join) -> JoinKind {
    std::vector<const llvm::BasicBlock *> nodes;
    std::map<const llvm::BasicBlock *, unsigned> idx;
    for (auto &[b, k] : rpo)
      if (b != bb && DT.dominates(bb, b) && (!L || (L->contains(b) && b != L->getHeader())))
        nodes.push_back(b);
    if (nodes.size() > 4000) {  // big: the whole function's post-dominators
      join = join_of(bb);
      return join ? kBlock : kNone;
    }
    std::sort(nodes.begin(), nodes.end(),
              [&](auto *a, auto *b) { return rpo[a] < rpo[b]; });
    for (unsigned k = 0; k < nodes.size(); ++k)
      idx[nodes[k]] = k;
    const unsigned C = nodes.size(), OUT = C + 1, U = C + 2, EXIT = C + 3, N = C + 4;
    llvm::BitVector all(N, true);
    std::vector<llvm::BitVector> pd(nodes.size(), all);
    auto valueOf = [&](const llvm::BasicBlock *s) -> llvm::BitVector {
      if (L && s == L->getHeader()) {
        llvm::BitVector v(N);
        v.set(C);
        return v;
      }
      if (L && !L->contains(s))
        return all;  // leaves the loop (break): no constraint
      auto it = idx.find(s);
      if (it == idx.end()) {
        llvm::BitVector v(N);
        v.set(OUT);
        return v;
      }
      return pd[it->second];
    };
    for (bool changed = true; changed;) {
      changed = false;
      for (unsigned k = nodes.size(); k-- > 0;) {
        llvm::BitVector v = all;
        for (const llvm::BasicBlock *s : llvm::successors(nodes[k]))
          v &= valueOf(s);
        if (llvm::succ_empty(nodes[k])) {  // a return: the exit, a real sink
          v.reset();
          v.set(EXIT);
        }
        v.set(k);
        if (v != pd[k]) {
          pd[k] = std::move(v);
          changed = true;
        }
      }
    }
    llvm::BitVector j = all;
    for (const llvm::BasicBlock *s : llvm::successors(bb))
      j &= valueOf(s);
    if (j.test(U))
      return kNone;  // no side falls through
    for (unsigned k = 0; k < C; ++k)
      if (j.test(k)) {
        join = nodes[k];
        return kBlock;
      }
    return j.test(OUT) ? kOut : kNone;
  };
  auto gotoBlock = [&](const llvm::BasicBlock *to) {
    stmt("goto " + label[to] + ";");
    jumped.insert(label[to]);
    if (!emitted.count(to))
      pending.push_back(to);
  };
  // Can `to` be printed right here, reached from `from`? (its only entry, or
  // the entry of a loop it heads)
  auto inlinable = [&](const llvm::BasicBlock *from, const llvm::BasicBlock *to) {
    if (emitted.count(to))
      return false;
    if (to->getUniquePredecessor() == from)
      return true;
    if (const llvm::Loop *L = LI.getLoopFor(to); L && L->getHeader() == to) {
      for (const llvm::BasicBlock *p : llvm::predecessors(to))
        if (!L->contains(p) && p != from)
          return false;
      return !L->contains(from);
    }
    return false;
  };
  std::function<void(const llvm::BasicBlock *, const llvm::BasicBlock *, const LoopCtx *)> region;
  // A small shared tail (at most 3 statements, then straight on): printed
  // again on each path instead of a goto (one path runs per execution).
  auto duplicable = [&](const llvm::BasicBlock *bb) {
    const llvm::Instruction *term = bb->getTerminator();
    auto *br = llvm::dyn_cast<llvm::BranchInst>(term);
    bool exits = llvm::isa<llvm::ReturnInst>(term) || llvm::isa<llvm::UnreachableInst>(term);
    if ((!exits && (!br || !br->isUnconditional())) || LI.isLoopHeader(bb))
      return false;
    unsigned n = 0;
    for (auto &i : *bb)
      if (!i.isTerminator() && !folded.count(&i) && !llvm::isa<llvm::PHINode>(i) &&
          (live.count(&i) || i.mayHaveSideEffects()))
        ++n;
    return n <= 3;
  };
  int dupDepth = 0;
  // The edge from -> to: phi copies, then continue / break / nothing (the
  // join follows) / the block itself / a goto.
  std::function<void(const llvm::BasicBlock *, const llvm::BasicBlock *,
                     const llvm::BasicBlock *, const LoopCtx *)>
      transfer_again;
  auto transfer = [&](const llvm::BasicBlock *from, const llvm::BasicBlock *to,
                      const llvm::BasicBlock *follow, const LoopCtx *loop) {
    for (auto &c : edge(from, to))
      stmt(c);
    if (loop && to == loop->header) {
      stmt("continue;");
    } else if (loop && to == loop->exit) {
      if (loop->switches)
        gotoBlock(to);
      else
        stmt("break;");
    } else if (to == follow) {
      // falls through to the join
    } else if (inlinable(from, to)) {
      region(to, follow, loop);
    } else if (dupDepth < 4 && duplicable(to)) {
      ++dupDepth;
      emitBlock(*to);  // (a return or unreachable is printed with it)
      current = to->getTerminator();
      if (to->getTerminator()->getNumSuccessors() == 1)
        transfer_again(to, to->getTerminator()->getSuccessor(0), follow, loop);
      --dupDepth;
    } else {
      gotoBlock(to);
    }
  };
  transfer_again = transfer;
  // Prints nothing of its own (only folded values and phis)?
  auto silent = [&](const llvm::BasicBlock *bb) {
    for (auto &i : *bb)
      if (!i.isTerminator() && !folded.count(&i) && !llvm::isa<llvm::PHINode>(i) &&
          (live.count(&i) || i.mayHaveSideEffects()))
        return false;
    return true;
  };
  // One block and its terminator; returns the block to continue with.
  auto node = [&](const llvm::BasicBlock *bb, const llvm::BasicBlock *follow,
                  const LoopCtx *loop) -> const llvm::BasicBlock * {
    emitted.insert(bb);
    if (bb != &F.front())
      body << label[bb] << ":\n";
    emitBlock(*bb);
    const llvm::Instruction *term = bb->getTerminator();
    current = term;
    // The join of a branch, inside the current loop and region.
    auto joinFor = [&](const llvm::BasicBlock *b) -> const llvm::BasicBlock * {
      const llvm::Loop *L = loop && loop->header ? LI.getLoopFor(loop->header) : nullptr;
      const llvm::BasicBlock *j = nullptr;
      JoinKind jk = localJoin(b, L, j);
      if (jk != kBlock || emitted.count(j))
        j = nullptr;
      return j ? j : follow;
    };
    if (auto *br = llvm::dyn_cast<llvm::BranchInst>(term); br && loop && bb == loop->doLatch) {
      // do { } while (c): the back-edge copies, then the loop's test.
      for (auto &c : edge(bb, loop->header))
        stmt(c);
      loop->doCond = (br->getSuccessor(0) == loop->header ? Value(br->getCondition())
                                                          : Negate(br->getCondition())).s;
      return nullptr;
    }
    if (auto *br = llvm::dyn_cast<llvm::BranchInst>(term)) {
      if (br->isUnconditional()) {
        const llvm::BasicBlock *to = br->getSuccessor(0);
        if (to != follow && !(loop && (to == loop->header || to == loop->exit)) &&
            inlinable(bb, to) && edge(bb, to).empty())
          return to;  // straight on, no recursion
        transfer(bb, to, follow, loop);
        return nullptr;
      }
      const llvm::BasicBlock *t = br->getSuccessor(0), *f = br->getSuccessor(1);
      Expr cond = Value(br->getCondition());
      // Short-circuit conditions: a side that only tests (nothing printed,
      // no other entry) and shares a target with the other side merges
      // into this test: c1 || c2 (false side tests on), c1 && c2 (true
      // side tests on). Only where the merged edges carry no phi copies.
      // Each side's target and the block it is reached from (a merged test).
      const llvm::BasicBlock *tFrom = bb, *fFrom = bb;
      for (bool merged = true; merged;) {
        merged = false;
        for (int sideIdx = 0; sideIdx < 2 && !merged; ++sideIdx) {
          const llvm::BasicBlock *x = sideIdx ? t : f;  // the block testing on
          const llvm::BasicBlock *xFrom = sideIdx ? tFrom : fFrom;
          const llvm::BasicBlock *other = sideIdx ? f : t;
          const llvm::BasicBlock *otherFrom = sideIdx ? fFrom : tFrom;
          auto *xb = llvm::dyn_cast<llvm::BranchInst>(x->getTerminator());
          if (!xb || !xb->isConditional() || x->getUniquePredecessor() != xFrom ||
              emitted.count(x) || !silent(x) || LI.isLoopHeader(x) || !x->phis().empty() ||
              (loop && x == loop->header))
            continue;
          for (int k = 0; k < 2; ++k) {
            if (xb->getSuccessor(k) != other)
              continue;
            const llvm::BasicBlock *rest = xb->getSuccessor(1 - k);
            if (!edge(otherFrom, other).empty() || !edge(x, other).empty())
              break;
            Expr xc = k == (sideIdx ? 1 : 0) ? Value(xb->getCondition()) : Negate(xb->getCondition());
            emitted.insert(x);
            if (!sideIdx) {  // f tests on: (cond || xc) -> t, else rest
              cond = Bin(cond, "||", xc, kLogOr);
              f = rest;
              fFrom = x;
            } else {         // t tests on: (cond && xc) -> rest, else f
              cond = Bin(cond, "&&", xc, kLogAnd);
              t = rest;
              tFrom = x;
            }
            merged = true;
            break;
          }
        }
      }
      const llvm::BasicBlock *j = joinFor(bb);
      auto fromOf = [&](const llvm::BasicBlock *to) { return to == t ? tFrom : fFrom; };
      auto side = [&](const llvm::BasicBlock *to) {
        indent += "    ";
        transfer(fromOf(to), to, j, loop);
        indent.resize(indent.size() - 4);
      };
      auto emptySide = [&](const llvm::BasicBlock *to) {
        return to == j && edge(fromOf(to), to).empty();
      };
      if ((emptySide(t) && !emptySide(f)) ||
          (loop && t == loop->header && f == loop->exit)) {  // prefer `if (leave) break;` over `if (stay) continue;`
        std::swap(t, f);
        std::swap(tFrom, fFrom);
        cond = tFrom == bb && fFrom == bb ? Negate(br->getCondition())
                                          : Expr{"!" + Paren(cond, kUnary), kUnary};
      }
      stmt("if (" + cond.s + ") {");
      side(t);
      if (!emptySide(f)) {
        if (last_jump) {  // no else after return / continue / break / goto
          stmt("}");
          transfer(fromOf(f), f, j, loop);
          return j != follow ? j : nullptr;
        }
        stmt("} else {");
        side(f);
      }
      stmt("}");
      return j != follow ? j : nullptr;
    }
    if (auto *sw = llvm::dyn_cast<llvm::SwitchInst>(term)) {
      const llvm::BasicBlock *j = joinFor(bb);
      LoopCtx inner = loop ? LoopCtx{loop->header, loop->exit, loop->switches + 1}
                           : LoopCtx{nullptr, nullptr, 1};
      stmt("switch (" + Value(sw->getCondition()).s + ") {");
      std::map<const llvm::BasicBlock *, std::vector<std::string>> cases;
      std::vector<const llvm::BasicBlock *> order;
      for (auto &cs : sw->cases()) {
        if (!cases.count(cs.getCaseSuccessor()))
          order.push_back(cs.getCaseSuccessor());
        cases[cs.getCaseSuccessor()].push_back(Constant(cs.getCaseValue()).s);
      }
      auto arm = [&](const llvm::BasicBlock *to) {
        indent += "    ";
        transfer(bb, to, j, &inner);
        if (!last_jump)
          stmt("break;");
        indent.resize(indent.size() - 4);
      };
      for (const llvm::BasicBlock *to : order) {
        if (to == sw->getDefaultDest())
          continue;
        for (const std::string &k : cases[to])
          stmt("case " + k + ":");
        arm(to);
      }
      stmt("default:");
      arm(sw->getDefaultDest());
      stmt("}");
      return j != follow ? j : nullptr;
    }
    return nullptr;  // return, unreachable
  };
  // A do { } while loop's exit copies, printed after it (the back-edge
  // copies ran before the test): a value the back-edge copies overwrite is
  // read from the header variable it was copied to (t1 = t2: old t2 is t1);
  // nullopt if one is lost.
  auto doExitCopies = [&](const llvm::BasicBlock *latch, const llvm::BasicBlock *exit,
                          const llvm::BasicBlock *H) -> std::optional<std::vector<std::string>> {
    std::map<const llvm::Value *, const llvm::PHINode *> assigned, keptIn;
    for (const llvm::PHINode &P : H->phis()) {
      if (!live.count(&P) || IVOf(&P))
        continue;
      const llvm::Value *in = P.getIncomingValueForBlock(latch);
      if (in != &P)
        assigned[&P] = &P;
      keptIn[in] = &P;  // after the copies, `in` is P
    }
    std::vector<std::string> out;
    for (const llvm::PHINode &E : exit->phis()) {
      if (!live.count(&E))
        continue;
      int idx = E.getBasicBlockIndex(latch);
      if (idx < 0)
        continue;
      const llvm::Value *v = E.getIncomingValue(unsigned(idx));
      if (assigned.count(v)) {
        auto it = keptIn.find(v);
        if (it == keptIn.end())
          return std::nullopt;  // the old value is gone
        out.push_back(names[&E] + " = " + names[it->second] + ";");
        continue;
      }
      // a folded expression over overwritten variables would read new values
      std::vector<const llvm::Value *> work{v};
      std::set<const llvm::Value *> seen;
      while (!work.empty()) {
        const llvm::Value *x = work.back();
        work.pop_back();
        if (!seen.insert(x).second)
          continue;
        if (x != v && assigned.count(x))
          return std::nullopt;
        if (auto *i = llvm::dyn_cast<llvm::Instruction>(x); i && folded.count(i))
          for (const llvm::Value *op : i->operands())
            work.push_back(op);
      }
      out.push_back(names[&E] + " = " + Value(v).s + ";");
    }
    return out;
  };
  // The latch of a loop printable as do { } while (c): no induction
  // variables (those make a for), the latch is the only exiting block and
  // tests header / exit, no phi copies on the exit edge, and the test reads
  // no header variable the back-edge copies (printed before it) assign.
  auto doWhileLatch = [&](const llvm::Loop *L, const llvm::BasicBlock *exit)
      -> const llvm::BasicBlock * {
    const llvm::BasicBlock *H = L->getHeader(), *latch = L->getLoopLatch();
    if (!exit || !latch || ivs.count(H) || L->getExitingBlock() != latch)
      return nullptr;
    auto *br = llvm::dyn_cast<llvm::BranchInst>(latch->getTerminator());
    if (!br || !br->isConditional() || !doExitCopies(latch, exit, H))
      return nullptr;
    if (!((br->getSuccessor(0) == H && br->getSuccessor(1) == exit) ||
          (br->getSuccessor(1) == H && br->getSuccessor(0) == exit)))
      return nullptr;
    std::set<const llvm::Value *> assigned;
    for (const llvm::PHINode &P : H->phis())
      if (live.count(&P) && P.getIncomingValueForBlock(latch) != &P)
        assigned.insert(&P);
    std::vector<const llvm::Value *> work{br->getCondition()};
    std::set<const llvm::Value *> seen;
    while (!work.empty()) {
      const llvm::Value *v = work.back();
      work.pop_back();
      if (!seen.insert(v).second)
        continue;
      if (assigned.count(v))
        return nullptr;
      if (auto *i = llvm::dyn_cast<llvm::Instruction>(v); i && folded.count(i))
        for (const llvm::Value *op : i->operands())
          work.push_back(op);
    }
    return latch;
  };
  region = [&](const llvm::BasicBlock *bb, const llvm::BasicBlock *follow, const LoopCtx *loop) {
    while (bb && bb != follow) {
      if (emitted.count(bb)) {
        gotoBlock(bb);
        return;
      }
      const llvm::Loop *L = LI.getLoopFor(bb);
      if (L && L->getHeader() == bb && !(loop && loop->header == bb)) {
        const llvm::BasicBlock *exit = L->getUniqueExitBlock();
        LoopCtx ctx{bb, exit, 0};
        const auto *br = llvm::dyn_cast<llvm::BranchInst>(bb->getTerminator());
        // while (c): a header that only tests and leaves on one side
        if (exit && br && br->isConditional() && silent(bb) &&
            (br->getSuccessor(0) == exit) != (br->getSuccessor(1) == exit) &&
            edge(bb, exit).empty()) {
          emitted.insert(bb);
          body << label[bb] << ":\n";
          const bool stayTrue = br->getSuccessor(1) == exit;
          const llvm::BasicBlock *in = br->getSuccessor(stayTrue ? 0 : 1);
          current = br;
          const std::string c = (stayTrue ? Value(br->getCondition()) : Negate(br->getCondition())).s;
          if (auto iv = ivs.find(bb); iv != ivs.end())
            stmt(ForHeader(iv->second, c));
          else
            stmt("while (" + c + ") {");
          indent += "    ";
          transfer(bb, in, nullptr, &ctx);
          dropTrailing("continue;");
          indent.resize(indent.size() - 4);
          stmt("}");
        } else if (const llvm::BasicBlock *latch = doWhileLatch(L, exit)) {
          // do { body } while (c): a loop that only leaves at its latch.
          current = &*bb->getFirstInsertionPt();
          stmt("do {");
          indent += "    ";
          ctx.doLatch = latch;
          if (const llvm::BasicBlock *next = node(bb, nullptr, &ctx))
            region(next, nullptr, &ctx);
          indent.resize(indent.size() - 4);
          current = latch->getTerminator();
          stmt("} while (" + ctx.doCond + ");");
          if (auto copies = doExitCopies(latch, exit, bb))
            for (const std::string &c : *copies)
              stmt(c);
        } else {
          // Rotated for-loop recovery: if the loop has an IV, only exits at
          // its latch via a relational comparison `iv.next < bound` (with
          // loop-invariant bound), and its predecessor guards entry, lift
          // `iv < bound` into the for-header.
          std::string rotCond;
          const llvm::BasicBlock *rotLatch = nullptr;
          if (auto ivIt = ivs.find(bb); ivIt != ivs.end() && exit &&
              L->getLoopLatch() && L->getExitingBlock() == L->getLoopLatch()) {
            const llvm::BasicBlock *lat = L->getLoopLatch();
            const llvm::BasicBlock *pre = L->getLoopPredecessor();
            auto *lbr = llvm::dyn_cast<llvm::BranchInst>(lat->getTerminator());
            auto *pbr = pre ? llvm::dyn_cast<llvm::BranchInst>(pre->getTerminator()) : nullptr;
            if (pbr && !pbr->isConditional())
              if (const llvm::BasicBlock *gp = pre->getSinglePredecessor())
                pbr = llvm::dyn_cast<llvm::BranchInst>(gp->getTerminator());
            if (lbr && lbr->isConditional() && pbr && pbr->isConditional() &&
                doExitCopies(lat, exit, bb) &&
                ((lbr->getSuccessor(0) == bb && lbr->getSuccessor(1) == exit) ||
                 (lbr->getSuccessor(1) == bb && lbr->getSuccessor(0) == exit))) {
              const bool stayTrue = lbr->getSuccessor(0) == bb;
              if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(lbr->getCondition())) {
                llvm::CmpInst::Predicate pred = stayTrue ? cmp->getPredicate() : cmp->getInversePredicate();
                if (llvm::CmpInst::isRelational(pred)) {
                  const llvm::Value *lhs = cmp->getOperand(0), *rhs = cmp->getOperand(1);
                  for (const IV &iv : ivIt->second) {
                    if (lhs != iv.next && rhs != iv.next)
                      continue;
                    if (rhs == iv.next) {
                      std::swap(lhs, rhs);
                      pred = llvm::CmpInst::getSwappedPredicate(pred);
                    }
                    auto *ri = llvm::dyn_cast<llvm::Instruction>(rhs);
                    if (ri && L->contains(ri))
                      continue;
                    const bool sgn = llvm::CmpInst::isSigned(pred);
                    const char *op = pred == llvm::CmpInst::ICMP_SLT || pred == llvm::CmpInst::ICMP_ULT ? "<"
                                   : pred == llvm::CmpInst::ICMP_SLE || pred == llvm::CmpInst::ICMP_ULE ? "<="
                                   : pred == llvm::CmpInst::ICMP_SGT || pred == llvm::CmpInst::ICMP_UGT ? ">"
                                                                                                          : ">=";
                    Expr lv = sgn ? Signed(iv.phi) : Expr{names[iv.phi], kPrimary};
                    Expr rv = sgn ? Signed(rhs) : Value(rhs);
                    rotCond = Bin(lv, op, rv, kRelational).s;
                    rotLatch = lat;
                    break;
                  }
                }
              }
            }
          }
          current = &*bb->getFirstInsertionPt();
          if (rotLatch) {
            stmt(ForHeader(ivs[bb], rotCond));
            indent += "    ";
            ctx.doLatch = rotLatch;
            if (const llvm::BasicBlock *next = node(bb, nullptr, &ctx))
              region(next, nullptr, &ctx);
            dropTrailing("continue;");
            indent.resize(indent.size() - 4);
            stmt("}");
            if (auto copies = doExitCopies(rotLatch, exit, bb))
              for (const std::string &c : *copies)
                stmt(c);
          } else {
            if (auto iv = ivs.find(bb); iv != ivs.end())
              stmt(ForHeader(iv->second, ""));
            else
              stmt("for (;;) {");
            indent += "    ";
            if (const llvm::BasicBlock *next = node(bb, nullptr, &ctx))
              region(next, nullptr, &ctx);
            dropTrailing("continue;");
            indent.resize(indent.size() - 4);
            stmt("}");
          }
        }
        if (!exit)
          return;  // several exits: each one a goto
        bb = exit;
        continue;
      }
      bb = node(bb, follow, loop);
    }
  };
  region(&F.front(), nullptr, nullptr);
  while (!pending.empty()) {
    const llvm::BasicBlock *bb = pending.back();
    pending.pop_back();
    if (emitted.count(bb))
      continue;
    region(bb, nullptr, nullptr);
  }
  for (auto &[h, list] : ivs)
    if (jumped.count(label[h]))
      iv_conflicts.insert(h);  // a goto skips the for's init / step

  std::ostringstream out;
  out << "// " << kraftwerk::kCopyright << "\n";
  out << "// pseudo C (printer: remill-ir2c)\n";
  std::string state_decl;
  if (uses_state) {
    state_decl = "// the machine state a call of an unknown function keeps\nstruct state {";
    for (unsigned k = 0; k < 56; ++k)
      state_decl += std::string(k == 0 || k == 16 || k == 22 || k == 38 || k == 40 ? "\n    " : " ") +
                    (k < 16 || k == 38 || k == 39 ? "uint64_t " : k < 22 ? "bool " : "unsigned __int128 ") +
                    StateField(k) + ";";
    state_decl += "\n};\nstruct state call_state(uint64_t target);\n";
  }
  // NULL comes with windows.h; elsewhere from stddef.h.
  if (uses_null && !c_headers.count("windows.h"))
    c_headers.insert("stddef.h");
  out << "#include <stdbool.h>\n#include <stdint.h>\n";
  for (const auto &h : c_headers) {  // the typed calls' functions
    out << "#include <" << h << ">\n";
  }
  out << "\n";
  NeedResult(F.getReturnType());
  if (!state_decl.empty())
    out << state_decl << "\n";
  for (const auto &h : helper_defs) {
    out << h << "\n";
  }
  if (!helper_defs.empty()) {
    out << "\n";
  }
  if (flat) {
    if (reads_rip) {
      regs_read.insert(remill::kFlatRIPIndex);
    }
    std::set<int> fields = regs_read;
    fields.insert(regs_written.begin(), regs_written.end());
    out << "struct cpu {";
    if (fields.empty()) {
      out << " uint64_t unused;";  // C needs a member
    }
    std::string last;
    for (int r : fields) {
      const std::string t = RegCType(r);
      out << (t == last ? ", " : (last.empty() ? "\n    " : ";\n    ") + t + " ") << RegName(r);
      last = t;
    }
    out << (fields.empty() ? " };\n\n" : ";\n};\n\n");
    for (const auto &k : kept_calls) {  // the calls kept: functions of the whole state, and where they went
      out << "void " << k << "(struct cpu *c, uint64_t target);\n";
    }
    for (const auto &d : c_decls) {  // typed calls of functions no header declares
      out << d << "\n";
    }
    if (!kept_calls.empty() || !c_decls.empty()) {
      out << "\n";
    }
    out << "void " << F.getName().str() << "(struct cpu *c) {\n";
    for (int r : regs_read) {  // inputs, read before any output is written
      out << "    " << RegCType(r) << " " << RegName(r) << " = c->" << RegName(r) << ";\n";
    }
  } else {
    const std::string rt = F.getReturnType()->isVoidTy() ? "void"
                           : !ret_type.empty()          ? ret_type
                           : !inferred_ret.empty()      ? inferred_ret
                                                        : CType(F.getReturnType());
    if (!display_name.empty() && display_name != F.getName())
      out << "// " << F.getName().str() << "\n";
    out << (rt.empty() ? "UNSUPPORTED_TYPE" : rt) << (!rt.empty() && rt.back() == '*' ? "" : " ")
        << (display_name.empty() ? F.getName().str() : display_name) << "(";
    int k = 0;
    for (auto &a : F.args()) {
      // Kraftwerk: the prototype's type, void * for other pointers.
      std::string t = a.getArgNo() < param_types.size() && !param_types[a.getArgNo()].empty()
                          ? param_types[a.getArgNo()]
                      : arg_types.count(&a) ? arg_types[&a]
                      : a.getType()->isPointerTy() ? "void *"
                                                   : CType(a.getType());
      if (t.empty())
        t = "UNSUPPORTED_TYPE";
      out << (k++ ? ", " : "") << t << (t.back() == '*' ? "" : " ") << names[&a];
    }
    for (const auto &[off, tn] : rsp_stack_args) {
      out << (k++ ? ", " : "") << tn.first << (tn.first.back() == '*' ? "" : " ") << tn.second;
    }
    if (F.hasFnAttribute("kraftwerk.variadic"))  // Kraftwerk: SysV va_start save area
      out << (k ? ", ..." : "...");
    out << ") {\n";
  }
  if (uses_raw_stack && !stack_alloca_decl.empty())
    out << "    " << stack_alloca_decl << "\n";
  for (const std::string &d : alloca_decls)  // Kraftwerk: other allocas
    out << "    " << d << "\n";
  for (auto &[off, sb] : stack_bufs)
    if (used_stack_bufs.count(off))
      out << "    uint8_t " << sb.name << "[" << sb.size << "];\n";
  {  // Kraftwerk: its slots as locals (the read ones)
    std::map<std::string, std::vector<std::string>> byType;
    for (auto &[off, l] : locals)
      if (!l.mixed && l.loaded) {
        auto lt = local_types.find(&l);
        byType[lt != local_types.end() ? lt->second : CType(l.type)].push_back(l.name);
      }
    for (auto &[t, ns] : byType) {
      out << DeclList(t, ns);
    }
  }
  for (auto &bb : F)  // Kraftwerk: struct objects it named, and where they are
    for (auto &i : bb)
      if (auto n = StructName(&i); n && !IsField(*n)) {
        // Its record and, on the own stack, the slot name (local_68: the
        // offset apply_type takes, -68).
        std::string type;
        if (auto sc = Scalar(&i)) {
          // A slot the printer made a local declares it there already.
          if (const Local *l = LocalAt(&i); l && l->name == *n)
            continue;
          type = sc->first;
        }
        if (const llvm::MDNode *md = i.getMetadata("kraftwerk.record"))
          if (auto *r = md->getNumOperands() ? llvm::dyn_cast<llvm::MDString>(md->getOperand(0)) : nullptr) {
            // A typedef by its name, a tag as "struct X".
            std::string rn = r->getString().str();
            const kraftwerk::service::TypeLibrary *lib = types ? types->library() : nullptr;
            const kraftwerk::service::RecordType *rec = types ? types->record(rn) : nullptr;
            type = lib && lib->definition(rn) ? rn : (rec && rec->isUnion ? "union " : "struct ") + rn;
          }
        std::string slot;
        if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(&i))
          if (auto *k = g->getNumIndices() == 1 ? llvm::dyn_cast<llvm::ConstantInt>(g->getOperand(1)) : nullptr;
              k && llvm::isa<llvm::AllocaInst>(g->getPointerOperand()) && entry_rsp > k->getSExtValue())
            slot = " (local_" + llvm::utohexstr(uint64_t(entry_rsp - k->getSExtValue()), true) + ")";
        if (!type.empty())  // declared, where it lives as a comment
          out << "    " << Decl(type, *n) << ";  // at " << Compute(&i).s << slot << "\n";
        else
          out << "    // " << *n << ": at " << Compute(&i).s << slot << "\n";
      }
  if (multi) {
    // The SSA temporaries. A huge function has thousands; with
    // elide_temp_decls the reader asked to drop the declaration block (the
    // output no longer compiles, but is far smaller and starts at the logic).
    if (elide_temp_decls) {
      size_t n = 0;
      for (auto &[t, ns] : decls)
        n += ns.size();
      if (n)
        out << "    // " << n
            << " temporaries declared here, elided (lift with decls=true to "
               "show)\n";
    } else {
      for (auto &[t, ns] : decls) {
        out << DeclList(t, ns);
      }
    }
  }
  // a label only reached by falling through is dropped (-Wunused-label)
  std::istringstream lines(body.str());
  for (std::string l; std::getline(lines, l);) {
    if (!l.empty() && l.back() == ':' && l.rfind("bb", 0) == 0 && !jumped.count(l.substr(0, l.size() - 1))) {
      continue;
    }
    out << l << "\n";
  }
  out << "}\n";
  return out.str();
}

std::string Arg(int argc, char **argv, const char *flag) {
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::strcmp(argv[i], flag) == 0) {
      return argv[i + 1];
    }
  }
  return "";
}

}  // namespace

kraftwerk::service::PseudoC kraftwerk::service::printPseudoC(
    llvm::Function &f, uint64_t base, const std::vector<std::string> &paramTypes,
    const std::string &retType, const std::vector<std::string> &paramFirstFields,
    const PrototypeDB *types, const StringReader &readString, uint64_t entry,
    const NameReader &nameOf, bool elideTempDecls) {
  std::set<const llvm::BasicBlock *> disabled;
  std::string text;
  unsigned unsupported = 0;
  std::map<std::string, const llvm::Value *> values;
  std::vector<kraftwerk::service::ResolvedGlobal> resolvedGlobals;
  std::vector<kraftwerk::service::FrameSlot> frameSlots;
  for (int round = 0; round < 8; ++round) {
    Printer p(f);
    p.base = base;
    p.param_types = paramTypes;
    p.ret_type = retType;
    p.param_first_fields = paramFirstFields;
    p.types = types;
    p.entry_addr = entry;
    p.read_string = readString;
    p.name_of = nameOf;
    p.elide_temp_decls = elideTempDecls;
    p.disabled_ivs = disabled;
    if (auto a = f.getFnAttribute("kraftwerk.this_arg"); a.isValid()) {
      unsigned k = 0;
      if (!llvm::StringRef(a.getValueAsString()).getAsInteger(10, k) && k < f.arg_size())
        p.this_arg = f.getArg(k);
      p.this_poly = f.hasFnAttribute("kraftwerk.this_poly");
    }
    // (A record debug info or the headers know has its own field names.)
    if (p.this_arg && types && p.this_arg->getArgNo() < paramTypes.size() &&
        types->recordForType(paramTypes[p.this_arg->getArgNo()], true))
      p.this_arg = nullptr;
    p.FindObjects();
    p.FindFieldAddresses();
    if (auto proto = prototypeFromMangledName(f.getName()))
      p.display_name = proto->name;
    text = p.Print();
    unsupported = unsigned(p.unsupported);
    values.clear();
    // Several values can be one variable (a phi and what is copied into it):
    // the first in program order stands for it, not the lowest address.
    auto note = [&](const llvm::Value *v) {
      if (auto it = p.Names().find(v); it != p.Names().end())
        values.emplace(it->second, v);
    };
    for (const llvm::Argument &a : f.args())
      note(&a);
    for (const llvm::BasicBlock &bb : f)
      for (const llvm::Instruction &i : bb)
        note(&i);
    frameSlots = p.FrameSlots();
    resolvedGlobals.clear();
    for (const auto &[a, rg] : p.InferredGlobals())
      resolvedGlobals.push_back(rg);
    if (p.iv_conflicts.empty())
      break;
    disabled.insert(p.iv_conflicts.begin(), p.iv_conflicts.end());
  }
  PseudoC out;
  out.unsupported = unsupported;
  out.values = std::move(values);
  out.resolvedGlobals = std::move(resolvedGlobals);
  out.frameSlots = std::move(frameSlots);
  // Split the address markers off the lines.
  llvm::StringRef rest(text);
  while (!rest.empty()) {
    auto [line, tail] = rest.split('\n');
    rest = tail;
    uint64_t at = 0;
    if (line.starts_with("\x01")) {
      size_t end = line.find('\x02');
      llvm::StringRef(line.substr(1, end - 1)).getAsInteger(10, at);
      line = line.substr(end + 1);
    }
    out.text += line.str() + "\n";
    out.lineAddrs.push_back(at);
  }
  return out;
}
