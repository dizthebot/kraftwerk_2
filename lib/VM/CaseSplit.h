//===- CaseSplit.h - Values that junk choices do not change -----*- C++ -*-===//
//
// Obfuscated code swaps values depending on junk (bits of registers at entry)
// and swaps them back later, over and over. What it computes is then a large
// formula with dozens of choices in it which is the same whatever they are.
// A solver looks for the reason in the arithmetic and gives up; splitting on
// the choices needs no search: under each of them the formula folds.
//
// Terms are shared and in a normal form (sums with coefficients, xors as sets,
// bit fields as lists of pieces, so that rotations and swaps of halves undo
// each other). The conditions of choices are variables of ordered decision
// diagrams, free ones: what is found holds however they are computed. That is
// sound, and enough for junk that cancels.
//
//===----------------------------------------------------------------------===//
#ifndef KRAFTWERK_LIB_VM_CASESPLIT_H
#define KRAFTWERK_LIB_VM_CASESPLIT_H

#include "mlir/IR/Block.h"
#include "mlir/IR/Builders.h"
#include "mlir/IR/Value.h"
#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/SmallVector.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string> // TMPCONC
#include <vector>

namespace kraftwerk::vm {

class CaseSplit {
public:
  /// `base` (null for none) plus `by`, modulo the width.
  struct Sum {
    mlir::Value base;
    uint64_t by = 0;
  };

  /// Values computed in `block` are looked into, all others are inputs.
  explicit CaseSplit(mlir::Block &block) : block(block) {}

  /// `v` is an input whose lowest `bits` bits are `low`.
  void input(mlir::Value v, unsigned bits, uint64_t low);

  /// What the integer `v` (up to 64 bits) is for all inputs and all choices,
  /// if it is one input plus a constant, or a constant.
  std::optional<Sum> sumOf(mlir::Value v);

  /// `v` as it is for all choices, made of inputs alone (as `inputs` maps
  /// them, by default themselves) with at most `most` operations; null if the
  /// choices make a difference or it is larger.
  mlir::Value simplified(mlir::Value v, mlir::OpBuilder &b, mlir::Location loc,
                         unsigned most,
                         llvm::function_ref<mlir::Value(mlir::Value)> inputs);

  /// The terms made so far (a measure of the work).
  size_t size() const { return terms.size(); }
  std::string show(unsigned t, unsigned depth = 0) const; // TMPCONC
  std::string why; // TMPCONC

private:
  using Term = unsigned;
  enum Kind : uint8_t { Const, Atom, If, Sums, Xors, Pieces, Apply };
  /// Kind, width and what it is made of (in `data`):
  ///   Const: the value. Atom: its index. If: variable, then, else.
  ///   Sums: constant, (term, coefficient)*. Xors: constant, term*.
  ///   Pieces: (term or kNone, first bit or value, bits)*, low bits first.
  ///   Apply: the operation, term*.
  struct Node {
    Kind kind;
    uint8_t width;
    uint32_t at, count;
    Term next; // of the same hash
  };
  struct Piece {
    uint64_t of, from, bits; // of == kNone: the constant `from`
  };
  using PieceList = llvm::SmallVector<Piece, 4>;
  using Addends = llvm::SmallVector<std::pair<Term, uint64_t>, 8>;
  enum class Op : uint8_t { Add, Sub, Mul, And, Or, Xor, Shl, Shr, Sar, Zext,
                            Sext, Trunc, UDiv, URem, Ones, Compare };

  static constexpr uint64_t kNone = ~uint64_t(0);
  static constexpr unsigned kNoVar = ~0u;
  static constexpr size_t kMaxTerms = 400'000;
  static constexpr unsigned kMaxVars = 256;
  static constexpr unsigned kMaxSplits = 4096;
  static constexpr unsigned kMaxDepth = 6000;

  llvm::ArrayRef<uint64_t> parts(Term t) const {
    return llvm::ArrayRef<uint64_t>(data).slice(terms[t].at, terms[t].count);
  }
  unsigned widthOf(Term t) const { return terms[t].width; }
  bool isIf(Term t) const { return terms[t].kind == If; }
  std::optional<uint64_t> constant(Term t) const {
    if (terms[t].kind != Const)
      return std::nullopt;
    return data[terms[t].at];
  }
  Term make(Kind kind, unsigned width, llvm::ArrayRef<uint64_t> parts);
  Term number(uint64_t k, unsigned width);

  // Decision diagrams.
  unsigned varOf(Term t) const {
    return isIf(t) ? unsigned(data[terms[t].at]) : kNoVar;
  }
  Term side(Term t, unsigned var, bool taken) const {
    return varOf(t) == var ? Term(data[terms[t].at + (taken ? 1 : 2)]) : t;
  }
  Term choose(unsigned var, Term yes, Term no);
  Term ifThenElse(unsigned var, Term yes, Term no);
  /// `op` of the arguments, of every leaf if they are choices of few.
  Term apply(unsigned op, unsigned width, llvm::ArrayRef<Term> args);
  Term applyEach(unsigned op, unsigned width, llvm::ArrayRef<Term> args);
  /// The leaves of `t`, up to `most` + 1.
  unsigned leaves(Term t, unsigned most);

  // Terms without a choice at the top.
  Term simple(unsigned op, unsigned width, llvm::ArrayRef<Term> args);
  uint64_t addends(Term t, Addends &out) const;
  Term sum(Addends &of, uint64_t k, unsigned width);
  Term exclusive(llvm::SmallVectorImpl<uint64_t> &of, uint64_t k,
                 unsigned width);
  PieceList piecesOf(Term t) const;
  static void cut(const PieceList &of, unsigned from, unsigned bits,
                  PieceList &out);
  Term join(llvm::ArrayRef<Piece> of, unsigned width);
  /// The lowest bits of `t` that are known, and what they are.
  std::pair<unsigned, uint64_t> lowBits(Term t) const;

  /// `t` where the condition `var` is `taken`, everywhere in it.
  Term under(Term t, unsigned var, bool taken, unsigned depth = 0);
  /// The condition to split `t` on, kNoVar if it has none: the outermost.
  /// (Those further in are often gone then.)
  unsigned splitOn(Term t) const { return outermost[t]; }
  bool dependsOn(Term t, unsigned var) const {
    return conditions[t][var / 64] >> var % 64 & 1;
  }

  Term termOf(mlir::Value v);
  /// What `v` is whichever way its choices go.
  std::optional<Term> oneOf(mlir::Value v);
  std::optional<Term> ofOp(mlir::Operation *def);

  mlir::Block &block;
  std::vector<Node> terms;
  std::vector<uint64_t> data;
  llvm::DenseMap<uint64_t, Term> byHash;
  std::vector<mlir::Value> atoms;
  std::vector<std::pair<unsigned, uint64_t>> atomLow;
  llvm::DenseMap<mlir::Value, Term> known;
  llvm::DenseMap<Term, unsigned> vars; // by the condition's term
  /// By term: the condition to split on, all conditions in it.
  std::vector<unsigned> outermost;
  std::vector<std::array<uint64_t, kMaxVars / 64>> conditions;
  llvm::DenseMap<std::pair<uint64_t, uint64_t>, Term> chosen, restricted;
  bool gaveUp = false;
};

} // namespace kraftwerk::vm

#endif // KRAFTWERK_LIB_VM_CASESPLIT_H
