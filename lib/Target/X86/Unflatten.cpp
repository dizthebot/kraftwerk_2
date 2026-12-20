//===- Unflatten.cpp - Paths through flattening dispatchers ---------------===//
//
// A dispatcher is recognised by its state, a set of block arguments that
// pass one value along (a class): constants flow into it on several edges,
// at least one of them behind a comparison of the state (the code that sets
// the next state runs after the dispatch), and at least two branches depend
// on nothing but the state. An ordinary loop counter has one constant (its
// start) and one comparison.
//
// From every edge that brings in a constant, the chain is evaluated: the
// walk follows branches while their condition is constant given what the
// edge passes, and ends at the last one that depends on the state. It never
// enters code that calls or reads memory, so case bodies are not copied.
//
//===----------------------------------------------------------------------===//

#include "Unflatten.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "llvm/ADT/EquivalenceClasses.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/ADT/SmallPtrSet.h"

using namespace mlir;
using namespace kraftwerk;
using common::LiftOptions;

namespace {

/// Blocks on one path, and copied blocks in one function.
constexpr size_t kMaxPath = 1024;
constexpr size_t kMaxCopies = 30000;

std::optional<uint64_t> addrOf(Location loc) {
  auto nl = dyn_cast<NameLoc>(loc);
  if (!nl)
    return std::nullopt;
  StringRef n = nl.getName().getValue();
  n.consume_front("0x");
  uint64_t a;
  if (n.getAsInteger(16, a))
    return std::nullopt;
  return a;
}

std::optional<APInt> constantOf(Value v) {
  APInt c;
  if (matchPattern(v, m_ConstantInt(&c)))
    return c;
  return std::nullopt;
}

/// What a terminator's successor depends on, or null.
Value conditionOf(Operation *term) {
  if (auto br = dyn_cast<cf::CondBranchOp>(term))
    return br.getCondition();
  if (auto sw = dyn_cast<cf::SwitchOp>(term))
    return sw.getFlag();
  return {};
}

class Finder {
public:
  Finder(func::FuncOp fn, const BinaryImage &image,
         const LiftOptions::Info &info, const llvm::DenseSet<Block *> &live,
         LiftOptions &opts)
      : fn(fn), image(image), info(info), live(live), opts(opts) {}

  unsigned run() {
    collectTests();
    if (tests.empty())
      return 0;
    collectFlow();
    for (auto &[edge, path] : opts.edgePaths)
      dispatchers.insert(path.begin(), path.end());
    unsigned added = 0;
    for (auto &[leader, cls] : classes)
      if (isDispatcher(cls))
        for (const Entry &e : cls.entries)
          added += addPath(e, leader);
    return added;
  }

private:
  using Env = llvm::DenseMap<Value, APInt>;
  /// An edge that brings a constant into a class, or, with `select`, one of
  /// two constants.
  struct Entry {
    Block *from;
    unsigned succ;
    Operation *select = nullptr;
  };
  struct Class {
    SmallVector<Block *> tests;
    unsigned outcomes = 0;
    llvm::SmallDenseSet<uint64_t> constants;
    SmallVector<Entry> entries;
  };

  func::FuncOp fn;
  const BinaryImage &image;
  const LiftOptions::Info &info;
  const llvm::DenseSet<Block *> &live;
  LiftOptions &opts;
  llvm::DenseMap<Block *, BlockArgument> tests; // block -> state it tests
  llvm::EquivalenceClasses<Value> sameValue;
  llvm::MapVector<Value, Class> classes;

  /// The only thing `root` is computed from besides constants, if that is a
  /// block argument. Loads count by their address (a jump table).
  static BlockArgument onlyLeaf(Value root) {
    BlockArgument leaf;
    llvm::SmallPtrSet<Operation *, 16> seen;
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (constantOf(v))
        continue;
      Operation *d = v.getDefiningOp();
      if (!d) {
        auto arg = cast<BlockArgument>(v);
        if (arg.getOwner()->isEntryBlock() || (leaf && leaf != arg))
          return {};
        leaf = arg;
        continue;
      }
      if (!seen.insert(d).second)
        continue;
      if (seen.size() > 24 || !isPure(d) || d->getNumRegions())
        return {};
      if (auto ld = dyn_cast<mach::LoadOp>(d)) {
        work.push_back(ld.getAddr());
        continue;
      }
      for (Value o : d->getOperands())
        work.push_back(o);
    }
    return leaf;
  }

  void collectTests() {
    for (Block &b : fn.getBody()) {
      if (!live.contains(&b) || info.copies.count(&b) ||
          !info.blockAddrs.count(&b))
        continue;
      Value cond = conditionOf(b.getTerminator());
      if (!cond || constantOf(cond))
        continue;
      if (BlockArgument leaf = onlyLeaf(cond))
        if (leaf.getType().isInteger() && !leaf.getType().isInteger(1))
          tests[&b] = leaf;
    }
  }

  /// `v` without the width changes between registers and stack slots.
  static Value stripCasts(Value v) {
    while (Operation *d = v.getDefiningOp()) {
      auto slice = dyn_cast<mach::SliceOp>(d);
      if (!isa<arith::ExtUIOp, arith::ExtSIOp, arith::TruncIOp>(d) &&
          !(slice && slice.getOffset() == 0))
        break;
      v = d->getOperand(0);
    }
    return v;
  }

  /// The operand that reaches argument `arg` over an edge, or null.
  static Value incoming(Block *from, unsigned succ, BlockArgument arg) {
    auto br = dyn_cast<BranchOpInterface>(from->getTerminator());
    return br ? br.getSuccessorOperands(succ)[arg.getArgNumber()] : Value();
  }

  /// The select `v` is computed from, if `v` is one of two constants.
  Operation *constantSelect(Value v, SmallVectorImpl<uint64_t> &values) {
    llvm::SmallPtrSet<Operation *, 8> seen;
    SmallVector<Value> work{v};
    arith::SelectOp select;
    while (!work.empty()) {
      Operation *d = work.pop_back_val().getDefiningOp();
      if (!d || seen.size() > 8)
        return nullptr;
      if (isa<arith::ConstantOp>(d) || !seen.insert(d).second)
        continue;
      if (auto s = dyn_cast<arith::SelectOp>(d)) {
        if (select && select != s)
          return nullptr;
        select = s;
        continue;
      }
      if (!isPure(d) || isa<mach::LoadOp>(d))
        return nullptr;
      for (Value o : d->getOperands())
        work.push_back(o);
    }
    if (!select)
      return nullptr;
    for (Value side : {select.getTrueValue(), select.getFalseValue()}) {
      Env env;
      auto k = constantOf(side);
      if (!k)
        return nullptr;
      env[select.getResult()] = *k;
      auto r = eval(v, env);
      if (!r || r->getActiveBits() > 64)
        return nullptr;
      values.push_back(r->getZExtValue());
    }
    return select;
  }

  /// Which arguments pass the tested values along, and the constants that
  /// enter them.
  void collectFlow() {
    llvm::SetVector<Value> args;
    for (Block &b : fn.getBody())
      if (auto it = tests.find(&b); it != tests.end())
        args.insert(it->second);
    struct In {
      Value arg;
      Entry entry;
      SmallVector<uint64_t> values;
    };
    SmallVector<In> ins;
    for (size_t i = 0; i < args.size() && i < 20000; ++i) {
      auto arg = cast<BlockArgument>(args[i]);
      sameValue.insert(arg);
      Block *b = arg.getOwner();
      for (auto it = b->pred_begin(); it != b->pred_end(); ++it) {
        Block *from = *it;
        unsigned succ = it.getSuccessorIndex();
        if (!live.contains(from))
          continue;
        Value v = incoming(from, succ, arg);
        if (!v)
          continue;
        if (auto src = dyn_cast<BlockArgument>(stripCasts(v))) {
          if (!src.getOwner()->isEntryBlock()) {
            args.insert(src);
            sameValue.unionSets(src, arg);
          }
          continue;
        }
        if (auto k = constantOf(v)) {
          if (k->getActiveBits() <= 64)
            ins.push_back({arg, {from, succ}, {k->getZExtValue()}});
          continue;
        }
        SmallVector<uint64_t> values;
        if (Operation *s = constantSelect(v, values))
          ins.push_back({arg, {from, succ, s}, values});
      }
    }
    for (Block &b : fn.getBody())
      if (auto it = tests.find(&b); it != tests.end()) {
        Class &c = classes[sameValue.getLeaderValue(it->second)];
        c.tests.push_back(&b);
        llvm::SmallPtrSet<Block *, 8> dests(b.succ_begin(), b.succ_end());
        c.outcomes += dests.size() - 1;
      }
    for (In &in : ins) {
      auto it = classes.find(sameValue.getLeaderValue(in.arg));
      if (it == classes.end())
        continue;
      it->second.entries.push_back(in.entry);
      it->second.constants.insert(in.values.begin(), in.values.end());
    }
  }

  bool isDispatcher(const Class &c) {
    // A dispatcher found earlier: an edge of code lifted since. (Its other
    // edges have their copies, so their constants are not seen here.)
    for (Block *t : c.tests)
      if (dispatchers.contains(info.blockAddrs.at(t)))
        return true;
    if (c.outcomes < 2 || c.constants.size() < 2)
      return false;
    // Some state is set behind the dispatch.
    llvm::DenseSet<Block *> after;
    SmallVector<Block *> work;
    for (Block *t : c.tests)
      llvm::append_range(work, t->getSuccessors());
    while (!work.empty()) {
      Block *b = work.pop_back_val();
      if (live.contains(b) && after.insert(b).second)
        llvm::append_range(work, b->getSuccessors());
    }
    return llvm::any_of(c.entries, [&](const Entry &e) {
      return after.contains(e.from);
    });
  }

  /// `v` given the constants in `env`.
  std::optional<APInt> eval(Value v, Env &env, unsigned depth = 0) {
    if (auto it = env.find(v); it != env.end())
      return it->second;
    if (auto k = constantOf(v))
      return k;
    Operation *d = v.getDefiningOp();
    if (!d || depth > 64 || d->getNumResults() != 1 || !isPure(d) ||
        d->getNumRegions())
      return std::nullopt;
    std::optional<APInt> r;
    if (auto ld = dyn_cast<mach::LoadOp>(d)) {
      auto a = eval(ld.getAddr(), env, depth + 1);
      unsigned n = ld.getType().getIntOrFloatBitWidth() / 8;
      if (!a || n > 8)
        return std::nullopt;
      ArrayRef<uint8_t> bytes = image.readOnlyBytes(a->getZExtValue(), n);
      if (bytes.empty())
        return std::nullopt;
      APInt k(8 * n, 0);
      for (unsigned i = 0; i < n; ++i)
        k.insertBits(APInt(8, bytes[i]), 8 * i);
      r = k;
    } else {
      SmallVector<Attribute> operands;
      for (Value o : d->getOperands()) {
        auto k = eval(o, env, depth + 1);
        if (!k)
          return std::nullopt;
        operands.push_back(IntegerAttr::get(o.getType(), *k));
      }
      // Folding may reorder the operands of the operation in place, so it
      // works on a copy.
      Operation *copy = d->clone();
      SmallVector<OpFoldResult> out;
      if (succeeded(copy->fold(operands, out)) && out.size() == 1) {
        if (auto attr = dyn_cast<Attribute>(out[0])) {
          if (auto k = dyn_cast<IntegerAttr>(attr))
            r = k.getValue();
        } else {
          Value same = cast<Value>(out[0]);
          for (auto [i, o] : llvm::enumerate(copy->getOperands()))
            if (o == same)
              r = eval(same, env, depth + 1);
        }
      }
      copy->destroy();
    }
    if (r)
      env[v] = *r;
    return r;
  }

  /// May a path run through `b`? Not through code that does something: calls
  /// and loads belong to a case body.
  static bool isGlue(Block *b) {
    unsigned stores = 0;
    for (Operation &op : b->without_terminator()) {
      if (isa<mach::CallOp, mach::SyscallOp, mach::OpaqueOp>(op))
        return false;
      if (auto ld = dyn_cast<mach::LoadOp>(op); ld && !onlyLeaf(ld.getAddr()))
        return false;
      stores += isa<mach::StoreOp>(op);
    }
    return stores <= 4;
  }

  /// The blocks the code runs through after the edge (`from`, `succ`), up to
  /// the last branch that the state of class `cls` decides.
  std::vector<uint64_t> walk(Block *from, unsigned succ, Value cls) {
    std::vector<uint64_t> path;
    size_t decided = 0;
    Env env;
    llvm::DenseSet<Block *> seen;
    Block *b = from->getSuccessor(succ);
    Operation *term = from->getTerminator();
    while (path.size() < kMaxPath) {
      // Simultaneously: the operands are values of the source block.
      auto br = dyn_cast<BranchOpInterface>(term);
      if (!br)
        break;
      SuccessorOperands so = br.getSuccessorOperands(succ);
      SmallVector<std::pair<Value, std::optional<APInt>>> passed;
      bool newState = false;
      for (BlockArgument arg : b->getArguments()) {
        Value v = so[arg.getArgNumber()];
        passed.push_back({arg, v ? eval(v, env) : std::nullopt});
        // Past the first edge the state must be handed on, not set: the
        // next state belongs to the next edge.
        if (!path.empty() && v && constantOf(v) && sameValue.contains(arg) &&
            sameValue.getLeaderValue(arg) == cls)
          newState = true;
      }
      if (newState || !seen.insert(b).second || info.copies.count(b) ||
          !isGlue(b))
        break;
      auto addr = info.blockAddrs.find(b);
      if (addr == info.blockAddrs.end() || info.stubs.count(addr->second))
        break;
      for (auto &[arg, k] : passed) {
        if (k)
          env[arg] = *k;
        else
          env.erase(arg);
      }
      path.push_back(addr->second);
      term = b->getTerminator();
      if (isa<cf::BranchOp>(term)) {
        succ = 0;
      } else if (Value cond = conditionOf(term)) {
        auto k = eval(cond, env);
        if (!k)
          break;
        if (isa<cf::CondBranchOp>(term)) {
          succ = k->isZero() ? 1 : 0;
        } else {
          auto sw = cast<cf::SwitchOp>(term);
          succ = 0; // the default
          if (auto cases = sw.getCaseValues())
            for (auto [i, v] : llvm::enumerate(cases->getValues<APInt>()))
              if (v == *k)
                succ = i + 1;
        }
        auto t = tests.find(b);
        if (t != tests.end() && sameValue.getLeaderValue(t->second) == cls)
          decided = path.size();
      } else {
        break;
      }
      b = term->getSuccessor(succ);
    }
    path.resize(decided);
    return path;
  }

  bool addPath(const Entry &e, Value cls) {
    Operation *term = e.from->getTerminator();
    auto at = addrOf(term->getLoc());
    auto copy = info.copies.find(e.from);
    if (e.select) {
      // `state = cond ? a : b`: branch on the condition first; the edges
      // for the two values are found on the next lift.
      auto where = addrOf(e.select->getLoc());
      return copy == info.copies.end() && where &&
             opts.splitSelects.insert(*where).second;
    }
    // The ends of switches and the function's entry have no edge of their
    // own.
    if (!at || !isa<cf::BranchOp, cf::CondBranchOp>(term) ||
        e.from->isEntryBlock())
      return false;
    if (copy == info.copies.end() && !info.blockAddrs.count(e.from))
      return false;
    std::vector<uint64_t> path = walk(e.from, e.succ, cls);
    if (path.empty())
      return false;
    if (total == 0)
      for (auto &[edge, p] : opts.edgePaths)
        total += p.size();
    if (total + path.size() > kMaxCopies)
      return false;
    total += path.size();
    if (copy != info.copies.end()) {
      // The last copy of a path goes on into a dispatcher: a longer path.
      auto &p = opts.edgePaths[copy->second];
      if (p.empty() || p.back() != info.blockAddrs.at(e.from) ||
          p.size() > kMaxPath)
        return false;
      p.insert(p.end(), path.begin(), path.end());
      return true;
    }
    return opts.edgePaths.try_emplace({*at, e.succ}, std::move(path)).second;
  }

  size_t total = 0;
  llvm::DenseSet<uint64_t> dispatchers; // blocks on the paths so far
};

} // namespace

unsigned x86::findDispatcherPaths(func::FuncOp fn, const BinaryImage &image,
                                  const LiftOptions::Info &info,
                                  const llvm::DenseSet<Block *> &live,
                                  LiftOptions &opts) {
  return Finder(fn, image, info, live, opts).run();
}
