//===- Lifter.cpp - Architecture-neutral function lifter -------------------===//
//
// Two phases:
//  1. Discovery: recursive descent from the entry over direct branches,
//     collecting instructions and block leaders.
//  2. Emission: one MLIR block per leader, every block taking the full
//     machine state as arguments; instructions are lifted by the front end.
//     Redundant block arguments are left for canonicalization to remove.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Target/Common/Lifter.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/IR/IRMapping.h"
#include "mlir/IR/Matchers.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FormatVariadic.h"

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::common;

namespace {

using Flow = InsnInfo::Flow;

class FunctionLifter : public LiftContext {
public:
  FunctionLifter(FrontEnd &fe, ModuleOp module, const BinaryImage &image,
                 const LiftOptions &opts)
      : fe(fe), module(module), image(image), opts(opts),
        b(module.getContext()) {}

  FailureOr<func::FuncOp> lift(uint64_t entry, StringRef name);

  OpBuilder &builder() override { return b; }
  Block *blockFor(uint64_t addr) override {
    auto it = blocks.find(addr);
    return it == blocks.end() ? nullptr : it->second;
  }
  /// Instruction address as a location, printed as loc("0x401000").
  Location locFor(uint64_t addr) override {
    return NameLoc::get(
        b.getStringAttr(llvm::formatv("{0:x}", addr).str()));
  }

private:
  LogicalResult discover(uint64_t entry);
  /// With LiftOptions::maxBlocks: looks further, and then discovers the code
  /// up to the first point behind so many blocks where all paths join.
  LogicalResult discoverPiece(uint64_t entry);
  unsigned blockLimit = 0;        // 0: none
  std::optional<uint64_t> cutAt;  // not followed
  /// Whether the call `in` comes back.
  bool callReturns(const InsnInfo &in, unsigned depth);
  /// False if no return is reachable from `entry` (following direct
  /// branches, and calls that return). Indirect jumps count as returning.
  bool returns(uint64_t entry, unsigned depth = 0);
  FrontEnd::Decoded decodeAt(uint64_t addr, InsnInfo &info, bool keep);
  /// Block for an address that is not lifted: a trap (undecodable bytes) or
  /// a jump_indirect to the address (unmapped, or the untaken side of a
  /// branch proven constant).
  void emitStub(uint64_t addr, Block *block);
  void addLeader(uint64_t addr, SmallVectorImpl<uint64_t> &work) {
    // An address so far only the untaken side of a decided branch is code
    // once other control flow reaches it (`jne L; ...; jmp L`).
    if (leaders.insert(addr).second || untakenOnly.erase(addr))
      work.push_back(addr);
  }
  /// A copy of a block for one edge (LiftOptions::edgePaths) still to be
  /// emitted. It has no arguments: its only predecessor passes `state`.
  struct Copy {
    LiftOptions::Edge edge;
    const std::vector<uint64_t> *path = nullptr;
    size_t pos = 0;
    Block *block = nullptr;
    SmallVector<Value> state;
  };
  /// Emits the code at `leader` into `block`; `copy` if it is a copy.
  LogicalResult emitBlock(uint64_t leader, Block *block,
                          const Copy *copy = nullptr);
  /// What is known about the indirect jump at `addr` (in `copy`): the
  /// targets, and the pushed return addresses if it is a call.
  ArrayRef<uint64_t> jumpTargets(uint64_t addr, const Copy *copy) const {
    if (const LiftOptions::CopyJump *own = ownJump(addr, copy))
      return own->targets;
    auto it = opts.indirectTargets.find(addr);
    return it == opts.indirectTargets.end() ? ArrayRef<uint64_t>()
                                            : ArrayRef<uint64_t>(it->second);
  }
  ArrayRef<uint64_t> callReturns(uint64_t addr, const Copy *copy) const {
    if (const LiftOptions::CopyJump *own = ownJump(addr, copy))
      return own->callReturns;
    auto it = opts.callJumps.find(addr);
    return it == opts.callJumps.end() ? ArrayRef<uint64_t>()
                                      : ArrayRef<uint64_t>(it->second);
  }
  bool hasOwnJumps(uint64_t addr) const {
    auto it = opts.copyJumps.lower_bound({addr, {0, 0}});
    return it != opts.copyJumps.end() && it->first.first == addr;
  }
  const LiftOptions::CopyJump *ownJump(uint64_t addr, const Copy *copy) const {
    if (!copy)
      return nullptr;
    auto it = opts.copyJumps.find({addr, copy->edge});
    return it == opts.copyJumps.end() ? nullptr : &it->second;
  }
  /// Can a path go through the block at `addr`?
  bool canCopy(uint64_t addr) const {
    auto it = insns.find(addr);
    return it != insns.end() && !it->second.ownBlock;
  }
  /// Where the edge (`from`, `succ`) to `dst` goes: the block, or a new copy
  /// of it if the edge has a path. `args` becomes the operands to pass.
  Block *edgeTo(uint64_t from, unsigned succ, uint64_t dst, const Copy *copy,
                size_t pos, SmallVector<Value> &args);
  InFlightDiagnostic error(uint64_t addr, const Twine &msg) {
    return emitError(locFor(addr)) << llvm::formatv("{0:x}: ", addr).str()
                                   << msg;
  }

  FrontEnd &fe;
  ModuleOp module;
  const BinaryImage &image;
  const LiftOptions &opts;
  OpBuilder b;
  std::map<uint64_t, InsnInfo> insns;
  std::set<uint64_t> leaders;
  std::map<uint64_t, Block *> blocks;
  std::map<uint64_t, bool> returnsCache;
  std::set<uint64_t> noReturnCalls; // call instructions that end a block
  std::set<uint64_t> trapStubs;     // undecodable addresses
  std::set<uint64_t> skipped;       // not decoded (stub unless decoded later)
  std::map<uint64_t, uint64_t> beyond; // past LiftOptions::maxBlocks -> entry
  std::set<uint64_t> untakenOnly;   // leaders only as an untaken branch side
  std::vector<Copy> copies;         // to be emitted
};

FrontEnd::Decoded FunctionLifter::decodeAt(uint64_t addr, InsnInfo &info,
                                           bool keep) {
  ArrayRef<uint8_t> bytes = image.bytesAt(addr);
  if (bytes.empty() || !image.isExecutable(addr))
    return FrontEnd::Decoded::Unmapped;
  info = InsnInfo();
  info.addr = addr;
  return fe.decode(addr, info, keep);
}

bool FunctionLifter::callReturns(const InsnInfo &in, unsigned depth) {
  if (auto c = in.callTarget())
    return returns(*c, depth);
  // Through an import slot (PE) or a GOT slot (-fno-plt).
  if (!in.callSlot)
    return true;
  if (auto imp = image.importAt(*in.callSlot))
    return !isNoReturnImport(*imp);
  if (auto own = image.pltSlotTarget(*in.callSlot))
    return returns(*own, depth);
  return true;
}

bool FunctionLifter::returns(uint64_t entry, unsigned depth) {
  if (auto it = returnsCache.find(entry); it != returnsCache.end())
    return it->second;
  if (auto t = image.importThunks().find(entry);
      t != image.importThunks().end() && isNoReturnImport(t->second))
    return returnsCache[entry] = false;
  // The image's own copy (libc++'s hidden std::__throw_length_error).
  if (auto n = image.symbolAt(entry); n && isNoReturnImport(*n))
    return returnsCache[entry] = false;
  if (auto t = image.pltAliasMap().find(entry);
      t != image.pltAliasMap().end() && depth <= 8) {
    if (auto n = image.symbolAt(t->second); n && isNoReturnImport(*n))
      return returnsCache[entry] = false;
    bool r = returns(t->second, depth + 1);
    return returnsCache[entry] = r;
  }
  if (depth > 8)
    return true;
  returnsCache[entry] = true; // recursion: assume it returns
  std::set<uint64_t> seen;
  SmallVector<uint64_t> work{entry};
  bool result = false;
  while (!work.empty() && !result) {
    uint64_t addr = work.pop_back_val();
    while (seen.insert(addr).second && seen.size() < 20000) {
      InsnInfo in;
      if (decodeAt(addr, in, /*keep=*/false) != FrontEnd::Decoded::Ok)
        break;
      if (in.flow == Flow::Return) {
        result = true;
        break;
      }
      if (!callReturns(in, depth + 1))
        break;
      if (auto t = in.directTarget())
        work.push_back(*t);
      if (in.isTerminator()) {
        if (in.isIndirectJump())
          result = true; // indirect jump: may be a tail call
        if (in.flow == Flow::CondJump)
          work.push_back(in.next());
        break;
      }
      addr = in.next();
    }
  }
  returnsCache[entry] = result;
  return result;
}

/// The condition of the selects among the operations of `block` after
/// `before` (null: all), if there are any and they share it.
static Value splitSelect(Block *block, Operation *before) {
  Value cond;
  for (auto it = before ? std::next(Block::iterator(before)) : block->begin();
       it != block->end(); ++it)
    if (auto sel = dyn_cast<arith::SelectOp>(*it)) {
      if (cond && cond != sel.getCondition())
        return {};
      cond = sel.getCondition();
    }
  return cond;
}

LogicalResult FunctionLifter::discoverPiece(uint64_t entry) {
  constexpr unsigned kLookAhead = 8;
  auto restart = [&] {
    insns.clear();
    leaders.clear();
    noReturnCalls.clear();
    trapStubs.clear();
    skipped.clear();
    beyond.clear();
    untakenOnly.clear();
  };
  blockLimit = opts.maxBlocks * kLookAhead;
  if (failed(discover(entry)))
    return failure();

  std::map<uint64_t, SmallVector<uint64_t, 2>> successors;
  for (uint64_t leader : leaders) {
    auto &out = successors[leader];
    for (auto it = insns.find(leader); it != insns.end();) {
      const InsnInfo &in = it->second;
      if (in.isTerminator()) {
        if (auto t = in.directTarget())
          out.push_back(*t);
        if (in.flow == InsnInfo::Flow::CondJump)
          out.push_back(in.next());
        break;
      }
      if (leaders.count(in.next())) {
        out.push_back(in.next());
        break;
      }
      it = insns.find(in.next());
    }
  }
  // The blocks on the way to `join` (none: all); nullopt if some path leads
  // out of what was looked at.
  auto before = [&](std::optional<uint64_t> join) -> std::optional<size_t> {
    std::set<uint64_t> seen{entry};
    SmallVector<uint64_t> work{entry};
    while (!work.empty()) {
      uint64_t at = work.pop_back_val();
      if (beyond.count(at))
        return std::nullopt;
      for (uint64_t next : successors[at])
        if (next != join && seen.insert(next).second)
          work.push_back(next);
    }
    return seen.size();
  };
  std::optional<size_t> all = before(std::nullopt), best;
  for (auto &[at, next] : successors) {
    if (at == entry || beyond.count(at))
      continue;
    auto n = before(at);
    if (n && *n >= opts.maxBlocks && (!all || *n < *all) && (!best || *n < *best)) {
      best = n;
      cutAt = at;
    }
  }
  if (!best && all)
    return success();
  restart();
  blockLimit = best ? 0 : opts.maxBlocks;
  return discover(entry);
}

LogicalResult FunctionLifter::discover(uint64_t entry) {
  SmallVector<uint64_t> work{entry};
  leaders.insert(entry);
  unsigned walked = 0;
  while (!work.empty()) {
    uint64_t addr = blockLimit ? work.front() : work.back();
    if (blockLimit) {
      work.erase(work.begin());
      if (walked++ >= blockLimit && !insns.count(addr)) {
        skipped.insert(addr);
        beyond[addr] = entry;
        continue;
      }
    } else {
      work.pop_back();
    }
    while (true) {
      if (insns.count(addr) || trapStubs.count(addr))
        break;
      if (cutAt == addr) {
        leaders.insert(addr);
        skipped.insert(addr);
        beyond[addr] = entry;
        break;
      }
      // Region lift: a target outside [entry, regionEnd) is not decoded; it
      // becomes a stub continuing at its address, so a slice of a function
      // lifts on its own.
      if (opts.regionEnd && addr != entry &&
          (addr >= opts.regionEnd || addr < entry)) {
        leaders.insert(addr);
        skipped.insert(addr);
        beyond[addr] = entry;
        break;
      }
      if (insns.size() >= opts.maxInstructions)
        return error(addr, "instruction limit reached");
      InsnInfo info;
      FrontEnd::Decoded d = decodeAt(addr, info, /*keep=*/true);
      if (d != FrontEnd::Decoded::Ok) {
        if (!opts.stubUntranslatable)
          return error(addr, d == FrontEnd::Decoded::Unmapped
                                 ? "address is not in an executable section"
                                 : "undecodable instruction");
        if (d == FrontEnd::Decoded::Undecodable)
          trapStubs.insert(addr);
        else
          skipped.insert(addr);
        leaders.insert(addr);
        break;
      }
      const InsnInfo &in = insns.emplace(addr, std::move(info)).first->second;
      if (in.ownBlock) {
        leaders.insert(addr);
        leaders.insert(in.next());
      }
      if (opts.splitSelects.count(addr))
        leaders.insert(in.next());
      bool isJcc = in.flow == Flow::CondJump;
      // A return may be a jump (LiftOptions::retProbes): its known targets
      // are code of this function.
      bool retJump = in.flow == Flow::Return &&
                     (opts.retProbes || opts.indirectTargets.count(addr) ||
                      opts.callJumps.count(addr) || hasOwnJumps(addr));
      bool indirectJmp = in.isIndirectJump() || retJump;
      if (opts.info && isJcc)
        opts.info->condBranches.insert(addr);
      if (opts.info && indirectJmp)
        opts.info->indirectJumps.insert(addr);
      auto taken = isJcc ? opts.branchTaken.find(addr) : opts.branchTaken.end();
      if (taken != opts.branchTaken.end() && in.directTarget()) {
        // Proven constant: follow the taken side only.
        uint64_t other = taken->second == *in.directTarget()
                             ? in.next()
                             : *in.directTarget();
        addLeader(taken->second, work);
        // A proven branch (opaque predicate) has no other side at all; a
        // folded one keeps a stub there in case the decision is revoked.
        if (!opts.branchProven.count(addr) || opts.keepProvenStubs) {
          if (leaders.insert(other).second)
            untakenOnly.insert(other);
          skipped.insert(other);
          if (opts.info)
            opts.info->untaken[addr] = other;
        }
        break;
      }
      if (auto t = in.directTarget())
        addLeader(*t, work);
      if (indirectJmp)
        if (auto it = opts.indirectTargets.find(addr);
            it != opts.indirectTargets.end())
          for (uint64_t t : it->second)
            addLeader(t, work);
      if (indirectJmp)
        if (auto it = opts.callJumps.find(addr); it != opts.callJumps.end())
          for (uint64_t next : it->second)
            addLeader(next, work);
      if (indirectJmp)
        for (auto it = opts.copyJumps.lower_bound({addr, {0, 0}});
             it != opts.copyJumps.end() && it->first.first == addr; ++it) {
          for (uint64_t t : it->second.targets)
            addLeader(t, work);
          for (uint64_t next : it->second.callReturns)
            addLeader(next, work);
        }
      if (in.isTerminator()) {
        if (isJcc)
          addLeader(in.next(), work);
        break;
      }
      if (!opts.maxBlocks && !callReturns(in, 0)) {
        noReturnCalls.insert(addr);
        break;
      }
      addr = in.next();
    }
  }
  return success();
}

void FunctionLifter::emitStub(uint64_t addr, Block *block) {
  b.setInsertionPointToEnd(block);
  // A jump to its own address says that the code there cannot be translated:
  // code that was only left out gets another location.
  auto cut = beyond.find(addr);
  Location loc = locFor(cut == beyond.end() ? addr : cut->second);
  if (trapStubs.count(addr)) {
    mach::TrapOp::create(b, loc);
    return;
  }
  Value target = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                           b.getI64IntegerAttr(int64_t(addr)));
  auto jump =
      mach::JumpIndirectOp::create(b, loc, target, block->getArguments());
  if (cut != beyond.end())
    jump->setAttr("kraftwerk.cut", b.getUnitAttr());
}

FailureOr<func::FuncOp> FunctionLifter::lift(uint64_t entry, StringRef name) {
  if (failed(opts.maxBlocks ? discoverPiece(entry) : discover(entry)))
    return failure();

  MLIRContext *ctx = module.getContext();
  auto stateTypes = fe.arch().types(ctx);
  b.setInsertionPointToEnd(module.getBody());
  auto fn = func::FuncOp::create(b, locFor(entry), name,
                                 b.getFunctionType(stateTypes, stateTypes));
  fn->setAttr("kraftwerk.entry", b.getI64IntegerAttr(int64_t(entry)));
  if (fe.arch().arch != Arch::X86_64)
    fn->setAttr(kArchAttr, b.getStringAttr(fe.arch().name));
  Block *entryBlock = fn.addEntryBlock();

  SmallVector<Location> argLocs(stateTypes.size(), fn.getLoc());
  for (uint64_t l : leaders) {
    Block *blk = new Block();
    blk->addArguments(stateTypes, argLocs);
    fn.getBody().push_back(blk);
    blocks[l] = blk;
  }
  b.setInsertionPointToEnd(entryBlock);
  SmallVector<Value> entryState(entryBlock->getArguments());
  for (auto [idx, value] : opts.entryConstants)
    if (idx < entryState.size())
      if (auto it = dyn_cast<IntegerType>(entryState[idx].getType()))
        entryState[idx] = arith::ConstantOp::create(
            b, fn.getLoc(), it, b.getIntegerAttr(it, int64_t(value)));
  cf::BranchOp::create(b, fn.getLoc(), blocks.at(entry), entryState);

  for (auto &[leader, blk] : blocks) {
    if (opts.info)
      opts.info->blockAddrs[blk] = leader;
    if (!insns.count(leader)) {
      if (opts.info)
        opts.info->stubs.insert(leader);
      emitStub(leader, blk);
      continue;
    }
    if (failed(emitBlock(leader, blk)))
      return failure();
  }
  while (!copies.empty()) {
    Copy c = std::move(copies.back());
    copies.pop_back();
    fn.getBody().push_back(c.block);
    if (opts.info) {
      opts.info->blockAddrs[c.block] = (*c.path)[c.pos];
      opts.info->copies[c.block] = c.edge;
    }
    if (failed(emitBlock((*c.path)[c.pos], c.block, &c)))
      return failure();
  }
  return fn;
}

Block *FunctionLifter::edgeTo(uint64_t from, unsigned succ, uint64_t dst,
                              const Copy *copy, size_t pos,
                              SmallVector<Value> &args) {
  Copy next;
  if (copy) {
    if (pos + 1 < copy->path->size() && (*copy->path)[pos + 1] == dst) {
      next.edge = copy->edge;
      next.path = copy->path;
      next.pos = pos + 1;
    }
  } else if (auto it = opts.edgePaths.find({from, succ});
             it != opts.edgePaths.end() && !it->second.empty() &&
             it->second.front() == dst) {
    next.edge = it->first;
    next.path = &it->second;
    next.pos = 0;
  } else {
    return blockFor(dst);
  }
  if (!next.path || !canCopy(dst))
    return blockFor(dst);
  next.block = new Block();
  next.state = std::move(args);
  args.clear();
  copies.push_back(next);
  return next.block;
}

LogicalResult FunctionLifter::emitBlock(uint64_t leader, Block *block,
                                        const Copy *copy) {
  b.setInsertionPointToEnd(block);
  SmallVector<Value> state(block->getArguments());
  if (copy)
    state = copy->state;
  size_t pos = copy ? copy->pos : 0;

  uint64_t addr = leader;
  while (true) {
    const InsnInfo &in = insns.at(addr);
    Location loc = locFor(addr);
    Terminator t;
    std::string err;
    Operation *before = block->empty() ? nullptr : &block->back();
    FrontEnd::Status st = fe.lift(*this, in, state, t, err);
    switch (st) {
    case FrontEnd::Status::Error:
      return error(addr, err);
    case FrontEnd::Status::Done:
      return success();
    case FrontEnd::Status::NoSemantics:
      if (opts.stubUntranslatable && !opts.onUnsupported) {
        // Continue at this instruction, outside what is lifted.
        Value c = arith::ConstantOp::create(
            b, loc, b.getI64Type(), b.getI64IntegerAttr(int64_t(addr)));
        mach::JumpIndirectOp::create(b, loc, c, state);
        return success();
      }
      if (!opts.onUnsupported)
        return error(addr, "no semantics for '" + in.text + "'");
      opts.onUnsupported(addr, in.mnemonic, in.text, "no semantics");
      t = Terminator();
      break;
    case FrontEnd::Status::Failed:
      if (opts.stubUntranslatable && !opts.onUnsupported) {
        // As without semantics: continue at this instruction, outside what
        // is lifted (often junk behind an opaque predicate).
        Value c = arith::ConstantOp::create(
            b, loc, b.getI64Type(), b.getI64IntegerAttr(int64_t(addr)));
        mach::JumpIndirectOp::create(b, loc, c, state);
        return success();
      }
      if (!opts.onUnsupported)
        return error(addr, "cannot lift '" + in.text + "': " + err);
      opts.onUnsupported(addr, in.mnemonic, in.text, err);
      t = Terminator();
      break;
    case FrontEnd::Status::Ok:
      break;
    }

    if (st == FrontEnd::Status::Ok && t.kind == Terminator::None &&
        opts.splitSelects.count(addr))
      if (Value cond = splitSelect(block, before)) {
        // One edge per value; each gets its own copy of what the
        // instruction computed from the select.
        SmallVector<Operation *> ops;
        for (auto it = before ? std::next(Block::iterator(before))
                              : block->begin();
             it != block->end(); ++it)
          ops.push_back(&*it);
        SmallVector<Value> out[2];
        for (unsigned side = 0; side < 2; ++side) {
          IRMapping map;
          for (Operation *op : ops) {
            if (auto sel = dyn_cast<arith::SelectOp>(op)) {
              map.map(sel.getResult(),
                      map.lookupOrDefault(side ? sel.getFalseValue()
                                               : sel.getTrueValue()));
              continue;
            }
            b.clone(*op, map);
          }
          for (Value v : state)
            out[side].push_back(map.lookupOrDefault(v));
        }
        Block *x = edgeTo(addr, 0, in.next(), copy, pos, out[0]);
        Block *y = edgeTo(addr, 1, in.next(), copy, pos, out[1]);
        cf::CondBranchOp::create(b, loc, cond, x, out[0], y, out[1]);
        return success();
      }

    ValueRange args = state;
    auto constTarget = [&](Value v) -> std::optional<uint64_t> {
      APInt c;
      if (matchPattern(v, m_ConstantInt(&c)))
        return c.getZExtValue();
      return std::nullopt;
    };
    // An indirect jump (or a return used as one) over its known targets:
    // a cf.switch whose default is `fallback`, or none when the set is
    // complete.
    auto switchOver = [&](Value target, ArrayRef<uint64_t> targets,
                          llvm::function_ref<void()> fallback) {
      Block *other = new Block();
      block->getParent()->getBlocks().insertAfter(Region::iterator(block),
                                                  other);
      SmallVector<APInt> cases;
      SmallVector<Block *> dests;
      SmallVector<ValueRange> operands;
      for (uint64_t c : targets) {
        Block *dst = blockFor(c);
        if (!dst || llvm::is_contained(dests, dst))
          continue;
        cases.push_back(APInt(64, c));
        dests.push_back(dst);
        operands.push_back(args);
      }
      if (opts.indirectComplete.count(addr) && !dests.empty() &&
          dests.size() == targets.size()) {
        other->erase();
        Block *last = dests.pop_back_val();
        cases.pop_back();
        operands.pop_back();
        cf::SwitchOp::create(b, loc, target, last, args, cases, dests,
                             operands);
        return;
      }
      cf::SwitchOp::create(b, loc, target, other, ValueRange{}, cases, dests,
                           operands);
      b.setInsertionPointToEnd(other);
      fallback();
    };
    // A jump with a pushed return address (LiftOptions::callJumps): a call
    // of `target` that continues there. True if that is all;
    // otherwise the builder is left where the jump itself goes.
    auto callPushed = [&](Value target) -> bool {
      ArrayRef<uint64_t> nexts = callReturns(addr, copy);
      const ArchInfo &arch = fe.arch();
      if (nexts.empty() || !arch.callPushBytes)
        return false;
      Type slotTy = b.getIntegerType(8 * arch.callPushBytes);
      Value slot;
      for (auto [i, pushedAddr] : llvm::enumerate(nexts)) {
        Block *next = blockFor(pushedAddr);
        if (!next)
          continue;
        auto emitCall = [&] {
          auto call =
              mach::CallOp::create(b, loc, args.getTypes(), target, args);
          cf::BranchOp::create(b, loc, next, call.getResults());
        };
        if (i + 1 == nexts.size() && opts.callJumpsProven.count(addr)) {
          emitCall();
          return true;
        }
        if (!slot)
          slot = mach::LoadOp::create(b, loc, slotTy, state[arch.memIdx],
                                      state[arch.spIdx]);
        Value pushed = arith::ConstantOp::create(
            b, loc, slotTy, b.getIntegerAttr(slotTy, int64_t(pushedAddr)));
        Value isCall = arith::CmpIOp::create(b, loc, arith::CmpIPredicate::eq,
                                             slot, pushed);
        Block *callBlk = new Block(), *jumpBlk = new Block();
        Region *region = block->getParent();
        region->getBlocks().insertAfter(
            Region::iterator(b.getInsertionBlock()), callBlk);
        region->getBlocks().insertAfter(Region::iterator(callBlk), jumpBlk);
        cf::CondBranchOp::create(b, loc, isCall, callBlk, ValueRange{},
                                 jumpBlk, ValueRange{});
        b.setInsertionPointToEnd(callBlk);
        emitCall();
        b.setInsertionPointToEnd(jumpBlk);
      }
      return false;
    };
    switch (t.kind) {
    case Terminator::None:
      break;
    case Terminator::Jump: {
      auto target = constTarget(t.target);
      if (target && blockFor(*target)) {
        SmallVector<Value> pass(args);
        Block *dst = edgeTo(addr, 0, *target, copy, pos, pass);
        cf::BranchOp::create(b, loc, dst, pass);
        return success();
      }
      ArrayRef<uint64_t> known = jumpTargets(addr, copy);
      if (known.empty()) {
        if (callPushed(t.target))
          return success();
        mach::JumpIndirectOp::create(b, loc, t.target, args);
        return success();
      }
      // switch over the known targets; anything else stays unresolved.
      Block *other = new Block();
      block->getParent()->getBlocks().insertAfter(Region::iterator(block),
                                                  other);
      SmallVector<APInt> cases;
      SmallVector<Block *> dests;
      SmallVector<ValueRange> operands;
      for (uint64_t c : known) {
        Block *dst = blockFor(c);
        if (!dst || llvm::is_contained(dests, dst))
          continue;
        cases.push_back(APInt(64, c));
        dests.push_back(dst);
        operands.push_back(args);
      }
      if (opts.indirectComplete.count(addr) && !dests.empty() &&
          dests.size() == known.size()) {
        // Complete: the last target is the default.
        other->erase();
        Block *last = dests.pop_back_val();
        cases.pop_back();
        operands.pop_back();
        cf::SwitchOp::create(b, loc, t.target, last, args, cases, dests,
                             operands);
        return success();
      }
      cf::SwitchOp::create(b, loc, t.target, other, ValueRange{}, cases, dests,
                           operands);
      b.setInsertionPointToEnd(other);
      if (callPushed(t.target))
        return success();
      mach::JumpIndirectOp::create(b, loc, t.target, args);
      return success();
    }
    case Terminator::Branch: {
      if (opts.branchProven.count(addr) && !opts.keepProvenStubs) {
        auto taken = opts.branchTaken.find(addr);
        Block *dst = taken != opts.branchTaken.end() ? blockFor(taken->second)
                                                      : nullptr;
        if (!dst)
          return error(addr, "proven branch target not discovered");
        cf::BranchOp::create(b, loc, dst, args);
        return success();
      }
      auto target = constTarget(t.target);
      Block *dst = target ? blockFor(*target) : nullptr;
      Block *fall = blockFor(in.next());
      if (!dst || !fall)
        return error(addr, "conditional branch target not discovered");
      SmallVector<Value> passDst(args), passFall(args);
      dst = edgeTo(addr, 0, *target, copy, pos, passDst);
      fall = edgeTo(addr, 1, in.next(), copy, pos, passFall);
      cf::CondBranchOp::create(b, loc, t.cond, dst, passDst, fall, passFall);
      return success();
    }
    case Terminator::Return: {
      // A return, or a jump through the popped address (retProbes).
      auto exit = [&] {
        if (t.target && callPushed(t.target))
          return;
        if (opts.retProbes && t.target) {
          auto j = mach::JumpIndirectOp::create(b, loc, t.target, args);
          j->setAttr("kraftwerk.ret", b.getUnitAttr());
        } else if (t.target && (opts.retJumps.count(addr) ||
                                !callReturns(addr, copy).empty())) {
          mach::JumpIndirectOp::create(b, loc, t.target, args);
        } else {
          func::ReturnOp::create(b, loc, args);
          // The popped address is not needed: drop its load (and the
          // zero extension of a 32-bit one).
          for (Value v = t.target; v && v.use_empty();) {
            Operation *d = v.getDefiningOp();
            if (!d || !isa<mach::LoadOp, arith::ExtUIOp>(d))
              break;
            v = isa<arith::ExtUIOp>(d) ? d->getOperand(0) : Value();
            d->erase();
          }
        }
      };
      ArrayRef<uint64_t> known = jumpTargets(addr, copy);
      if (!t.target || known.empty()) {
        exit();
        return success();
      }
      if (auto target = constTarget(t.target))
        if (Block *dst = blockFor(*target)) {
          cf::BranchOp::create(b, loc, dst, args);
          return success();
        }
      switchOver(t.target, known, exit);
      return success();
    }
    case Terminator::Trap:
      mach::TrapOp::create(b, loc);
      return success();
    }

    // A call that never returns, or (survey mode only) a terminator
    // without semantics.
    if (in.isTerminator() || noReturnCalls.count(addr)) {
      mach::TrapOp::create(b, loc);
      return success();
    }
    addr = in.next();
    if (copy && leaders.count(addr) && canCopy(addr)) {
      // A copy runs on through leaders found since its path was made.
      if (pos + 1 < copy->path->size() && (*copy->path)[pos + 1] == addr)
        ++pos;
      continue;
    }
    if (leaders.count(addr)) {
      SmallVector<Value> pass(args);
      Block *dst = edgeTo(in.addr, 0, addr, copy, pos, pass);
      cf::BranchOp::create(b, loc, dst, pass);
      return success();
    }
    if (!insns.count(addr))
      return error(addr, "fell off the end of discovered code");
  }
}

} // namespace

FailureOr<func::FuncOp> common::liftFunction(FrontEnd &fe, ModuleOp module,
                                             const BinaryImage &image,
                                             uint64_t entry, StringRef name,
                                             const LiftOptions &options) {
  FunctionLifter lifter(fe, module, image, options);
  auto fn = lifter.lift(entry, name);
  if (failed(fn))
    return failure();
  // Calls and jumps through an import slot carry the import's name.
  fn->walk([&](Operation *op) {
    Value target;
    if (auto c = dyn_cast<mach::CallOp>(op))
      target = c.getTarget();
    else if (auto j = dyn_cast<mach::JumpIndirectOp>(op))
      target = j.getTarget();
    else
      return;
    auto ld = target.getDefiningOp<mach::LoadOp>();
    if (!ld)
      return;
    // Slot addresses can be constant arith expressions before canonicalization
    // (e.g. AArch64 adrp + add emits cmpi/select/shli around the immediate).
    std::function<std::optional<APInt>(Value, unsigned)> fold =
        [&](Value v, unsigned depth) -> std::optional<APInt> {
      if (depth > 32)
        return std::nullopt;
      APInt c;
      if (matchPattern(v, m_ConstantInt(&c)))
        return c.getBitWidth() <= 64 ? std::optional<APInt>(c) : std::nullopt;
      Operation *def = v.getDefiningOp();
      if (!def)
        return std::nullopt;
      if (auto sel = dyn_cast<arith::SelectOp>(def)) {
        auto cond = fold(sel.getCondition(), depth + 1);
        if (!cond)
          return std::nullopt;
        return fold(cond->getBoolValue() ? sel.getTrueValue()
                                         : sel.getFalseValue(),
                    depth + 1);
      }
      if (auto cmp = dyn_cast<arith::CmpIOp>(def)) {
        auto a = fold(cmp.getLhs(), depth + 1);
        auto b = fold(cmp.getRhs(), depth + 1);
        if (!a || !b)
          return std::nullopt;
        bool r = false;
        switch (cmp.getPredicate()) {
        case arith::CmpIPredicate::eq:  r = (*a == *b); break;
        case arith::CmpIPredicate::ne:  r = (*a != *b); break;
        case arith::CmpIPredicate::ult: r = a->ult(*b); break;
        case arith::CmpIPredicate::ule: r = a->ule(*b); break;
        case arith::CmpIPredicate::ugt: r = a->ugt(*b); break;
        case arith::CmpIPredicate::uge: r = a->uge(*b); break;
        case arith::CmpIPredicate::slt: r = a->slt(*b); break;
        case arith::CmpIPredicate::sle: r = a->sle(*b); break;
        case arith::CmpIPredicate::sgt: r = a->sgt(*b); break;
        case arith::CmpIPredicate::sge: r = a->sge(*b); break;
        }
        return APInt(1, r);
      }
      if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
        auto a = fold(ext.getIn(), depth + 1);
        unsigned w = ext.getType().getIntOrFloatBitWidth();
        return a && w <= 64 ? std::optional<APInt>(a->zext(w)) : std::nullopt;
      }
      if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
        auto a = fold(ext.getIn(), depth + 1);
        unsigned w = ext.getType().getIntOrFloatBitWidth();
        return a && w <= 64 ? std::optional<APInt>(a->sext(w)) : std::nullopt;
      }
      if (auto tr = dyn_cast<arith::TruncIOp>(def)) {
        auto a = fold(tr.getIn(), depth + 1);
        unsigned w = tr.getType().getIntOrFloatBitWidth();
        return a && w <= 64 ? std::optional<APInt>(a->trunc(w)) : std::nullopt;
      }
      if (def->getNumOperands() == 2) {
        auto a = fold(def->getOperand(0), depth + 1);
        auto b = fold(def->getOperand(1), depth + 1);
        if (!a || !b)
          return std::nullopt;
        if (isa<arith::AddIOp>(def))
          return *a + *b;
        if (isa<arith::SubIOp>(def))
          return *a - *b;
        if (isa<arith::AndIOp>(def))
          return *a & *b;
        if (isa<arith::OrIOp>(def))
          return *a | *b;
        if (isa<arith::XOrIOp>(def))
          return *a ^ *b;
        if (isa<arith::ShLIOp>(def))
          return b->ult(a->getBitWidth()) ? a->shl(*b)
                                          : APInt(a->getBitWidth(), 0);
        if (isa<arith::ShRUIOp>(def))
          return b->ult(a->getBitWidth()) ? a->lshr(*b)
                                          : APInt(a->getBitWidth(), 0);
        if (isa<arith::ShRSIOp>(def))
          return b->ult(a->getBitWidth()) ? a->ashr(*b)
                                          : APInt(a->getBitWidth(), 0);
      }
      return std::nullopt;
    };
    auto slot = fold(ld.getAddr(), 0);
    if (!slot)
      return;
    if (auto imp = image.importAt(slot->getZExtValue()))
      op->setAttr("kraftwerk.import", StringAttr::get(op->getContext(), *imp));
  });
  if (options.emitStateWrapper)
    fe.emitStateWrapper(module, *fn);
  return fn;
}

bool kraftwerk::common::isNoReturnImport(llvm::StringRef name) {
  // "KERNEL32.dll!ExitProcess", "exit@GLIBC_2.2.5", "__imp_exit"
  if (size_t bang = name.rfind('!'); bang != llvm::StringRef::npos) {
    name = name.drop_front(bang + 1);
    if (name == "terminate") // the UCRT's
      return true;
  }
  name.consume_front("__imp_");
  name.consume_front("j_");
  // MSVC's std::_Xlength_error(const char *) and the like.
  if (name.starts_with("?_X") && name.contains("@std@@YAX"))
    return true;
  name = name.split('@').first;
  // Not those that end another process or thread as well (TerminateProcess,
  // NtTerminateProcess), and so may return.
  static const llvm::StringSet<> names{
      "exit", "_exit", "_Exit", "quick_exit", "abort", "err", "errx", "verr",
      "verrx", "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk",
      "pthread_exit", "dispatch_main", "abort_message",
      // C libraries
      "__assert_fail", "__assert2", "__assert_rtn", "__assert_perror_fail",
      "_assert", "_wassert", "__stack_chk_fail", "__stack_chk_fail_local",
      "__fortify_fail", "__fortify_chk_fail", "__chk_fail", "__libc_fatal",
      "__android_log_assert",
      // C++, Rust, Go
      "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid",
      "__cxa_pure_virtual", "__cxa_deleted_virtual", "__cxa_call_unexpected",
      "__cxa_throw_bad_array_new_length", "__cxa_end_cleanup",
      "_Unwind_Resume", "_ZSt9terminatev", "__clang_call_terminate",
      "__ubsan_handle_builtin_unreachable", "__builtin_unreachable",
      "__go_panic", "runtime.throw", "rust_panic", "__rust_start_panic",
      // Windows
      "ExitProcess", "ExitThread", "FreeLibraryAndExitThread", "FatalExit",
      "FatalAppExitA", "FatalAppExitW", "RaiseFailFastException",
      "RtlExitUserProcess", "RtlExitUserThread", "_CxxThrowException",
      "__std_terminate", "?terminate", "_invoke_watson",
      "_invalid_parameter_noinfo_noreturn", "__report_gsfailure",
      "__report_rangecheckfailure", "__fastfail", "_amsg_exit",
      "_endthread", "_endthreadex", "KeBugCheck", "KeBugCheckEx"};
  if (names.contains(name))
    return true;
  // libc++ / libstdc++ throw helpers (std::__throw_length_error, ...), Rust's
  // core::panicking::*.
  return (name.starts_with("_Z") && name.contains("__throw_")) ||
         name.starts_with("_ZN4core9panicking");
}
