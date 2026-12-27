//===- StackFrame.cpp - The C view's own stack, made readable -------------===//

#include "kraftwerk/Service/StackFrame.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

using namespace llvm;
using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

AllocaInst *findFrame(Function &f) {
  if (f.isDeclaration())
    return nullptr;
  for (Instruction &i : f.getEntryBlock())
    if (auto *al = dyn_cast<AllocaInst>(&i); al && al->getName() == "stack")
      return al;
  return nullptr;
}

/// The constant distance of `gep` from its base.
std::optional<int64_t> gepOffset(const GetElementPtrInst *gep, const DataLayout &dl) {
  APInt off(dl.getIndexTypeSizeInBits(gep->getType()), 0);
  if (!gep->getType()->isPointerTy() || !gep->accumulateConstantOffset(dl, off) ||
      !off.isSignedIntN(64))
    return std::nullopt;
  return off.getSExtValue();
}

/// `x + C`, as the optimizer leaves it.
std::optional<int64_t> addedConstant(const User *u, const Value *x) {
  auto *add = dyn_cast<BinaryOperator>(u);
  if (!add || add->getOpcode() != Instruction::Add || add->getOperand(0) != x)
    return std::nullopt;
  auto *k = dyn_cast<ConstantInt>(add->getOperand(1));
  if (!k || !k->getValue().isSignedIntN(64))
    return std::nullopt;
  return k->getSExtValue();
}

/// The lowest offset any use of the frame's address touches or hands out;
/// nullopt if a use is not understood or leaves the frame.
std::optional<int64_t> lowestOffset(AllocaInst &frame, int64_t frameSize) {
  const DataLayout &dl = frame.getModule()->getDataLayout();
  int64_t lowest = frameSize;
  DenseMap<Value *, int64_t> seen;
  SmallVector<std::pair<Value *, int64_t>, 32> work{{&frame, 0}};
  while (!work.empty()) {
    Value *v = work.back().first;
    const int64_t off = work.pop_back_val().second;
    // Whenever a value is an address into the frame, it is this one. A merge
    // of two different ones (a pointer that walks) is not followed.
    if (auto [it, fresh] = seen.try_emplace(v, off); !fresh) {
      if (it->second != off)
        return std::nullopt;
      continue;
    }
    // [off, off + size) is used here.
    auto touch = [&](int64_t at, uint64_t size) {
      if (at < 0 || size > uint64_t(frameSize) || at > frameSize - int64_t(size))
        return false;
      lowest = std::min(lowest, at);
      return true;
    };
    // A derived address counts itself, used or not. The sum cannot overflow:
    // `off` is within the frame.
    auto derive = [&](Value *to, int64_t by) {
      if (by < -frameSize || by > frameSize || !touch(off + by, 0))
        return false;
      work.push_back({to, off + by});
      return true;
    };
    for (User *u : v->users()) {
      bool ok = false;
      if (auto *g = dyn_cast<GetElementPtrInst>(u)) {
        if (g->getPointerOperand() == v)
          if (auto by = gepOffset(g, dl))
            ok = derive(g, *by);
      } else if (auto *pi = dyn_cast<PtrToIntInst>(u)) {
        // Only the address as an integer: not a use of the bytes there.
        ok = pi->getType()->isIntegerTy(64);
        if (ok)
          work.push_back({pi, off});
      } else if (isa<IntToPtrInst, PHINode, SelectInst>(u)) {
        // A merge with other pointers (`p = small ? buf : heap`): what is
        // done with it is done to the frame at this offset, if to the frame.
        ok = derive(u, 0);
      } else if (auto by = addedConstant(u, v)) {
        ok = derive(u, *by);
      } else if (auto *ld = dyn_cast<LoadInst>(u)) {
        ok = touch(off, dl.getTypeStoreSize(ld->getType()).getFixedValue());
      } else if (auto *st = dyn_cast<StoreInst>(u)) {
        // The address stored, or stored to.
        ok = touch(off, st->getPointerOperand() == v
                            ? dl.getTypeStoreSize(st->getValueOperand()->getType()).getFixedValue()
                            : 0);
      } else if (auto *c = dyn_cast<CallBase>(u)) {
        // Handed out: whoever gets it uses the object there and upwards.
        ok = c->getCalledOperand() != v && touch(off, 0);
      } else if (isa<ICmpInst>(u)) {
        // Compared (a string's `data == inline buffer`): reads no memory.
        ok = touch(off, 0);
      }
      if (!ok)
        return std::nullopt;
    }
  }
  return lowest;
}

} // namespace

std::optional<int64_t> service::compactStackFrame(Function &f, int64_t entrySp) {
  AllocaInst *frame = findFrame(f);
  auto *type = frame ? dyn_cast<ArrayType>(frame->getAllocatedType()) : nullptr;
  if (!type || !type->getElementType()->isIntegerTy(8) || frame->isArrayAllocation())
    return std::nullopt;
  const int64_t size = int64_t(type->getNumElements());
  auto lowest = lowestOffset(*frame, size);
  if (!lowest || entrySp < 0 || entrySp > size)
    return std::nullopt;
  // A multiple of the alignment goes, so every address keeps its own; and
  // nothing ends up at offset 0, where a slot would look like the frame.
  const int64_t keepFrom = std::min(*lowest, entrySp);
  if (keepFrom <= 0)
    return std::nullopt;
  const int64_t cut = int64_t(alignDown(uint64_t(keepFrom - 1),
                                        std::max<uint64_t>(16, frame->getAlign().value())));
  if (cut == 0)
    return std::nullopt;

  IRBuilder<> b(frame);
  AllocaInst *small = b.CreateAlloca(ArrayType::get(type->getElementType(), uint64_t(size - cut)));
  small->setAlignment(frame->getAlign());
  small->setDebugLoc(frame->getDebugLoc());
  small->takeName(frame);
  // Only the first step from the frame's base changes: everything behind it
  // is relative to that. (A use of the base itself would have made the
  // lowest offset 0.)
  const DataLayout &dl = f.getParent()->getDataLayout();
  for (User *u : llvm::make_early_inc_range(frame->users())) {
    if (auto *g = dyn_cast<GetElementPtrInst>(u)) {
      const int64_t off = *gepOffset(g, dl) - cut;
      if (g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8)) {
        // In place: names, flags and metadata stay.
        g->setOperand(0, small);
        g->setOperand(1, ConstantInt::getSigned(g->getOperand(1)->getType(), off));
        continue;
      }
      IRBuilder<> at(g);
      auto *r = cast<Instruction>(at.Insert(GetElementPtrInst::Create(
          at.getInt8Ty(), small, {at.getInt64(uint64_t(off))}, g->getNoWrapFlags())));
      r->copyMetadata(*g);
      r->takeName(g);
      g->replaceAllUsesWith(r);
      g->eraseFromParent();
      continue;
    }
    auto *pi = cast<PtrToIntInst>(u);
    pi->setOperand(0, small);
    for (User *a : pi->users()) {
      auto *add = cast<BinaryOperator>(a);
      add->setOperand(1, ConstantInt::getSigned(add->getType(), *addedConstant(add, pi) - cut));
    }
  }
  frame->eraseFromParent();
  return entrySp - cut;
}

unsigned service::nameFrameSlots(Function &f, const std::vector<FrameSlot> &slots) {
  AllocaInst *frame = findFrame(f);
  if (!frame || slots.empty())
    return 0;
  const DataLayout &dl = f.getParent()->getDataLayout();
  // Right behind the frame, before every use. Found again for each new
  // instruction: the one that follows may be replaced (and erased) below.
  Instruction *last = frame;
  IRBuilder<> entry(f.getContext());
  auto atEntry = [&]() -> IRBuilder<> & {
    entry.SetInsertPoint(last->getNextNode());
    entry.SetCurrentDebugLocation(DebugLoc());
    return entry;
  };
  unsigned named = 0;
  for (const FrameSlot &slot : slots) {
    // Constant addresses in the slot, off the frame's base.
    std::vector<std::pair<GetElementPtrInst *, int64_t>> ptrs;
    std::vector<std::pair<BinaryOperator *, int64_t>> ints;
    auto inSlot = [&](int64_t off) {
      return off >= slot.off && uint64_t(off - slot.off) < slot.size;
    };
    for (User *u : frame->users()) {
      if (auto *g = dyn_cast<GetElementPtrInst>(u)) {
        // A named one is an object of its own (nameStructArgs).
        if (auto off = gepOffset(g, dl); off && inSlot(*off) && !g->hasName())
          ptrs.push_back({g, *off - slot.off});
      } else if (auto *pi = dyn_cast<PtrToIntInst>(u); pi && pi->getType()->isIntegerTy(64)) {
        for (User *a : pi->users())
          if (auto off = addedConstant(a, pi); off && inSlot(*off) && !a->hasName())
            ints.push_back({cast<BinaryOperator>(a), *off - slot.off});
      }
    }
    if (ptrs.empty() && ints.empty())
      continue;
    // Created, not built: a builder folds offset 0 to the frame itself.
    auto *base = GetElementPtrInst::CreateInBounds(
        Type::getInt8Ty(f.getContext()), frame,
        {ConstantInt::getSigned(Type::getInt64Ty(f.getContext()), slot.off)}, slot.name);
    atEntry().Insert(base, slot.name);
    last = base;
    for (auto [g, rel] : ptrs) {
      Value *r = base;
      if (rel) {
        IRBuilder<> b(g);
        r = b.CreateGEP(b.getInt8Ty(), base, b.getInt64(uint64_t(rel)), "", g->getNoWrapFlags());
        if (auto *ri = dyn_cast<Instruction>(r))
          ri->copyMetadata(*g);
      }
      g->replaceAllUsesWith(r);
      g->eraseFromParent();
    }
    if (!ints.empty()) {
      auto *asInt = cast<Instruction>(atEntry().CreatePtrToInt(base, entry.getInt64Ty()));
      last = asInt;
      for (auto [add, rel] : ints) {
        if (rel) {
          add->setOperand(0, asInt);
          add->setOperand(1, ConstantInt::get(add->getType(), uint64_t(rel)));
          continue;
        }
        add->replaceAllUsesWith(asInt);
        add->eraseFromParent();
      }
    }
    ++named;
  }
  for (User *u : llvm::make_early_inc_range(frame->users()))
    if (auto *pi = dyn_cast<PtrToIntInst>(u); pi && pi->use_empty())
      pi->eraseFromParent();
  return named;
}
