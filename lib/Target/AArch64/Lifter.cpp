//===- Lifter.cpp - AArch64 front end ---------------------------------------===//
//
// LLVM MC decoding and the generated semantics behind the arch-neutral
// lifter driver (Target/Common/Lifter.cpp). Control flow comes from the MC
// instruction descriptions (isBranch, isCall, isReturn), targets from
// MCInstrAnalysis.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Target/AArch64/Lifter.h"
#include "kraftwerk/Target/AArch64/Decoder.h"
#include "kraftwerk/Target/AArch64/MachineState.h"
#include "kraftwerk/Target/AArch64/SemBuilder.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "llvm/MC/MCInstrDesc.h"

#include <map>

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::a64;

namespace {

class A64FrontEnd : public common::FrontEnd {
public:
  explicit A64FrontEnd(const BinaryImage &image)
      : img(image), dec(Decoder::get()) {}

  const common::ArchInfo &arch() const override {
    return common::archInfo(common::Arch::AArch64);
  }
  Decoded decode(uint64_t addr, common::InsnInfo &info, bool keep) override;
  Status lift(common::LiftContext &ctx, const common::InsnInfo &info,
              SmallVectorImpl<Value> &state, Terminator &term,
              std::string &err) override;
  void emitStateWrapper(ModuleOp module, func::FuncOp fn) override;

private:
  const BinaryImage &img;
  Decoder &dec;
  std::map<uint64_t, llvm::MCInst> insts;
};

common::FrontEnd::Decoded A64FrontEnd::decode(uint64_t addr,
                                              common::InsnInfo &info,
                                              bool keep) {
  llvm::MCInst inst;
  if ((addr & 3) || !dec.decode(img.bytesAt(addr), addr, inst))
    return Decoded::Undecodable;
  using Flow = common::InsnInfo::Flow;
  info.length = 4;
  const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
  llvm::StringRef name = dec.opcodeName(inst.getOpcode());
  if (d.isReturn())
    info.flow = Flow::Return;
  else if (d.isCall())
    info.isCall = true;
  else if (d.isBranch())
    info.flow = d.isConditionalBranch() ? Flow::CondJump : Flow::Jump;
  else if (name == "BRK" || name == "UDF" || name == "HLT")
    info.flow = Flow::Trap;
  if (info.isCall || info.flow == Flow::Jump || info.flow == Flow::CondJump)
    if (!d.isIndirectBranch())
      info.target = dec.branchTarget(inst, addr);
  if (info.isCall && !info.target)
    info.callSlot = callSlot(img, addr);
  if (!keep)
    return Decoded::Ok;
  info.mnemonic = name.str();
  info.text = dec.print(inst, addr);
  insts.insert_or_assign(addr, inst);
  return Decoded::Ok;
}

common::FrontEnd::Status A64FrontEnd::lift(common::LiftContext &ctx,
                                           const common::InsnInfo &info,
                                           SmallVectorImpl<Value> &flat,
                                           Terminator &term,
                                           std::string &err) {
  const llvm::MCInst &inst = insts.at(info.addr);
  MachineState state = MachineState::fromRange(flat);
  SemBuilder sb(ctx.builder(), state, dec);
  sb.begin(info.addr, inst, ctx.locFor(info.addr));
  if (!liftSemantics(sb, dec, inst.getOpcode()))
    return Status::NoSemantics;
  if (failed(sb.finish())) {
    err = sb.error();
    return Status::Failed;
  }
  term = sb.terminator();
  auto out = state.flatten();
  flat.assign(out.begin(), out.end());
  return Status::Ok;
}

/// Emits `@name.state(%p: !llvm.ptr)`: load state, call, store state, in the
/// layout of StateLayout (kraftwerk_a64_state).
void A64FrontEnd::emitStateWrapper(ModuleOp module, func::FuncOp fn) {
  MLIRContext *ctx = module.getContext();
  OpBuilder b(ctx);
  b.setInsertionPointAfter(fn);
  Location loc = fn.getLoc();
  auto ptrTy = LLVM::LLVMPointerType::get(ctx);
  auto wrapper = func::FuncOp::create(
      b, loc, (fn.getName() + ".state").str(), b.getFunctionType({ptrTy}, {}));
  Block *blk = wrapper.addEntryBlock();
  b.setInsertionPointToStart(blk);
  Value base = blk->getArgument(0);
  auto at = [&](unsigned off) -> Value {
    return LLVM::GEPOp::create(b, loc, ptrTy, b.getI8Type(), base,
                               ArrayRef<LLVM::GEPArg>{int32_t(off)});
  };
  Type i64 = b.getI64Type(), i128 = b.getIntegerType(128);
  SmallVector<Value> args;
  for (unsigned i = 0; i <= kNumXRegs; ++i)
    args.push_back(LLVM::LoadOp::create(b, loc, i64, at(StateLayout::x(i))));
  for (unsigned i = 0; i < kNumFlags; ++i) {
    Value byte =
        LLVM::LoadOp::create(b, loc, b.getI8Type(), at(StateLayout::flag(i)));
    args.push_back(arith::TruncIOp::create(b, loc, b.getI1Type(), byte));
  }
  for (unsigned i = 0; i < kNumVRegs; ++i)
    args.push_back(
        LLVM::LoadOp::create(b, loc, i128, at(StateLayout::v(i)), 1));
  args.push_back(LLVM::LoadOp::create(b, loc, i64, at(StateLayout::tpidr)));
  args.push_back(mach::UndefOp::create(b, loc, mach::MemType::get(ctx)));
  auto call = func::CallOp::create(b, loc, fn, args);
  unsigned r = 0;
  for (unsigned i = 0; i <= kNumXRegs; ++i)
    LLVM::StoreOp::create(b, loc, call.getResult(r++), at(StateLayout::x(i)));
  for (unsigned i = 0; i < kNumFlags; ++i) {
    Value byte =
        arith::ExtUIOp::create(b, loc, b.getI8Type(), call.getResult(r++));
    LLVM::StoreOp::create(b, loc, byte, at(StateLayout::flag(i)));
  }
  for (unsigned i = 0; i < kNumVRegs; ++i)
    LLVM::StoreOp::create(b, loc, call.getResult(r++), at(StateLayout::v(i)),
                          1);
  LLVM::StoreOp::create(b, loc, call.getResult(r++), at(StateLayout::tpidr));
  func::ReturnOp::create(b, loc);
}

} // namespace

std::unique_ptr<common::FrontEnd>
kraftwerk::a64::createFrontEnd(const BinaryImage &image) {
  return std::make_unique<A64FrontEnd>(image);
}

FailureOr<func::FuncOp> kraftwerk::a64::liftFunction(ModuleOp module,
                                                     const BinaryImage &image,
                                                     uint64_t entry,
                                                     StringRef name,
                                                     const LiftOptions &options) {
  A64FrontEnd fe(image);
  return common::liftFunction(fe, module, image, entry, name, options);
}

std::vector<std::string> kraftwerk::a64::unknownSemanticOpcodes() {
  std::vector<std::string> out;
  Decoder &dec = Decoder::get();
  for (const char *const *n = kSupportedOpcodes; *n; ++n)
    if (!dec.opcodeNamed(*n))
      out.push_back(*n);
  return out;
}
