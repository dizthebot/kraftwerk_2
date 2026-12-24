//===- JIRToLLVM.cpp - LLVM IR for `jir` ----------------------------------===//
//
// LLVM IR for analysis with the LLVM tooling (the -O2 view, LLVM-level MBA):
//
// - Arithmetic and control flow through MLIR's standard conversions; the
//   Java-specific arithmetic first expanded exactly: jir.cmp to selects of
//   ordered/unordered compares, jir.ftoi to a saturating, NaN-aware
//   conversion; jir.div stays a call (it throws on zero).
// - Objects are `ptr`; object operations become calls to declared runtime
//   functions named after the operation and its constant operand
//   ("jir.get_field:LOps;->fi:I", "jir.invoke.virtual:La;->m()V", ...),
//   string literals are globals passed to "jir.string".
// - Exceptions: after a throwing op inside a try range, "jir.take_exception"
//   returns the pending exception (null if none); jir.dispatch becomes a
//   chain of "jir.is_instance:<type>" tests; jir.throw calls "jir.throw"
//   and ends in unreachable.
//
// The JNI C output is the runnable form; this one keeps Java's operations
// as opaque calls.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Conversion/JIRToC.h"
#include "kraftwerk/Dialect/JIR/JIROps.h"

#include "mlir/Conversion/ArithToLLVM/ArithToLLVM.h"
#include "mlir/Conversion/ControlFlowToLLVM/ControlFlowToLLVM.h"
#include "mlir/Conversion/FuncToLLVM/ConvertFuncToLLVM.h"
#include "mlir/Conversion/LLVMCommon/ConversionTarget.h"
#include "mlir/Conversion/LLVMCommon/TypeConverter.h"
#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/Dialect/LLVMIR/LLVMDialect.h"
#include "mlir/IR/Builders.h"
#include "mlir/Target/LLVMIR/Dialect/Builtin/BuiltinToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Dialect/LLVMIR/LLVMToLLVMIRTranslation.h"
#include "mlir/Target/LLVMIR/Export.h"
#include "mlir/Transforms/DialectConversion.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/xxhash.h"

using namespace mlir;
using namespace kraftwerk::jir;

namespace {

/// A runtime function name: the op and its constant operand.
std::string runtimeName(Operation *op) {
  StringRef n = op->getName().getStringRef();
  n.consume_front("jir.");
  std::string s = ("jir." + n).str();
  if (auto inv = dyn_cast<InvokeOp>(op))
    return s + "." + inv.getKind().str() + ":" + inv.getMethod().str() + (inv.getProto() ? "|" + inv.getProto()->str() : "");
  for (StringRef a : {"field", "type", "kind"})
    if (auto v = op->getAttrOfType<StringAttr>(a))
      s += ":" + v.getValue().str();
  if (auto m = dyn_cast<MonitorOp>(op))
    s += m.getEnter() ? ".enter" : ".exit";
  if (auto d = dyn_cast<DivOp>(op))
    s += d.getRem() ? ".rem" : ".div";
  return s;
}

/// Declares (once) a runtime function in the module.
func::FuncOp runtimeDecl(ModuleOp m, StringRef name, FunctionType t) {
  if (auto f = m.lookupSymbol<func::FuncOp>(name))
    return f;
  OpBuilder b = OpBuilder::atBlockEnd(m.getBody());
  auto f = func::FuncOp::create(b, m.getLoc(), name, t);
  f.setPrivate();
  return f;
}

/// Before conversion, on jir: exception results become calls of
/// jir.take_exception, dispatch becomes compares and branches, Java
/// compares and float-to-int become arith, the remaining object ops calls.
LogicalResult prepare(ModuleOp m, std::string &error) {
  MLIRContext *ctx = m.getContext();
  Type ref = RefType::get(ctx);
  SmallVector<func::FuncOp> funcs;
  for (auto f : m.getOps<func::FuncOp>())
    if (!f.isDeclaration())
      funcs.push_back(f);
  for (func::FuncOp f : funcs) {
    // Exception results.
    SmallVector<Operation *> inTry;
    f.walk([&](Operation *op) {
      if (op->hasAttr("in_try"))
        inTry.push_back(op);
    });
    for (Operation *op : inTry) {
      OpBuilder b(op);
      OperationState st(op->getLoc(), op->getName());
      st.addOperands(op->getOperands());
      SmallVector<NamedAttribute> attrs;
      for (NamedAttribute a : op->getAttrs())
        if (a.getName() != "in_try")
          attrs.push_back(a);
      st.addAttributes(attrs);
      st.addTypes(TypeRange(op->getResultTypes()).drop_back());
      Operation *n = b.create(st);
      b.setInsertionPointAfter(n);
      func::FuncOp take = runtimeDecl(m, "jir.take_exception", FunctionType::get(ctx, {}, {ref}));
      Value exc = func::CallOp::create(b, op->getLoc(), take, ValueRange()).getResult(0);
      for (unsigned i = 0; i + 1 < op->getNumResults(); ++i)
        op->getResult(i).replaceAllUsesWith(n->getResult(i));
      op->getResults().back().replaceAllUsesWith(exc);
      op->erase();
    }
    // Dispatch: null -> normal; else the handlers in order; else rethrow.
    SmallVector<DispatchOp> dispatches;
    f.walk([&](DispatchOp d) { dispatches.push_back(d); });
    for (DispatchOp d : dispatches) {
      OpBuilder b(d);
      Location loc = d.getLoc();
      Value exc = d.getException();
      Value isNull = RefEqOp::create(b, loc, b.getI1Type(), exc, NullOp::create(b, loc, ref));
      Block *cur = d->getBlock();
      Block *test = cur->splitBlock(d.getOperation());
      b.setInsertionPointToEnd(cur);
      cf::CondBranchOp::create(b, loc, isNull, d.getNormal(), d.getNormalOperands(), test, ValueRange());
      b.setInsertionPointToStart(test);
      for (unsigned i = 0; i < d.getHandlers().size(); ++i) {
        StringRef t = cast<StringAttr>(d.getTypes()[i]).getValue();
        SmallVector<Value> ops = {exc};
        llvm::append_range(ops, d.getHandlerOperands()[i]);
        if (t.empty()) {
          cf::BranchOp::create(b, loc, d.getHandlers()[i], ops);
          break;
        }
        func::FuncOp isInst = runtimeDecl(m, ("jir.is_instance:" + t).str(),
                                          FunctionType::get(ctx, {ref}, {b.getI1Type()}));
        Value match = func::CallOp::create(b, loc, isInst, ValueRange{exc}).getResult(0);
        Block *next = new Block();
        next->insertAfter(b.getInsertionBlock());
        cf::CondBranchOp::create(b, loc, match, d.getHandlers()[i], ops, next, ValueRange());
        b.setInsertionPointToStart(next);
      }
      if (b.getInsertionBlock()->empty() || !b.getInsertionBlock()->back().hasTrait<OpTrait::IsTerminator>())
        ThrowOp::create(b, loc, exc);
      d.erase();
    }
    // Java arithmetic with exact expansions.
    SmallVector<Operation *> arith;
    f.walk([&](Operation *op) {
      if (isa<CmpOp, FToIOp>(op))
        arith.push_back(op);
    });
    for (Operation *op : arith) {
      OpBuilder b(op);
      Location loc = op->getLoc();
      Type i32 = b.getI32Type();
      auto c = [&](Type t, int64_t v) -> Value { return arith::ConstantOp::create(b, loc, t, b.getIntegerAttr(t, v)); };
      if (auto cmp = dyn_cast<CmpOp>(op)) {
        Value l = cmp.getLhs(), r = cmp.getRhs(), lt, gt;
        if (isa<IntegerType>(l.getType())) {
          lt = arith::CmpIOp::create(b, loc, arith::CmpIPredicate::slt, l, r);
          gt = arith::CmpIOp::create(b, loc, arith::CmpIPredicate::sgt, l, r);
        } else {
          // NaN: -1 (cmpl) or 1 (cmpg): the unordered side takes NaN.
          bool g = cmp.getNanGreater();
          lt = arith::CmpFOp::create(b, loc, g ? arith::CmpFPredicate::OLT : arith::CmpFPredicate::ULT, l, r);
          gt = arith::CmpFOp::create(b, loc, g ? arith::CmpFPredicate::UGT : arith::CmpFPredicate::OGT, l, r);
        }
        Value v = arith::SelectOp::create(b, loc, gt, c(i32, 1), c(i32, 0));
        v = arith::SelectOp::create(b, loc, lt, c(i32, -1), v);
        op->getResult(0).replaceAllUsesWith(v);
      } else {
        auto f2i = cast<FToIOp>(op);
        Value x = f2i.getValue();
        Type ft = x.getType(), it = f2i.getType();
        unsigned w = it.getIntOrFloatBitWidth();
        auto fc = [&](double v) -> Value { return arith::ConstantOp::create(b, loc, ft, b.getFloatAttr(ft, v)); };
        double lo = w == 32 ? -2147483648.0 : -9223372036854775808.0;
        double hi = w == 32 ? 2147483648.0 : 9223372036854775808.0; // first value out of range
        Value isNan = arith::CmpFOp::create(b, loc, arith::CmpFPredicate::UNO, x, x);
        Value tooLow = arith::CmpFOp::create(b, loc, arith::CmpFPredicate::OLE, x, fc(lo));
        Value tooHigh = arith::CmpFOp::create(b, loc, arith::CmpFPredicate::OGE, x, fc(hi));
        // Clamp first so fptosi never sees an out-of-range value (poison).
        Value safe = arith::SelectOp::create(b, loc, arith::OrIOp::create(b, loc, isNan, arith::OrIOp::create(b, loc, tooLow, tooHigh)), fc(0), x);
        Value v = arith::FPToSIOp::create(b, loc, it, safe);
        int64_t minV = w == 32 ? INT32_MIN : INT64_MIN, maxV = w == 32 ? INT32_MAX : INT64_MAX;
        v = arith::SelectOp::create(b, loc, tooHigh, c(it, maxV), v);
        v = arith::SelectOp::create(b, loc, tooLow, c(it, minV), v);
        op->getResult(0).replaceAllUsesWith(v);
      }
      op->erase();
    }
    // Object operations to calls.
    SmallVector<Operation *> objOps;
    f.walk([&](Operation *op) {
      if (op->getDialect() && op->getDialect()->getNamespace() == "jir" &&
          !isa<NullOp, RefEqOp, ReturnOp, ThrowOp, ConstStringOp, DispatchOp>(op))
        objOps.push_back(op);
    });
    for (Operation *op : objOps) {
      OpBuilder b(op);
      std::string name = runtimeName(op);
      FunctionType ft = FunctionType::get(ctx, op->getOperandTypes(), op->getResultTypes());
      // The same operation at another type (an int or float array element,
      // a long or double one): a type suffix keeps the declarations apart.
      if (auto existing = m.lookupSymbol<func::FuncOp>(name); existing && existing.getFunctionType() != ft) {
        std::string suffix;
        llvm::raw_string_ostream ss(suffix);
        for (Type t : op->getResultTypes())
          ss << "." << t;
        for (Type t : op->getOperandTypes())
          ss << "." << t;
        name += suffix;
      }
      func::FuncOp decl = runtimeDecl(m, name, ft);
      auto call = func::CallOp::create(b, op->getLoc(), decl, op->getOperands());
      op->replaceAllUsesWith(call.getResults());
      op->erase();
    }
  }
  return success();
}

} // namespace

LogicalResult kraftwerk::jir::translateToLLVMIR(ModuleOp input, llvm::LLVMContext &llctx,
                                                std::unique_ptr<llvm::Module> &out, std::string &error) {
  MLIRContext *ctx = input.getContext();
  ctx->loadDialect<LLVM::LLVMDialect>();
  OwningOpRef<ModuleOp> m(cast<ModuleOp>(input->clone()));
  if (failed(prepare(*m, error)))
    return failure();

  LLVMTypeConverter tc(ctx);
  tc.addConversion([ctx](RefType) { return LLVM::LLVMPointerType::get(ctx); });
  RewritePatternSet patterns(ctx);
  arith::populateArithToLLVMConversionPatterns(tc, patterns);
  cf::populateControlFlowToLLVMConversionPatterns(tc, patterns);
  populateFuncToLLVMConversionPatterns(tc, patterns);

  // The remaining jir ops: null, reference equality, return, throw, strings.
  struct NullLowering : OpConversionPattern<NullOp> {
    using OpConversionPattern::OpConversionPattern;
    LogicalResult matchAndRewrite(NullOp op, OpAdaptor, ConversionPatternRewriter &rw) const override {
      rw.replaceOpWithNewOp<LLVM::ZeroOp>(op, LLVM::LLVMPointerType::get(op.getContext()));
      return success();
    }
  };
  struct RefEqLowering : OpConversionPattern<RefEqOp> {
    using OpConversionPattern::OpConversionPattern;
    LogicalResult matchAndRewrite(RefEqOp op, OpAdaptor a, ConversionPatternRewriter &rw) const override {
      rw.replaceOpWithNewOp<LLVM::ICmpOp>(op, LLVM::ICmpPredicate::eq, a.getLhs(), a.getRhs());
      return success();
    }
  };
  struct ReturnLowering : OpConversionPattern<ReturnOp> {
    using OpConversionPattern::OpConversionPattern;
    LogicalResult matchAndRewrite(ReturnOp op, OpAdaptor a, ConversionPatternRewriter &rw) const override {
      rw.replaceOpWithNewOp<LLVM::ReturnOp>(op, a.getOperands());
      return success();
    }
  };
  struct ThrowLowering : OpConversionPattern<ThrowOp> {
    using OpConversionPattern::OpConversionPattern;
    LogicalResult matchAndRewrite(ThrowOp op, OpAdaptor a, ConversionPatternRewriter &rw) const override {
      auto m = op->getParentOfType<ModuleOp>();
      auto ptr = LLVM::LLVMPointerType::get(op.getContext());
      auto fn = m.lookupSymbol<LLVM::LLVMFuncOp>("jir.throw");
      if (!fn) {
        OpBuilder::InsertionGuard g(rw);
        rw.setInsertionPointToEnd(m.getBody());
        fn = LLVM::LLVMFuncOp::create(rw, op.getLoc(), "jir.throw",
                                      LLVM::LLVMFunctionType::get(LLVM::LLVMVoidType::get(op.getContext()), {ptr}));
      }
      LLVM::CallOp::create(rw, op.getLoc(), fn, a.getOperands());
      rw.replaceOpWithNewOp<LLVM::UnreachableOp>(op);
      return success();
    }
  };
  struct StringLowering : OpConversionPattern<ConstStringOp> {
    using OpConversionPattern::OpConversionPattern;
    LogicalResult matchAndRewrite(ConstStringOp op, OpAdaptor, ConversionPatternRewriter &rw) const override {
      auto m = op->getParentOfType<ModuleOp>();
      MLIRContext *c = op.getContext();
      auto ptr = LLVM::LLVMPointerType::get(c);
      std::string data = op.getValue().str();
      data.push_back('\0');
      // One global per distinct string. (Not llvm::hash_value: its seed
      // changes from run to run, and so would the names.)
      std::string gname = "jir.str." + std::to_string(llvm::xxh3_64bits(data));
      if (!m.lookupSymbol(gname)) {
        OpBuilder::InsertionGuard g(rw);
        rw.setInsertionPointToStart(m.getBody());
        auto ty = LLVM::LLVMArrayType::get(IntegerType::get(c, 8), data.size());
        LLVM::GlobalOp::create(rw, op.getLoc(), ty, /*isConstant=*/true, LLVM::Linkage::Private, gname,
                               rw.getStringAttr(data));
      }
      auto fn = m.lookupSymbol<LLVM::LLVMFuncOp>("jir.string");
      if (!fn) {
        OpBuilder::InsertionGuard g(rw);
        rw.setInsertionPointToEnd(m.getBody());
        fn = LLVM::LLVMFuncOp::create(rw, op.getLoc(), "jir.string", LLVM::LLVMFunctionType::get(ptr, {ptr}));
      }
      Value addr = LLVM::AddressOfOp::create(rw, op.getLoc(), ptr, gname);
      rw.replaceOpWithNewOp<LLVM::CallOp>(op, fn, ValueRange{addr});
      return success();
    }
  };
  patterns.add<NullLowering, RefEqLowering, ReturnLowering, ThrowLowering, StringLowering>(tc, ctx);

  LLVMConversionTarget target(*ctx);
  target.addLegalOp<ModuleOp>();
  if (failed(applyFullConversion(*m, target, std::move(patterns)))) {
    error = "conversion to the LLVM dialect failed";
    return failure();
  }
  registerBuiltinDialectTranslation(*ctx);
  registerLLVMDialectTranslation(*ctx);
  out = translateModuleToLLVMIR(*m, llctx, "jir");
  if (!out) {
    error = "translation to LLVM IR failed";
    return failure();
  }
  return success();
}
