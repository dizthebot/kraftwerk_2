#include "kraftwerk/Support/CompilerBuiltins.h"
//===- Interpreter.cpp - Sandboxed WebAssembly interpreter ----------------===//

#include "kraftwerk/Wasm/Interpreter.h"

#include "llvm/Support/FormatVariadic.h"

#include <algorithm>
#include <cmath>
#include <limits>

using namespace kraftwerk::wasm;

std::string WasmVal::format() const {
  switch (type) {
  case ValType::I32:
    return llvm::formatv("{0} (0x{1:x-})", asI32(), asU32()).str();
  case ValType::I64:
    return llvm::formatv("{0} (0x{1:x-})", asI64(), asU64()).str();
  case ValType::F32:
    return std::to_string(asF32());
  case ValType::F64:
    return std::to_string(asF64());
  default:
    return llvm::formatv("ref(0x{0:x-})", raw).str();
  }
}

namespace {

uint32_t clz32(uint32_t x) { return x == 0 ? 32 : static_cast<uint32_t>(__builtin_clz(x)); }
uint32_t ctz32(uint32_t x) { return x == 0 ? 32 : static_cast<uint32_t>(__builtin_ctz(x)); }
uint32_t pop32(uint32_t x) { return static_cast<uint32_t>(__builtin_popcount(x)); }
uint64_t clz64(uint64_t x) { return x == 0 ? 64 : static_cast<uint64_t>(__builtin_clzll(x)); }
uint64_t ctz64(uint64_t x) { return x == 0 ? 64 : static_cast<uint64_t>(__builtin_ctzll(x)); }
uint64_t pop64(uint64_t x) { return static_cast<uint64_t>(__builtin_popcountll(x)); }

template <typename F> F wasmMin(F a, F b) {
  if (std::isnan(a)) return a;
  if (std::isnan(b)) return b;
  if (a == 0 && b == 0) return std::signbit(a) ? a : b;
  return a < b ? a : b;
}

template <typename F> F wasmMax(F a, F b) {
  if (std::isnan(a)) return a;
  if (std::isnan(b)) return b;
  if (a == 0 && b == 0) return std::signbit(a) ? b : a;
  return a > b ? a : b;
}

template <typename F> F wasmNearest(F x) {
  if (std::isnan(x) || std::isinf(x) || x == 0) return x;
  return std::nearbyint(x);
}

void blockArity(const Module &mod, int64_t bt, uint32_t &params, uint32_t &results) {
  params = 0;
  results = 0;
  if (bt == -64)
    return;
  if (bt < 0) {
    results = 1;
    return;
  }
  uint32_t tidx = static_cast<uint32_t>(bt);
  if (tidx < mod.types.size()) {
    params = static_cast<uint32_t>(mod.types[tidx].params.size());
    results = static_cast<uint32_t>(mod.types[tidx].results.size());
  }
}

} // namespace

Interpreter::Interpreter(const Module &m, InterpLimits lim)
    : mod(m), limits(lim) {
  reset();
}

void Interpreter::reset() {
  pages.clear();
  globalVals.clear();
  tables.clear();
  droppedData.assign(mod.dataSegments.size(), false);
  droppedElem.assign(mod.elements.size(), false);
  steps = 0;
  depth = 0;

  // Memory 0 limits
  memPages = 1;
  memMaxPages = limits.maxPages;
  if (!mod.memories.empty()) {
    memPages = static_cast<uint32_t>(std::min<uint64_t>(mod.memories[0].limits.min, limits.maxPages));
    if (mod.memories[0].limits.hasMax)
      memMaxPages = static_cast<uint32_t>(std::min<uint64_t>(mod.memories[0].limits.max, limits.maxPages));
  } else if (!mod.importMemoryIndices.empty()) {
    const auto &lim = mod.imports[mod.importMemoryIndices[0]].limits;
    memPages = static_cast<uint32_t>(std::min<uint64_t>(lim.min, limits.maxPages));
  }
  if (memPages == 0) memPages = 1;

  // Globals (imports default to 0, defined evaluated from init expr)
  globalVals.reserve(mod.totalGlobalCount());
  for (uint32_t idx : mod.importGlobalIndices)
    globalVals.push_back(WasmVal::zero(mod.imports[idx].globalType));
  for (const Global &g : mod.globals) {
    WasmVal v = WasmVal::zero(g.type);
    if (g.type == ValType::I32 || g.type == ValType::I64) {
      if (auto c = mod.evalConstU64(g.init))
        v.raw = g.type == ValType::I32 ? static_cast<uint32_t>(*c) : *c;
    } else if (!g.init.empty() && g.init[0].opcode == op::F32Const) {
      v.raw = static_cast<uint32_t>(g.init[0].imm);
    } else if (!g.init.empty() && g.init[0].opcode == op::F64Const) {
      v.raw = static_cast<uint64_t>(g.init[0].imm);
    }
    globalVals.push_back(v);
  }

  // Tables
  tables.resize(mod.totalTableCount());
  for (uint32_t ti = 0; ti < mod.totalTableCount(); ++ti) {
    uint64_t sz = 0;
    if (ti < mod.importedTableCount)
      sz = mod.imports[mod.importTableIndices[ti]].limits.min;
    else
      sz = mod.tables[ti - mod.importedTableCount].limits.min;
    tables[ti].assign(static_cast<size_t>(std::min<uint64_t>(sz, 65536)), std::nullopt);
  }
  for (const ElemSegment &el : mod.elements) {
    if (el.mode != ElemSegment::Mode::Active || el.tableIdx >= tables.size())
      continue;
    auto base = mod.evalConstU64(el.offset);
    if (!base) continue;
    auto &tbl = tables[el.tableIdx];
    if (*base + el.funcIndices.size() > tbl.size() && *base + el.funcIndices.size() <= 65536)
      tbl.resize(static_cast<size_t>(*base + el.funcIndices.size()), std::nullopt);
    for (size_t i = 0; i < el.funcIndices.size() && *base + i < tbl.size(); ++i)
      tbl[static_cast<size_t>(*base + i)] = el.funcIndices[i];
  }

  // Active data segments
  for (const DataSegment &ds : mod.dataSegments) {
    if (ds.passive || ds.memIdx != 0 || ds.bytes.empty())
      continue;
    auto base = mod.evalConstU64(ds.offset);
    if (!base) continue;
    uint64_t needPages = (*base + ds.bytes.size() + 65535) / 65536;
    if (needPages > memPages && needPages <= limits.maxPages)
      memPages = static_cast<uint32_t>(needPages);
    writeBytes(*base, ds.bytes);
  }
}

bool Interpreter::readBytes(uint64_t addr, uint8_t *dst, size_t len) const {
  uint64_t limit = static_cast<uint64_t>(memPages) * 65536ull;
  if (addr > limit || len > limit - addr)
    return false;
  size_t done = 0;
  while (done < len) {
    uint32_t pg = static_cast<uint32_t>((addr + done) >> 16);
    size_t off = static_cast<size_t>((addr + done) & 0xFFFFu);
    size_t chunk = std::min(len - done, 65536u - off);
    auto it = pages.find(pg);
    if (it != pages.end())
      std::memcpy(dst + done, it->second.data() + off, chunk);
    else
      std::memset(dst + done, 0, chunk);
    done += chunk;
  }
  return true;
}

std::optional<std::vector<uint8_t>> Interpreter::readSlice(uint64_t addr, size_t len) const {
  std::vector<uint8_t> out(len);
  if (!readBytes(addr, out.data(), len))
    return std::nullopt;
  return out;
}

bool Interpreter::writeBytes(uint64_t addr, llvm::ArrayRef<uint8_t> src) {
  uint64_t limit = static_cast<uint64_t>(memPages) * 65536ull;
  if (addr > limit || src.size() > limit - addr)
    return false;
  size_t done = 0;
  while (done < src.size()) {
    uint32_t pg = static_cast<uint32_t>((addr + done) >> 16);
    size_t off = static_cast<size_t>((addr + done) & 0xFFFFu);
    size_t chunk = std::min(src.size() - done, 65536u - off);
    auto &page = pages[pg]; // zero-initialized on creation
    std::memcpy(page.data() + off, src.data() + done, chunk);
    done += chunk;
  }
  return true;
}

std::vector<DataString> Interpreter::extractMemoryStrings(unsigned minLen) const {
  std::vector<DataString> out;
  for (const auto &[pg, data] : pages) {
    uint64_t base = static_cast<uint64_t>(pg) << 16;
    size_t i = 0;
    while (i < data.size()) {
      size_t start = i;
      while (i < data.size() && data[i] >= 0x20 && data[i] < 0x7F)
        ++i;
      if (i - start >= minLen) {
        out.push_back({base + start, pg,
                       std::string(reinterpret_cast<const char *>(data.data() + start), i - start)});
      }
      if (i == start) ++i;
    }
  }
  return out;
}

const Interpreter::JumpMap &Interpreter::getJumpMap(const FuncBody &fn) const {
  auto it = jumpMaps.find(fn.funcIdx);
  if (it != jumpMaps.end())
    return it->second;
  JumpMap jm;
  size_t n = fn.insns.size();
  jm.matchEnd.assign(n, UINT32_MAX);
  jm.matchElse.assign(n, UINT32_MAX);
  std::vector<uint32_t> open;
  for (uint32_t i = 0; i < n; ++i) {
    uint32_t opc = fn.insns[i].opcode;
    if (opc == op::Block || opc == op::Loop || opc == op::If ||
        opc == op::Try || opc == op::TryTable) {
      open.push_back(i);
    } else if (opc == op::Else) {
      if (!open.empty()) {
        jm.matchElse[open.back()] = i;
        open.push_back(i);
      }
    } else if (opc == op::End || opc == op::Delegate) {
      if (!open.empty()) {
        uint32_t top = open.back();
        open.pop_back();
        jm.matchEnd[top] = i;
        if (fn.insns[top].opcode == op::Else && !open.empty()) {
          jm.matchEnd[open.back()] = i;
          open.pop_back();
        }
      }
    }
  }
  return jumpMaps.emplace(fn.funcIdx, std::move(jm)).first->second;
}

ExecResult Interpreter::call(uint32_t funcIdx, llvm::ArrayRef<WasmVal> args) {
  steps = 0;
  depth = 0;
  return execFunc(funcIdx, args);
}

ExecResult Interpreter::runInit(bool tryCtors) {
  if (mod.startFunc)
    return call(*mod.startFunc);
  if (tryCtors) {
    if (auto ctors = mod.findFunc("__wasm_call_ctors"))
      return call(*ctors);
  }
  return {true, {}, "", 0};
}

ExecResult Interpreter::execFunc(uint32_t funcIdx, llvm::ArrayRef<WasmVal> args) {
  if (depth >= limits.maxCallDepth)
    return {false, {}, "call depth limit exceeded", steps};
  if (mod.isImportedFunc(funcIdx)) {
    const Import *imp = mod.importedFunc(funcIdx);
    return {false, {},
            "unmodelled import call: " + (imp ? imp->module + "." + imp->name : std::to_string(funcIdx)),
            steps};
  }
  const FuncBody *fn = mod.funcBody(funcIdx);
  const FuncType *ft = mod.funcType(funcIdx);
  if (!fn || !ft)
    return {false, {}, "invalid function index", steps};
  if (args.size() != ft->params.size())
    return {false, {}, "argument count mismatch", steps};

  struct ScopeGuard {
    uint32_t &d;
    ScopeGuard(uint32_t &x) : d(x) { ++d; }
    ~ScopeGuard() { --d; }
  } guard(depth);

  std::vector<WasmVal> locals;
  locals.reserve(ft->params.size() + fn->locals.size());
  for (size_t i = 0; i < ft->params.size(); ++i)
    locals.push_back(args[i]);
  for (ValType lt : fn->locals)
    locals.push_back(WasmVal::zero(lt));

  struct Label {
    bool isLoop = false;
    uint32_t startPc = 0;
    uint32_t endPc = 0;
    uint32_t arity = 0;
    size_t stackHeight = 0;
  };

  const JumpMap &jm = getJumpMap(*fn);
  std::vector<WasmVal> stack;
  std::vector<Label> labels;
  labels.push_back({false, 0, static_cast<uint32_t>(fn->insns.size() - 1),
                    static_cast<uint32_t>(ft->results.size()), 0});

  auto doBranch = [&](uint32_t ldepth, uint32_t &pc) -> bool {
    if (ldepth >= labels.size())
      return false;
    size_t targetIdx = labels.size() - 1 - ldepth;
    Label lbl = labels[targetIdx];
    std::vector<WasmVal> vals(lbl.arity);
    for (int i = static_cast<int>(lbl.arity) - 1; i >= 0; --i) {
      vals[i] = stack.empty() ? WasmVal::i32(0) : stack.back();
      if (!stack.empty()) stack.pop_back();
    }
    stack.resize(lbl.stackHeight);
    for (const WasmVal &v : vals) stack.push_back(v);
    if (lbl.isLoop) {
      labels.resize(targetIdx + 1);
      pc = lbl.startPc;
    } else {
      labels.resize(targetIdx);
      pc = lbl.endPc;
    }
    return true;
  };

  auto pop = [&]() -> WasmVal {
    if (stack.empty()) return WasmVal::i32(0);
    WasmVal v = stack.back();
    stack.pop_back();
    return v;
  };

  uint32_t pc = 0;
  const uint32_t nInsns = static_cast<uint32_t>(fn->insns.size());
  while (pc < nInsns) {
    if (++steps > limits.maxSteps)
      return {false, {}, "step budget exceeded", steps};
    const Insn &ins = fn->insns[pc];

    switch (ins.opcode) {
    case op::Nop:
      ++pc;
      break;
    case op::Unreachable:
      return {false, {}, "trap: unreachable", steps};
    case op::Throw:
    case op::ThrowRef:
    case op::Rethrow:
      return {false, {}, "trap: uncaught exception", steps};
    case op::Block:
    case op::Loop:
    case op::Try:
    case op::TryTable: {
      uint32_t p = 0, r = 0;
      blockArity(mod, ins.imm, p, r);
      bool isLoop = (ins.opcode == op::Loop);
      uint32_t endPc = jm.matchEnd[pc];
      if (endPc == UINT32_MAX) return {false, {}, "malformed block", steps};
      labels.push_back({isLoop, pc + 1, endPc + 1, isLoop ? p : r,
                        stack.size() >= p ? stack.size() - p : 0});
      ++pc;
      break;
    }
    case op::If: {
      uint32_t p = 0, r = 0;
      blockArity(mod, ins.imm, p, r);
      WasmVal cond = pop();
      uint32_t endPc = jm.matchEnd[pc];
      uint32_t elsePc = jm.matchElse[pc];
      if (endPc == UINT32_MAX) return {false, {}, "malformed if", steps};
      if (cond.asU32() != 0) {
        labels.push_back({false, pc + 1, endPc + 1, r,
                          stack.size() >= p ? stack.size() - p : 0});
        ++pc;
      } else if (elsePc != UINT32_MAX) {
        labels.push_back({false, elsePc + 1, endPc + 1, r,
                          stack.size() >= p ? stack.size() - p : 0});
        pc = elsePc + 1;
      } else {
        pc = endPc + 1;
      }
      break;
    }
    case op::Else: {
      uint32_t endPc = jm.matchEnd[pc];
      if (!labels.empty()) labels.pop_back();
      pc = (endPc != UINT32_MAX) ? endPc + 1 : nInsns;
      break;
    }
    case op::Catch:
    case op::CatchAll: {
      // Normal fallthrough from try body skips catch clauses to matching end.
      if (!labels.empty()) {
        pc = labels.back().endPc;
        labels.pop_back();
      } else {
        pc = nInsns;
      }
      break;
    }
    case op::End:
    case op::Delegate: {
      if (!labels.empty()) labels.pop_back();
      if (labels.empty()) {
        std::vector<WasmVal> out(ft->results.size());
        for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i)
          out[i] = pop();
        return {true, std::move(out), "", steps};
      }
      ++pc;
      break;
    }
    case op::Br:
      if (!doBranch(static_cast<uint32_t>(ins.imm), pc))
        return {false, {}, "invalid br depth", steps};
      if (labels.empty()) {
        std::vector<WasmVal> out(ft->results.size());
        for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i) out[i] = pop();
        return {true, std::move(out), "", steps};
      }
      break;
    case op::BrIf: {
      WasmVal cond = pop();
      if (cond.asU32() != 0) {
        if (!doBranch(static_cast<uint32_t>(ins.imm), pc))
          return {false, {}, "invalid br_if depth", steps};
        if (labels.empty()) {
          std::vector<WasmVal> out(ft->results.size());
          for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i) out[i] = pop();
          return {true, std::move(out), "", steps};
        }
      } else {
        ++pc;
      }
      break;
    }
    case op::BrTable: {
      uint32_t idx = pop().asU32();
      const auto &tbl = fn->brTables[static_cast<size_t>(ins.imm)];
      uint32_t ld = idx < tbl.targets.size() ? tbl.targets[idx] : tbl.defaultTarget;
      if (!doBranch(ld, pc))
        return {false, {}, "invalid br_table depth", steps};
      if (labels.empty()) {
        std::vector<WasmVal> out(ft->results.size());
        for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i) out[i] = pop();
        return {true, std::move(out), "", steps};
      }
      break;
    }
    case op::Return: {
      std::vector<WasmVal> out(ft->results.size());
      for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i)
        out[i] = pop();
      return {true, std::move(out), "", steps};
    }
    case op::Call:
    case op::ReturnCall: {
      uint32_t callee = static_cast<uint32_t>(ins.imm);
      const FuncType *cft = mod.funcType(callee);
      if (!cft) return {false, {}, "invalid call target", steps};
      std::vector<WasmVal> cargs(cft->params.size());
      for (int i = static_cast<int>(cft->params.size()) - 1; i >= 0; --i)
        cargs[i] = pop();
      ExecResult r = execFunc(callee, cargs);
      if (!r.ok) return r;
      if (ins.opcode == op::ReturnCall)
        return r;
      for (const WasmVal &v : r.results) stack.push_back(v);
      ++pc;
      break;
    }
    case op::CallIndirect:
    case op::ReturnCallIndirect: {
      uint32_t tidx = static_cast<uint32_t>(ins.imm);
      uint32_t tblIdx = static_cast<uint32_t>(ins.imm2);
      uint32_t elemIdx = pop().asU32();
      if (tblIdx >= tables.size() || elemIdx >= tables[tblIdx].size() || !tables[tblIdx][elemIdx])
        return {false, {}, "trap: indirect call out of bounds or null", steps};
      uint32_t callee = *tables[tblIdx][elemIdx];
      const FuncType *cft = mod.funcType(callee);
      if (!cft || tidx >= mod.types.size() || !(*cft == mod.types[tidx]))
        return {false, {}, "trap: indirect call signature mismatch", steps};
      std::vector<WasmVal> cargs(cft->params.size());
      for (int i = static_cast<int>(cft->params.size()) - 1; i >= 0; --i)
        cargs[i] = pop();
      ExecResult r = execFunc(callee, cargs);
      if (!r.ok) return r;
      if (ins.opcode == op::ReturnCallIndirect)
        return r;
      for (const WasmVal &v : r.results) stack.push_back(v);
      ++pc;
      break;
    }
    case op::Drop:
      (void)pop();
      ++pc;
      break;
    case op::Select:
    case op::SelectT: {
      WasmVal c = pop(), v2 = pop(), v1 = pop();
      stack.push_back(c.asU32() != 0 ? v1 : v2);
      ++pc;
      break;
    }
    case op::LocalGet:
      stack.push_back(locals[static_cast<size_t>(ins.imm)]);
      ++pc;
      break;
    case op::LocalSet:
      locals[static_cast<size_t>(ins.imm)] = pop();
      ++pc;
      break;
    case op::LocalTee:
      locals[static_cast<size_t>(ins.imm)] = stack.back();
      ++pc;
      break;
    case op::GlobalGet:
      stack.push_back(globalVals[static_cast<size_t>(ins.imm)]);
      ++pc;
      break;
    case op::GlobalSet:
      globalVals[static_cast<size_t>(ins.imm)] = pop();
      ++pc;
      break;
    case op::RefNull:
      stack.push_back({static_cast<ValType>(ins.imm), 0, {}});
      ++pc;
      break;
    case op::RefFunc:
      stack.push_back({ValType::FuncRef, static_cast<uint64_t>(ins.imm) + 1, {}});
      ++pc;
      break;
    case op::RefIsNull:
      stack.push_back(WasmVal::i32(pop().raw == 0 ? 1 : 0));
      ++pc;
      break;
    case op::RefEq: {
      auto b = pop(), a = pop();
      stack.push_back(WasmVal::i32(a.raw == b.raw ? 1 : 0));
      ++pc;
      break;
    }
    case op::RefAsNonNull: {
      auto r = pop();
      if (r.raw == 0)
        return {false, {}, "trap: null reference", steps};
      stack.push_back(r);
      ++pc;
      break;
    }
    case op::BrOnNull: {
      auto r = pop();
      if (r.raw == 0) {
        if (!doBranch(static_cast<uint32_t>(ins.imm), pc))
          return {false, {}, "invalid br_on_null depth", steps};
      } else {
        stack.push_back(r);
        ++pc;
      }
      break;
    }
    case op::BrOnNonNull: {
      auto r = pop();
      if (r.raw != 0) {
        stack.push_back(r);
        if (!doBranch(static_cast<uint32_t>(ins.imm), pc))
          return {false, {}, "invalid br_on_non_null depth", steps};
      } else {
        ++pc;
      }
      break;
    }
    case op::TableGet: {
      uint32_t ti = static_cast<uint32_t>(ins.imm);
      uint32_t idx = pop().asU32();
      if (ti >= tables.size() || idx >= tables[ti].size())
        return {false, {}, "trap: table.get out of bounds", steps};
      uint64_t v = tables[ti][idx] ? (*tables[ti][idx] + 1ull) : 0ull;
      stack.push_back({ValType::FuncRef, v, {}});
      ++pc;
      break;
    }
    case op::TableSet: {
      uint32_t ti = static_cast<uint32_t>(ins.imm);
      WasmVal val = pop();
      uint32_t idx = pop().asU32();
      if (ti >= tables.size() || idx >= tables[ti].size())
        return {false, {}, "trap: table.set out of bounds", steps};
      tables[ti][idx] = val.raw ? std::optional<uint32_t>(static_cast<uint32_t>(val.raw - 1)) : std::nullopt;
      ++pc;
      break;
    }
    case op::TableSize: {
      uint32_t ti = static_cast<uint32_t>(ins.imm);
      uint32_t sz = ti < tables.size() ? static_cast<uint32_t>(tables[ti].size()) : 0;
      stack.push_back(WasmVal::i32(static_cast<int32_t>(sz)));
      ++pc;
      break;
    }
    case op::TableGrow: {
      uint32_t ti = static_cast<uint32_t>(ins.imm);
      uint32_t delta = pop().asU32();
      WasmVal initVal = pop();
      if (ti >= tables.size() || tables[ti].size() + delta > 65536) {
        stack.push_back(WasmVal::i32(-1));
      } else {
        uint32_t old = static_cast<uint32_t>(tables[ti].size());
        std::optional<uint32_t> elem = initVal.raw
            ? std::optional<uint32_t>(static_cast<uint32_t>(initVal.raw - 1))
            : std::nullopt;
        tables[ti].resize(old + delta, elem);
        stack.push_back(WasmVal::i32(static_cast<int32_t>(old)));
      }
      ++pc;
      break;
    }
    case op::TableFill: {
      uint32_t ti = static_cast<uint32_t>(ins.imm);
      uint32_t len = pop().asU32();
      WasmVal val = pop();
      uint32_t dst = pop().asU32();
      if (ti >= tables.size() || static_cast<uint64_t>(dst) + len > tables[ti].size())
        return {false, {}, "trap: table.fill out of bounds", steps};
      std::optional<uint32_t> elem = val.raw
          ? std::optional<uint32_t>(static_cast<uint32_t>(val.raw - 1))
          : std::nullopt;
      for (uint32_t i = 0; i < len; ++i)
        tables[ti][dst + i] = elem;
      ++pc;
      break;
    }
    case op::TableCopy: {
      uint32_t dstT = static_cast<uint32_t>(ins.imm);
      uint32_t srcT = static_cast<uint32_t>(ins.imm2);
      uint32_t len = pop().asU32(), src = pop().asU32(), dst = pop().asU32();
      if (dstT >= tables.size() || srcT >= tables.size() ||
          static_cast<uint64_t>(dst) + len > tables[dstT].size() ||
          static_cast<uint64_t>(src) + len > tables[srcT].size())
        return {false, {}, "trap: table.copy out of bounds", steps};
      std::vector<std::optional<uint32_t>> tmp(tables[srcT].begin() + src,
                                               tables[srcT].begin() + src + len);
      for (uint32_t i = 0; i < len; ++i)
        tables[dstT][dst + i] = tmp[i];
      ++pc;
      break;
    }
    case op::TableInit: {
      uint32_t ei = static_cast<uint32_t>(ins.imm);
      uint32_t ti = static_cast<uint32_t>(ins.imm2);
      uint32_t len = pop().asU32(), src = pop().asU32(), dst = pop().asU32();
      if (ti >= tables.size() || ei >= mod.elements.size())
        return {false, {}, "trap: invalid table.init index", steps};
      const auto &el = mod.elements[ei];
      size_t avail = (ei < droppedElem.size() && droppedElem[ei]) ? 0 : el.funcIndices.size();
      if (static_cast<uint64_t>(src) + len > avail ||
          static_cast<uint64_t>(dst) + len > tables[ti].size())
        return {false, {}, "trap: table.init out of bounds", steps};
      for (uint32_t i = 0; i < len; ++i)
        tables[ti][dst + i] = el.funcIndices[src + i];
      ++pc;
      break;
    }
    case op::ElemDrop: {
      uint32_t ei = static_cast<uint32_t>(ins.imm);
      if (ei < droppedElem.size()) droppedElem[ei] = true;
      ++pc;
      break;
    }

    // Memory loads
    case op::I32Load: case op::I64Load: case op::F32Load: case op::F64Load:
    case op::I32Load8S: case op::I32Load8U: case op::I32Load16S: case op::I32Load16U:
    case op::I64Load8S: case op::I64Load8U: case op::I64Load16S: case op::I64Load16U:
    case op::I64Load32S: case op::I64Load32U: {
      uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
      uint8_t buf[8] = {};
      size_t sz = (ins.opcode == op::I32Load8S || ins.opcode == op::I32Load8U ||
                   ins.opcode == op::I64Load8S || ins.opcode == op::I64Load8U) ? 1
                  : (ins.opcode == op::I32Load16S || ins.opcode == op::I32Load16U ||
                     ins.opcode == op::I64Load16S || ins.opcode == op::I64Load16U) ? 2
                  : (ins.opcode == op::I64Load || ins.opcode == op::F64Load) ? 8 : 4;
      if (!readBytes(addr, buf, sz))
        return {false, {}, "trap: out-of-bounds memory load", steps};
      uint64_t u = 0;
      for (size_t i = 0; i < sz; ++i) u |= static_cast<uint64_t>(buf[i]) << (8 * i);
      switch (ins.opcode) {
      case op::I32Load: stack.push_back(WasmVal::i32(static_cast<int32_t>(u))); break;
      case op::I64Load: stack.push_back(WasmVal::i64(static_cast<int64_t>(u))); break;
      case op::F32Load: stack.push_back({ValType::F32, u}); break;
      case op::F64Load: stack.push_back({ValType::F64, u}); break;
      case op::I32Load8S: stack.push_back(WasmVal::i32(static_cast<int8_t>(u))); break;
      case op::I32Load8U: stack.push_back(WasmVal::i32(static_cast<uint8_t>(u))); break;
      case op::I32Load16S: stack.push_back(WasmVal::i32(static_cast<int16_t>(u))); break;
      case op::I32Load16U: stack.push_back(WasmVal::i32(static_cast<uint16_t>(u))); break;
      case op::I64Load8S: stack.push_back(WasmVal::i64(static_cast<int8_t>(u))); break;
      case op::I64Load8U: stack.push_back(WasmVal::i64(static_cast<uint8_t>(u))); break;
      case op::I64Load16S: stack.push_back(WasmVal::i64(static_cast<int16_t>(u))); break;
      case op::I64Load16U: stack.push_back(WasmVal::i64(static_cast<uint16_t>(u))); break;
      case op::I64Load32S: stack.push_back(WasmVal::i64(static_cast<int32_t>(u))); break;
      case op::I64Load32U: stack.push_back(WasmVal::i64(static_cast<uint32_t>(u))); break;
      }
      ++pc;
      break;
    }

    // Memory stores
    case op::I32Store: case op::I64Store: case op::F32Store: case op::F64Store:
    case op::I32Store8: case op::I32Store16:
    case op::I64Store8: case op::I64Store16: case op::I64Store32: {
      WasmVal v = pop();
      uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
      size_t sz = (ins.opcode == op::I32Store8 || ins.opcode == op::I64Store8) ? 1
                  : (ins.opcode == op::I32Store16 || ins.opcode == op::I64Store16) ? 2
                  : (ins.opcode == op::I64Store || ins.opcode == op::F64Store) ? 8 : 4;
      uint8_t buf[8] = {};
      for (size_t i = 0; i < sz; ++i) buf[i] = static_cast<uint8_t>((v.raw >> (8 * i)) & 0xFF);
      if (!writeBytes(addr, {buf, sz}))
        return {false, {}, "trap: out-of-bounds memory store", steps};
      ++pc;
      break;
    }

    case op::MemorySize:
      stack.push_back(WasmVal::i32(static_cast<int32_t>(memPages)));
      ++pc;
      break;
    case op::MemoryGrow: {
      uint32_t delta = pop().asU32();
      uint32_t old = memPages;
      if (delta <= memMaxPages - memPages) {
        memPages += delta;
        stack.push_back(WasmVal::i32(static_cast<int32_t>(old)));
      } else {
        stack.push_back(WasmVal::i32(-1));
      }
      ++pc;
      break;
    }
    case op::MemoryCopy: {
      uint32_t len = pop().asU32(), src = pop().asU32(), dst = pop().asU32();
      auto tmp = readSlice(src, len);
      if (!tmp || !writeBytes(dst, *tmp))
        return {false, {}, "trap: out-of-bounds memory.copy", steps};
      ++pc;
      break;
    }
    case op::MemoryFill: {
      uint32_t len = pop().asU32(), val = pop().asU32(), dst = pop().asU32();
      std::vector<uint8_t> tmp(len, static_cast<uint8_t>(val & 0xFF));
      if (!writeBytes(dst, tmp))
        return {false, {}, "trap: out-of-bounds memory.fill", steps};
      ++pc;
      break;
    }
    case op::MemoryInit: {
      uint32_t di = static_cast<uint32_t>(ins.imm);
      uint32_t len = pop().asU32(), src = pop().asU32(), dst = pop().asU32();
      if (di >= mod.dataSegments.size())
        return {false, {}, "trap: invalid memory.init data index", steps};
      const auto &ds = mod.dataSegments[di];
      size_t avail = (di < droppedData.size() && droppedData[di]) ? 0 : ds.bytes.size();
      if (static_cast<uint64_t>(src) + len > avail)
        return {false, {}, "trap: out-of-bounds memory.init source", steps};
      if (!writeBytes(dst, llvm::ArrayRef<uint8_t>(ds.bytes).slice(src, len)))
        return {false, {}, "trap: out-of-bounds memory.init dest", steps};
      ++pc;
      break;
    }
    case op::DataDrop: {
      uint32_t di = static_cast<uint32_t>(ins.imm);
      if (di < droppedData.size()) droppedData[di] = true;
      ++pc;
      break;
    }

    // Constants
    case op::I32Const: stack.push_back(WasmVal::i32(static_cast<int32_t>(ins.imm))); ++pc; break;
    case op::I64Const: stack.push_back(WasmVal::i64(ins.imm)); ++pc; break;
    case op::F32Const: stack.push_back({ValType::F32, static_cast<uint32_t>(ins.imm)}); ++pc; break;
    case op::F64Const: stack.push_back({ValType::F64, static_cast<uint64_t>(ins.imm)}); ++pc; break;

    // i32 comparisons & arithmetic
    case op::I32Eqz: stack.push_back(WasmVal::i32(pop().asU32() == 0 ? 1 : 0)); ++pc; break;
    case op::I32Eq: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() == b.asU32())); ++pc; break; }
    case op::I32Ne: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() != b.asU32())); ++pc; break; }
    case op::I32LtS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI32() < b.asI32())); ++pc; break; }
    case op::I32LtU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() < b.asU32())); ++pc; break; }
    case op::I32GtS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI32() > b.asI32())); ++pc; break; }
    case op::I32GtU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() > b.asU32())); ++pc; break; }
    case op::I32LeS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI32() <= b.asI32())); ++pc; break; }
    case op::I32LeU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() <= b.asU32())); ++pc; break; }
    case op::I32GeS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI32() >= b.asI32())); ++pc; break; }
    case op::I32GeU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() >= b.asU32())); ++pc; break; }

    case op::I64Eqz: stack.push_back(WasmVal::i32(pop().asU64() == 0 ? 1 : 0)); ++pc; break;
    case op::I64Eq: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() == b.asU64())); ++pc; break; }
    case op::I64Ne: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() != b.asU64())); ++pc; break; }
    case op::I64LtS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI64() < b.asI64())); ++pc; break; }
    case op::I64LtU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() < b.asU64())); ++pc; break; }
    case op::I64GtS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI64() > b.asI64())); ++pc; break; }
    case op::I64GtU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() > b.asU64())); ++pc; break; }
    case op::I64LeS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI64() <= b.asI64())); ++pc; break; }
    case op::I64LeU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() <= b.asU64())); ++pc; break; }
    case op::I64GeS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI64() >= b.asI64())); ++pc; break; }
    case op::I64GeU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU64() >= b.asU64())); ++pc; break; }

    case op::F32Eq: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() == b.asF32())); ++pc; break; }
    case op::F32Ne: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() != b.asF32())); ++pc; break; }
    case op::F32Lt: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() < b.asF32())); ++pc; break; }
    case op::F32Gt: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() > b.asF32())); ++pc; break; }
    case op::F32Le: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() <= b.asF32())); ++pc; break; }
    case op::F32Ge: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF32() >= b.asF32())); ++pc; break; }
    case op::F64Eq: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() == b.asF64())); ++pc; break; }
    case op::F64Ne: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() != b.asF64())); ++pc; break; }
    case op::F64Lt: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() < b.asF64())); ++pc; break; }
    case op::F64Gt: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() > b.asF64())); ++pc; break; }
    case op::F64Le: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() <= b.asF64())); ++pc; break; }
    case op::F64Ge: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asF64() >= b.asF64())); ++pc; break; }

    case op::I32Clz: stack.push_back(WasmVal::i32(clz32(pop().asU32()))); ++pc; break;
    case op::I32Ctz: stack.push_back(WasmVal::i32(ctz32(pop().asU32()))); ++pc; break;
    case op::I32Popcnt: stack.push_back(WasmVal::i32(pop32(pop().asU32()))); ++pc; break;
    case op::I32Add: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() + b.asU32())); ++pc; break; }
    case op::I32Sub: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() - b.asU32())); ++pc; break; }
    case op::I32Mul: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() * b.asU32())); ++pc; break; }
    case op::I32DivS: {
      auto b = pop().asI32(), a = pop().asI32();
      if (b == 0 || (a == INT32_MIN && b == -1)) return {false, {}, "trap: integer divide", steps};
      stack.push_back(WasmVal::i32(a / b)); ++pc; break;
    }
    case op::I32DivU: {
      auto b = pop().asU32(), a = pop().asU32();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i32(a / b)); ++pc; break;
    }
    case op::I32RemS: {
      auto b = pop().asI32(), a = pop().asI32();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i32(b == -1 ? 0 : (a % b))); ++pc; break;
    }
    case op::I32RemU: {
      auto b = pop().asU32(), a = pop().asU32();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i32(a % b)); ++pc; break;
    }
    case op::I32And: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() & b.asU32())); ++pc; break; }
    case op::I32Or: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() | b.asU32())); ++pc; break; }
    case op::I32Xor: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() ^ b.asU32())); ++pc; break; }
    case op::I32Shl: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() << (b.asU32() & 31))); ++pc; break; }
    case op::I32ShrS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asI32() >> (b.asU32() & 31))); ++pc; break; }
    case op::I32ShrU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i32(a.asU32() >> (b.asU32() & 31))); ++pc; break; }
    case op::I32Rotl: { uint32_t s = pop().asU32() & 31, a = pop().asU32(); stack.push_back(WasmVal::i32(s ? (a << s) | (a >> (32 - s)) : a)); ++pc; break; }
    case op::I32Rotr: { uint32_t s = pop().asU32() & 31, a = pop().asU32(); stack.push_back(WasmVal::i32(s ? (a >> s) | (a << (32 - s)) : a)); ++pc; break; }

    case op::I64Clz: stack.push_back(WasmVal::i64(clz64(pop().asU64()))); ++pc; break;
    case op::I64Ctz: stack.push_back(WasmVal::i64(ctz64(pop().asU64()))); ++pc; break;
    case op::I64Popcnt: stack.push_back(WasmVal::i64(pop64(pop().asU64()))); ++pc; break;
    case op::I64Add: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() + b.asU64())); ++pc; break; }
    case op::I64Sub: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() - b.asU64())); ++pc; break; }
    case op::I64Mul: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() * b.asU64())); ++pc; break; }
    case op::I64DivS: {
      auto b = pop().asI64(), a = pop().asI64();
      if (b == 0 || (a == INT64_MIN && b == -1)) return {false, {}, "trap: integer divide", steps};
      stack.push_back(WasmVal::i64(a / b)); ++pc; break;
    }
    case op::I64DivU: {
      auto b = pop().asU64(), a = pop().asU64();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i64(a / b)); ++pc; break;
    }
    case op::I64RemS: {
      auto b = pop().asI64(), a = pop().asI64();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i64(b == -1 ? 0 : (a % b))); ++pc; break;
    }
    case op::I64RemU: {
      auto b = pop().asU64(), a = pop().asU64();
      if (b == 0) return {false, {}, "trap: integer divide by zero", steps};
      stack.push_back(WasmVal::i64(a % b)); ++pc; break;
    }
    case op::I64And: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() & b.asU64())); ++pc; break; }
    case op::I64Or: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() | b.asU64())); ++pc; break; }
    case op::I64Xor: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() ^ b.asU64())); ++pc; break; }
    case op::I64Shl: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() << (b.asU64() & 63))); ++pc; break; }
    case op::I64ShrS: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asI64() >> (b.asU64() & 63))); ++pc; break; }
    case op::I64ShrU: { auto b = pop(), a = pop(); stack.push_back(WasmVal::i64(a.asU64() >> (b.asU64() & 63))); ++pc; break; }
    case op::I64Rotl: { uint64_t s = pop().asU64() & 63, a = pop().asU64(); stack.push_back(WasmVal::i64(s ? (a << s) | (a >> (64 - s)) : a)); ++pc; break; }
    case op::I64Rotr: { uint64_t s = pop().asU64() & 63, a = pop().asU64(); stack.push_back(WasmVal::i64(s ? (a >> s) | (a << (64 - s)) : a)); ++pc; break; }

    // Floats
    case op::F32Abs: stack.push_back(WasmVal::f32(std::fabs(pop().asF32()))); ++pc; break;
    case op::F32Neg: stack.push_back(WasmVal::f32(-pop().asF32())); ++pc; break;
    case op::F32Ceil: stack.push_back(WasmVal::f32(std::ceil(pop().asF32()))); ++pc; break;
    case op::F32Floor: stack.push_back(WasmVal::f32(std::floor(pop().asF32()))); ++pc; break;
    case op::F32Trunc: stack.push_back(WasmVal::f32(std::trunc(pop().asF32()))); ++pc; break;
    case op::F32Nearest: stack.push_back(WasmVal::f32(wasmNearest(pop().asF32()))); ++pc; break;
    case op::F32Sqrt: stack.push_back(WasmVal::f32(std::sqrt(pop().asF32()))); ++pc; break;
    case op::F32Add: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(a.asF32() + b.asF32())); ++pc; break; }
    case op::F32Sub: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(a.asF32() - b.asF32())); ++pc; break; }
    case op::F32Mul: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(a.asF32() * b.asF32())); ++pc; break; }
    case op::F32Div: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(a.asF32() / b.asF32())); ++pc; break; }
    case op::F32Min: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(wasmMin(a.asF32(), b.asF32()))); ++pc; break; }
    case op::F32Max: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(wasmMax(a.asF32(), b.asF32()))); ++pc; break; }
    case op::F32Copysign: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f32(std::copysign(a.asF32(), b.asF32()))); ++pc; break; }

    case op::F64Abs: stack.push_back(WasmVal::f64(std::fabs(pop().asF64()))); ++pc; break;
    case op::F64Neg: stack.push_back(WasmVal::f64(-pop().asF64())); ++pc; break;
    case op::F64Ceil: stack.push_back(WasmVal::f64(std::ceil(pop().asF64()))); ++pc; break;
    case op::F64Floor: stack.push_back(WasmVal::f64(std::floor(pop().asF64()))); ++pc; break;
    case op::F64Trunc: stack.push_back(WasmVal::f64(std::trunc(pop().asF64()))); ++pc; break;
    case op::F64Nearest: stack.push_back(WasmVal::f64(wasmNearest(pop().asF64()))); ++pc; break;
    case op::F64Sqrt: stack.push_back(WasmVal::f64(std::sqrt(pop().asF64()))); ++pc; break;
    case op::F64Add: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(a.asF64() + b.asF64())); ++pc; break; }
    case op::F64Sub: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(a.asF64() - b.asF64())); ++pc; break; }
    case op::F64Mul: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(a.asF64() * b.asF64())); ++pc; break; }
    case op::F64Div: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(a.asF64() / b.asF64())); ++pc; break; }
    case op::F64Min: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(wasmMin(a.asF64(), b.asF64()))); ++pc; break; }
    case op::F64Max: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(wasmMax(a.asF64(), b.asF64()))); ++pc; break; }
    case op::F64Copysign: { auto b = pop(), a = pop(); stack.push_back(WasmVal::f64(std::copysign(a.asF64(), b.asF64()))); ++pc; break; }

    // Conversions
    case op::I32WrapI64: stack.push_back(WasmVal::i32(static_cast<int32_t>(pop().asU64()))); ++pc; break;
    case op::I64ExtendI32S: stack.push_back(WasmVal::i64(static_cast<int64_t>(pop().asI32()))); ++pc; break;
    case op::I64ExtendI32U: stack.push_back(WasmVal::i64(static_cast<int64_t>(pop().asU32()))); ++pc; break;
    case op::I32Extend8S: stack.push_back(WasmVal::i32(static_cast<int8_t>(pop().asU32()))); ++pc; break;
    case op::I32Extend16S: stack.push_back(WasmVal::i32(static_cast<int16_t>(pop().asU32()))); ++pc; break;
    case op::I64Extend8S: stack.push_back(WasmVal::i64(static_cast<int8_t>(pop().asU64()))); ++pc; break;
    case op::I64Extend16S: stack.push_back(WasmVal::i64(static_cast<int16_t>(pop().asU64()))); ++pc; break;
    case op::I64Extend32S: stack.push_back(WasmVal::i64(static_cast<int32_t>(pop().asU64()))); ++pc; break;
    case op::F32ConvertI32S: stack.push_back(WasmVal::f32(static_cast<float>(pop().asI32()))); ++pc; break;
    case op::F32ConvertI32U: stack.push_back(WasmVal::f32(static_cast<float>(pop().asU32()))); ++pc; break;
    case op::F32ConvertI64S: stack.push_back(WasmVal::f32(static_cast<float>(pop().asI64()))); ++pc; break;
    case op::F32ConvertI64U: stack.push_back(WasmVal::f32(static_cast<float>(pop().asU64()))); ++pc; break;
    case op::F32DemoteF64: stack.push_back(WasmVal::f32(static_cast<float>(pop().asF64()))); ++pc; break;
    case op::F64ConvertI32S: stack.push_back(WasmVal::f64(static_cast<double>(pop().asI32()))); ++pc; break;
    case op::F64ConvertI32U: stack.push_back(WasmVal::f64(static_cast<double>(pop().asU32()))); ++pc; break;
    case op::F64ConvertI64S: stack.push_back(WasmVal::f64(static_cast<double>(pop().asI64()))); ++pc; break;
    case op::F64ConvertI64U: stack.push_back(WasmVal::f64(static_cast<double>(pop().asU64()))); ++pc; break;
    case op::F64PromoteF32: stack.push_back(WasmVal::f64(static_cast<double>(pop().asF32()))); ++pc; break;
    case op::I32ReinterpretF32: stack.push_back({ValType::I32, static_cast<uint32_t>(pop().raw)}); ++pc; break;
    case op::I64ReinterpretF64: stack.push_back({ValType::I64, pop().raw}); ++pc; break;
    case op::F32ReinterpretI32: stack.push_back({ValType::F32, static_cast<uint32_t>(pop().raw)}); ++pc; break;
    case op::F64ReinterpretI64: stack.push_back({ValType::F64, pop().raw}); ++pc; break;
    case op::I32TruncF32S: case op::I32TruncSatF32S: {
      float x = pop().asF32();
      if (std::isnan(x)) { if (ins.opcode == op::I32TruncF32S) return {false, {}, "trap: invalid conversion", steps}; stack.push_back(WasmVal::i32(0)); }
      else if (x >= 2147483648.0f) { if (ins.opcode == op::I32TruncF32S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(INT32_MAX)); }
      else if (x < -2147483648.0f) { if (ins.opcode == op::I32TruncF32S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(INT32_MIN)); }
      else stack.push_back(WasmVal::i32(static_cast<int32_t>(x)));
      ++pc; break;
    }
    case op::I32TruncF64S: case op::I32TruncSatF64S: {
      double x = pop().asF64();
      if (std::isnan(x)) { if (ins.opcode == op::I32TruncF64S) return {false, {}, "trap: invalid conversion", steps}; stack.push_back(WasmVal::i32(0)); }
      else if (x >= 2147483648.0) { if (ins.opcode == op::I32TruncF64S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(INT32_MAX)); }
      else if (x <= -2147483649.0) { if (ins.opcode == op::I32TruncF64S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(INT32_MIN)); }
      else stack.push_back(WasmVal::i32(static_cast<int32_t>(x)));
      ++pc; break;
    }
    case op::I32TruncF32U: case op::I32TruncSatF32U: {
      float x = pop().asF32();
      if (std::isnan(x) || x <= -1.0f) { if (ins.opcode == op::I32TruncF32U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(0)); }
      else if (x >= 4294967296.0f) { if (ins.opcode == op::I32TruncF32U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(static_cast<int32_t>(UINT32_MAX))); }
      else stack.push_back(WasmVal::i32(static_cast<int32_t>(static_cast<uint32_t>(x))));
      ++pc; break;
    }
    case op::I32TruncF64U: case op::I32TruncSatF64U: {
      double x = pop().asF64();
      if (std::isnan(x) || x <= -1.0) { if (ins.opcode == op::I32TruncF64U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(0)); }
      else if (x >= 4294967296.0) { if (ins.opcode == op::I32TruncF64U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i32(static_cast<int32_t>(UINT32_MAX))); }
      else stack.push_back(WasmVal::i32(static_cast<int32_t>(static_cast<uint32_t>(x))));
      ++pc; break;
    }
    case op::I64TruncF32S: case op::I64TruncSatF32S: {
      float x = pop().asF32();
      if (std::isnan(x)) { if (ins.opcode == op::I64TruncF32S) return {false, {}, "trap: invalid conversion", steps}; stack.push_back(WasmVal::i64(0)); }
      else if (x >= 9223372036854775808.0f) { if (ins.opcode == op::I64TruncF32S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(INT64_MAX)); }
      else if (x < -9223372036854775808.0f) { if (ins.opcode == op::I64TruncF32S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(INT64_MIN)); }
      else stack.push_back(WasmVal::i64(static_cast<int64_t>(x)));
      ++pc; break;
    }
    case op::I64TruncF64S: case op::I64TruncSatF64S: {
      double x = pop().asF64();
      if (std::isnan(x)) { if (ins.opcode == op::I64TruncF64S) return {false, {}, "trap: invalid conversion", steps}; stack.push_back(WasmVal::i64(0)); }
      else if (x >= 9223372036854775808.0) { if (ins.opcode == op::I64TruncF64S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(INT64_MAX)); }
      else if (x < -9223372036854775808.0) { if (ins.opcode == op::I64TruncF64S) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(INT64_MIN)); }
      else stack.push_back(WasmVal::i64(static_cast<int64_t>(x)));
      ++pc; break;
    }
    case op::I64TruncF32U: case op::I64TruncSatF32U: {
      float x = pop().asF32();
      if (std::isnan(x) || x <= -1.0f) { if (ins.opcode == op::I64TruncF32U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(0)); }
      else if (x >= 18446744073709551616.0f) { if (ins.opcode == op::I64TruncF32U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(static_cast<int64_t>(UINT64_MAX))); }
      else stack.push_back(WasmVal::i64(static_cast<int64_t>(static_cast<uint64_t>(x))));
      ++pc; break;
    }
    case op::I64TruncF64U: case op::I64TruncSatF64U: {
      double x = pop().asF64();
      if (std::isnan(x) || x <= -1.0) { if (ins.opcode == op::I64TruncF64U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(0)); }
      else if (x >= 18446744073709551616.0) { if (ins.opcode == op::I64TruncF64U) return {false, {}, "trap: overflow", steps}; stack.push_back(WasmVal::i64(static_cast<int64_t>(UINT64_MAX))); }
      else stack.push_back(WasmVal::i64(static_cast<int64_t>(static_cast<uint64_t>(x))));
      ++pc; break;
    }
    default: {
      // 0xFE Threads / Atomics (single-threaded deterministic semantics)
      if ((ins.opcode & 0xFF00u) == op::PrefixFE) {
        uint8_t sub = static_cast<uint8_t>(ins.opcode & 0xFFu);
        if (sub == 0x03) { // atomic.fence
          ++pc;
          break;
        }
        if (sub == 0x00) { // memory.atomic.notify
          (void)pop(); (void)pop();
          stack.push_back(WasmVal::i32(0));
          ++pc;
          break;
        }
        if (sub == 0x01 || sub == 0x02) { // memory.atomic.wait32/64
          (void)pop(); // timeout
          WasmVal exp = pop();
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          size_t sz = (sub == 0x01) ? 4 : 8;
          uint8_t buf[8] = {};
          if (!readBytes(addr, buf, sz))
            return {false, {}, "trap: out-of-bounds atomic.wait", steps};
          uint64_t cur = 0;
          for (size_t i = 0; i < sz; ++i) cur |= static_cast<uint64_t>(buf[i]) << (8 * i);
          uint64_t want = (sub == 0x01) ? exp.asU32() : exp.asU64();
          // Return 1 (not-equal) or 2 (timed-out) deterministically.
          stack.push_back(WasmVal::i32(cur != want ? 1 : 2));
          ++pc;
          break;
        }
        if (sub >= 0x10 && sub <= 0x16) { // atomic.load*
          static const bool kIs64[7] = {false, true, false, false, true, true, true};
          static const size_t kSz[7] = {4, 8, 1, 2, 1, 2, 4};
          unsigned idx = sub - 0x10;
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          uint8_t buf[8] = {};
          if (!readBytes(addr, buf, kSz[idx]))
            return {false, {}, "trap: out-of-bounds atomic.load", steps};
          uint64_t u = 0;
          for (size_t i = 0; i < kSz[idx]; ++i) u |= static_cast<uint64_t>(buf[i]) << (8 * i);
          stack.push_back(kIs64[idx] ? WasmVal::i64(static_cast<int64_t>(u))
                                     : WasmVal::i32(static_cast<int32_t>(u)));
          ++pc;
          break;
        }
        if (sub >= 0x17 && sub <= 0x1D) { // atomic.store*
          static const size_t kSz[7] = {4, 8, 1, 2, 1, 2, 4};
          unsigned idx = sub - 0x17;
          WasmVal v = pop();
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          uint8_t buf[8] = {};
          for (size_t i = 0; i < kSz[idx]; ++i) buf[i] = static_cast<uint8_t>((v.raw >> (8 * i)) & 0xFF);
          if (!writeBytes(addr, {buf, kSz[idx]}))
            return {false, {}, "trap: out-of-bounds atomic.store", steps};
          ++pc;
          break;
        }
        if (sub >= 0x1E && sub <= 0x4E) { // atomic.rmw.*
          static const bool kIs64[7] = {false, true, false, false, true, true, true};
          static const size_t kSz[7] = {4, 8, 1, 2, 1, 2, 4};
          unsigned grp = (sub - 0x1E) / 7;
          unsigned lane = (sub - 0x1E) % 7;
          size_t sz = kSz[lane];
          uint64_t mask = sz == 8 ? ~0ull : ((1ull << (sz * 8)) - 1ull);
          WasmVal rhs = pop();
          WasmVal exp{};
          if (grp == 6) exp = pop();
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          uint8_t buf[8] = {};
          if (!readBytes(addr, buf, sz))
            return {false, {}, "trap: out-of-bounds atomic.rmw", steps};
          uint64_t old = 0;
          for (size_t i = 0; i < sz; ++i) old |= static_cast<uint64_t>(buf[i]) << (8 * i);
          uint64_t nv = old;
          uint64_t rv = rhs.raw & mask;
          switch (grp) {
          case 0: nv = (old + rv) & mask; break;
          case 1: nv = (old - rv) & mask; break;
          case 2: nv = (old & rv) & mask; break;
          case 3: nv = (old | rv) & mask; break;
          case 4: nv = (old ^ rv) & mask; break;
          case 5: nv = rv; break;
          case 6: if (old == (exp.raw & mask)) nv = rv; break;
          }
          for (size_t i = 0; i < sz; ++i) buf[i] = static_cast<uint8_t>((nv >> (8 * i)) & 0xFF);
          if (!writeBytes(addr, {buf, sz}))
            return {false, {}, "trap: out-of-bounds atomic.rmw write", steps};
          stack.push_back(kIs64[lane] ? WasmVal::i64(static_cast<int64_t>(old))
                                      : WasmVal::i32(static_cast<int32_t>(old)));
          ++pc;
          break;
        }
      }
      // Common 0xFD SIMD ops in the interpreter
      if ((ins.opcode & 0xFF00u) == op::PrefixFD && (ins.opcode >> 16) == 0) {
        uint8_t sub = static_cast<uint8_t>(ins.opcode & 0xFFu);
        auto pushVec = [&](const std::array<uint8_t, 16> &a) { stack.push_back(WasmVal::v128(a)); };
        bool handled = true;
        switch (sub) {
        case 0x00: { // v128.load
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          std::array<uint8_t, 16> buf{};
          if (!readBytes(addr, buf.data(), 16))
            return {false, {}, "trap: out-of-bounds v128.load", steps};
          pushVec(buf);
          break;
        }
        case 0x0B: { // v128.store
          WasmVal v = pop();
          uint64_t addr = static_cast<uint64_t>(pop().asU32()) + static_cast<uint64_t>(ins.imm);
          if (!writeBytes(addr, v.vec))
            return {false, {}, "trap: out-of-bounds v128.store", steps};
          break;
        }
        case 0x0C: { // v128.const
          std::array<uint8_t, 16> buf{};
          if (static_cast<size_t>(ins.imm) < fn->v128Imms.size())
            buf = fn->v128Imms[ins.imm];
          pushVec(buf);
          break;
        }
        case 0x0D: { // i8x16.shuffle
          WasmVal b2 = pop(), a2 = pop();
          std::array<uint8_t, 16> out{};
          if (static_cast<size_t>(ins.imm) < fn->v128Imms.size()) {
            const auto &m = fn->v128Imms[ins.imm];
            for (int i = 0; i < 16; ++i)
              out[i] = m[i] < 16 ? a2.vec[m[i]] : b2.vec[m[i] & 15];
          }
          pushVec(out);
          break;
        }
        case 0x0E: { // i8x16.swizzle
          WasmVal idx = pop(), src = pop();
          std::array<uint8_t, 16> out{};
          for (int i = 0; i < 16; ++i)
            out[i] = idx.vec[i] < 16 ? src.vec[idx.vec[i]] : 0;
          pushVec(out);
          break;
        }
        case 0x0F: { // i8x16.splat
          uint8_t v = static_cast<uint8_t>(pop().asU32());
          std::array<uint8_t, 16> out{}; out.fill(v); pushVec(out);
          break;
        }
        case 0x10: { // i16x8.splat
          uint16_t v = static_cast<uint16_t>(pop().asU32());
          std::array<uint8_t, 16> out{};
          for (int i = 0; i < 8; ++i) std::memcpy(out.data() + i * 2, &v, 2);
          pushVec(out);
          break;
        }
        case 0x11: case 0x13: { // i32x4.splat / f32x4.splat
          uint32_t v = pop().asU32();
          std::array<uint8_t, 16> out{};
          for (int i = 0; i < 4; ++i) std::memcpy(out.data() + i * 4, &v, 4);
          pushVec(out);
          break;
        }
        case 0x12: case 0x14: { // i64x2.splat / f64x2.splat
          uint64_t v = pop().asU64();
          std::array<uint8_t, 16> out{};
          std::memcpy(out.data(), &v, 8); std::memcpy(out.data() + 8, &v, 8);
          pushVec(out);
          break;
        }
        case 0x15: case 0x16: { // i8x16.extract_lane_s/u
          WasmVal v = pop();
          uint8_t x = v.vec[ins.imm & 15];
          stack.push_back(WasmVal::i32(sub == 0x15 ? static_cast<int8_t>(x) : x));
          break;
        }
        case 0x17: { // i8x16.replace_lane
          uint8_t s = static_cast<uint8_t>(pop().asU32());
          WasmVal v = pop(); v.vec[ins.imm & 15] = s; pushVec(v.vec);
          break;
        }
        case 0x18: case 0x19: { // i16x8.extract_lane_s/u
          WasmVal v = pop(); uint16_t x = 0;
          std::memcpy(&x, v.vec.data() + (ins.imm & 7) * 2, 2);
          stack.push_back(WasmVal::i32(sub == 0x18 ? static_cast<int16_t>(x) : x));
          break;
        }
        case 0x1A: { // i16x8.replace_lane
          uint16_t s = static_cast<uint16_t>(pop().asU32());
          WasmVal v = pop(); std::memcpy(v.vec.data() + (ins.imm & 7) * 2, &s, 2); pushVec(v.vec);
          break;
        }
        case 0x1B: case 0x1F: { // i32x4 / f32x4 extract_lane
          WasmVal v = pop(); uint32_t x = 0;
          std::memcpy(&x, v.vec.data() + (ins.imm & 3) * 4, 4);
          stack.push_back({sub == 0x1B ? ValType::I32 : ValType::F32, x, {}});
          break;
        }
        case 0x1C: case 0x20: { // i32x4 / f32x4 replace_lane
          uint32_t s = pop().asU32();
          WasmVal v = pop(); std::memcpy(v.vec.data() + (ins.imm & 3) * 4, &s, 4); pushVec(v.vec);
          break;
        }
        case 0x1D: case 0x21: { // i64x2 / f64x2 extract_lane
          WasmVal v = pop(); uint64_t x = 0;
          std::memcpy(&x, v.vec.data() + (ins.imm & 1) * 8, 8);
          stack.push_back({sub == 0x1D ? ValType::I64 : ValType::F64, x, {}});
          break;
        }
        case 0x1E: case 0x22: { // i64x2 / f64x2 replace_lane
          uint64_t s = pop().asU64();
          WasmVal v = pop(); std::memcpy(v.vec.data() + (ins.imm & 1) * 8, &s, 8); pushVec(v.vec);
          break;
        }
        case 0x4D: { WasmVal a = pop(); for (uint8_t &x : a.vec) x = ~x; pushVec(a.vec); break; }
        case 0x4E: { WasmVal b2 = pop(), a = pop(); for (int i = 0; i < 16; ++i) a.vec[i] &= b2.vec[i]; pushVec(a.vec); break; }
        case 0x4F: { WasmVal b2 = pop(), a = pop(); for (int i = 0; i < 16; ++i) a.vec[i] &= ~b2.vec[i]; pushVec(a.vec); break; }
        case 0x50: { WasmVal b2 = pop(), a = pop(); for (int i = 0; i < 16; ++i) a.vec[i] |= b2.vec[i]; pushVec(a.vec); break; }
        case 0x51: { WasmVal b2 = pop(), a = pop(); for (int i = 0; i < 16; ++i) a.vec[i] ^= b2.vec[i]; pushVec(a.vec); break; }
        case 0x52: {
          WasmVal c = pop(), b2 = pop(), a = pop();
          for (int i = 0; i < 16; ++i) a.vec[i] = (a.vec[i] & c.vec[i]) | (b2.vec[i] & ~c.vec[i]);
          pushVec(a.vec);
          break;
        }
        case 0x53: {
          WasmVal a = pop();
          bool any = false;
          for (uint8_t x : a.vec) if (x) any = true;
          stack.push_back(WasmVal::i32(any ? 1 : 0));
          break;
        }
        case 0x6E: case 0x71: { // i8x16 add/sub
          WasmVal b2 = pop(), a = pop();
          for (int i = 0; i < 16; ++i) a.vec[i] = sub == 0x6E ? (a.vec[i] + b2.vec[i]) : (a.vec[i] - b2.vec[i]);
          pushVec(a.vec);
          break;
        }
        case 0xAE: case 0xB1: case 0xB5: { // i32x4 add/sub/mul
          WasmVal b2 = pop(), a = pop();
          for (int i = 0; i < 4; ++i) {
            uint32_t x = 0, y = 0, r = 0;
            std::memcpy(&x, a.vec.data() + i * 4, 4);
            std::memcpy(&y, b2.vec.data() + i * 4, 4);
            r = sub == 0xAE ? (x + y) : sub == 0xB1 ? (x - y) : (x * y);
            std::memcpy(a.vec.data() + i * 4, &r, 4);
          }
          pushVec(a.vec);
          break;
        }
        case 0xCE: case 0xD1: case 0xD5: { // i64x2 add/sub/mul
          WasmVal b2 = pop(), a = pop();
          for (int i = 0; i < 2; ++i) {
            uint64_t x = 0, y = 0, r = 0;
            std::memcpy(&x, a.vec.data() + i * 8, 8);
            std::memcpy(&y, b2.vec.data() + i * 8, 8);
            r = sub == 0xCE ? (x + y) : sub == 0xD1 ? (x - y) : (x * y);
            std::memcpy(a.vec.data() + i * 8, &r, 8);
          }
          pushVec(a.vec);
          break;
        }
        default:
          handled = false;
          break;
        }
        if (handled) {
          ++pc;
          break;
        }
      }
      return {false, {}, llvm::formatv("unmodelled opcode 0x{0:x}", ins.opcode).str(), steps};
    }
    }
  }

  std::vector<WasmVal> out(ft->results.size());
  for (int i = static_cast<int>(ft->results.size()) - 1; i >= 0; --i)
    out[i] = pop();
  return {true, std::move(out), "", steps};
}
