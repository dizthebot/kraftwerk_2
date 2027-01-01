//===- FunctionEmulator.cpp - Run one function in Unicorn -----------------===//

#include "kraftwerk/Service/FunctionEmulator.h"

#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Emu/WideReturns.h"
#include "kraftwerk/Emu/WinEnvironment.h"
#include "kraftwerk/Target/AArch64/Decoder.h"

#include "llvm/MC/MCInstrDesc.h"
#include "llvm/Support/FormatVariadic.h"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::formatv;

namespace {

constexpr uint64_t kPage = 0x1000;
constexpr uint64_t kStackBase = 0x0000700000000000ull;
constexpr uint64_t kStackSize = 0x100000;
// Return address for non-Windows images (a page that is mapped but never
// written, so reaching it means the function returned).
constexpr uint64_t kReturnPage = 0x0000610000000000ull;

const std::pair<const char *, int> kRegs[] = {
    {"rax", UC_X86_REG_RAX}, {"rbx", UC_X86_REG_RBX}, {"rcx", UC_X86_REG_RCX},
    {"rdx", UC_X86_REG_RDX}, {"rsi", UC_X86_REG_RSI}, {"rdi", UC_X86_REG_RDI},
    {"rbp", UC_X86_REG_RBP}, {"rsp", UC_X86_REG_RSP}, {"r8", UC_X86_REG_R8},
    {"r9", UC_X86_REG_R9},   {"r10", UC_X86_REG_R10}, {"r11", UC_X86_REG_R11},
    {"r12", UC_X86_REG_R12}, {"r13", UC_X86_REG_R13}, {"r14", UC_X86_REG_R14},
    {"r15", UC_X86_REG_R15}, {"rip", UC_X86_REG_RIP},
    {"rflags", UC_X86_REG_EFLAGS}};

// The registers reported and settable per architecture: x86-64 above, AArch64
// x0..x30, sp, pc and the condition flags (nzcv).
std::vector<std::pair<std::string, int>> regsFor(bool a64) {
  std::vector<std::pair<std::string, int>> v;
  if (!a64) {
    for (const auto &[n, r] : kRegs)
      v.push_back({n, r});
    return v;
  }
  for (int i = 0; i <= 28; ++i)
    v.push_back({"x" + std::to_string(i), UC_ARM64_REG_X0 + i});
  v.push_back({"x29", UC_ARM64_REG_X29});
  v.push_back({"x30", UC_ARM64_REG_X30});
  v.push_back({"sp", UC_ARM64_REG_SP});
  v.push_back({"pc", UC_ARM64_REG_PC});
  v.push_back({"nzcv", UC_ARM64_REG_NZCV});
  return v;
}

struct Runner {
  const BinaryImage &image;
  const EmulateRequest &req;
  uc_engine *uc = nullptr;
  WideReturns wideReturns;
  std::unique_ptr<WinEnvironment> env;
  EmulateResult res;
  std::map<uint64_t, uint64_t> writes; // addr -> end, merged later
  std::map<uint64_t, unsigned> blockIndex;
  uint64_t retAddr = 0;
  bool a64 = false;
  std::vector<std::pair<std::string, int>> regNames;

  // Dynamic taint (AArch64 only; active when req.taintLen).
  bool taintActive = false;
  std::array<bool, 32> regTaint{}; // x0..x30 = 0..30, sp = 31
  std::set<uint64_t> memTaint;     // tainted byte addresses (capped)
  bool sawTaintedCmp = false;      // a flag-setting op read tainted data
  unsigned taintedCmpCount = 0;    // how many tainted comparisons have retired
  std::set<uint64_t> reportedSinks;
  // Double-fetch: the last read of each address in the shared input region,
  // with the tainted-comparison count at that read.
  struct SharedRead { uint64_t pc = 0; unsigned cmpAt = 0; };
  std::map<uint64_t, SharedRead> sharedReads;
  std::set<std::pair<uint64_t, uint64_t>> reportedFetches;
  // Capacity tracking: buffers whose size was seen being filled (memset), and
  // the current contiguous ascending store run.
  std::map<uint64_t, uint64_t> bufCap; // base -> filled size
  uint64_t runBase = 0, runEnd = 0;    // the current store run [base, end)
  bool runSameVal = true;              // every store in it wrote one byte value
  uint8_t runByte = 0;                 // that byte value
  uint64_t runBufBase = 0, runBufCap = 0; // the filled buffer the run began in
  bool runInBuf = false, runOverflowed = false;
  // The instruction decoded at the last UC_HOOK_CODE, retired at the next one
  // (by then it has executed and its memory hook has fired).
  struct Pending {
    bool valid = false;
    uint64_t pc = 0;
    bool mayLoad = false, mayStore = false, setsFlags = false;
    llvm::SmallVector<int, 4> defGprs, useGprs;
    int storeValueGpr = -1;
    bool memValid = false, memIsWrite = false;
    uint64_t memAddr = 0;
    unsigned memSize = 0;
    unsigned memFires = 0; // memory-hook fires for this instruction (>1: a pair)
  } pend;

  int pcReg() const { return a64 ? UC_ARM64_REG_PC : UC_X86_REG_RIP; }

  Runner(const BinaryImage &img, const EmulateRequest &r) : image(img), req(r) {}
  ~Runner() {
    env.reset();
    if (uc)
      uc_close(uc);
  }

  uint64_t reg(int r) {
    uint64_t v = 0;
    uc_reg_read(uc, r, &v);
    return v;
  }
  void setReg(int r, uint64_t v) { uc_reg_write(uc, r, &v); }

  void stop(const std::string &why, bool returned = false) {
    if (res.stopReason.empty()) {
      res.stopReason = why;
      res.returned = returned;
      res.stoppedAt = reg(pcReg());
    }
    uc_emu_stop(uc);
  }

  bool mapped(uint64_t a) {
    uint8_t b;
    return uc_mem_read(uc, a, &b, 1) == UC_ERR_OK;
  }

  llvm::Error setup() {
    a64 = image.arch() == BinaryImage::Arch::AArch64;
    regNames = regsFor(a64);
    if (uc_open(a64 ? UC_ARCH_ARM64 : UC_ARCH_X86,
                a64 ? UC_MODE_ARM : UC_MODE_64, &uc) != UC_ERR_OK)
      return llvm::createStringError("unicorn init failed");
    // The newest CPU Unicorn models (pointer authentication, LSE atomics,
    // crypto): the firmware signs return addresses (pacia/retaa).
    if (a64 && uc_ctl_set_cpu_model(uc, UC_CPU_ARM64_MAX) != UC_ERR_OK)
      return llvm::createStringError("cannot select the unicorn CPU model");
    std::vector<std::pair<uint64_t, uint64_t>> regions;
    for (const auto &seg : image.segments()) {
      uint64_t lo = seg.addr & ~(kPage - 1);
      uint64_t hi = (seg.addr + seg.bytes.size() + kPage - 1) & ~(kPage - 1);
      if (!regions.empty() && lo <= regions.back().second)
        regions.back().second = std::max(regions.back().second, hi);
      else
        regions.push_back({lo, hi});
    }
    for (auto [lo, hi] : regions)
      if (uc_mem_map(uc, lo, hi - lo, UC_PROT_ALL) != UC_ERR_OK)
        return llvm::createStringError(
            formatv("cannot map the image at {0:x}", lo).str());
    uint64_t base = image.segments().empty()
                        ? 0
                        : image.segments().front().addr & ~0xFFFFull;
    if (base && (regions.empty() || base < regions.front().first))
      uc_mem_map(uc, base, kPage, UC_PROT_READ);
    for (const auto &seg : image.segments())
      uc_mem_write(uc, seg.addr, seg.bytes.data(), seg.bytes.size());
    uc_mem_map(uc, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE);
    uc_mem_map(uc, EmulateRequest::scratch(), EmulateRequest::scratchSize(),
               UC_PROT_READ | UC_PROT_WRITE);

    if (req.windows) {
      env = std::make_unique<WinEnvironment>(
          uc, base, [this](uint64_t a, uint64_t s) {
            return uc_mem_map(uc, a, s, UC_PROT_ALL) == UC_ERR_OK;
          });
      env->onStop = [this](const std::string &why) {
        stop(why, why == "the entry point returned");
      };
      if (req.loader)
        env->adoptThunks(req.loader->thunks);
      env->imageFile = image.sourcePath();
      if (llvm::Error e = env->setup())
        return e;
      setReg(UC_X86_REG_GS_BASE, WinEnvironment::kTeb);
      for (const auto &[slot, name] : image.importSlots()) {
        uint64_t t = env->thunkFor(name);
        uc_mem_write(uc, slot, &t, 8);
      }
      retAddr = WinEnvironment::kExitThunk;
    } else {
      uc_mem_map(uc, kReturnPage, kPage, UC_PROT_ALL);
      retAddr = kReturnPage;
    }

    for (const auto &[addr, bytes] : req.memory) {
      for (uint64_t p = addr & ~(kPage - 1); p < addr + bytes.size(); p += kPage)
        if (!mapped(p))
          uc_mem_map(uc, p, kPage, UC_PROT_READ | UC_PROT_WRITE);
      uc_mem_write(uc, addr, bytes.data(), bytes.size());
    }

    // Restoring a snapshot: write its memory over the mapped image and set its
    // registers, instead of laying out arguments and a fresh stack.
    if (req.restore) {
      for (const auto &[addr, bytes] : req.restore->memory) {
        for (uint64_t p = addr & ~(kPage - 1); p < addr + bytes.size();
             p += kPage)
          if (!mapped(p))
            uc_mem_map(uc, p, kPage, UC_PROT_READ | UC_PROT_WRITE);
        uc_mem_write(uc, addr, bytes.data(), bytes.size());
      }
      for (const auto &[name, v] : req.restore->regs)
        for (auto &[n, r] : regNames)
          if (name == n)
            setReg(r, v);
      // Re-apply the caller's memory over the snapshot, so a fuzzed input
      // region (written before this point) wins over the captured bytes.
      for (const auto &[addr, bytes] : req.memory)
        uc_mem_write(uc, addr, bytes.data(), bytes.size());
    }

    // Arguments and the return address, as right after a call.
    uint64_t sp = kStackBase + kStackSize - 0x2000;
    if (req.restore) {
      // state comes from the snapshot
    } else if (a64) {
      // AAPCS64: integer arguments in x0..x7, the rest on the stack; the
      // return address is in the link register (x30), not on the stack.
      std::vector<uint64_t> stackArgs;
      for (unsigned i = 0; i < req.args.size(); ++i) {
        if (i < 8)
          setReg(UC_ARM64_REG_X0 + i, req.args[i]);
        else
          stackArgs.push_back(req.args[i]);
      }
      sp -= 8 * stackArgs.size();
      sp &= ~15ull;
      for (unsigned i = 0; i < stackArgs.size(); ++i)
        uc_mem_write(uc, sp + 8 * i, &stackArgs[i], 8);
      setReg(UC_ARM64_REG_SP, sp);
      setReg(UC_ARM64_REG_LR, retAddr);
      setReg(UC_ARM64_REG_FP, sp + 0x100);
    } else {
      static const int win64[] = {UC_X86_REG_RCX, UC_X86_REG_RDX,
                                  UC_X86_REG_R8, UC_X86_REG_R9};
      static const int sysv[] = {UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                                 UC_X86_REG_RCX, UC_X86_REG_R8,  UC_X86_REG_R9};
      unsigned nreg = req.windows ? 4 : 6;
      std::vector<uint64_t> stackArgs;
      for (unsigned i = 0; i < req.args.size(); ++i) {
        if (i < nreg)
          setReg(req.windows ? win64[i] : sysv[i], req.args[i]);
        else
          stackArgs.push_back(req.args[i]);
      }
      // Stack: [ret][shadow space (win64)][stack args...], with the slot
      // after the return address 16-byte aligned (rsp = 8 mod 16 at entry).
      uint64_t shadow = req.windows ? 32 : 0;
      sp -= shadow + 8 * stackArgs.size();
      sp &= ~15ull;
      sp -= 8;
      uc_mem_write(uc, sp, &retAddr, 8);
      for (unsigned i = 0; i < stackArgs.size(); ++i)
        uc_mem_write(uc, sp + 8 + shadow + 8 * i, &stackArgs[i], 8);
      setReg(UC_X86_REG_RSP, sp);
      setReg(UC_X86_REG_RBP, sp + 0x100);
      // Threads start with the default MXCSR (round to nearest, all
      // exceptions masked); Unicorn starts with 0, which unmasks them and
      // disagrees with the lifter's FP semantics.
      uint32_t mxcsr = 0x1f80;
      uc_reg_write(uc, UC_X86_REG_MXCSR, &mxcsr);
    }
    for (auto &[rawName, v] : req.regs) {
      std::string name = rawName;
      if (a64) { // common aliases for the link and frame registers
        if (name == "lr")
          name = "x30";
        else if (name == "fp")
          name = "x29";
      }
      bool found = false;
      for (auto &[n, r] : regNames)
        if (name == n) {
          setReg(r, v);
          found = true;
        }
      if (!found)
        return llvm::createStringError("unknown register " + rawName);
    }

    if (!a64) // `ret imm16` correction is x86-only
      wideReturns.attach(uc);
    uc_hook h;
    if (a64) { // satisfy EL2/EL3 system-register access (see onMrs)
      uc_hook_add(uc, &h, UC_HOOK_INSN, (void *)&Runner::onMrs, this, 1, 0,
                  UC_ARM64_INS_MRS);
      uc_hook_add(uc, &h, UC_HOOK_INSN, (void *)&Runner::onMsr, this, 1, 0,
                  UC_ARM64_INS_MSR);
    }
    uc_hook_add(uc, &h, UC_HOOK_BLOCK, (void *)&Runner::onBlock, this, 1, 0);
    uc_hook_add(uc, &h, UC_HOOK_MEM_WRITE, (void *)&Runner::onWrite, this, 1,
                0);
    uc_hook_add(uc, &h,
                UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED,
                (void *)&Runner::onUnmapped, this, 1, 0);
    if (req.snapshotAt) // fires only at this address (begin == end)
      uc_hook_add(uc, &h, UC_HOOK_CODE, (void *)&Runner::onSnapshot, this,
                  req.snapshotAt, req.snapshotAt);

    if (req.taintLen) {
      if (!a64) {
        res.taintUnsupported = true;
      } else {
        taintActive = true;
        markMem(req.taintAddr, req.taintLen); // the input bytes are tainted
        uc_hook_add(uc, &h, UC_HOOK_CODE, (void *)&Runner::onTaintCode, this, 1,
                    0);
        uc_hook_add(uc, &h, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                    (void *)&Runner::onTaintMem, this, 1, 0);
      }
    }
    return llvm::Error::success();
  }

  static void onBlock(uc_engine *, uint64_t addr, uint32_t size, void *self) {
    auto *r = static_cast<Runner *>(self);
    if (r->req.cancel && r->req.cancel->load()) {
      r->stop("cancelled");
      return;
    }
    if (!r->req.windows && addr == kReturnPage) {
      r->stop("returned", true);
      return;
    }
    if (!r->req.trace)
      return;
    auto it = r->blockIndex.find(addr);
    if (it != r->blockIndex.end()) {
      ++r->res.blocks[it->second].second;
      return;
    }
    if (r->res.blocks.size() >= r->req.maxTraceBlocks) {
      r->res.traceTruncated = true;
      return;
    }
    r->blockIndex[addr] = r->res.blocks.size();
    r->res.blocks.push_back({addr, 1});
  }

  static void onWrite(uc_engine *, uc_mem_type, uint64_t addr, int size,
                      int64_t, void *self) {
    auto *r = static_cast<Runner *>(self);
    if (addr >= kStackBase && addr < kStackBase + kStackSize) {
      ++r->res.stackWrites;
      return;
    }
    if (r->writes.size() > 100000)
      return;
    auto &end = r->writes[addr];
    end = std::max(end, addr + uint64_t(size));
  }

  // The firmware runs at EL2; Unicorn runs at EL1, where a read or write of an
  // EL2/EL3 system register (op1 == 4 or 6) raises an unhandled exception.
  // Model such a read as 0 (nothing better is known) and drop such a write, so
  // emulation proceeds; EL0/EL1 registers (op1 0, 3, ...) run as normal.
  static uint32_t onMrs(uc_engine *u, uc_arm64_reg reg,
                        const uc_arm64_cp_reg *cp, void *) {
    if (cp->op1 != 4 && cp->op1 != 6)
      return 0; // accessible at EL1: let Unicorn execute it
    uint64_t v = 0;
    uc_reg_write(u, reg, &v);
    skip(u);
    return 1; // handled
  }
  static uint32_t onMsr(uc_engine *u, uc_arm64_reg, const uc_arm64_cp_reg *cp,
                        void *) {
    if (cp->op1 != 4 && cp->op1 != 6)
      return 0;
    skip(u);
    return 1;
  }
  // Step the program counter past the suppressed instruction (all AArch64
  // instructions are 4 bytes); the hook otherwise loops on it.
  static void skip(uc_engine *u) {
    uint64_t pc = 0;
    uc_reg_read(u, UC_ARM64_REG_PC, &pc);
    pc += 4;
    uc_reg_write(u, UC_ARM64_REG_PC, &pc);
  }

  static bool onUnmapped(uc_engine *, uc_mem_type type, uint64_t addr, int size,
                         int64_t, void *self) {
    auto *r = static_cast<Runner *>(self);
    // A faulting access fires no mapped-memory hook; record it on the pending
    // instruction so the final retire can see a tainted faulting address.
    if (r->taintActive && type != UC_MEM_FETCH_UNMAPPED) {
      r->pend.memValid = true;
      r->pend.memAddr = addr;
      r->pend.memSize = unsigned(size);
      r->pend.memIsWrite = type == UC_MEM_WRITE_UNMAPPED;
    }
    const char *kind = type == UC_MEM_FETCH_UNMAPPED  ? "fetch"
                       : type == UC_MEM_WRITE_UNMAPPED ? "write"
                                                       : "read";
    if (r->res.fault == EmulateResult::FaultKind::None) {
      r->res.fault = type == UC_MEM_FETCH_UNMAPPED ? EmulateResult::FaultKind::Fetch
                     : type == UC_MEM_WRITE_UNMAPPED ? EmulateResult::FaultKind::Write
                                                     : EmulateResult::FaultKind::Read;
      r->res.faultAddr = addr;
    }
    r->stop(formatv("unmapped {0} at {1:x}", kind, addr).str());
    return false;
  }

  static void onSnapshot(uc_engine *, uint64_t addr, uint32_t, void *self) {
    auto *r = static_cast<Runner *>(self);
    if (r->res.snapshot)
      return;
    r->capture(addr);
    r->stop(formatv("snapshot at {0:x}", addr).str());
  }

  // Record the state the handler will read: the full register file, the stack
  // and scratch regions, the memory the caller set up, and every range the run
  // has written so far. The image's code and read-only data are left out (they
  // come back from the image on replay).
  void capture(uint64_t pc) {
    auto snap = std::make_shared<EmuSnapshot>();
    snap->pc = pc;
    for (auto &[n, reg_] : regNames)
      snap->regs.push_back({n, reg(reg_)});
    auto grab = [&](uint64_t a, uint64_t size) {
      std::vector<uint8_t> b(size);
      if (uc_mem_read(uc, a, b.data(), size) == UC_ERR_OK)
        snap->memory.push_back({a, std::move(b)});
    };
    grab(kStackBase, kStackSize);
    grab(EmulateRequest::scratch(), EmulateRequest::scratchSize());
    for (const auto &[a, bytes] : req.memory)
      grab(a, bytes.size());
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    for (auto [a, e] : writes) {
      if (!merged.empty() && a <= merged.back().second)
        merged.back().second = std::max(merged.back().second, e);
      else
        merged.push_back({a, e});
    }
    for (auto [a, e] : merged)
      grab(a, e - a);
    res.snapshot = std::move(snap);
  }

  //===-- Dynamic taint -----------------------------------------------===//

  // The machine-state slot an MC register taints: x0..x30 -> 0..30, sp -> 31;
  // xzr/wzr and vector/pair registers are not tracked (-1).
  static int gprIndex(a64::Decoder &dec, unsigned mcReg) {
    a64::RegRef rr = dec.reg(mcReg);
    if (rr.kind == a64::RegRef::X || rr.kind == a64::RegRef::W)
      return int(rr.idx);
    if (rr.kind == a64::RegRef::SP)
      return 31;
    return -1;
  }

  bool memRangeTainted(uint64_t a, unsigned size) {
    auto it = memTaint.lower_bound(a);
    return it != memTaint.end() && *it < a + size;
  }
  void markMem(uint64_t a, unsigned size) {
    for (unsigned i = 0; i < size && memTaint.size() < (1u << 20); ++i)
      memTaint.insert(a + i);
  }
  void unmarkMem(uint64_t a, unsigned size) {
    for (unsigned i = 0; i < size; ++i)
      memTaint.erase(a + i);
  }

  // Whether [a, a+size) overlaps the attacker's shared input region.
  bool inInput(uint64_t a, unsigned size) const {
    return req.taintLen && a + size > req.taintAddr &&
           a < req.taintAddr + req.taintLen;
  }

  // Whether the `size` bytes just written at `a` are all one value, returning
  // it in `byte`. Reading back what landed in memory (rather than a single
  // store-value register) sees a same-value fill however it was written: an
  // `stp` pair, a zero register (`stp xzr, xzr`), or a narrow `strb`.
  bool memBytesAllEqual(uint64_t a, unsigned size, uint8_t &byte) {
    uint8_t buf[64];
    if (size == 0 || size > sizeof(buf) || uc_mem_read(uc, a, buf, size) != UC_ERR_OK)
      return false;
    byte = buf[0];
    for (unsigned i = 1; i < size; ++i)
      if (buf[i] != byte)
        return false;
    return true;
  }

  // Whether the value a store wrote is tainted -- for a paired store, either
  // half (the second value register is the second register operand).
  bool storeValueTainted(const Pending &p) const {
    if (p.storeValueGpr >= 0 && regTaint[p.storeValueGpr])
      return true;
    if (p.memFires > 1 && p.useGprs.size() >= 2 && regTaint[p.useGprs[1]])
      return true;
    return false;
  }

  // A contiguous same-value run that just ended: if it is long enough to be a
  // buffer clear/fill, remember the buffer's capacity.
  void finishRun() {
    if (runSameVal && runEnd - runBase >= 16)
      bufCap[runBase] = std::max(bufCap[runBase], runEnd - runBase);
    runBase = runEnd = 0;
    runInBuf = runOverflowed = false;
    runSameVal = true;
  }

  // Track a store for capacity/overflow: extend the current run, record a fill
  // when it ends, and flag a store of tainted data past a filled buffer's end.
  void noteStore(const Pending &p) {
    uint64_t a = p.memAddr, end = a + p.memSize;
    uint8_t byte = 0;
    bool sameHere = memBytesAllEqual(a, p.memSize, byte);
    bool valTainted = storeValueTainted(p);
    if (runEnd && a == runEnd) { // extends the run
      runEnd = end;
      runSameVal = runSameVal && sameHere && byte == runByte;
    } else { // a new run
      finishRun();
      runBase = a;
      runEnd = end;
      runByte = byte;
      runSameVal = sameHere;
      // Which already-filled buffer does this run begin inside?
      runInBuf = false;
      auto it = bufCap.upper_bound(a);
      if (it != bufCap.begin()) {
        --it;
        if (a >= it->first && a < it->first + it->second) {
          runInBuf = true;
          runBufBase = it->first;
          runBufCap = it->second;
        }
      }
    }
    // A store of attacker-derived bytes reaching past the buffer the run began
    // in: an overflow (reported once per run).
    if (runInBuf && !runOverflowed && valTainted &&
        end > runBufBase + runBufCap && res.overflows.size() < 64) {
      runOverflowed = true;
      res.overflows.push_back({p.pc, runBufBase, runBufCap, end});
    }
  }

  // Track a read of the shared input region for double-fetch detection.
  void noteSharedRead(const Pending &p) {
    uint64_t a = p.memAddr;
    auto it = sharedReads.find(a);
    if (it == sharedReads.end()) {
      sharedReads[a] = {p.pc, taintedCmpCount};
      return;
    }
    // Re-read of the same shared address after a tainted check ran between the
    // two reads: a time-of-check/time-of-use double fetch.
    if (taintedCmpCount > it->second.cmpAt &&
        reportedFetches.insert({it->second.pc, p.pc}).second &&
        res.doubleFetches.size() < 64)
      res.doubleFetches.push_back({a, it->second.pc, p.pc});
    it->second = {p.pc, taintedCmpCount};
  }

  void decodeInto(Pending &p, uint64_t pc) {
    p = Pending{};
    p.pc = pc;
    uint8_t bytes[4];
    if (uc_mem_read(uc, pc, bytes, 4) != UC_ERR_OK)
      return;
    auto &dec = a64::Decoder::get();
    llvm::MCInst inst;
    if (!dec.decode(bytes, pc, inst))
      return;
    const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
    p.mayLoad = d.mayLoad();
    p.mayStore = d.mayStore();
    unsigned nDefs = d.getNumDefs();
    for (unsigned i = 0; i < inst.getNumOperands(); ++i) {
      const auto &op = inst.getOperand(i);
      if (!op.isReg())
        continue;
      int g = gprIndex(dec, op.getReg());
      if (g < 0)
        continue;
      if (i < nDefs)
        p.defGprs.push_back(g);
      else
        p.useGprs.push_back(g);
    }
    // In a store (no def) the first register operand is the value; the rest
    // form the address.
    if (p.mayStore && !p.useGprs.empty())
      p.storeValueGpr = p.useGprs.front();
    for (llvm::MCPhysReg r : d.implicit_defs())
      if (dec.regName(r) == "NZCV")
        p.setsFlags = true;
    p.valid = true;
  }

  // Apply the taint effect of an instruction that has now executed.
  void retire(Pending &p) {
    if (!p.valid)
      return;
    bool useTainted = false;
    for (int g : p.useGprs)
      if (regTaint[g])
        useTainted = true;

    if (p.memValid && (p.mayLoad || p.mayStore)) {
      bool addrTainted = false, skippedValue = false;
      for (int g : p.useGprs) {
        if (p.mayStore && !skippedValue && g == p.storeValueGpr) {
          skippedValue = true; // the stored value is not part of the address
          continue;
        }
        if (regTaint[g])
          addrTainted = true;
      }
      if (addrTainted && reportedSinks.insert(p.pc).second &&
          res.taintSinks.size() < 256) {
        EmulateResult::TaintSink s;
        s.pc = p.pc;
        s.accessAddr = p.memAddr;
        s.isWrite = p.memIsWrite;
        s.bounded = sawTaintedCmp;
        res.taintSinks.push_back(s);
      }
      // A read of the attacker's shared buffer: track for double-fetch.
      if (p.mayLoad && !p.memIsWrite && inInput(p.memAddr, p.memSize))
        noteSharedRead(p);
      // A store: track buffer fills and overflows past them.
      if (p.mayStore && p.memIsWrite)
        noteStore(p);
    }

    // Propagate into defined registers. For a load/store the loaded value (a
    // def that is not also a use) follows the memory read; a writeback base
    // register (a def that is also a use, as in `ldr x0, [x1], #8`) keeps its
    // taint -- base plus a constant stays as tainted as the base was, not the
    // value. Every other op's defs follow its register uses.
    bool loadTainted =
        p.mayLoad && p.memValid && memRangeTainted(p.memAddr, p.memSize);
    if (p.mayLoad || p.mayStore) {
      for (int g : p.defGprs)
        if (std::find(p.useGprs.begin(), p.useGprs.end(), g) == p.useGprs.end())
          regTaint[g] = loadTainted;
    } else {
      for (int g : p.defGprs)
        regTaint[g] = useTainted;
    }
    // A store carries the value's taint into (or out of) the written bytes.
    if (p.mayStore && p.storeValueGpr >= 0 && p.memValid) {
      if (regTaint[p.storeValueGpr])
        markMem(p.memAddr, p.memSize);
      else
        unmarkMem(p.memAddr, p.memSize);
    }
    if (p.setsFlags && useTainted) {
      sawTaintedCmp = true;
      ++taintedCmpCount;
    }
  }

  static void onTaintCode(uc_engine *, uint64_t pc, uint32_t, void *self) {
    auto *r = static_cast<Runner *>(self);
    r->retire(r->pend);
    r->decodeInto(r->pend, pc);
  }
  static void onTaintMem(uc_engine *, uc_mem_type type, uint64_t addr, int size,
                         int64_t, void *self) {
    auto *r = static_cast<Runner *>(self);
    Pending &p = r->pend;
    bool write = type == UC_MEM_WRITE;
    // A paired store (`stp`) fires the write hook once per 8-byte half. Merge
    // the halves into one contiguous access so a store that spans them -- an
    // `stp`-based memset fill, say -- is seen whole, not as its last half only.
    if (write && p.memValid && p.memIsWrite) {
      uint64_t lo = std::min(p.memAddr, addr);
      uint64_t hi = std::max(p.memAddr + p.memSize, addr + uint64_t(size));
      p.memAddr = lo;
      p.memSize = unsigned(hi - lo);
      ++p.memFires;
      return;
    }
    p.memValid = true;
    p.memAddr = addr;
    p.memSize = unsigned(size);
    p.memIsWrite = write;
    p.memFires = 1;
  }

  void collect() {
    if (taintActive)
      retire(pend); // the last instruction executed
    for (auto &[n, r] : regNames)
      res.regs.push_back({n, reg(r)});
    if (env)
      res.apiLog = env->apiLog;
    // Merge write ranges.
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    for (auto [a, e] : writes) {
      if (!merged.empty() && a <= merged.back().second)
        merged.back().second = std::max(merged.back().second, e);
      else
        merged.push_back({a, e});
    }
    for (auto [a, e] : merged) {
      if (res.writes.size() >= 256)
        break;
      EmulateResult::Write w;
      w.addr = a;
      w.size = e - a;
      w.bytes.resize(std::min<uint64_t>(w.size, 64));
      uc_mem_read(uc, a, w.bytes.data(), w.bytes.size());
      res.writes.push_back(std::move(w));
    }
  }
};

} // namespace

llvm::Expected<EmulateResult>
service::emulateFunction(const BinaryImage &image, const EmulateRequest &req) {
  if (!unicornAvailable())
    return llvm::createStringError(
        "emulation needs the Unicorn runtime library (libunicorn), which was "
        "not found; install it to enable this feature");
  if (image.arch() != BinaryImage::Arch::X86_64 &&
      image.arch() != BinaryImage::Arch::AArch64)
    return llvm::createStringError(
        "the emulator runs x86-64 and AArch64 code only so far");
  Runner r(image, req);
  if (llvm::Error e = r.setup())
    return std::move(e);
  // Restoring: begin at the snapshot's PC unless an address overrides it.
  uint64_t begin = req.addr ? req.addr : (req.restore ? req.restore->pc : 0);
  uc_err err = uc_emu_start(r.uc, begin, req.stopAt, 0, req.maxInstructions);
  if (!r.a64)
    r.wideReturns.finish();
  if (r.res.stopReason.empty()) {
    uint64_t pc = r.reg(r.pcReg());
    if (req.stopAt && pc == req.stopAt)
      r.res.stopReason = formatv("reached {0:x}", req.stopAt).str();
    else if (err != UC_ERR_OK)
      r.res.stopReason = std::string("unicorn: ") + uc_strerror(err);
    else
      r.res.stopReason = "instruction limit";
    r.res.stoppedAt = pc;
  }
  r.collect();
  return std::move(r.res);
}
