//===- Devirtualize.cpp - VM devirtualization by partial evaluation -------===//
//
// A protected function that runs an interpreter over constant bytecode is
// evaluated symbolically from its entry:
//
// - its inputs (argument registers, callee-saved registers, ...) are
//   symbolic: every operation on them is emitted, as itself, into the new
//   body (and folded where an operand is constant);
// - the stack pointer is "entry sp + offset" (Stack), so addresses into the
//   frames of the function and of the interpreter it calls are known
//   exactly; memory there is tracked byte by byte (each byte remembers the
//   emitted value and byte it came from), which is where a VM keeps its
//   context, virtual stack and the arguments it was given;
// - loads from read-only memory at constant addresses are constants: the
//   bytecode, the handler table;
// - direct calls are evaluated inline through their lifted (resolved) IR,
//   and threaded-code indirect jumps (`mach.jump_indirect`) to constant code
//   addresses lift and evaluate handler fragments on demand;
// - branches and switches are decided by constants, or reconvergent diamond
//   branches (junk obfuscation diamonds or straight-line select diamonds)
//   are evaluated on both arms and merged at their common join point;
// - calls (or VM-exit returns) to external imports (IAT/GOT slots or import
//   thunks) are emitted as `mach.call` using the target ABI, with their
//   return values remaining symbolic.
//
// What remains is the computation on the real inputs. Each dispatch through
// a table indexed by a fetched byte becomes a `vm.insn` (vip, opcode,
// handler, dispatcher), bracketed by `vm.enter` / `vm.exit` per interpreter
// run, so the recovered bytecode program is part of the IR.
//
// Exactness: values that are not tracked stop the evaluation (and leave the
// function as it was) instead of being guessed: an unmergeable branch on
// input data, a stack address stored through an unknown address, an unresolved
// indirect jump or call, system calls, the budget. A stack byte no store
// wrote is one `mach.undef`: some value, the same wherever it is read.
//
// Loops: the bytecode is unrolled as it runs. Where a virtual branch on input
// data repeats, the evaluation is done again with a LoopPlan, which merges
// the paths that arrive at the same point of the virtual program; recursive
// virtual code becomes calls of the function it starts (EntryPoint).
//
// Writable globals: stores to constant addresses outside the stack are
// emitted (the side effect stays) and remembered byte by byte, so a later
// load of those bytes is the stored value (bytecode a run-once initializer
// decrypted into a global). A load of writable bytes no store wrote reads
// the memory token, unless the evaluation runs with assumptions: then such
// bytes hold their initial value from the image, and each one is recorded
// (`DevirtualizeStats::assumptions`) and stated with the result. Assumptions
// are only tried when the exact evaluation fails, and stop as soon as a
// store through an unknown address could have changed a global. In that
// retry a store through a pointer the caller passed (an address computed
// from the registers at entry and what is read through them, no image
// address in it: an output buffer) is also taken not to write the image's
// data (DevirtualizeOptions::assumeArgumentsOutsideImage), stated with the
// result.
//
// A VM context in a writable global: some machines keep their registers, the
// virtual stack pointer and flags at constant addresses. Stack addresses
// stored there are remembered as such (Memory::addresses), stores and loads
// on both sides of a diamond are merged, and an address that is one of a few
// slots is a store or load of each (storeToEither). Which slot it is often
// depends on junk; that everything is the same either way shows because
// selects are kept as decision diagrams (see "Decisions").
//
//===----------------------------------------------------------------------===//

#include "ByteMap.h"
#include "CaseSplit.h"
#include "kraftwerk/VM/Devirtualize.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Dialect/Mach/FlagSemantics.h"
#include "kraftwerk/Dialect/VM/VMDialect.h"
#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/ArchState.h"
#include "kraftwerk/Target/Common/Convention.h"
#include "kraftwerk/Target/X86/Lifter.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/IRMapping.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Interfaces/SideEffectInterfaces.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Transforms/Passes.h"
#include <random> // TMPCONC
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/SetOperations.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/KnownBits.h"

#include <fstream>
#include <functional>
#include <list>
#include <map>
#include <unordered_map>
#include <vector>

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::vm;

namespace {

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

/// Memory as the evaluation sees it: the bytes of the stack (entry sp +
/// offset) that stores wrote, and the emitted memory token for the rest.
/// A stack byte: byte `idx` of an emitted value, of a stack address
/// (entry sp + stackOff), of the caller's return address (retAddr), or
/// untracked (none of those).
struct Byte {
  Value v;
  std::optional<int64_t> stackOff;
  int64_t stackOff2 = 0; // when stackScale == 2 (StackSelect): false offset
  int8_t stackScale = 0; // +1: +sp+off, -1: -sp+off, 2: StackSelect(v ? off : off2)
  unsigned idx = 0;
  bool retAddr = false;

  bool operator==(const Byte &o) const {
    return v == o.v && stackOff == o.stackOff && stackOff2 == o.stackOff2 &&
           stackScale == o.stackScale && idx == o.idx && retAddr == o.retAddr;
  }
  bool operator!=(const Byte &o) const { return !(*this == o); }
};
struct PendingStore {
  Value addr;
  Value val;
  Location loc;
};
struct Memory {
  ByteMap<int64_t, Byte> bytes;    // the stack: entry sp + offset
  ByteMap<uint64_t, Byte> globals; // stored at constant addresses
  std::set<uint64_t> addresses;     // where stack addresses were stored there
  std::vector<PendingStore> pendingStores; // deferred stores inside evalDiamond
  bool unknownStore = false;        // a store through an unknown address
  bool externalCall = false;        // an external API call ran
  bool stackEscaped = false;        // a stack pointer escaped to an external call
  int64_t escapedFloor = INT64_MAX; // lowest sp-relative offset visible via token
  Value token;
};
using MemoryPtr = std::shared_ptr<const Memory>;

/// What an IR value is during the evaluation.
struct LV {
  enum Kind { None, Val, Stack, StackSelect, Mem, RetAddr } kind = None;
  Value v;           // Val: emitted value; StackSelect: i1 condition
  int64_t off = 0;   // Stack: scale * entry_sp + off; StackSelect: true offset
  int64_t off2 = 0;  // StackSelect: false offset
  int8_t scale = 1;  // Stack: +1 or -1 (closed under ~x and -x)
  MemoryPtr mem;     // Mem

  static LV val(Value v) { LV l; l.kind = Val; l.v = v; return l; }
  static LV stack(int64_t o, int8_t s = 1) {
    LV l; l.kind = Stack; l.off = o; l.scale = s; return l;
  }
  static LV stackSelect(Value cond, int64_t trueOff, int64_t falseOff) {
    if (trueOff == falseOff)
      return stack(trueOff, 1);
    LV l;
    l.kind = StackSelect;
    l.v = cond;
    l.off = trueOff;
    l.off2 = falseOff;
    return l;
  }
  static LV memory(MemoryPtr m) { LV l; l.kind = Mem; l.mem = std::move(m); return l; }
  static LV retAddr() { LV l; l.kind = RetAddr; return l; }
};

/// The state at the first virtual instruction of a function, in terms of its
/// inputs. Virtual calls enter a function's bytecode there, without its native
/// entry: a state that is this one for other inputs is a call of it.
struct EntryPoint {
  struct Slot {
    enum Kind {
      Any,    // untracked: nothing depends on it
      Opaque, // computed from inputs
      Arg,    // input `arg`, or byte `at` of it
      Const,  // `value`
      Stack,  // entry_sp * scale + at (byte `idx` of it)
      Ret,    // the return address
      Bits,   // bits that are 0 (-1), 1 (-2) or a one-bit input
    } kind = Any;
    unsigned arg = 0, idx = 0;
    int64_t at = 0;
    int8_t scale = 1;
    APInt value;
    SmallVector<int, 8> bits;
  };
  uint64_t function = 0;
  Block *block = nullptr; // the handler
  uint64_t data = 0;      // the position in the bytecode
  std::vector<Slot> regs;
  std::map<int64_t, Slot> bytes;
  // Stored before the first virtual instruction: the constants; else nullopt.
  std::map<uint64_t, std::optional<uint8_t>> globals;
};
/// Parts of that state which differ at a virtual call. They must not matter:
/// the function is evaluated with them untracked.
struct EntryLoss {
  std::set<unsigned> regs;
  std::set<int64_t> bytes;
};

/// What the evaluated body of a function says about calls of it.
struct CallSummary {
  bool pure = false;             // it uses no memory but its own frame
  /// Not pure, but it uses only its own frame and globals at constant
  /// addresses, and stores no stack address there: what the caller knows of
  /// its stack holds after a call, and of the globals it does not store to.
  bool confined = false;
  std::set<uint64_t> writes; // confined: the globals it stores to
  std::set<unsigned> leaks;  // confined: arguments these may hold afterwards
  /// Not pure, but it reads and writes only this many bytes at its first
  /// argument (an API on an object such as a critical section).
  unsigned objectBytes = 0;
  std::set<unsigned> unread;     // inputs it does not read
  std::set<unsigned> preserved;  // registers it returns as they were
  /// It returns a new block of memory (an allocator): apart from the image
  /// and the stack.
  bool allocates = false;
  bool operator==(const CallSummary &o) const {
    return pure == o.pure && confined == o.confined && writes == o.writes &&
           leaks == o.leaks && objectBytes == o.objectBytes &&
           unread == o.unread && preserved == o.preserved &&
           allocates == o.allocates;
  }
};

/// KRAFTWERK_VM_TRACE is set, and not to "rounds": that prints one line for
/// each round and nothing else, so costs no time.
bool tracing() {
  static const bool on = [] {
    const char *what = getenv("KRAFTWERK_VM_TRACE");
    return what && llvm::StringRef(what) != "rounds";
  }();
  return on;
}

/// Where constant data was last read.
struct Position {
  uint64_t data = 0; // by a load narrower than a pointer
  uint64_t code = 0; // by any that is not of the machine's own tables
  // The load (its address) that read `code`, and what `code` was before it.
  uint64_t by = 0, before = 0;
  /// Where in the bytecode this is; 0: no bytecode was read.
  uint64_t at() const { return code ? code : data; }
  /// For where a function enters the machine: `code` is still its caller's
  /// there, or what was read before.
  uint64_t atEntry() const { return data ? data : code; }
  bool operator<(const Position &o) const {
    return std::tie(data, code) < std::tie(o.data, o.code);
  }
  bool operator==(const Position &o) const {
    return data == o.data && code == o.code;
  }
};
/// How virtual loops are kept as loops, learnt over several evaluations.
///
/// Each dispatch is a program point (`Key`: the handler, where the bytecode
/// was last read, the stack layout). A point reached twice becomes a header:
/// a block whose arguments are the parts of the state that differ between the
/// ways in. What differs is only known at the second arrival, so the
/// evaluation is repeated until no arrival finds a new difference (`dirty`).
/// A merged value that a jump turns out to need (a virtual return address)
/// is made part of the key instead (`control`).
struct LoopPlan {
  using Key = std::vector<uint64_t>;
  // The block, `Position::data`, whether it is entered, `Position::code`; the
  // state from here on.
  static constexpr size_t kState = 4;
  struct Slots {
    std::set<unsigned> regs, lostRegs;  // arguments; untracked from here on
    std::set<int64_t> bytes, lostBytes; // of the stack and globals, the same
    // Those among the arguments that may be bits of a stack address.
    std::set<unsigned> addressRegs;
    std::set<int64_t> addressBytes;
    // Bits of the arguments that are not the same on all ways in, by the byte
    // of the stack or of the register; the others keep what is known of them.
    struct Open {
      uint8_t bits = 0;
      unsigned times = 0; // widened
    };
    std::map<std::pair<bool, int64_t>, Open> open;
    std::set<uint64_t> addresses; // globals that may hold stack addresses
    // Arguments that do more than count up from a small number (see
    // `countsUp`), as in `open`.
    std::set<std::pair<bool, int64_t>> wild;
    bool unknownStore = false, externalCall = false, stackEscaped = false;
    int64_t escapedFloor = INT64_MAX;
  };
  using Place = std::pair<uint64_t, uint64_t>; // code, and `Position::at`
  struct Control {
    std::set<unsigned> regs;
    std::set<int64_t> bytes;
    // Those that held an address in the image, as the machine's position in
    // the bytecode: not a number of the program.
    std::set<unsigned> addressRegs;
    std::set<int64_t> addressBytes;
    // Those that held different stack addresses, which are told apart too.
    std::set<int64_t> stackBytes;
    // Of these, those that held ever more: a pointer that walks through the
    // stack, each step of which would be a point of its own.
    std::set<int64_t> walks;
    // Of `bytes`, those that were told apart here and merged behind this
    // before the code that needed them: they stay apart until there.
    std::map<int64_t, std::set<Place>> until;
  };
  std::map<Key, Slots> headers;
  std::map<Key, Control> control; // by the key without control values
  bool dirty = false;

  // Recursion: virtual calls of functions whose entry point is known are
  // emitted as calls.
  struct Callee {
    EntryPoint entry;
    EntryLoss loss;
    bool verified = false; // it does not depend on what `loss` names
    bool evaluated = false;
    CallSummary summary;
    // What its evaluation assumes (`DevirtualizeStats`).
    std::map<uint64_t, uint8_t> assumptions;
    std::vector<std::string> envAssumptions;
  };
  bool probe = false;      // stop at the first virtual instruction
  std::optional<EntryPoint> own;
  EntryLoss ownLoss;
  CallSummary ownSummary; // assumed of its inner calls, checked on the result
  bool calledItself = false;
  std::vector<Callee> callees;
  // Points reached again and again ever deeper in the stack, and the state
  // there at the deepest.
  std::map<std::pair<Block *, Position>, EntryPoint> recursive;
};

/// Loads of constant data that read tables of a machine, not its bytecode: the
/// same few addresses again and again, after ever other data. (A list that is
/// searched each time a machine is entered hides where in the bytecode it is.)
class TableReads {
  struct Load {
    std::set<uint64_t> addresses;
    std::set<std::pair<uint64_t, uint64_t>> after; // address, data before
    bool table = false;
  };
  std::map<uint64_t, Load> loads;

public:
  /// `load` read `at` after `before`: whether it reads a table.
  bool isTable(uint64_t load, uint64_t at, uint64_t before) {
    constexpr size_t kOften = 4, kAtLeast = 8;
    Load &l = loads[load];
    if (l.table)
      return true;
    l.addresses.insert(at);
    l.after.insert({at, before});
    l.table = l.after.size() >= kAtLeast &&
              l.after.size() >= kOften * l.addresses.size();
    if (l.table)
      l.addresses.clear(), l.after.clear();
    return l.table;
  }
  /// Whether `load` goes through data: it read more than one place.
  bool advances(uint64_t load) const {
    auto it = loads.find(load);
    return it != loads.end() && !it->second.table &&
           it->second.addresses.size() > 1;
  }
};

/// The code lifted on the way, shared by all evaluations of a function.
struct LiftedCode {
  TableReads tables;
  OwningOpRef<ModuleOp> module;
  std::map<uint64_t, func::FuncOp> lifted;
  std::map<std::pair<uint64_t, bool>, func::FuncOp> fragments;
  /// Code the evaluation wrote itself, by its address and bytes; lifted from
  /// a copy of the image with them in place.
  std::map<std::tuple<uint64_t, bool, std::vector<uint8_t>>, func::FuncOp>
      written;
  std::optional<BinaryImage> writtenImage;
};

/// Erases stores that are overwritten before anything can read them (a VM
/// context in a global is written all the time), and what was only computed
/// for them. By constant addresses, or (`based`) by an offset from any value:
/// a push of junk and the next one.
void eraseOverwrittenStores(func::FuncOp fn, bool based = false) {
  struct Range {
    Value base; // null: absolute
    int64_t from, to;
  };
  auto rangeOf = [&](Value addr, Type type) -> std::optional<Range> {
    const unsigned bits = type.isIntOrFloat() ? type.getIntOrFloatBitWidth() : 0;
    if (!bits || bits % 8)
      return std::nullopt;
    const int64_t n = bits / 8;
    APInt k;
    uint64_t off = 0;
    while (Operation *def = addr.getDefiningOp()) {
      if (matchPattern(addr, m_ConstantInt(&k))) {
        off += k.getZExtValue();
        return Range{Value(), int64_t(off), int64_t(off) + n};
      }
      if (!based || addr.getType().getIntOrFloatBitWidth() != 64 ||
          !isa<arith::AddIOp, arith::SubIOp>(def) ||
          !matchPattern(def->getOperand(1), m_ConstantInt(&k)))
        break;
      off += isa<arith::AddIOp>(def) ? k.getZExtValue() : -k.getZExtValue();
      addr = def->getOperand(0);
    }
    if (!based)
      return std::nullopt;
    return Range{addr, int64_t(off), int64_t(off) + n};
  };
  for (Block &block : fn.getBody()) {
    // From the last store up: the bytes written after `state` and not read in
    // between, as long as the states follow each other.
    std::map<void *, std::set<int64_t>> overwritten; // by the base
    mach::StoreOp next;
    for (Operation &op : llvm::make_early_inc_range(llvm::reverse(block))) {
      auto store = dyn_cast<mach::StoreOp>(op);
      if (!store) {
        if (isOpTriviallyDead(&op))
          op.erase();
        continue;
      }
      Value state = store.getResult();
      if (!next || next.getMem() != state)
        overwritten.clear();
      for (Operation *user : state.getUsers()) {
        if (user == next)
          continue;
        auto load = dyn_cast<mach::LoadOp>(user);
        auto read = load ? rangeOf(load.getAddr(), load.getType()) : std::nullopt;
        if (!read) {
          overwritten.clear();
          break;
        }
        // Another base may be anywhere.
        void *base = read->base.getAsOpaquePointer();
        std::set<int64_t> rest = std::move(overwritten[base]);
        overwritten.clear();
        rest.erase(rest.lower_bound(read->from), rest.lower_bound(read->to));
        overwritten[base] = std::move(rest);
      }
      auto written = rangeOf(store.getAddr(), store.getValue().getType());
      bool dead = written.has_value();
      if (written)
        for (int64_t at = written->from; at < written->to; ++at)
          dead &= !overwritten[written->base.getAsOpaquePointer()]
                       .insert(at)
                       .second;
      if (dead) {
        state.replaceAllUsesWith(store.getMem());
        store.erase(); // `next` follows the one before now
        continue;
      }
      next = store;
    }
  }
}

/// Lifts a threaded-dispatch handler/fragment on demand, keeping `ret` as
/// `mach.jump_indirect {kraftwerk.ret}` so VM exit returns can dispatch to
/// imports, continuations, or the caller's return address. `down`: the
/// direction flag is set there (LiftOptions::stringsDown).
std::optional<func::FuncOp> liftFragmentNamed(LiftedCode &code,
                                              const BinaryImage &image,
                                              uint64_t addr, bool down,
                                              llvm::StringRef name) {
  x86::LiftOptions lo;
  lo.stubUntranslatable = true;
  lo.retProbes = true;
  lo.maxBlocks = 8;
  lo.stringsDown = down;
  auto f = x86::liftFunction(*code.module, image, addr, name, lo);
  if (failed(f))
    return std::nullopt;
  PassManager pm(code.module->getContext(), func::FuncOp::getOperationName());
  pm.addPass(createCanonicalizerPass());
  pm.addPass(createCSEPass());
  pm.addPass(createCanonicalizerPass());
  (void)pm.run(*f);
  eraseOverwrittenStores(*f, /*based=*/true);
  return *f;
}

std::optional<func::FuncOp> liftFragmentOf(LiftedCode &code,
                                           const BinaryImage &image,
                                           uint64_t addr, bool down = false) {
  if (auto it = code.fragments.find({addr, down}); it != code.fragments.end())
    return it->second;
  auto f = liftFragmentNamed(
      code, image, addr, down,
      llvm::formatv("frag_{0:x}{1}", addr, down ? "_down" : "").str());
  if (f)
    code.fragments[{addr, down}] = *f;
  return f;
}

/// The fragment at `addr` of code the evaluation wrote there itself: `bytes`
/// (what it stored from `addr` on) in a copy of the image, with what the
/// copy had there before put back after.
std::optional<func::FuncOp> liftWrittenFragment(LiftedCode &code,
                                                const BinaryImage &image,
                                                uint64_t addr, bool down,
                                                std::vector<uint8_t> bytes) {
  auto key = std::make_tuple(addr, down, bytes);
  if (auto it = code.written.find(key); it != code.written.end())
    return it->second;
  if (!code.writtenImage)
    code.writtenImage.emplace(image);
  BinaryImage &copy = *code.writtenImage;
  std::vector<uint8_t> before = copy.bytesAt(addr).take_front(bytes.size());
  if (before.size() != bytes.size())
    return std::nullopt;
  copy.writeBytes(addr, bytes);
  auto f = liftFragmentNamed(code, copy, addr, down,
                             llvm::formatv("frag_{0:x}_written{1}{2}", addr,
                                           code.written.size(),
                                           down ? "_down" : "")
                                 .str());
  copy.writeBytes(addr, before);
  if (f)
    code.written[std::move(key)] = *f;
  return f;
}

/// KRAFTWERK_VM_PLAN=FILE: what the loop plan has learnt is kept there after
/// each round, and a later run starts from it (to look at the last rounds of
/// a function without the ones before). Not what it knows of recursion.
/// Program points are blocks of lifted code: written as the address, the
/// bytes if the evaluation wrote the code itself, and the block's number.
void savePlan(const char *file, const LoopPlan &plan, const LiftedCode &code) {
  std::map<uint64_t, std::string> names;
  auto name = [&](func::FuncOp f, uint64_t addr, bool down,
                  ArrayRef<uint8_t> bytes) {
    for (auto [i, block] : llvm::enumerate(f.getBody()))
      names[uint64_t(reinterpret_cast<uintptr_t>(&block))] =
          llvm::formatv("{0} {1} {2} {3}", addr, int(down), i,
                        bytes.empty() ? "-" : llvm::toHex(bytes))
              .str();
  };
  for (const auto &[at, f] : code.fragments)
    name(f, at.first, at.second, {});
  for (const auto &[at, f] : code.written)
    name(f, std::get<0>(at), std::get<1>(at), std::get<2>(at));
  std::error_code ec;
  llvm::raw_fd_ostream os(file, ec);
  if (ec)
    return;
  auto list = [&](const auto &of) {
    os << " " << of.size();
    for (auto x : of)
      os << " " << x;
  };
  auto key = [&](char kind, const LoopPlan::Key &k) {
    auto it = names.find(k[0]);
    if (it == names.end())
      return false;
    os << kind << " " << it->second;
    list(ArrayRef(k).drop_front());
    return true;
  };
  for (const auto &[k, h] : plan.headers) {
    if (!key('H', k))
      continue;
    list(h.regs), list(h.lostRegs), list(h.bytes), list(h.lostBytes);
    list(h.addressRegs), list(h.addressBytes), list(h.addresses);
    os << " " << h.wild.size();
    for (const auto &[reg, at] : h.wild)
      os << " " << int(reg) << " " << at;
    os << " " << h.open.size();
    for (const auto &[at, open] : h.open)
      os << " " << int(at.first) << " " << at.second << " " << int(open.bits)
         << " " << open.times;
    os << " " << int(h.unknownStore) << " " << int(h.externalCall) << " "
       << int(h.stackEscaped) << " " << h.escapedFloor << "\n";
  }
  for (const auto &[k, c] : plan.control)
    if (key('C', k)) {
      list(c.regs), list(c.bytes);
      list(c.addressRegs), list(c.addressBytes);
      list(c.stackBytes), list(c.walks);
      os << " " << c.until.size();
      for (const auto &[at, places] : c.until) {
        os << " " << at << " " << places.size();
        for (const auto &[in, data] : places)
          os << " " << in << " " << data;
      }
      os << "\n";
    }
}

void loadPlan(const char *file, LoopPlan &plan, LiftedCode &code,
              const BinaryImage &image) {
  std::ifstream is(file);
  char kind;
  while (is >> kind) {
    uint64_t addr;
    int down;
    size_t index, n;
    std::string hex, bytes;
    is >> addr >> down >> index >> hex;
    if (hex != "-")
      bytes = llvm::fromHex(hex);
    auto f = hex == "-" ? liftFragmentOf(code, image, addr, down)
                        : liftWrittenFragment(code, image, addr, down,
                                              {bytes.begin(), bytes.end()});
    auto list = [&](auto insert) {
      is >> n;
      for (size_t i = 0; i < n && is; ++i) {
        std::string x; // signed or not
        is >> x;
        insert(x[0] == '-' ? uint64_t(std::stoll(x)) : std::stoull(x));
      }
    };
    auto set = [&](auto &of) {
      list([&](uint64_t x) {
        of.insert(typename std::decay_t<decltype(of)>::value_type(x));
      });
    };
    LoopPlan::Key key{0};
    list([&](uint64_t x) { key.push_back(x); });
    const bool known = f && index < f->getBody().getBlocks().size();
    if (known)
      key[0] = uint64_t(reinterpret_cast<uintptr_t>(
          &*std::next(f->getBody().begin(), index)));
    if (kind == 'C') {
      LoopPlan::Control c;
      set(c.regs), set(c.bytes);
      set(c.addressRegs), set(c.addressBytes);
      set(c.stackBytes), set(c.walks);
      is >> n;
      for (size_t i = 0; i < n && is; ++i) {
        int64_t at;
        size_t places;
        is >> at >> places;
        for (size_t j = 0; j < places && is; ++j) {
          LoopPlan::Place place;
          is >> place.first >> place.second;
          c.until[at].insert(place);
        }
      }
      if (known)
        plan.control[key] = c;
      continue;
    }
    LoopPlan::Slots h;
    set(h.regs), set(h.lostRegs), set(h.bytes), set(h.lostBytes);
    set(h.addressRegs), set(h.addressBytes), set(h.addresses);
    is >> n;
    for (size_t i = 0; i < n && is; ++i) {
      int reg;
      int64_t at;
      is >> reg >> at;
      h.wild.insert({reg != 0, at});
    }
    is >> n;
    for (size_t i = 0; i < n && is; ++i) {
      int reg, bits;
      int64_t at;
      LoopPlan::Slots::Open open;
      is >> reg >> at >> bits >> open.times;
      open.bits = uint8_t(bits);
      h.open[{reg != 0, at}] = open;
    }
    is >> h.unknownStore >> h.externalCall >> h.stackEscaped >> h.escapedFloor;
    if (known)
      plan.headers[key] = h;
  }
}

struct ImportTarget {
  Value targetVal; // SSA value passed to mach.call
  std::string name;
  uint64_t key = 0; // IAT slot or thunk address (for diamond matching)
  CallSummary summary;
};

/// What is known of an import ("dll!name"): Windows APIs that read and
/// write none of the program's memory (only the system's own state, such as
/// the thread's last error or TLS slots) are pure: the frame and the globals
/// stay known across them, even with addresses in the frame escaped. The
/// critical section APIs touch only the CRITICAL_SECTION their argument
/// points to (40 bytes, 24 in 32-bit code). Heap and page allocators write
/// only the heap (their blocks and its bookkeeping), never the stack or the
/// image, so they count as pure too; the blocks they return are apart from
/// both (`allocates`).
CallSummary importSummary(llvm::StringRef name, unsigned pointerBytes) {
  static const std::set<std::string> pure = {
      "GetLastError",        "SetLastError",     "GetTickCount",
      "GetTickCount64",      "GetCurrentProcess", "GetCurrentProcessId",
      "GetCurrentThread",    "GetCurrentThreadId", "IsDebuggerPresent",
      "GetVersion",          "GetProcessHeap",   "TlsGetValue",
      "TlsSetValue",         "FlsGetValue",      "FlsSetValue",
      "Sleep",               "SwitchToThread",   "GetACP",
      "GetOEMCP",
      // Allocators: the heap only.
      "HeapAlloc",           "HeapReAlloc",      "HeapFree",
      "HeapSize",            "RtlAllocateHeap",  "RtlReAllocateHeap",
      "RtlFreeHeap",         "RtlSizeHeap",      "LocalAlloc",
      "LocalReAlloc",        "LocalFree",        "GlobalAlloc",
      "GlobalReAlloc",       "GlobalFree",       "VirtualAlloc",
      "VirtualFree"};
  static const std::set<std::string> criticalSection = {
      "EnterCriticalSection", "LeaveCriticalSection",
      "TryEnterCriticalSection", "InitializeCriticalSection",
      "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
      "DeleteCriticalSection"};
  std::string fn = name.contains('!') ? name.rsplit('!').second.str()
                                      : name.str();
  static const std::set<std::string> allocators = {
      "HeapAlloc",   "HeapReAlloc",   "RtlAllocateHeap", "RtlReAllocateHeap",
      "LocalAlloc",  "LocalReAlloc",  "GlobalAlloc",     "GlobalReAlloc",
      "VirtualAlloc"};
  CallSummary out;
  out.pure = pure.count(fn) != 0;
  out.allocates = allocators.count(fn) != 0;
  if (criticalSection.count(fn))
    out.objectBytes = pointerBytes == 8 ? 40 : 24;
  return out;
}

/// The address that lies `at` in the stack at `e`, where a function's first
/// virtual instruction is, if it says which function that is: the function's
/// own, or one in the code (`isCode`) that was pushed on the way there, as the
/// return address of the call that entered the machine.
std::optional<uint64_t>
identityAt(const EntryPoint &e, int64_t at, int64_t sp,
           const common::ArchInfo &arch,
           llvm::function_ref<bool(uint64_t)> isCode) {
  uint64_t address = 0;
  for (unsigned i = 0; i < arch.pointerBytes; ++i) {
    auto it = e.bytes.find(at + i);
    if (it == e.bytes.end() || it->second.kind != EntryPoint::Slot::Const)
      return std::nullopt;
    address |= it->second.value.getZExtValue() << (i * 8);
  }
  if (address == e.function || (at >= sp && at < 0 && isCode(address)))
    return address;
  return std::nullopt;
}

/// Whether the state `at` a point where a call of the function `e` could enter
/// has another address where that one has what says which function it is.
bool ofAnother(const EntryPoint &e, const EntryPoint &at,
               const common::ArchInfo &arch,
               llvm::function_ref<bool(uint64_t)> isCode) {
  using Slot = EntryPoint::Slot;
  if (at.regs.size() != e.regs.size())
    return false;
  const Slot &sp = e.regs[arch.spIdx], &spNow = at.regs[arch.spIdx];
  if (sp.kind != Slot::Stack || spNow.kind != Slot::Stack)
    return false;
  for (auto [slot, now] : llvm::zip(e.regs, at.regs))
    if (slot.kind == Slot::Const && slot.value == e.function &&
        now.kind == Slot::Const && now.value != slot.value)
      return true;
  for (auto &[from, first] : e.bytes) {
    auto own = identityAt(e, from, sp.at, arch, isCode);
    if (!own)
      continue;
    uint64_t other = 0;
    bool known = true;
    for (unsigned i = 0; i < arch.pointerBytes && known; ++i) {
      auto now = at.bytes.find(from + i + spNow.at - sp.at);
      known = now != at.bytes.end() && now->second.kind == Slot::Const;
      if (known)
        other |= now->second.value.getZExtValue() << (i * 8);
    }
    if (known && other != *own && (*own == e.function || isCode(other)))
      return true;
  }
  return false;
}

class Evaluator {
public:
  /// Globals that were stored to before a virtual call, and what (if known).
  struct AtCalls {
    std::map<uint64_t, std::optional<uint8_t>> stored; // a constant or not
    bool forgot = false; // stores to addresses that are not known
  };
  std::map<uint64_t, AtCalls> calls; // by function; 0: of itself
  /// Whether memory a call enters a function with has its initial value `was`
  /// at `at`, as the evaluation of the function assumes.
  bool holdsAtCalls(const AtCalls &of, uint64_t at, uint8_t was) const {
    auto it = of.stored.find(at);
    const bool holds = it != of.stored.end()
                           ? it->second == was
                           : !of.forgot || image.isExecutable(at) ||
                                 isLoaderHeap(at);
    if (!holds && tracing())
      llvm::errs() << "vm-call changes " << llvm::utohexstr(at) << " from "
                   << unsigned(was) << " to "
                   << (it != of.stored.end() && it->second
                           ? std::to_string(*it->second)
                           : "something unknown")
                   << "\n";
    return holds;
  }

  Evaluator(const BinaryImage &image, const common::ArchInfo *arch,
            const DevirtualizeOptions &opts, DevirtualizeStats &stats,
            OpBuilder &b, Value entrySp, Value entryMem, bool assume,
            bool flat, LiftedCode &code, LoopPlan *plan)
      : image(image), arch(arch), opts(opts), stats(stats), b(b),
        entrySp(entrySp), entryMem(entryMem), assume(assume), flat(flat),
        code(code), callees(code.module), lifted(code.lifted), plan(plan) {
    for (const auto &seg : image.segments())
      if (seg.name == ".loader_heap")
        loaderHeapRanges.push_back({seg.addr, seg.addr + seg.bytes.size()});
  }

  /// An integer SSA value that can take at most two constant values:
  /// either a single constant (`!cond`), or `cond ? cTrue : cFalse`.
  struct TwoValued {
    Value cond; // null => single constant cFalse
    APInt cTrue;
    APInt cFalse;
  };

  /// Evaluates the top-level function `f` into `out`, emitting multi-block CFG
  /// (`cf.cond_br` + `func.return`) whenever control flow splits on input data
  /// (either native branches or virtual conditional branches).
  bool runTop(func::FuncOp f, func::FuncOp out, ArrayRef<LV> args,
              uint64_t entry) {
    rootEntry = entry;
    struct Task {
      Block *outBlk;
      Block *blk;
      unsigned startOpIdx;
      DenseMap<Value, LV> env;
      Frame frame;
      std::optional<std::pair<uint64_t, uint64_t>> fetch;
      Position data = {};
      bool dispatched = false; // at the start of the code a jump went to
      PathFacts facts = {};    // what the branches taken to here decided
      int path = -1;           // the last arrival on the way here
      int64_t length = 0;      // operations on the way here
      CarriedSlots carried = {};
      LoopPlan::Place place = {};
    };

    DenseMap<Value, LV> initEnv;
    Block *entrySrc = &f.front();
    for (auto [arg, lv] : llvm::zip(entrySrc->getArguments(), args))
      initEnv[arg] = lv;

    std::vector<Task> worklist;
    worklist.push_back(Task{&out.front(), entrySrc, 0, std::move(initEnv),
                            Frame{entry, false, 0}, std::nullopt});

    const unsigned kMaxSplits = plan && !plan->probe ? 4096 : 64;
    // How often each virtual branch split (its code and where the bytecode
    // was last read). One that keeps doing so is a loop or a recursion whose count
    // is up to the inputs: unrolling it does not end.
    constexpr unsigned kMaxSiteSplits = 8;
    std::map<std::pair<uint64_t, uint64_t>, unsigned> siteSplits;
    auto keepsSplitting = [&](Location loc) {
      auto at = addrOf(loc);
      if (plan || !at)
        return false;
      unsigned n = ++siteSplits[{*at, lastData.at()}];
      mostSplits = std::max(mostSplits, n);
      if (n <= kMaxSiteSplits)
        return false;
      failAt("a virtual loop or recursion that depends on input data", loc);
      unrolled = true;
      return true;
    };

    auto forkOnCond = [&](Location loc, Value cond, Task &cur,
                          unsigned resumeOpIdx, Block *trueSrc,
                          const SmallVector<LV> *trueArgs, Block *falseSrc,
                          const SmallVector<LV> *falseArgs,
                          Value decided = Value(),
                          const TwoValued *values = nullptr) -> bool {
      auto makeTask = [&](Block *dstOut, Block *srcBlk,
                          const SmallVector<LV> *srcArgs, bool val) {
        b.setInsertionPointToEnd(dstOut);
        CondSubst sub(*this, cond, val, loc);
        // What the fork is about has a value now, however it was computed.
        if (decided)
          sub.memo[decided] = constant(val ? values->cTrue : values->cFalse, loc);
        // Blocks also use values of the blocks that dominate them.
        DenseMap<Value, LV> nextEnv;
        for (auto &[k, lv] : cur.env)
          nextEnv[k] = sub.substLV(lv);
        if (srcArgs)
          for (auto [a, lv] : llvm::zip(srcBlk->getArguments(), *srcArgs))
            nextEnv[a] = sub.substLV(lv);
        return Task{dstOut, srcBlk, srcArgs ? 0u : resumeOpIdx,
                    std::move(nextEnv), cur.frame, cur.fetch, lastData,
                    false, withFact(cond, val), onPath, wayLength(), carried,
                    lastPlace};
      };
      // A condition the path decides (junk on the stack pointer's alignment,
      // or a test a branch taken to here made): only that way.
      if (auto known = decidedOnPath(cond, loc)) {
        Block *only = out.addBlock();
        cf::BranchOp::create(b, loc, only);
        worklist.push_back(*known
                               ? makeTask(only, trueSrc, trueArgs, true)
                               : makeTask(only, falseSrc, falseArgs, false));
        return true;
      }
      if (keepsSplitting(loc))
        return false;
      // A machine that is entered for each instruction runs its whole entry
      // code on each way: unrolling it is given up early (the loop plan, which
      // merges the ways, comes next).
      constexpr unsigned kMaxExitedSplits = 16;
      // No ways met at any point yet: a loop of the program that is not gone
      // through as points (`flat`) does not end either.
      constexpr unsigned kMaxUnmerged = 512;
      const unsigned most =
          cur.frame.exited && !plan ? kMaxExitedSplits
          : plan && headers.empty() && plan->headers.empty()
              ? std::min(kMaxUnmerged, kMaxSplits)
              : kMaxSplits;
      if (++splits > most) {
        unrolled = true;
        failAt(llvm::formatv("more than {0} virtual branches", most).str(),
               loc);
        return false;
      }
      traceValue((addrOf(loc) ? llvm::formatv("fork at {0:x} on", *addrOf(loc)).str()
                              : std::string("fork on"))
                     .c_str(),
                 LV::val(cond));
      Block *trueBB = out.addBlock();
      Block *falseBB = out.addBlock();
      cf::CondBranchOp::create(b, loc, cond, trueBB, falseBB);


      Task fTask = makeTask(falseBB, falseSrc, falseArgs, false);
      Task tTask = makeTask(trueBB, trueSrc, trueArgs, true);
      worklist.push_back(std::move(fTask));
      worklist.push_back(std::move(tTask));
      return true;
    };

    // With a loop plan, the ways are gone along about equally far: a loop is
    // back at its header, and may turn out to need another argument, before
    // the ways out of it have gone through the rest of the function, which is
    // evaluated again then.
    const bool shortestFirst = plan && !plan->probe;
    constexpr int64_t kAhead = 2000;

    // Evaluates one way until it ends, forks or is far ahead; false: a failure.
    auto runTask = [&](Task task) -> bool {
      b.setInsertionPointToEnd(task.outBlk);
      lastFetch = task.fetch;
      lastData = task.data;
      pathFacts = task.facts;
      onPath = task.path;
      wayFrom = int64_t(stats.evaluated) - task.length;
      carried = task.carried;
      lastPlace = task.place;
      // (What is in the block already is held by others, too.)
      Emitted emitted{task.outBlk,
                      task.outBlk->empty() ? nullptr : &task.outBlk->back()};

      while (true) {
        pendingSplit = Value();
        const bool dispatched = std::exchange(task.dispatched, false);
        if (dispatched && stats.evaluated >= eraseAfter())
          eraseUnused(emitted, task.env);
        if (dispatched && shortestFirst &&
            llvm::any_of(worklist, [&](const Task &other) {
              return other.length + kAhead < wayLength();
            })) {
          worklist.push_back(Task{b.getInsertionBlock(), task.blk, 0,
                                  std::move(task.env), task.frame, lastFetch,
                                  lastData, /*dispatched=*/true, pathFacts,
                                  onPath, wayLength(), carried, lastPlace});
          break;
        }
        const bool goesOn = !dispatched || !plan ||
                            enterPoint(out, task.blk, task.env, task.frame);
        if (dispatched && goesOn)
          emitted.startAt(b.getInsertionBlock(), arch->memIdx, task.env,
                          task.blk);
        if (!goesOn) {
          if (pendingSplit) {
            task.fetch = lastFetch;
            const size_t before = worklist.size();
            if (!forkOnCond(task.blk->getParentOp()->getLoc(), pendingSplit,
                            task, 0, task.blk, nullptr, task.blk, nullptr,
                            pendingValue, &pendingValues)) {
              allowSplit = false;
              return false;
            }
            for (size_t i = before; i < worklist.size(); ++i)
              worklist[i].dispatched = true;
            break;
          }
          if (failure.empty())
            break;
          allowSplit = false;
          return false;
        }
        bool splitTriggered = false, entered = false;
        unsigned opIdx = 0;
        for (Operation &op : task.blk->without_terminator()) {
          if (opIdx < task.startOpIdx) {
            ++opIdx;
            continue;
          }
          pendingSplit = Value();
          if (!evalOp(op, task.env, task.frame, /*depth=*/0)) {
            if (pendingCall) {
              // Flat calls: the callee's code goes on in this frame.
              auto [target, state] = std::move(*pendingCall);
              pendingCall.reset();
              auto frag = liftFragment(target, task.frame.down,
                                       state[arch->memIdx]);
              if (!frag) {
                failAt(llvm::formatv("a call to {0:x} that cannot be lifted",
                                     target)
                           .str(),
                       op.getLoc());
                allowSplit = false;
                return false;
              }
              task.env.clear();
              task.blk = &frag->front();
              for (auto [arg, lv] :
                   llvm::zip(task.blk->getArguments(), state))
                task.env[arg] = lv;
              task.startOpIdx = 0;
              entered = true;
              break;
            }
            if (pendingSplit) {
              task.fetch = lastFetch;
              if (!forkOnCond(op.getLoc(), pendingSplit, task, opIdx, task.blk,
                              nullptr, task.blk, nullptr, pendingValue, &pendingValues)) {
                allowSplit = false;
                return false;
              }
              splitTriggered = true;
              break;
            }
            allowSplit = false;
            return false;
          }
          traceLost(op, task.env);
          ++opIdx;
        }
        if (splitTriggered)
          break;
        if (entered)
          continue;

        task.fetch = lastFetch;
        Operation *term = task.blk->getTerminator();
        if (auto ret = dyn_cast<func::ReturnOp>(term)) {
          SmallVector<LV> outVals;
          for (Value v : ret.getOperands())
            outVals.push_back(valueIn(task.env, v));
          if (task.frame.entered)
            emitVMExit(term->getLoc(), task.frame);
          if (!emitReturn(term->getLoc(), outVals)) {
            allowSplit = false;
            return false;
          }
          break;
        }

        Block *next = nullptr;
        SmallVector<LV> nextVals;
        if (auto br = dyn_cast<cf::BranchOp>(term)) {
          next = br.getDest();
          for (Value v : br.getDestOperands())
            nextVals.push_back(valueIn(task.env, v));
        } else if (auto cbr = dyn_cast<cf::CondBranchOp>(term)) {
          LV condLV = valueIn(task.env, cbr.getCondition());
          auto c = constOf(condLV);
          if (!c && condLV.kind == LV::Val && !containsUntracked(condLV.v) &&
              opts.resolve.proveCondition) {
            if (auto proven = opts.resolve.proveCondition(condLV.v))
              c = APInt(1, *proven ? 1 : 0);
          }
          if (c) {
            bool taken = !c->isZero();
            next = taken ? cbr.getTrueDest() : cbr.getFalseDest();
            auto ops =
                taken ? cbr.getTrueDestOperands() : cbr.getFalseDestOperands();
            for (Value v : ops)
              nextVals.push_back(valueIn(task.env, v));
          } else {
            Value condVal =
                (condLV.kind == LV::Val && !containsUntracked(condLV.v))
                    ? condLV.v
                    : Value();
            auto merged = evalDiamond(cbr, condVal, task.env, task.frame, 0);
            if (!merged)
              merged = evalWeb(cbr, condVal, task.env, task.frame, 0);
            if (merged) {
              if (merged->kind == DiamondMerge::Block) {
                next = merged->blk;
                nextVals = std::move(merged->vals);
              } else if (merged->kind == DiamondMerge::Return) {
                if (task.frame.entered)
                  emitVMExit(merged->loc, task.frame);
                if (!emitReturn(merged->loc, merged->vals)) {
                  allowSplit = false;
                  return false;
                }
                break;
              } else {
                if (merged->target.kind == LV::Val && !constOf(merged->target) &&
                    !containsUntracked(merged->target.v) &&
                    !matchImportTarget(merged->target)) {
                  if (auto tv = matchTwoValued(merged->target.v, merged->loc);
                      tv && tv->cond && !containsUntracked(tv->cond) &&
                      tv->cTrue != tv->cFalse) {
                    const auto known = decidedOnPath(tv->cond, merged->loc);
                    if (!known && keepsSplitting(merged->loc)) {
                      allowSplit = false;
                      return false;
                    }
                    if (!known && ++splits > kMaxSplits) {
                      unrolled = true;
                      failAt("too many virtual branches", merged->loc);
                      allowSplit = false;
                      return false;
                    }
                    Block *trueBB = out.addBlock();
                    Block *falseBB = known ? trueBB : out.addBlock();
                    if (known)
                      cf::BranchOp::create(b, merged->loc, trueBB);
                    else
                      cf::CondBranchOp::create(b, merged->loc, tv->cond, trueBB,
                                               falseBB);
                    auto pushArm = [&](Block *dstOut, bool val,
                                       const APInt &dstPc) -> bool {
                      b.setInsertionPointToEnd(dstOut);
                      CondSubst sub(*this, tv->cond, val, merged->loc);
                      SmallVector<LV> armVals;
                      armVals.reserve(merged->vals.size());
                      for (const LV &lv : merged->vals)
                        armVals.push_back(sub.substLV(lv));
                      Frame armFrame = task.frame;
                      DenseMap<Value, LV> armEnv;
                      Block *armBlk = nullptr;
                      LV armTgt = LV::val(constant(dstPc, merged->loc));
                      lastFetch = task.fetch;
                      auto jumped = handleIndirectJump(
                          merged->loc, merged->isRet, armTgt, armVals, armFrame,
                          armEnv, armBlk);
                      if (jumped == JumpOutcome::Failed)
                        return false;
                      if (jumped == JumpOutcome::Returned)
                        return emitReturn(merged->loc, armVals);
                      worklist.push_back(Task{dstOut, armBlk, 0,
                                              std::move(armEnv), armFrame,
                                              lastFetch, lastData, true,
                                              withFact(tv->cond, val), onPath,
                                              wayLength(), carried,
                                              lastPlace});
                      return true;
                    };
                    if (known ? !pushArm(trueBB, *known,
                                         *known ? tv->cTrue : tv->cFalse)
                              : (!pushArm(falseBB, false, tv->cFalse) ||
                                 !pushArm(trueBB, true, tv->cTrue))) {
                      allowSplit = false;
                      return false;
                    }
                    break;
                  }
                }
                auto jumped = handleIndirectJump(
                    merged->loc, merged->isRet, merged->target, merged->vals,
                    task.frame, task.env, task.blk);
                if (jumped == JumpOutcome::Failed) {
                  allowSplit = false;
                  return false;
                }
                if (jumped == JumpOutcome::Returned) {
                  if (!emitReturn(merged->loc, merged->vals)) {
                    allowSplit = false;
                    return false;
                  }
                  break;
                }
                task.startOpIdx = 0;
                task.dispatched = true;
                continue;
              }
            } else if (condVal) {
              SmallVector<LV> tOps, fOps;
              for (Value v : cbr.getTrueDestOperands())
                tOps.push_back(valueIn(task.env, v));
              for (Value v : cbr.getFalseDestOperands())
                fOps.push_back(valueIn(task.env, v));
              if (!forkOnCond(cbr.getLoc(), condVal, task, 0,
                              cbr.getTrueDest(), &tOps, cbr.getFalseDest(),
                              &fOps)) {
                allowSplit = false;
                return false;
              }
              break;
            } else {
              fail("a branch on untracked data", term);
              allowSplit = false;
              return false;
            }
          }
        } else if (auto sw = dyn_cast<cf::SwitchOp>(term)) {
          auto c = constOf(valueIn(task.env, sw.getFlag()));
          if (!c) {
            LV flv = valueIn(task.env, sw.getFlag());
            if (flv.kind == LV::Val && !containsUntracked(flv.v)) {
              if (auto tv = matchTwoValued(flv.v, sw.getLoc());
                  tv && tv->cond && !containsUntracked(tv->cond)) {
                if (!forkOnCond(sw.getLoc(), tv->cond, task, opIdx, task.blk,
                                nullptr, task.blk, nullptr, flv.v, &*tv)) {
                  allowSplit = false;
                  return false;
                }
                break;
              }
            }
            fail("a switch on input data", term);
            allowSplit = false;
            return false;
          }
          next = sw.getDefaultDestination();
          auto ops = sw.getDefaultOperands();
          if (auto cases = sw.getCaseValues()) {
            unsigned i = 0;
            for (const APInt &k : cases->getValues<APInt>()) {
              if (k == c->zextOrTrunc(k.getBitWidth())) {
                next = sw.getCaseDestinations()[i];
                ops = sw.getCaseOperands(i);
                break;
              }
              ++i;
            }
          }
          for (Value v : ops)
            nextVals.push_back(valueIn(task.env, v));
          if (isDispatch(sw.getFlag()))
            noteDispatch(term, *c, task.frame);
        } else if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
          LV tgt = valueIn(task.env, jmp.getTarget());
          if (tgt.kind == LV::Val && !constOf(tgt) && !containsUntracked(tgt.v) &&
              !matchImportTarget(tgt)) {
            if (auto tv = matchTwoValued(tgt.v, jmp.getLoc());
                tv && tv->cond && !containsUntracked(tv->cond) &&
                tv->cTrue != tv->cFalse) {
              if (!forkOnCond(jmp.getLoc(), tv->cond, task, opIdx, task.blk,
                              nullptr, task.blk, nullptr, tgt.v, &*tv)) {
                allowSplit = false;
                return false;
              }
              break;
            }
          }
          SmallVector<LV> stateVals;
          for (Value v : jmp.getState())
            stateVals.push_back(valueIn(task.env, v));
          bool isRet = jmp->hasAttr("kraftwerk.ret");
          if (auto down = jmp->getAttrOfType<BoolAttr>("kraftwerk.down"))
            task.frame.down = down.getValue();
          mayForkAfterCall = true;
          auto jumped = handleIndirectJump(jmp.getLoc(), isRet, tgt, stateVals,
                                           task.frame, task.env, task.blk);
          mayForkAfterCall = false;
          if (jumped == JumpOutcome::Failed) {
            allowSplit = false;
            return false;
          }
          if (jumped == JumpOutcome::Fork) {
            ForkAfterCall f = std::move(*std::exchange(forkAfterCall, {}));
            const LV &mem = f.state[arch->memIdx];
            auto onT = liftFragment(f.values.cTrue.getZExtValue(), false, mem);
            auto onF = liftFragment(f.values.cFalse.getZExtValue(), false, mem);
            if (!onT || !onF) {
              failAt("cannot lift a continuation of an external call",
                     jmp.getLoc());
              allowSplit = false;
              return false;
            }
            task.fetch = lastFetch;
            if (!forkOnCond(jmp.getLoc(), f.values.cond, task, 0,
                            &onT->front(), &f.state, &onF->front(), &f.state,
                            f.cont, &f.values)) {
              allowSplit = false;
              return false;
            }
            break;
          }
          if (jumped == JumpOutcome::Returned) {
            if (!emitReturn(jmp.getLoc(), stateVals)) {
              allowSplit = false;
              return false;
            }
            break;
          }
          task.startOpIdx = 0;
          task.dispatched = true;
          continue;
        } else {
          fail(("a terminator it does not evaluate: " +
                term->getName().getStringRef())
                   .str(),
               term);
          allowSplit = false;
          return false;
        }

        for (auto [arg, lv] : llvm::zip(next->getArguments(), nextVals))
          task.env[arg] = lv;
        task.blk = next;
        task.startOpIdx = 0;
      }
      return true;
    };

    while (!worklist.empty()) {
      allowSplit = true;
      if (shortestFirst)
        std::swap(worklist.back(),
                  *std::min_element(worklist.begin(), worklist.end(),
                                    [](const Task &a, const Task &b) {
                                      return a.length < b.length;
                                    }));
      Task task = std::move(worklist.back());
      worklist.pop_back();
      if (task.path >= 0 && outdated[task.path])
        continue;
      if (runTask(std::move(task)))
        continue;
      if (resume.empty())
        return false;
      // It failed on a value merged from constants, which now tells the ways
      // into that header apart: the plan has changed and this evaluation does
      // not count, but it goes on with those ways, to learn what is behind.
      failure.clear();
      stats.failure.clear();
      pendingCall.reset();
      pendingSplit = Value();
      forkAfterCall.reset();
      std::vector<Arrival> again = std::exchange(resume, {});
      for (Arrival &a : llvm::reverse(again)) {
        DenseMap<Value, LV> env;
        for (auto [arg, lv] : llvm::zip(a.blk->getArguments(), a.state))
          env[arg] = lv;
        worklist.push_back(Task{out.addBlock(), a.blk, 0, std::move(env),
                                a.frame, a.fetch, a.data,
                                /*dispatched=*/true, {}, a.path, a.length,
                                a.carried, a.place});
      }
    }
    allowSplit = false;
    return !plan || !plan->dirty;
  }

  /// Evaluates `f` from its entry with `args`; the returned state.
  std::optional<SmallVector<LV>> run(func::FuncOp f, ArrayRef<LV> args,
                                     unsigned depth, uint64_t entry) {
    DenseMap<Value, LV> env;
    Block *blk = &f.front();
    for (auto [arg, lv] : llvm::zip(blk->getArguments(), args))
      env[arg] = lv;
    Frame frame{entry, false, 0};
    // Where the call that led here wants to be returned to. Virtual machines
    // enter through calls that never return: the return address is their
    // key, and the last `ret` goes to the caller of it all.
    std::optional<uint64_t> next;
    if (arch->callPushBytes)
      if (auto a = poppedAddress(args, 0))
        next = *a;
    auto returns = [&](ArrayRef<LV> state, Location loc) {
      if (!arch->callPushBytes || !next)
        return true;
      auto popped = poppedAddress(state, -popBytes(loc));
      if (popped && *popped == *next)
        return true;
      failAt("a callee that does not return to its caller", loc);
      return false;
    };
    while (true) {
      for (Operation &op : blk->without_terminator())
        if (!evalOp(op, env, frame, depth))
          return std::nullopt;
      Operation *term = blk->getTerminator();
      if (auto ret = dyn_cast<func::ReturnOp>(term)) {
        SmallVector<LV> out;
        for (Value v : ret.getOperands())
          out.push_back(valueIn(env, v));
        if (!returns(out, term->getLoc()))
          return std::nullopt;
        if (frame.entered)
          emitVMExit(term->getLoc(), frame);
        return out;
      }
      Block *next = nullptr;
      SmallVector<LV> nextVals;
      if (auto br = dyn_cast<cf::BranchOp>(term)) {
        next = br.getDest();
        for (Value v : br.getDestOperands())
          nextVals.push_back(valueIn(env, v));
      } else if (auto cbr = dyn_cast<cf::CondBranchOp>(term)) {
        LV condLV = valueIn(env, cbr.getCondition());
        auto c = constOf(condLV);
        if (!c && condLV.kind == LV::Val && !containsUntracked(condLV.v) &&
            opts.resolve.proveCondition) {
          if (auto proven = opts.resolve.proveCondition(condLV.v))
            c = APInt(1, *proven ? 1 : 0);
        }
        if (c) {
          bool taken = !c->isZero();
          next = taken ? cbr.getTrueDest() : cbr.getFalseDest();
          auto ops =
              taken ? cbr.getTrueDestOperands() : cbr.getFalseDestOperands();
          for (Value v : ops)
            nextVals.push_back(valueIn(env, v));
        } else {
          Value condVal =
              (condLV.kind == LV::Val && !containsUntracked(condLV.v))
                  ? condLV.v
                  : Value();
          auto merged = evalDiamond(cbr, condVal, env, frame, depth);
          if (!merged)
            merged = evalWeb(cbr, condVal, env, frame, depth);
          if (!merged)
            return fail(condVal ? "a branch on input data"
                                : "a branch on untracked data",
                        term);
          if (merged->kind == DiamondMerge::Block) {
            next = merged->blk;
            nextVals = std::move(merged->vals);
          } else if (merged->kind == DiamondMerge::Return) {
            if (!returns(merged->vals, merged->loc))
              return std::nullopt;
            if (frame.entered)
              emitVMExit(merged->loc, frame);
            return merged->vals;
          } else {
            // Merged at a common JumpIndirect target.
            auto jumped = handleIndirectJump(merged->loc, merged->isRet,
                                             merged->target, merged->vals,
                                             frame, env, blk);
            if (jumped == JumpOutcome::Failed)
              return std::nullopt;
            if (jumped == JumpOutcome::Returned) {
              failAt("a callee that does not return to its caller",
                     merged->loc);
              return std::nullopt;
            }
            continue;
          }
        }
      } else if (auto sw = dyn_cast<cf::SwitchOp>(term)) {
        auto c = constOf(valueIn(env, sw.getFlag()));
        if (!c)
          return fail("a switch on input data", term);
        next = sw.getDefaultDestination();
        auto ops = sw.getDefaultOperands();
        if (auto cases = sw.getCaseValues()) {
          unsigned i = 0;
          for (const APInt &k : cases->getValues<APInt>()) {
            if (k == c->zextOrTrunc(k.getBitWidth())) {
              next = sw.getCaseDestinations()[i];
              ops = sw.getCaseOperands(i);
              break;
            }
            ++i;
          }
        }
        for (Value v : ops)
          nextVals.push_back(valueIn(env, v));
        if (isDispatch(sw.getFlag()))
          noteDispatch(term, *c, frame);
      } else if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
        LV tgt = valueIn(env, jmp.getTarget());
        SmallVector<LV> stateVals;
        for (Value v : jmp.getState())
          stateVals.push_back(valueIn(env, v));
        bool isRet = jmp->hasAttr("kraftwerk.ret");
        if (auto down = jmp->getAttrOfType<BoolAttr>("kraftwerk.down"))
          frame.down = down.getValue();
        auto jumped = handleIndirectJump(jmp.getLoc(), isRet, tgt, stateVals,
                                         frame, env, blk);
        if (jumped == JumpOutcome::Failed)
          return std::nullopt;
        if (jumped == JumpOutcome::Returned) {
          // To the caller of the whole function, past the call that led here.
          failAt("a callee that does not return to its caller", jmp.getLoc());
          return std::nullopt;
        }
        continue;
      } else {
        return fail(("a terminator it does not evaluate: " +
                     term->getName().getStringRef())
                        .str(),
                    term);
      }
      for (auto [arg, lv] : llvm::zip(next->getArguments(), nextVals))
        env[arg] = lv;
      blk = next;
    }
  }

  std::string failure;
  // A branch on input data was followed too often to unroll it.
  bool unrolled = false;
  unsigned mostSplits = 0; // of one virtual branch
  unsigned splits = 0;     // of all

  void recordEnvAssumptions() const {
    if (assumedRdtsc)
      stats.envAssumptions.push_back(
          llvm::formatv("rdtsc = 0 ({0} {1})", assumedRdtsc,
                        assumedRdtsc == 1 ? "query" : "queries")
              .str());
    for (const std::string &name : assumedCalls)
      stats.envAssumptions.push_back(
          "the virtual machine behaves the same deeper in the stack (virtual "
          "calls of " + name + ")");
    for (uint32_t leaf : assumedCpuid)
      stats.envAssumptions.push_back(
          llvm::formatv("cpuid({0:x}) from loader CPU", leaf).str());
    for (uint64_t index : assumedTls)
      stats.envAssumptions.push_back(
          llvm::formatv("TLS slot {0} holds what the loader left", index)
              .str());
    if (assumedThread)
      stats.envAssumptions.push_back("runs on the thread the loader ran on");
    for (const std::string &name : assumedNoBreakpoints)
      stats.envAssumptions.push_back("no 0xCC breakpoint on " + name);
    if (!assumedKeptByCalls.empty())
      stats.envAssumptions.push_back(
          llvm::formatv("functions called in between do not change data of the "
                        "virtual machine this function only reads ({0} "
                        "bytes, first at {1:x})",
                        assumedKeptByCalls.size(), *assumedKeptByCalls.begin())
              .str());
    if (!assumedArgumentStores.empty())
      stats.envAssumptions.push_back(
          llvm::formatv("stores through pointers passed in registers do not "
                        "write the image ({0} store{1}, first at {2:x})",
                        assumedArgumentStores.size(),
                        assumedArgumentStores.size() == 1 ? "" : "s",
                        firstArgumentStore)
              .str());
  }

private:
  /// The bytes the `ret` at `loc` takes off the stack.
  int64_t popBytes(Location loc) const {
    int64_t n = arch->callPushBytes;
    auto at = addrOf(loc);
    if (!at)
      return n;
    ArrayRef<uint8_t> code = image.bytesAt(*at);
    while (!code.empty() && (code[0] == 0xf2 || code[0] == 0xf3)) // bnd, rep
      code = code.drop_front();
    if (code.size() >= 3 && code[0] == 0xc2)
      n += code[1] | code[2] << 8;
    return n;
  }

  /// The constant in the stack slot at sp + `delta`, if there is one.
  std::optional<uint64_t> poppedAddress(ArrayRef<LV> state,
                                        int64_t delta) const {
    const LV &sp = state[arch->spIdx], &mem = state[arch->memIdx];
    if (sp.kind != LV::Stack || sp.scale != 1 || mem.kind != LV::Mem)
      return std::nullopt;
    uint64_t address = 0;
    for (unsigned i = 0; i < arch->callPushBytes; ++i) {
      auto it = mem.mem->bytes.find(sp.off + delta + i);
      APInt k;
      if (it == mem.mem->bytes.end() || it->second.retAddr ||
          it->second.stackOff || !it->second.v ||
          !matchPattern(it->second.v, m_ConstantInt(&k)) ||
          k.getBitWidth() < 8 * (it->second.idx + 1))
        return std::nullopt;
      address |= k.extractBitsAsZExtValue(8, 8 * it->second.idx) << (8 * i);
    }
    return address;
  }

  struct Frame {
    uint64_t entry;
    bool entered;
    unsigned insns;
    bool down = false; // the direction flag is set (only in fragments)
    bool exited = false; // the virtual machine was left before
  };

  enum class JumpOutcome { Continue, Returned, Failed, Fork };
  /// JumpOutcome::Fork: an external call returned to one of two places (a
  /// machine entered for each instruction, at a virtual branch); the call is
  /// emitted, the ways go on from its state.
  struct ForkAfterCall {
    TwoValued values;
    Value cont;
    SmallVector<LV> state;
  };
  std::optional<ForkAfterCall> forkAfterCall;
  bool mayForkAfterCall = false; // the caller of handleIndirectJump can

  struct DiamondMerge {
    enum Kind { Block, Return, IndirectJump } kind = Block;
    mlir::Block *blk = nullptr;
    Location loc;
    bool isRet = false;
    bool cut = false; // the jump is where a lifted piece ends
    LV target;
    SmallVector<LV> vals;
    DiamondMerge(Location l) : loc(l) {}
  };

  const BinaryImage &image;
  const common::ArchInfo *arch;
  const DevirtualizeOptions &opts;
  DevirtualizeStats &stats;
  OpBuilder &b;
  uint64_t rootEntry = 0;
  Value entrySp;
  Value entryMem;
  DenseSet<Value> stackArgs; // block arguments that may be bits of it
  Value stackBitsSym; // entry_sp as a number (see stackBits)
  Value retAddrSym; // lazy load of [entry_sp] if the VM inspects *retAddr
  bool assume; // writable bytes not yet written hold their image value
  bool flat; // calls as push and jump, every `ret` as a jump
  unsigned assumedRdtsc = 0;
  std::set<uint32_t> assumedCpuid;
  std::set<std::string> assumedNoBreakpoints;
  std::set<uint64_t> assumedArgumentStores; // where, see fromEntryRegisters
  uint64_t firstArgumentStore = 0;
  /// Functions an interpreter ran in, or called on the way to the first
  /// one (the VM's entry: called again when it is entered again).
  std::set<uint64_t> interpreterCallees;
  SmallVector<std::pair<uint64_t, uint64_t>, 2> loaderHeapRanges;
  int64_t minMaterializedStackOff = INT64_MAX;

  bool isLoaderHeap(uint64_t a) const {
    for (auto [lo, hi] : loaderHeapRanges)
      if (a >= lo && a < hi)
        return true;
    return false;
  }

  /// Whether `addr` is computed from the registers at entry (the stack
  /// pointer too: the stack is not the image) by operations without side
  /// effects, and from values read through such addresses (an index read
  /// from the caller's buffer), with no constant that is an address in the
  /// image (a table indexed by an argument is in the image): an address in
  /// what the caller passed. A select's condition only chooses between such
  /// values (junk often decides which of two equal forms is used), so it may
  /// be anything; so may any single bit (a flag of junk packed into the
  /// flags word): a bit does not carry an address's base.
  ///
  /// The address may also be a choice (selects) between such addresses and
  /// addresses in the image: those go to `globalsHit`, whose bytes the store
  /// may have written (they are read back), the other globals stay known.
  bool fromEntryRegisters(Value addr, SmallVectorImpl<uint64_t> &globalsHit) {
    static const bool trace = tracing();
    auto sp = dyn_cast_or_null<BlockArgument>(entrySp);
    if (!sp || !addr)
      return false;
    auto inImage = [&](const APInt &k) {
      if (k.getBitWidth() != arch->pointerBytes * 8)
        return false;
      const uint64_t a = k.getZExtValue();
      for (const auto &seg : image.segments())
        if (a >= seg.addr && a - seg.addr < seg.bytes.size())
          return true;
      return false;
    };
    // The choices the address is, each with what is added to it.
    SmallVector<Value> arms;
    SmallVector<std::pair<Value, uint64_t>> choices{{addr, 0}};
    DenseSet<std::pair<Value, uint64_t>> listed; // nested ones share parts
    while (!choices.empty()) {
      auto [x, plus] = choices.pop_back_val();
      if (!listed.insert({x, plus}).second)
        continue;
      APInt k;
      if (auto sel = x.getDefiningOp<arith::SelectOp>()) {
        choices.push_back({sel.getTrueValue(), plus});
        choices.push_back({sel.getFalseValue(), plus});
      } else if (auto sum = x.getDefiningOp<arith::AddIOp>();
                 sum && matchPattern(sum.getRhs(), m_ConstantInt(&k)) &&
                 sum.getLhs().getDefiningOp<arith::SelectOp>()) {
        choices.push_back({sum.getLhs(), plus + k.getZExtValue()});
      } else if (matchPattern(x, m_ConstantInt(&k)) &&
                 inImage(k + APInt(k.getBitWidth(), plus))) {
        const uint64_t at = k.getZExtValue() + plus;
        if (!llvm::is_contained(globalsHit, at))
          globalsHit.push_back(at);
      } else {
        arms.push_back(x); // added to or not, it is checked whole
      }
      if (arms.size() + globalsHit.size() > 16) {
        if (trace)
          llvm::errs() << "vm-arg-store: too many choices\n";
        return false;
      }
    }
    if (arms.empty()) // only globals: fewGlobals' business
      return false;
    SmallVector<Value> todo(arms.begin(), arms.end());
    DenseSet<Value> seen;
    DenseMap<Value, Value> from; // for the trace: which value used it
    auto refuse = [&](const char *why, Value x) {
      if (trace) {
        llvm::errs() << "vm-arg-store: " << why << ": ";
        traceOp(x);
        llvm::errs() << "\n";
        for (unsigned i = 0; i < 8 && (x = from.lookup(x)); ++i)
          llvm::errs() << "vm-arg-store:   in ", traceOp(x),
              llvm::errs() << "\n";
      }
      return false;
    };
    unsigned budget = 20000;
    while (!todo.empty()) {
      Value x = todo.pop_back_val();
      if (argumentAddressParts.contains(x) || !seen.insert(x).second)
        continue;
      if (x.getType().isInteger(1))
        continue;
      if (auto a = dyn_cast<BlockArgument>(x)) {
        if (counting.contains(x)) // a loop's counter, no address
          continue;
        if (a.getOwner() != sp.getOwner() || x == entryMem ||
            stackArgs.count(x))
          return refuse("not an entry register", x);
        continue;
      }
      Operation *def = x.getDefiningOp();
      if (!budget--)
        return refuse("too large", x);
      APInt k;
      if (matchPattern(x, m_ConstantInt(&k))) {
        if (inImage(k))
          return refuse("an address in the image", x);
        continue;
      }
      // A value read through such an address: its address must be one too.
      if (auto ld = dyn_cast_or_null<mach::LoadOp>(def)) {
        from.try_emplace(ld.getAddr(), x);
        todo.push_back(ld.getAddr());
        continue;
      }
      if (!def || def->getNumRegions() || !isMemoryEffectFree(def))
        return refuse("not from entry registers", x);
      auto operands = def->getOperands();
      if (auto sel = dyn_cast<arith::SelectOp>(def))
        operands = operands.drop_front();
      for (Value o : operands) {
        from.try_emplace(o, x);
        todo.push_back(o);
      }
    }
    // Every part is one; the next addresses share most of them.
    argumentAddressParts.insert(seen.begin(), seen.end());
    return true;
  }
  DenseSet<Value> argumentAddressParts; // see fromEntryRegisters

  bool exprUsesValue(Value root, Value needle) const {
    if (!root || !needle)
      return false;
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (cur == needle)
        return true;
      if (!cur || !seen.insert(cur).second)
        continue;
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }
  unsigned diamondDepth = 0;
  bool allowSplit = false;
  Value pendingSplit;
  Value pendingValue; // that gets one of `pendingValues` by it
  TwoValued pendingValues;
  LiftedCode &code;
  OwningOpRef<ModuleOp> &callees;
  std::map<uint64_t, func::FuncOp> &lifted;
  LoopPlan *plan; // null: loops are unrolled

  /// Substitutes a known boolean condition `cond == val` into emitted SSA
  /// values and `LV` states, folding `arith.select`, `StackSelect`, and pure
  /// ops that depend on `cond`.
  struct CondSubst {
    Evaluator &ev;
    Value cond;
    bool condVal;
    Location loc;
    DenseMap<Value, Value> memo;
    // If `cond` is a bit of a value: what is known with that bit decided
    // (others may mask the same bit out of the value, not slice it).
    DenseMap<Value, llvm::KnownBits> known;

    CondSubst(Evaluator &ev, Value cond, bool condVal, Location loc)
        : ev(ev), cond(cond), condVal(condVal), loc(loc) {
      Value c = ev.constant(APInt(1, condVal ? 1 : 0), loc);
      memo[cond] = c;
      // If cond is `!base`, also bind `base = !condVal`.
      if (auto xo = cond.getDefiningOp<arith::XOrIOp>()) {
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes())
          memo[xo.getLhs()] = ev.constant(APInt(1, condVal ? 0 : 1), loc);
        else if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) && k.isAllOnes())
          memo[xo.getRhs()] = ev.constant(APInt(1, condVal ? 0 : 1), loc);
      }
      // `a | b` is not: neither of them is; `a & b`: both are.
      SmallVector<Value> parts{cond};
      while (!parts.empty()) {
        Operation *def = parts.pop_back_val().getDefiningOp();
        if (condVal ? !isa_and_nonnull<arith::AndIOp>(def)
                    : !isa_and_nonnull<arith::OrIOp>(def))
          continue;
        for (Value part : def->getOperands())
          if (!matchPattern(part, m_Constant()) &&
              memo.try_emplace(part, c).second)
            parts.push_back(part);
      }
      bool one = condVal;
      Value bit = cond;
      for (auto xo = bit.getDefiningOp<arith::XOrIOp>(); xo;
           xo = bit.getDefiningOp<arith::XOrIOp>()) {
        if (!matchPattern(xo.getRhs(), m_One()))
          break;
        one = !one;
        bit = xo.getLhs();
      }
      if (auto slice = bit.getDefiningOp<mach::SliceOp>()) {
        llvm::KnownBits of = ev.knownBits(slice.getInput());
        (one ? of.One : of.Zero).setBit(slice.getOffset());
        if (!of.hasConflict())
          known[slice.getInput()] = of;
      }
    }

    Value substVal(Value v, unsigned depth = 0) {
      if (!v)
        return v;
      if (auto it = memo.find(v); it != memo.end())
        return it->second;
      if (depth > kMaxBitDepth)
        return v;
      Operation *def = v.getDefiningOp();
      if (!def || def->getNumResults() != 1 || !isMemoryEffectFree(def))
        return memo[v] = v;
      if (!known.empty() && isa<IntegerType>(v.getType()) &&
          !isa<arith::ConstantOp>(def)) {
        llvm::KnownBits bits = ev.knownBits(v, known, 0);
        if (bits.isConstant())
          return memo[v] = ev.constant(bits.getConstant(), loc);
      }

      // Where `a | b` is, neither is known, but `a ? k : b ? k : l` is k and
      // the flags `a` and `b` as numbers, one or the other, are 1.
      if (isa<arith::SelectOp, arith::OrIOp, arith::AndIOp, arith::XOrIOp>(
              def) &&
          isa_and_nonnull<arith::OrIOp, arith::AndIOp, arith::XOrIOp>(
              cond.getDefiningOp()) &&
          !v.getType().isInteger(1))
        if (auto tv = ev.matchTwoValued(v, loc); tv && tv->cond)
          if (auto is = ev.impliedBy(cond, condVal, tv->cond))
            return memo[v] = ev.constant(*is ? tv->cTrue : tv->cFalse, loc);

      if (auto sel = dyn_cast<arith::SelectOp>(def)) {
        Value sc = substVal(sel.getCondition(), depth + 1);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck))) {
          Value chosen =
              substVal(ck.isZero() ? sel.getFalseValue() : sel.getTrueValue(),
                       depth + 1);
          return memo[v] = chosen;
        }
        Value st = substVal(sel.getTrueValue(), depth + 1);
        Value sf = substVal(sel.getFalseValue(), depth + 1);
        if (sc == sel.getCondition() && st == sel.getTrueValue() &&
            sf == sel.getFalseValue())
          return memo[v] = v;
        return memo[v] = arith::SelectOp::create(ev.b, loc, sc, st, sf);
      }

      IRMapping map;
      bool changed = false;
      for (Value o : def->getOperands()) {
        Value no = substVal(o, depth + 1);
        if (no != o)
          changed = true;
        map.map(o, no);
      }
      if (!changed)
        return memo[v] = v;

      if (Value same = ev.foldEqual(*def, map, loc))
        return memo[v] = same;
      Operation *c = ev.b.clone(*def, map);
      SmallVector<OpFoldResult> folded;
      bool done = succeeded(c->fold(folded));
      if (done && folded.empty()) // changed in place: once more
        done = succeeded(c->fold(folded));
      if (done && folded.size() == 1) {
        Value res;
        if (auto fv = dyn_cast<Value>(folded[0]))
          res = fv;
        else if (auto attr = dyn_cast<Attribute>(folded[0]))
          res = ev.constant(cast<TypedAttr>(attr), loc);
        if (res) {
          ev.forget(c);
          c->erase();
          return memo[v] = res;
        }
      }
      return memo[v] = c->getResult(0);
    }

    Byte substByte(const Byte &byte) {
      Byte out = byte;
      if (out.stackScale == 2 && out.v) {
        Value sc = substVal(out.v);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck))) {
          out.v = Value();
          out.stackOff = ck.isZero() ? out.stackOff2 : *out.stackOff;
          out.stackOff2 = 0;
          out.stackScale = 1;
        } else {
          out.v = sc;
        }
      } else if (out.v) {
        out.v = substVal(out.v);
      }
      return out;
    }

    LV substLV(const LV &lv) {
      switch (lv.kind) {
      case LV::None:
      case LV::Stack:
      case LV::RetAddr:
        return lv;
      case LV::StackSelect: {
        Value sc = substVal(lv.v);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck)))
          return LV::stack(ck.isZero() ? lv.off2 : lv.off, 1);
        return LV::stackSelect(sc, lv.off, lv.off2);
      }
      case LV::Val:
        return LV::val(substVal(lv.v));
      case LV::Mem: {
        auto m = std::make_shared<Memory>(*lv.mem);
        auto subst = [&](const Byte &byte) { return substByte(byte); };
        m->bytes.update(subst);
        m->globals.update(subst);
        return LV::memory(m);
      }
      }
      return lv;
    }
  };

  bool emitReturn(Location loc, ArrayRef<LV> outVals) {
    Block *entry = entrySp.getParentBlock();
    SmallVector<Value> rets;
    for (auto [i, lv] : llvm::enumerate(outVals)) {
      switch (lv.kind) {
      case LV::Val:
        if (containsUntracked(lv.v)) {
          if (i < arch->flagIdx0 || i >= arch->flagIdx0 + arch->numFlags) {
            failAt(llvm::formatv("an untracked value is returned ({0})",
                                 arch->valueName(i))
                       .str(),
                   loc);
            return false;
          }
          rets.push_back(arith::ConstantOp::create(
              b, loc, entry->getArgument(i).getType(),
              b.getIntegerAttr(entry->getArgument(i).getType(), 0)));
        } else {
          rets.push_back(lv.v);
        }
        break;
      case LV::Mem:
        rets.push_back(lv.mem->token);
        break;
      case LV::Stack: {
        Value offC = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off));
        rets.push_back(lv.scale == 1
                           ? Value(arith::AddIOp::create(b, loc, entrySp, offC))
                           : Value(arith::SubIOp::create(b, loc, offC, entrySp)));
        break;
      }
      case LV::StackSelect: {
        Value tOff = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off));
        Value fOff = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off2));
        Value selOff = arith::SelectOp::create(b, loc, lv.v, tOff, fOff);
        rets.push_back(arith::AddIOp::create(b, loc, entrySp, selOff));
        break;
      }
      case LV::None:
      case LV::RetAddr:
        if (i < arch->flagIdx0 || i >= arch->flagIdx0 + arch->numFlags) {
          failAt(llvm::formatv("an untracked value is returned ({0})",
                               arch->valueName(i))
                     .str(),
                 loc);
          return false;
        }
        rets.push_back(arith::ConstantOp::create(
            b, loc, entry->getArgument(i).getType(),
            b.getIntegerAttr(entry->getArgument(i).getType(), 0)));
        break;
      }
    }
    func::ReturnOp::create(b, loc, rets);
    return true;
  }
  DenseSet<Value> untrackedUndefs;
  mutable DenseMap<Value, bool> untrackedIn; // see containsUntracked
  // The last byte fetched from memory (the opcode before a dispatch):
  // address and value.
  std::optional<std::pair<uint64_t, uint64_t>> lastFetch;
  // Where constant data was last read, pointers (handler tables) aside: the
  // position in the bytecode, also right after a virtual jump.
  Position lastData;
  /// Global addresses stored to, and those stored to again: variables of the
  /// machine (its context), not bytecode, which is decrypted once at most.
  DenseSet<uint64_t> storedOnce, rewritten;
  /// The bytes of the image this function's machines store to, and the
  /// segments (by their start) where stack addresses are among what they
  /// store: where a machine has its context.
  DenseSet<uint64_t> storedBytes;
  DenseSet<uint64_t> contextSegments;
  const BinaryImage::Segment *segmentAt(uint64_t at) const {
    for (const auto &segment : image.segments())
      if (at >= segment.addr && at - segment.addr < segment.bytes.size())
        return &segment;
    return nullptr;
  }
  /// Whether the byte at `at` is data of the machine that only it could
  /// change, and does not in this function (where its tables are). Functions
  /// called in between, which may run on the same machine, are taken to leave
  /// it alone as well (stated, see recordEnvAssumptions).
  bool isMachineData(uint64_t at) const {
    const auto *segment = segmentAt(at);
    return segment && contextSegments.contains(segment->addr) &&
           !storedBytes.contains(at);
  }
  std::set<uint64_t> assumedKeptByCalls;
  /// Words of a machine's data that hold what they held at first: it is left
  /// as it was found (the lock on its context is free again), and so do the
  /// functions called in between leave it (stated as well).
  static constexpr unsigned kRestWord = 4;
  std::vector<uint64_t> atRest(const Memory &m) const {
    std::vector<uint64_t> out;
    if (!assume || m.unknownStore)
      return out;
    unsigned same = 0; // bytes in a row
    uint64_t next = 0;
    for (auto [at, byte] : m.globals) {
      if (at != next || at % kRestWord == 0)
        same = 0;
      next = at + 1;
      const auto *segment = segmentAt(at);
      if (!segment || !contextSegments.contains(segment->addr) ||
          constOf(byte) != segment->bytes[at - segment->addr])
        continue;
      if (++same == kRestWord && at % kRestWord == kRestWord - 1)
        out.push_back(at - (kRestWord - 1));
    }
    return out;
  }
  /// The constant `k` was read at `at`.
  void readData(uint64_t at, const APInt &k, Location loc) {
    const unsigned pointer = arch->pointerBytes * 8u;
    if (k.getBitWidth() < pointer)
      lastData.data = at;
    else if (k.getBitWidth() > pointer || k.isZero() ||
             !image.mappedBytes(k.getZExtValue(), 1).empty())
      return; // (of a table of handlers, or of what is still to be filled in)
    const uint64_t load = addrOf(loc).value_or(0);
    const uint64_t before =
        load == lastData.by ? lastData.before : lastData.code;
    if (code.tables.isTable(load, at, before))
      return;
    lastData.code = at;
    lastData.by = load;
    lastData.before = before;
  }
  std::nullopt_t fail(const std::string &why, Operation *at = nullptr) {
    if (failure.empty()) {
      failure = why;
      if (at)
        if (auto a = addrOf(at->getLoc()))
          failure += llvm::formatv(" at {0:x}", *a).str();
    }
    return std::nullopt;
  }

  std::nullopt_t failAt(const std::string &why, Location loc) {
    if (failure.empty()) {
      failure = why;
      if (auto a = addrOf(loc))
        failure += llvm::formatv(" at {0:x}", *a).str();
    }
    return std::nullopt;
  }

  void emitVMExit(Location loc, Frame &frame) {
    ExitOp::create(b, loc, b.getI64IntegerAttr(frame.insns));
    frame.entered = false;
    frame.exited = true;
    frame.insns = 0;
  }

  static std::optional<APInt> constOf(const LV &lv) {
    APInt k;
    if (lv.kind == LV::Val && lv.v && matchPattern(lv.v, m_ConstantInt(&k)))
      return k;
    return std::nullopt;
  }

  Value constant(const APInt &v, Location loc) {
    return constant(b.getIntegerAttr(b.getIntegerType(v.getBitWidth()), v),
                    loc);
  }
  /// One for each value, at the start of the function: evaluating would make
  /// millions, of a few different ones.
  Value constant(TypedAttr attr, Location loc) const {
    Value &known = constants[attr];
    if (!known) {
      Block *entry = Value(entrySp).getParentBlock();
      OpBuilder start(entry, entry->begin());
      known = arith::ConstantOp::create(start, loc, attr.getType(), attr);
    }
    return known;
  }
  mutable DenseMap<Attribute, Value> constants;

  bool isShared(Operation *op) const {
    auto c = dyn_cast<arith::ConstantOp>(op);
    return c && constants.lookup(c.getValue()) == c.getResult();
  }

  /// What the evaluated code's value `v` is: `env` has it unless it is a
  /// constant (a quarter of all operations), which is not evaluated.
  LV valueIn(const DenseMap<Value, LV> &env, Value v) const {
    if (auto c = v.getDefiningOp<arith::ConstantOp>())
      return LV::val(constant(c.getValue(), entrySp.getLoc()));
    return env.lookup(v);
  }

  Value makeUntrackedUndef(Type ty, Location loc) {
    Value u = mach::UndefOp::create(b, loc, ty);
    untrackedUndefs.insert(u);
    return u;
  }

  bool containsUntracked(Value root) const {
    if (untrackedUndefs.empty() || !root)
      return false;
    // Bottom up, each value once: the answers are kept.
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value v = work.back();
      if (untrackedIn.count(v)) {
        work.pop_back();
        continue;
      }
      Operation *def = v.getDefiningOp();
      bool found = untrackedUndefs.contains(v), open = false;
      if (!found && def &&
          !isa<arith::ConstantOp, mach::LoadOp, mach::CallOp, mach::OpaqueOp>(
              def))
        for (Value x : def->getOperands()) {
          auto known = untrackedIn.find(x);
          if (known == untrackedIn.end()) {
            work.push_back(x);
            open = true;
          } else {
            found |= known->second;
          }
        }
      if (open && !found)
        continue;
      untrackedIn[v] = found;
    }
    return untrackedIn.lookup(root);
  }

  /// Extract a single byte from `v` when storing to stack, returning an
  /// untracked Byte{} if that byte comes solely from an untracked undef.
  Byte stackByteOf(Value v, unsigned byteIdx) const {
    if (!untrackedUndefs.empty()) {
      // Peel mach::InsertOp chains to see whether byte `byteIdx` is clean.
      unsigned bitOff = byteIdx * 8;
      Value cur = v;
      while (cur) {
        if (untrackedUndefs.contains(cur))
          return Byte{};
        if (auto ins = cur.getDefiningOp<mach::InsertOp>()) {
          unsigned io = ins.getOffset();
          unsigned iw = ins.getValue().getType().getIntOrFloatBitWidth();
          if (bitOff >= io && bitOff + 8 <= io + iw) {
            cur = ins.getValue();
            bitOff -= io;
            continue;
          }
          if (bitOff + 8 <= io || bitOff >= io + iw) {
            cur = ins.getDest();
            continue;
          }
        }
        break;
      }
      if (cur != v && bitOff % 8 == 0 && !containsUntracked(cur))
        return Byte{cur, std::nullopt, 0, 0, bitOff / 8, false};
      if (containsUntracked(cur))
        return Byte{};
    }
    return Byte{v, std::nullopt, 0, 0, byteIdx, false};
  }

  /// A dispatch: the switch decides on a value loaded from memory (the
  /// handler table), possibly extended.
public:
  static bool isDispatch(Value flag) {
    for (unsigned i = 0; i < 6 && flag; ++i) {
      Operation *d = flag.getDefiningOp();
      if (!d)
        return false;
      if (isa<mach::LoadOp>(d))
        return true;
      if (isa<arith::ExtUIOp, arith::ExtSIOp, arith::TruncIOp, arith::ShLIOp,
              arith::ShRUIOp>(d))
        flag = d->getOperand(0);
      else if (isa<arith::AddIOp, arith::SubIOp, arith::XOrIOp, arith::OrIOp>(d))
        flag = d->getOperand(0).getDefiningOp<mach::LoadOp>() ? d->getOperand(0)
               : d->getOperand(1).getDefiningOp<mach::LoadOp>()
                   ? d->getOperand(1)
                   : d->getOperand(0);
      else
        return false;
    }
    return false;
  }

  /// Where in the bytecode dispatches were that follow no fetch of an opcode
  /// byte: it is read by wider loads.
  std::set<uint64_t> wideDispatches;

private:
  void noteDispatch(Location loc, const APInt &target, Frame &frame) {
    if (!lastFetch)
      return;
    if (!frame.entered) {
      frame.entered = true;
      ++stats.interpreters;
      EnterOp::create(b, loc, b.getI64IntegerAttr(int64_t(frame.entry)),
                      b.getI64IntegerAttr(int64_t(lastFetch->first)));
    }
    InsnOp::create(b, loc, b.getI64IntegerAttr(int64_t(lastFetch->first)),
                   b.getI64IntegerAttr(int64_t(lastFetch->second)),
                   b.getI64IntegerAttr(int64_t(target.getZExtValue())),
                   b.getI64IntegerAttr(int64_t(addrOf(loc).value_or(0))));
    ++frame.insns;
    ++stats.insns;
    lastFetch.reset();
  }

  void noteDispatch(Operation *op, const APInt &target, Frame &frame) {
    noteDispatch(op->getLoc(), target, frame);
  }

  x86::Convention effectiveConvention() const {
    x86::Convention conv = opts.resolve.stack.convention;
    if (conv != x86::Convention::None)
      return conv;
    if (arch->arch == common::Arch::X86_64)
      return image.isPE() ? x86::Convention::Win64 : x86::Convention::SysV;
    if (arch->arch == common::Arch::X86_32)
      return x86::Convention::Cdecl;
    return x86::Convention::SysV;
  }

  Value getRetAddrSym(Location loc) {
    if (!retAddrSym) {
      OpBuilder::InsertionGuard g(b);
      Block *blk = entrySp.getParentBlock();
      if (blk->empty())
        b.setInsertionPointToStart(blk);
      else
        b.setInsertionPoint(&blk->front());
      retAddrSym = mach::LoadOp::create(
          b, loc, b.getIntegerType(arch->pointerBytes * 8), entryMem, entrySp);
    }
    return retAddrSym;
  }

  bool exprReadsAddr(Value root, Value addr) const {
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (!cur || !seen.insert(cur).second)
        continue;
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        if (sameValue(ld.getAddr(), addr))
          return true;
        continue;
      }
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }

  bool exprReadsConstAddr(Value root, uint64_t addr) const {
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (!cur || !seen.insert(cur).second)
        continue;
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        APInt c;
        if (matchPattern(ld.getAddr(), m_ConstantInt(&c)) &&
            c.getZExtValue() == addr)
          return true;
        continue;
      }
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }

  std::optional<ImportTarget> matchImportTarget(const LV &tgt) {
    if (tgt.kind != LV::Val || !tgt.v)
      return std::nullopt;
    // Constant address of an import thunk (PLT / jmp [iat]).
    if (auto c = constOf(tgt)) {
      uint64_t a = c->getZExtValue();
      auto it = image.importThunks().find(a);
      if (it != image.importThunks().end())
        return ImportTarget{tgt.v, it->second, a, importSummary(it->second, arch->pointerBytes)};
      return std::nullopt;
    }
    // Load from an import pointer slot (IAT / GOT).
    auto matchDirectSlot = [&](Value v) -> std::optional<ImportTarget> {
      Value cur = v;
      if (auto ext = cur.getDefiningOp<arith::ExtUIOp>())
        cur = ext.getIn();
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        APInt c;
        if (matchPattern(ld.getAddr(), m_ConstantInt(&c))) {
          uint64_t slot = c.getZExtValue();
          if (auto imp = image.importAt(slot))
            return ImportTarget{v, *imp, slot, importSummary(*imp, arch->pointerBytes)};
        }
      }
      return std::nullopt;
    };
    if (auto imp = matchDirectSlot(tgt.v))
      return imp;

    // Under assumptions: import pointer + anti-breakpoint offset
    // (VMProtect checks `*(uint8_t*)import == 0xCC` and adds a small offset
    // to skip/corrupt the call if a software breakpoint is set on the API).
    if (assume) {
      if (auto add = tgt.v.getDefiningOp<arith::AddIOp>()) {
        Value base = add.getLhs(), off = add.getRhs();
        auto imp = matchDirectSlot(base);
        if (!imp) {
          std::swap(base, off);
          imp = matchDirectSlot(base);
        }
        if (imp) {
          if (auto tv = matchTwoValued(off, tgt.v.getLoc())) {
            if (tv->cTrue.isZero() || tv->cFalse.isZero()) {
              if (!tv->cond || exprReadsAddr(tv->cond, base)) {
                assumedNoBreakpoints.insert(imp->name);
                return imp;
              }
            }
          }
        }
      }
      // External thunk constant + anti-breakpoint offset folded into a
      // two-valued expression (e.g. `(*(uint8_t*)thunk == 0xCC) ? thunk+2 : thunk`).
      if (auto tv = matchTwoValued(tgt.v, tgt.v.getLoc());
          tv && tv->cTrue != tv->cFalse) {
        auto tryThunk = [&](const APInt &cand) -> std::optional<ImportTarget> {
          uint64_t a = cand.getZExtValue();
          auto it = image.importThunks().find(a);
          if (it == image.importThunks().end())
            return std::nullopt;
          if (!tv->cond || exprReadsConstAddr(tv->cond, a)) {
            assumedNoBreakpoints.insert(it->second);
            return ImportTarget{constant(cand, tgt.v.getLoc()), it->second, a,
                                importSummary(it->second, arch->pointerBytes)};
          }
          return std::nullopt;
        };
        if (auto imp = tryThunk(tv->cTrue))
          return imp;
        if (auto imp = tryThunk(tv->cFalse))
          return imp;
      }
    }
    return std::nullopt;
  }

  Value materializeStackAddr(int64_t off, int8_t scale, Location loc) {
    unsigned pw = arch->pointerBytes * 8;
    Value offC = constant(APInt(pw, uint64_t(off)), loc);
    if (scale == -1)
      return arith::SubIOp::create(b, loc, offC, entrySp);
    return off == 0 ? entrySp
                    : Value(arith::AddIOp::create(b, loc, entrySp, offC));
  }

  /// The bits of the stack address `scale * entry_sp + off`, to compute with
  /// when an operation does not yield a stack address again. Obfuscators mix
  /// them into opaque values in which they cancel out. They are built from a
  /// symbol of their own: an address computed from them may lie in the frame,
  /// which is tracked here and not in memory, so `usesStackBits` refuses it.
  Value stackBits(int64_t off, int8_t scale, Location loc) {
    unsigned pw = arch->pointerBytes * 8;
    if (!stackBitsSym) {
      OpBuilder::InsertionGuard g(b);
      b.setInsertionPointToStart(entrySp.getParentBlock());
      Value zero = arith::ConstantOp::create(
          b, loc, b.getIntegerAttr(b.getIntegerType(pw), 0));
      stackBitsSym = arith::AddIOp::create(b, loc, entrySp, zero);
    }
    if (!off && scale == 1)
      return stackBitsSym;
    Value offC = constant(APInt(pw, uint64_t(off)), loc);
    return scale == 1
               ? Value(arith::AddIOp::create(b, loc, stackBitsSym, offC))
               : Value(arith::SubIOp::create(b, loc, offC, stackBitsSym));
  }

  /// What the ABI says about the stack pointer at entry: `bias` modulo
  /// `align` (0: nothing).
  std::pair<unsigned, int64_t> entryAlignment() const {
    if (!opts.resolve.stack.entryAlign && arch->arch == common::Arch::X86_64)
      return {16, 8};
    return {opts.resolve.stack.entryAlign, opts.resolve.stack.entryBias};
  }

  /// What a flag of, or a comparison with, a stack address and a small
  /// constant is wherever a 64-bit stack is: not next to 0, to the sign
  /// boundary or to the end. (`sub rsp, 16` borrows nothing; obfuscated code
  /// branches on that.) It must be the same at both ends of the addresses of
  /// programs and of kernels; the sign, which is not, and the parity stay
  /// unknown.
  std::optional<bool> ofAnyStack(Operation &op, const LV &lhs,
                                 const LV &rhs) const {
    constexpr int64_t kNear = 0x8000; // no stack is that close to an end
    if (arch->pointerBytes != 8)
      return std::nullopt;
    auto flag = dyn_cast<mach::FlagOpOp>(op);
    auto cmp = dyn_cast<arith::CmpIOp>(op);
    if (!cmp && (!flag || flag.getFlag() == mach::FlagKind::pf ||
                 (flag.getKind() != mach::FlagOp::add &&
                  flag.getKind() != mach::FlagOp::sub &&
                  flag.getKind() != mach::FlagOp::inc &&
                  flag.getKind() != mach::FlagOp::dec)))
      return std::nullopt;
    auto [align, bias] = entryAlignment();
    if (flag && flag.getFlag() == mach::FlagKind::af && align < 16)
      return std::nullopt;
    std::optional<bool> out;
    for (uint64_t sp : {0x10000ull, 0x7fffffff0000ull, 0xffff800000010000ull,
                        0xffffffffffff0000ull}) {
      SmallVector<APInt, 2> args;
      for (Value v : op.getOperands()) {
        const LV &lv = v == op.getOperand(0) ? lhs : rhs;
        if (lv.kind == LV::Stack) {
          if (lv.scale != 1 || lv.off <= -kNear || lv.off >= kNear)
            return std::nullopt;
          args.push_back(APInt(64, sp + uint64_t(bias) + uint64_t(lv.off)));
        } else if (auto k = constOf(lv);
                   k && k->getBitWidth() == 64 && k->sgt(-kNear) &&
                   k->slt(kNear)) {
          args.push_back(*k);
        } else {
          return std::nullopt;
        }
      }
      const bool here =
          flag ? mach::evalFlag(flag.getFlag(), flag.getKind(), args)
               : arith::applyCmpPredicate(cmp.getPredicate(), args[0], args[1]);
      if (out && *out != here)
        return std::nullopt;
      out = here;
    }
    return out;
  }

  /// `low` replaces the low bits of the stack address entry_sp + off: if it is
  /// these bits with some cleared that the alignment at entry fixes (`and dil,
  /// -16`), the offset of the address this gives.
  std::optional<int64_t> alignedPart(Value low, int64_t off) const {
    auto [align, bias] = entryAlignment();
    auto mask = low.getDefiningOp<arith::AndIOp>();
    APInt keep, k(arch->pointerBytes * 8, 0);
    if (!align || !mask || !matchPattern(mask.getRhs(), m_ConstantInt(&keep)))
      return std::nullopt;
    auto part = mask.getLhs().getDefiningOp<mach::SliceOp>();
    if (!part || part.getOffset() != 0)
      return std::nullopt;
    Value address = part.getInput();
    if (auto add = address.getDefiningOp<arith::AddIOp>();
        add && address != stackBitsSym) {
      if (!matchPattern(add.getRhs(), m_ConstantInt(&k)))
        return std::nullopt;
      address = add.getLhs();
    }
    if (!stackBitsSym || address != stackBitsSym ||
        k.trunc(keep.getBitWidth()) !=
            APInt(k.getBitWidth(), uint64_t(off)).trunc(keep.getBitWidth()))
      return std::nullopt;
    APInt cleared = ~keep;
    if (cleared.uge(align))
      return std::nullopt;
    return off - ((bias + off) & int64_t(cleared.getZExtValue()));
  }

  bool usesStackBits(Value root) const {
    if ((!stackBitsSym && stackArgs.empty()) || !root)
      return false;
    // Bottom up, each value once: the answers are kept.
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value cur = work.back();
      if (stackBitsIn.count(cur)) {
        work.pop_back();
        continue;
      }
      bool found = cur == stackBitsSym || stackArgs.contains(cur), open = false;
      Operation *def = cur.getDefiningOp();
      // What memory holds does not come from them: stored at a constant
      // address they are in `addresses`, other such stores are refused.
      if (!found && def && !isa<mach::LoadOp, mach::CallOp>(def))
        for (Value x : def->getOperands()) {
          auto known = stackBitsIn.find(x);
          if (known == stackBitsIn.end()) {
            work.push_back(x);
            open = true;
          } else {
            found |= known->second;
          }
        }
      if (open && !found)
        continue;
      stackBitsIn[cur] = found;
    }
    return stackBitsIn.lookup(root);
  }
  mutable DenseMap<Value, bool> stackBitsIn; // kept: see forget

  /// What is known of values is kept as long as they are: `op` is about to be
  /// erased, and another operation may get its address.
  void forget(Operation *op) {
    for (Value gone : op->getResults()) {
      untrackedUndefs.erase(gone);
      untrackedIn.erase(gone);
      stackBitsIn.erase(gone);
      knownIn.erase(gone);
      valuesIn.erase(gone);
      proven.erase(gone);
      depths.erase(gone);
      forgetDecision(gone);
      numberIn.erase(gone);
      twoValued.erase(gone.getAsOpaquePointer());
      bitsIn.bits.erase(gone);
      decidedBits.bits.erase(gone);
      if (takesBack)
        inIteDone.erase(gone); // what it is in went first (takeBack)
      else if (inIteDone.contains(gone))
        forgetAnswers();
      expandedIn.erase(gone);
      opaque.erase(gone);
      exclusive.erase(gone);
      kept.erase(gone);
      freshBlocks.erase(gone);
      threadIds.erase(gone);
    }
  }

  /// What was found out and decided during a speculation, in order: it may be
  /// about operations that go with it. What is older is not, and stays: large
  /// decisions take long to make again. (An older search in `iteDone` costs
  /// nothing, so those that use it get further, and a result may grow. Paying
  /// for it was tried: see the handover.)
  struct Found {
    enum Kind { Ite, Two, Bit, DecidedBit, Expanded, ArgBit } kind;
    std::array<uintptr_t, 3> key;
  };
  std::vector<Found> found;
  unsigned speculations = 0; // under way
  bool takesBack = false;
  void note(typename Found::Kind kind, uintptr_t a, uintptr_t b = 0,
            uintptr_t c = 0) {
    if (speculations)
      found.push_back({kind, {a, b, c}});
  }
  static uintptr_t keyOf(Value v) { return uintptr_t(v.getAsOpaquePointer()); }
  /// Drops what was found since there were `count`.
  void takeBack(size_t count) {
    for (; found.size() > count; found.pop_back()) {
      const auto &k = found.back().key;
      auto ptr = [&](unsigned i) { return reinterpret_cast<void *>(k[i]); };
      const Value v = found.back().kind == Found::Ite
                          ? Value()
                          : Value::getFromOpaquePointer(ptr(0));
      switch (found.back().kind) {
      case Found::Ite:
        iteDone.erase({unsigned(k[0]), unsigned(k[1]), unsigned(k[2])});
        break;
      case Found::Two:
        twoValued.erase(ptr(0));
        break;
      case Found::Bit:
      case Found::DecidedBit: {
        auto &bits =
            (found.back().kind == Found::Bit ? bitsIn : decidedBits).bits;
        if (auto it = bits.find(v); it != bits.end())
          it->second.erase(unsigned(k[1]));
        break;
      }
      case Found::Expanded:
        expandedIn.erase(v);
        break;
      case Found::ArgBit:
        argBits.erase({v, unsigned(k[1])});
        break;
      }
    }
  }

  /// Flushes tracked non-RetAddr stack bytes at `off >= floor` into `token`
  /// via `mach.store` so an external call observes stack arguments and any
  /// local buffers whose address escaped. Sets `sawStackPtr` if a flushed
  /// stack slot holds a stack pointer.
  Value flushStackToMem(const Memory &m, int64_t floor, Value token,
                        Location loc, bool &sawStackPtr) {
    auto it = m.bytes.lower_bound(floor);
    while (it != m.bytes.end()) {
      int64_t off = it->first;
      const Byte &first = it->second;
      if (first.retAddr || (!first.v && !first.stackOff)) {
        ++it;
        continue;
      }
      // Contiguous whole stack pointer (Stack or StackSelect).
      if (first.stackOff && first.idx == 0) {
        unsigned pw = arch->pointerBytes;
        bool whole = true;
        auto probe = it;
        for (unsigned k = 0; k < pw; ++k) {
          if (probe == m.bytes.end() || probe->first != off + int64_t(k) ||
              probe->second.stackOff != first.stackOff ||
              probe->second.stackOff2 != first.stackOff2 ||
              probe->second.stackScale != first.stackScale ||
              probe->second.v != first.v || probe->second.idx != k) {
            whole = false;
            break;
          }
          ++probe;
        }
        if (whole) {
          sawStackPtr = true;
          Value ptrVal;
          if (first.stackScale == 2 && first.v && !containsUntracked(first.v)) {
            Value tAddr = materializeStackAddr(*first.stackOff, 1, loc);
            Value fAddr = materializeStackAddr(first.stackOff2, 1, loc);
            ptrVal = arith::SelectOp::create(b, loc, first.v, tAddr, fAddr);
          } else {
            ptrVal = materializeStackAddr(*first.stackOff, first.stackScale, loc);
          }
          Value addr = materializeStackAddr(off, 1, loc);
          token = mach::StoreOp::create(b, loc, token.getType(), ptrVal, token,
                                        addr);
          it = probe;
          continue;
        }
      }
      if (first.v && !first.stackOff && usesStackBits(first.v))
        sawStackPtr = true;
      // Contiguous whole SSA value.
      if (first.v && !first.stackOff && !containsUntracked(first.v) &&
          first.idx == 0) {
        unsigned bw = first.v.getType().getIntOrFloatBitWidth();
        if (bw % 8 == 0) {
          unsigned nb = bw / 8;
          bool whole = true;
          auto probe = it;
          for (unsigned k = 0; k < nb; ++k) {
            if (probe == m.bytes.end() || probe->first != off + int64_t(k) ||
                probe->second.stackOff || probe->second.retAddr ||
                probe->second.v != first.v || probe->second.idx != k) {
              whole = false;
              break;
            }
            ++probe;
          }
          if (whole) {
            Value addr = materializeStackAddr(off, 1, loc);
            token = mach::StoreOp::create(b, loc, token.getType(), first.v,
                                          token, addr);
            it = probe;
            continue;
          }
        }
      }
      // Single byte fallback (skip partial stack pointers or untracked values).
      if (first.v && !first.stackOff && !containsUntracked(first.v)) {
        Value bv = extractByteVal(first, loc);
        Value addr = materializeStackAddr(off, 1, loc);
        token = mach::StoreOp::create(b, loc, token.getType(), bv, token, addr);
      }
      ++it;
    }
    return token;
  }

  /// Emit an external import call and compute the post-call machine state
  /// under the active calling convention.
  std::optional<SmallVector<LV>>
  emitExternalCall(Location loc, const ImportTarget &imp,
                   ArrayRef<LV> stateVals, TypeRange resultTypes) {
    if (diamondDepth > 0)
      return std::nullopt;
    if (tracing())
      llvm::errs() << "vm-extern " << imp.name << " at " << loc << "\n";
    if (stateVals.size() != arch->numValues)
      return failAt("an external call with unexpected state shape", loc);
    LV spLV = stateVals[arch->spIdx];
    LV memLV = stateVals[arch->memIdx];
    if (spLV.kind != LV::Stack)
      return failAt("an external call with untracked stack pointer", loc);
    if (memLV.kind != LV::Mem)
      return failAt("an external call with untracked memory state", loc);

    unsigned pops = 0;
    if (arch->arch == common::Arch::X86_32)
      pops = x86::importPops(imp.name);
    int64_t afterSp = spLV.off + int64_t(arch->callPushBytes) + int64_t(pops);

    auto ci = common::conventionInfo(effectiveConvention());
    // An API on an object at a constant address (no stack address stored
    // there) keeps everything else known: the object's bytes are written to
    // memory before (stores to globals are emitted) and lost after.
    std::optional<uint64_t> object;
    if (imp.summary.objectBytes && !ci.intArgs.empty()) {
      const LV &p = stateVals[ci.intArgs[0]];
      if (auto c = p.kind == LV::Val ? constOf(p) : std::nullopt) {
        object = c->getZExtValue();
        for (unsigned i = 0; i < imp.summary.objectBytes; ++i)
          if (memLV.mem->addresses.count(*object + i))
            object.reset();
      }
    }
    // A stack address it is given and stores to a global is known elsewhere
    // from then on.
    const bool confined =
        imp.summary.confined &&
        (imp.summary.leaks.empty() || memLV.mem->addresses.empty()) &&
        llvm::none_of(imp.summary.leaks, [&](unsigned i) {
          const LV &lv = stateVals[i];
          return lv.kind != LV::Val || containsUntracked(lv.v) ||
                 usesStackBits(lv.v);
        });
    // Its effect on memory is known.
    const bool pure = imp.summary.pure || confined || object;
    // Through a global that holds an address in the frame, too.
    bool stackEscapesNow =
        (memLV.mem->stackEscaped || !memLV.mem->addresses.empty()) && !pure;
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      if (ci.arguments[i] && !pure &&
          (stateVals[i].kind == LV::Stack ||
           stateVals[i].kind == LV::StackSelect))
        stackEscapesNow = true;
    }

    // Flush caller's frame bytes at `off >= afterSp` (stack arguments and any
    // local buffers passed by pointer) to memory before the call.
    bool sawStackPtrOnStack = false;
    Value memToken = memLV.mem->token;
    if (!pure)
      memToken = flushStackToMem(*memLV.mem, afterSp, memToken, loc,
                                 sawStackPtrOnStack);
    if (sawStackPtrOnStack)
      stackEscapesNow = true;

    SmallVector<Value> callArgs;
    callArgs.reserve(stateVals.size());
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      LV lv = stateVals[i];
      if (ci.arguments[i] && !pure && lv.kind == LV::Val && lv.v &&
          !imp.summary.unread.count(i) && usesStackBits(lv.v)) {
        lv = withoutJunk(lv, loc, /*always=*/true);
        if (lv.kind == LV::Val && usesStackBits(lv.v)) traceValue("argument", lv); // TMPCONC
      }
      if (i == arch->spIdx) {
        callArgs.push_back(materializeStackAddr(lv.off, lv.scale, loc));
      } else if (i == arch->memIdx) {
        callArgs.push_back(memToken);
      } else if (imp.summary.unread.count(i)) {
        callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      } else if (lv.kind == LV::Val && !containsUntracked(lv.v) &&
                 !(ci.arguments[i] && !pure && usesStackBits(lv.v))) {
        callArgs.push_back(lv.v);
      } else if (lv.kind == LV::Stack && lv.scale == 1) {
        if (ci.arguments[i])
          callArgs.push_back(materializeStackAddr(lv.off, lv.scale, loc));
        else
          callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      } else if (lv.kind == LV::StackSelect && lv.v &&
                 !containsUntracked(lv.v)) {
        if (ci.arguments[i]) {
          Value tAddr = materializeStackAddr(lv.off, 1, loc);
          Value fAddr = materializeStackAddr(lv.off2, 1, loc);
          callArgs.push_back(
              arith::SelectOp::create(b, loc, lv.v, tAddr, fAddr));
        } else {
          callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
        }
      } else {
        // Untracked or RetAddr in a non-argument register (or dead flags).
        if (ci.arguments[i])
          return failAt(
              llvm::formatv(
                  "an untracked argument ({0}) passed to external call {1}",
                  arch->valueName(i), imp.name)
                  .str(),
              loc);
        callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      }
    }

    auto call = mach::CallOp::create(b, loc, resultTypes, imp.targetVal,
                                     callArgs);
    if (pops)
      call->setAttr("kraftwerk.pops", b.getI64IntegerAttr(pops));

    auto nextMem = std::make_shared<Memory>(*memLV.mem);
    nextMem->token = call.getResult(arch->memIdx);
    // A global it stored to holds what memory has there now, not its initial
    // value. Read as the widest aligned words that are all written.
    auto written = [&](const std::set<uint64_t> &all) {
      for (auto it = all.begin(); it != all.end();) {
        const uint64_t at = *it;
        unsigned n = arch->pointerBytes;
        auto whole = [&] {
          if (at % n)
            return false;
          for (unsigned i = 1; i < n; ++i)
            if (!all.count(at + i))
              return false;
          return true;
        };
        while (!whole())
          n /= 2;
        Value addr = constant(APInt(arch->pointerBytes * 8, at), loc);
        Value now = mach::LoadOp::create(b, loc, b.getIntegerType(n * 8),
                                         nextMem->token, addr);
        for (unsigned i = 0; i < n; ++i, ++it) {
          Byte byte;
          byte.v = now;
          byte.idx = i;
          setGlobal(*nextMem, at + i, byte, /*address=*/false);
        }
      }
    };
    if (object) {
      std::set<uint64_t> all;
      for (unsigned i = 0; i < imp.summary.objectBytes; ++i)
        all.insert(*object + i);
      written(all);
    } else if (confined) {
      written(imp.summary.writes);
    } else if (!imp.summary.pure) {
      const std::vector<uint64_t> kept = atRest(*memLV.mem);
      nextMem->globals.clear();
      nextMem->externalCall = true;
      for (uint64_t at : kept)
        for (unsigned i = 0; i < kRestWord; ++i) {
          setGlobal(*nextMem, at + i, memLV.mem->globals.find(at + i)->second,
                    /*address=*/false);
          assumedKeptByCalls.insert(at + i);
        }
    }
    if (stackEscapesNow) {
      nextMem->stackEscaped = true;
      nextMem->escapedFloor = std::min(nextMem->escapedFloor, afterSp);
    }
    // Drop stack bytes below the returned stack pointer (callee's frame and
    // the popped return address). If a stack pointer escaped into the call,
    // also invalidate all non-RetAddr stack bytes at or above `afterSp` so
    // subsequent reads load the post-call values from `nextMem->token`.
    for (auto it = nextMem->bytes.begin(); it != nextMem->bytes.end();) {
      if (it->first < afterSp || (stackEscapesNow && !it->second.retAddr))
        it = nextMem->bytes.erase(it);
      else
        ++it;
    }

    SmallVector<LV> out(stateVals.size());
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      if (i == arch->spIdx) {
        out[i] = LV::stack(afterSp);
      } else if (i == arch->memIdx) {
        out[i] = LV::memory(nextMem);
      } else if (ci.calleeSaved[i] || (imp.summary.preserved.count(i) &&
                                       stateVals[i].kind != LV::None)) {
        out[i] = stateVals[i];
      } else {
        out[i] = LV::val(call.getResult(i));
      }
    }
    if (imp.summary.allocates && !ci.intRets.empty())
      freshBlocks.insert(call.getResult(ci.intRets[0]));
    tlsCall(imp.name, stateVals, ci, out, loc);
    if (StringRef(imp.name).rsplit('!').second == "GetCurrentThreadId" &&
        !ci.intRets.empty())
      threadIds.insert(call.getResult(ci.intRets[0]));
    return out;
  }
  /// What GetCurrentThreadId returned: the same each time (a function runs on
  /// one thread), and under assumptions what it was for the loader, which a
  /// runtime's per-thread data has. Only for compares: the value itself stays
  /// the call's.
  DenseSet<Value> threadIds;
  mutable unsigned threadNumber = 0; // of all of them, in `numbers`
  bool assumedThread = false;
  /// `v` as a constant, if it is (part of) the current thread's id.
  std::optional<APInt> loaderThread(Value v) const {
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!type || !assume || !image.threadId() || threadIds.empty())
      return std::nullopt;
    if (auto ext = v.getDefiningOp<arith::ExtUIOp>()) {
      auto in = loaderThread(ext.getIn());
      return in ? std::optional<APInt>(in->zext(type.getWidth()))
                : std::nullopt;
    }
    constexpr unsigned kBits = 32; // a DWORD: the rest is not defined
    const unsigned w = type.getWidth();
    unsigned off = 0;
    if (w > kBits || !threadIds.contains(partOf(v, off, w)) || off + w > kBits)
      return std::nullopt;
    return APInt(kBits, *image.threadId()).extractBits(w, off);
  }
  /// TLS / FLS slots: under assumptions, a slot the run has not set holds
  /// what it held when the loader emulation stopped (a runtime's per-thread
  /// data, which its allocator keeps there).
  void tlsCall(StringRef name, ArrayRef<LV> stateVals,
               const common::ConventionInfo &ci, SmallVector<LV> &out,
               Location loc) {
    StringRef fn = name.contains('!') ? name.rsplit('!').second : name;
    const bool get = fn == "TlsGetValue" || fn == "FlsGetValue",
               set = fn == "TlsSetValue" || fn == "FlsSetValue";
    if ((!get && !set) || ci.intArgs.empty() || ci.intRets.empty())
      return;
    const LV &idx = stateVals[ci.intArgs[0]];
    auto k = idx.kind == LV::Val ? constOf(idx) : std::nullopt;
    if (set) {
      if (k)
        tlsSet.insert(k->getZExtValue());
      else
        tlsSetAny = true;
      return;
    }
    if (!assume || !k || tlsSetAny || tlsSet.count(k->getZExtValue()))
      return;
    auto value = image.tlsValue(k->getZExtValue());
    if (!value)
      return;
    assumedTls.insert(k->getZExtValue());
    out[ci.intRets[0]] = LV::val(constant(
        APInt(arch->pointerBytes * 8, *value), loc));
  }
  std::set<uint64_t> tlsSet, assumedTls;
  bool tlsSetAny = false;
  /// Blocks allocators returned (`CallSummary::allocates`).
  DenseSet<Value> freshBlocks;
  /// Whether `addr` is in a block an allocator returned: the block plus or
  /// minus offsets that are not themselves such blocks. Taken to stay in the
  /// block (anything else is undefined behaviour), so apart from the image
  /// and the stack.
  bool inFreshBlock(Value addr, unsigned depth = 0) const {
    if (freshBlocks.contains(addr))
      return true;
    if (depth > 8)
      return false;
    Operation *def = addr.getDefiningOp();
    if (auto add = dyn_cast_or_null<arith::AddIOp>(def))
      return inFreshBlock(add.getLhs(), depth + 1) !=
             inFreshBlock(add.getRhs(), depth + 1);
    if (auto sub = dyn_cast_or_null<arith::SubIOp>(def))
      return inFreshBlock(sub.getLhs(), depth + 1) &&
             !inFreshBlock(sub.getRhs(), depth + 1);
    return false;
  }

  /// Whether the code before `at` looks like a call that returns there.
  bool followsCall(uint64_t at) const {
    for (unsigned n : {5u, 2u, 3u, 4u, 6u, 7u}) {
      ArrayRef<uint8_t> code = image.mappedBytes(at - n, 2);
      if (code.size() == 2 &&
          (n == 5 ? code[0] == 0xe8
                  : code[0] == 0xff && (code[1] >> 3 & 7) == 2))
        return true;
    }
    return false;
  }

  /// Handles `mach.jump_indirect` (including `ret` lifted with retProbes).
  /// Updates `env` and `blk` on Continue, or `stateVals` on Returned.
  JumpOutcome handleIndirectJump(Location loc, bool isRet, const LV &given,
                                 SmallVector<LV> &stateVals, Frame &frame,
                                 DenseMap<Value, LV> &env, Block *&blk) {
    // Calls and returns have the direction flag clear by convention.
    auto leavesDown = [&] {
      if (frame.down)
        failAt("a call or return with the direction flag set", loc);
      return frame.down;
    };
    LV tgt = provenConstant(given, loc);
    if (tgt.kind == LV::Val && tgt.v && !constOf(tgt) && !valuesOf(tgt.v))
      tgt = provenExactly(tgt, loc);
    // 1. Caller's original return address -> real function return.
    if (tgt.kind == LV::RetAddr) {
      if (leavesDown())
        return JumpOutcome::Failed;
      if (frame.entered)
        emitVMExit(loc, frame);
      return JumpOutcome::Returned;
    }

    // 2. Jump / VM-exit-ret into an external import (IAT slot or thunk) or a
    // known local function start (e.g. a non-virtualized .pdata helper called
    // via VMExit).
    auto callTarget = matchImportTarget(tgt);
    if (!callTarget && isRet && (frame.entered || stats.interpreters > 0)) {
      if (auto c = constOf(tgt)) {
        uint64_t dst = c->getZExtValue();
        const auto &funcs = image.functions();
        // With a return address on the stack: handlers may be listed as
        // functions, too (those the protector wrote unwind data for).
        auto returns = [&] {
          const LV &sp = stateVals[arch->spIdx], &m = stateVals[arch->memIdx];
          if (sp.kind != LV::Stack || m.kind != LV::Mem)
            return false;
          auto to = readStack(*m.mem, sp.off, arch->pointerBytes,
                              b.getIntegerType(arch->pointerBytes * 8), loc,
                              nullptr);
          auto pc = to ? constOf(*to) : std::nullopt;
          return to && (to->kind == LV::RetAddr ||
                        (pc && image.isExecutable(pc->getZExtValue())));
        };
        if (dst != rootEntry && image.isExecutable(dst) &&
            std::binary_search(funcs.begin(), funcs.end(), dst) && returns() &&
            besideRoot(dst) && !isSmallLeaf(dst)) {
          std::string name =
              image.symbolAt(dst).value_or(
                  llvm::formatv("sub_{0:x-}", dst).str());
          callTarget = ImportTarget{tgt.v, std::move(name), dst, {}};
        }
      }
    }
    if (forcedCall)
      callTarget = std::exchange(forcedCall, std::nullopt);
    if (callTarget) {
      if (leavesDown())
        return JumpOutcome::Failed;
      if (frame.entered)
        emitVMExit(loc, frame);
      LV spLV = stateVals[arch->spIdx];
      LV memLV = stateVals[arch->memIdx];
      if (spLV.kind != LV::Stack || memLV.kind != LV::Mem) {
        failAt("an external call via indirect jump with untracked stack", loc);
        return JumpOutcome::Failed;
      }
      // Read the continuation return address sitting at [rsp] (pushed before
      // entering the callee, just as x86 `call` pushes its return address).
      auto contAddr = readStack(
          *memLV.mem, spLV.off, arch->pointerBytes,
          b.getIntegerType(arch->pointerBytes * 8), loc, nullptr);
      if (!contAddr)
        return JumpOutcome::Failed;

      SmallVector<Type> stateTypes = arch->types(b.getContext());
      auto after = emitExternalCall(loc, *callTarget, stateVals, stateTypes);
      if (!after)
        return JumpOutcome::Failed;
      stateVals = std::move(*after);

      // Tail-call to import: continuation is caller's return address.
      if (contAddr->kind == LV::RetAddr)
        return JumpOutcome::Returned;

      auto contPc = constOf(*contAddr);
      if (!contPc && mayForkAfterCall && contAddr->kind == LV::Val &&
          !containsUntracked(contAddr->v))
        if (auto tv = matchTwoValued(contAddr->v, loc);
            tv && tv->cond && !containsUntracked(tv->cond) &&
            tv->cTrue != tv->cFalse &&
            image.isExecutable(tv->cTrue.getZExtValue()) &&
            image.isExecutable(tv->cFalse.getZExtValue())) {
          forkAfterCall = ForkAfterCall{*tv, contAddr->v, stateVals};
          return JumpOutcome::Fork;
        }
      if (!contPc || !image.isExecutable(contPc->getZExtValue())) {
        blame(*contAddr);
        failAt("an external call returned to an unknown address", loc);
        return JumpOutcome::Failed;
      }
      uint64_t nextPc = contPc->getZExtValue();
      auto frag =
          liftFragment(nextPc, /*down=*/false, stateVals[arch->memIdx]);
      if (!frag) {
        failAt(llvm::formatv("cannot lift continuation at {0:x}", nextPc).str(),
               loc);
        return JumpOutcome::Failed;
      }
      // Reset frame entry for any subsequent VM entry after the API call.
      frame.entry = nextPc;
      env.clear();
      blk = &frag->front();
      for (auto [arg, lv] : llvm::zip(blk->getArguments(), stateVals))
        env[arg] = lv;
      return JumpOutcome::Continue;
    }

    // 3. Constant executable address -> threaded handler dispatch or push/ret.
    if (auto c = constOf(tgt)) {
      uint64_t dst = c->getZExtValue();
      // Code lifted as a function stops at `std`, which a fragment follows.
      auto stuck = [&] {
        auto frag = liftFragment(dst, frame.down, stateVals[arch->memIdx]);
        if (!frag)
          return true;
        auto jump = dyn_cast<mach::JumpIndirectOp>(frag->front().getTerminator());
        APInt to;
        return jump && addrOf(jump.getLoc()) == dst &&
               matchPattern(jump.getTarget(), m_ConstantInt(&to)) && to == dst;
      };
      if (!isRet && addrOf(loc) && *addrOf(loc) == dst && stuck()) {
        failAt(llvm::formatv("an unsupported instruction at {0:x}", dst).str(),
               loc);
        return JumpOutcome::Failed;
      }
      if (!image.isExecutable(dst)) {
        failAt(llvm::formatv("an indirect jump to non-executable {0:x}", dst)
                   .str(),
               loc);
        return JumpOutcome::Failed;
      }
      // `push handler; ret` dispatches, too.
      const bool dispatches = !isRet || !followsCall(dst);
      if (!lastFetch && dispatches && lastData.code &&
          code.tables.advances(lastData.by))
        wideDispatches.insert(lastData.code);
      if (lastFetch && dispatches)
        noteDispatch(loc, *c, frame);
      else if (isRet && frame.entered && !flat)
        emitVMExit(loc, frame);
      auto frag = liftFragment(dst, frame.down, stateVals[arch->memIdx]);
      if (!frag) {
        failAt(llvm::formatv("cannot lift indirect target {0:x}", dst).str(),
               loc);
        return JumpOutcome::Failed;
      }
      env.clear();
      blk = &frag->front();
      for (auto [arg, lv] : llvm::zip(blk->getArguments(), stateVals))
        env[arg] = lv;
      return JumpOutcome::Continue;
    }

    traceValue("jump target", tgt);
    traceConcrete("jump target", tgt.v); // TMPCONC
    blame(tgt);
    failAt("an unresolved indirect jump", loc);
    return JumpOutcome::Failed;
  }

  /// Whether `a` and `b` are computed the same way from the same values.
  bool sameValue(Value a, Value b) const {
    if (a == b)
      return true;
    return a && b && a.getType() == b.getType() && numberOf(a) == numberOf(b);
  }
  /// `op` where its operands in `map` are the same value, also as two
  /// operations: what is left undecided of that forks later, and one side of
  /// such a fork cannot happen.
  Value foldEqual(Operation &op, IRMapping &map, Location loc) {
    if (!isa<arith::SubIOp, arith::XOrIOp, arith::AndIOp, arith::OrIOp,
             arith::CmpIOp>(op))
      return {};
    Value x = map.lookup(op.getOperand(0));
    if (auto cmp = dyn_cast<arith::CmpIOp>(op)) {
      // The current thread's id with one the loader's thread left.
      Value y = map.lookup(op.getOperand(1));
      APInt k;
      std::optional<bool> known;
      if (matchPattern(y, m_ConstantInt(&k))) {
        if (auto id = loaderThread(x))
          known = arith::applyCmpPredicate(cmp.getPredicate(), *id, k);
      } else if (matchPattern(x, m_ConstantInt(&k))) {
        if (auto id = loaderThread(y))
          known = arith::applyCmpPredicate(cmp.getPredicate(), k, *id);
      }
      if (known) {
        assumedThread = true;
        return constant(APInt(1, *known), loc);
      }
    }
    if (!sameValue(x, map.lookup(op.getOperand(1))))
      return {};
    if (auto cmp = dyn_cast<arith::CmpIOp>(op)) {
      const APInt zero(1, 0);
      return constant(
          APInt(1, arith::applyCmpPredicate(cmp.getPredicate(), zero, zero)),
          loc);
    }
    if (isa<arith::SubIOp, arith::XOrIOp>(op))
      return constant(APInt::getZero(x.getType().getIntOrFloatBitWidth()), loc);
    return x;
  }
  /// A number per way to compute a value: numbers are not used again, so what
  /// is in `numbers` holds when the operations are gone.
  unsigned numberOf(Value root) const {
    if (auto it = numberIn.find(root); it != numberIn.end())
      return it->second;
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value v = work.back();
      if (numberIn.count(v)) {
        work.pop_back();
        continue;
      }
      if (threadIds.contains(v)) {
        if (!threadNumber)
          threadNumber = nextNumber++;
        numberIn[v] = threadNumber;
        continue;
      }
      Operation *def = v.getDefiningOp();
      if (!def || def->getNumRegions() ||
          (!isMemoryEffectFree(def) && !isa<mach::LoadOp>(def))) {
        numberIn[v] = nextNumber++;
        continue;
      }
      bool open = false;
      for (Value x : def->getOperands())
        if (!numberIn.count(x)) {
          work.push_back(x);
          open = true;
        }
      if (open)
        continue;
      std::vector<uintptr_t> key{
          uintptr_t(def->getName().getAsOpaquePointer()),
          uintptr_t(def->getAttrDictionary().getAsOpaquePointer()),
          uintptr_t(v.getType().getAsOpaquePointer()),
          cast<OpResult>(v).getResultNumber()};
      for (Value x : def->getOperands())
        key.push_back(numberIn.lookup(x));
      if (def->hasTrait<OpTrait::IsCommutative>()) // `a | b` is `b | a`
        llvm::sort(key.end() - def->getNumOperands(), key.end());
      auto [it, fresh] = numbers.try_emplace(std::move(key), nextNumber);
      nextNumber += fresh;
      numberIn[v] = it->second;
    }
    return numberIn.lookup(root);
  }
  struct KeyHash {
    size_t operator()(const std::vector<uintptr_t> &key) const {
      return llvm::hash_combine_range(key.begin(), key.end());
    }
  };
  mutable DenseMap<Value, unsigned> numberIn; // kept: see forget
  mutable std::unordered_map<std::vector<uintptr_t>, unsigned, KeyHash> numbers;
  mutable unsigned nextNumber = 1;

  /// Whether nothing after `user` reads `v`, which is made anew whenever
  /// control gets to the block they are in.
  static bool isLastUse(Value v, Operation *user) {
    return v.getParentBlock() == user->getBlock() &&
           llvm::all_of(v.getUsers(), [&](Operation *other) {
             return other == user || (other->getBlock() == user->getBlock() &&
                                      other->isBeforeInBlock(user));
           });
  }

  bool equalByte(const Byte &a, const Byte &b) const {
    if (a.retAddr != b.retAddr || a.stackOff != b.stackOff ||
        a.stackOff2 != b.stackOff2 || a.stackScale != b.stackScale)
      return false;
    if (a.stackScale == 2)
      return a.idx == b.idx && sameValue(a.v, b.v);
    if (a.retAddr || a.stackOff)
      return a.idx == b.idx;
    if (!a.v && !b.v)
      return true;
    if (!a.v || !b.v)
      return false;
    if (a.idx == b.idx && sameValue(a.v, b.v))
      return true;
    APInt ka, kb;
    if (matchPattern(a.v, m_ConstantInt(&ka)) &&
        matchPattern(b.v, m_ConstantInt(&kb)))
      return ka.extractBits(8, a.idx * 8) == kb.extractBits(8, b.idx * 8);
    return false;
  }

  // --- Virtual loops (LoopPlan) ------------------------------------------

  struct Header {
    struct Arg {
      enum Kind { Token, Reg, Bytes } kind;
      int64_t at = 0;     // register, or first stack byte
      unsigned bytes = 0; // Bytes: how many
    };
    LoopPlan::Key base; // the key without control values
    LoopPlan::Key key;
    Block *block = nullptr;
    SmallVector<LV> state; // in the block, arguments in place
    SmallVector<Arg> args;
    SmallVector<SmallVector<Value>> incoming; // for each way in
    int opened = 0;                           // the first arrival
  };
  std::map<LoopPlan::Key, Header> headers;
  /// Headers opened again since (`explore`): their blocks' arguments are still
  /// in values.
  std::list<Header> widened;
  std::map<LoopPlan::Key, SmallVector<LV>> visited; // the state at the first
  /// How often each header was opened again in this evaluation.
  std::map<LoopPlan::Key, unsigned> explored;
  /// The operations evaluated when the plan last changed in this evaluation.
  std::optional<uint64_t> lastLearnt;
  /// Whether an evaluation that no longer counts has gone on long enough
  /// without learning anything: with states not settled yet it may not end.
  bool learntEnough() const {
    constexpr uint64_t kAtLeast = 200'000;
    return lastLearnt && stats.evaluated > 2 * *lastLearnt + kAtLeast;
  }
  /// What the ways here were told apart by at a point before.
  struct Carried {
    uint8_t value;
    LoopPlan::Key from;               // that point
    std::set<LoopPlan::Place> until;  // none: need not stay apart
  };
  using CarriedSlots = std::shared_ptr<const std::map<int64_t, Carried>>;
  /// A way into a program point, as it came.
  struct Arrival {
    int path; // its number among all, in `cameFrom`
    Block *blk;
    SmallVector<LV> state;
    Frame frame;
    std::optional<std::pair<uint64_t, uint64_t>> fetch;
    Position data;
    int64_t length; // operations on the way here
    CarriedSlots carried;
    LoopPlan::Place place;
  };
  CarriedSlots carried;     // on this path (shared: never changed in place)
  LoopPlan::Place lastPlace; // where the last point on it is
  int64_t wayFrom = 0;
  /// The operations on the way evaluated now, from the start.
  int64_t wayLength() const { return int64_t(stats.evaluated) - wayFrom; }
  std::map<LoopPlan::Key, std::vector<Arrival>> arrivals;
  std::vector<int> cameFrom;  // for each arrival: the last one before it
  std::vector<bool> outdated; // by a change of the plan before it
  int onPath = -1;            // the last arrival on the path evaluated now

  /// The header `key` is entered in another way than before: what was
  /// evaluated behind it is outdated.
  void forgetBehind(const LoopPlan::Key &key) {
    std::set<int> of;
    for (const Arrival &a : arrivals[key])
      of.insert(a.path);
    if (of.empty())
      return;
    for (int i = *of.begin() + 1, e = int(cameFrom.size()); i < e; ++i)
      if (cameFrom[i] >= 0 && !of.count(i) &&
          (outdated[cameFrom[i]] || of.count(cameFrom[i])))
        outdated[i] = true;
    for (auto it = arrivals.begin(); it != arrivals.end();) {
      llvm::erase_if(it->second,
                     [&](const Arrival &a) { return bool(outdated[a.path]); });
      if (it->second.empty()) {
        if (auto h = headers.find(it->first); h != headers.end()) {
          retire(std::move(h->second));
          headers.erase(h);
        }
        visited.erase(it->first);
        it = arrivals.erase(it);
      } else {
        ++it;
      }
    }
  }
  /// Keeps of a header what `blame` needs.
  void retire(Header h) {
    if (!h.block)
      return;
    h.state.clear();
    widened.push_back(std::move(h));
  }
  std::vector<Arrival> resume; // set by `blame`: where to go on
  std::map<std::pair<Block *, Position>, std::set<LoopPlan::Key>> stackLayouts;
  bool sawEntry = false;
  std::optional<ImportTarget> forcedCall; // for handleIndirectJump
  std::set<std::string> assumedCalls;

  /// What can be handed on as a block argument: values, and stack addresses
  /// as numbers (an address again only where all ways in agree on it).
  bool passable(const LV &lv) const {
    return lv.kind == LV::Stack ||
           ((lv.kind == LV::Val || lv.kind == LV::StackSelect) && lv.v &&
            !containsUntracked(lv.v));
  }
  bool passable(const Byte &byte) const {
    if (byte.stackOff) // one of two by a condition, as in a register
      return byte.stackScale != 2 || (byte.v && !containsUntracked(byte.v));
    return byte.v && !byte.retAddr && !containsUntracked(byte.v);
  }
  Value passed(const LV &lv, Location loc) {
    if (lv.kind == LV::Stack)
      return stackBits(lv.off, lv.scale, loc);
    if (lv.kind == LV::StackSelect)
      return arith::SelectOp::create(b, loc, lv.v, stackBits(lv.off, 1, loc),
                                     stackBits(lv.off2, 1, loc));
    return lv.v;
  }
  /// Stack bytes no store wrote that are still memory's (the caller's frame).
  bool inMemory(const Memory &m, int64_t off) const {
    return off >= int64_t(arch->pointerBytes) ||
           (m.stackEscaped && off >= m.escapedFloor);
  }

  // Slots of memory: the stack by its offset from the entry stack pointer,
  // globals by their address above this.
  static constexpr int64_t kGlobals = int64_t(1) << 62;
  static bool isGlobal(int64_t slot) { return slot >= kGlobals / 2; }
  static int64_t globalSlot(uint64_t at) { return kGlobals + int64_t(at); }
  static uint64_t globalAt(int64_t slot) { return uint64_t(slot - kGlobals); }
  static std::optional<uint8_t> constOf(const Byte &byte) {
    APInt k;
    if (!byte.v || byte.stackOff || byte.retAddr ||
        !matchPattern(byte.v, m_ConstantInt(&k)))
      return std::nullopt;
    return uint8_t(k.extractBitsAsZExtValue(8, byte.idx * 8));
  }
  /// What is remembered of a slot, if anything.
  static const Byte *slotByte(const Memory &m, int64_t slot) {
    if (isGlobal(slot)) {
      auto it = m.globals.find(globalAt(slot));
      return it == m.globals.end() ? nullptr : &it->second;
    }
    auto it = m.bytes.find(slot);
    return it == m.bytes.end() ? nullptr : &it->second;
  }
  /// Nothing is remembered of it, but it can be read.
  bool slotReadable(const Memory &m, int64_t slot) const {
    return isGlobal(slot) ? !m.addresses.count(globalAt(slot))
                          : readable(m, slot);
  }
  std::optional<LV> readSlot(const Memory &m, int64_t slot, unsigned n,
                             Location loc) {
    Type type = b.getIntegerType(n * 8);
    if (!isGlobal(slot))
      return readStack(m, slot, n, type, loc, nullptr);
    uint64_t at = globalAt(slot);
    if (auto v = readGlobal(m, at, n, type, loc))
      return v;
    if (lostAddress(m, at, n))
      return std::nullopt;
    Value addr = constant(APInt(arch->pointerBytes * 8, at), loc);
    return LV::val(mach::LoadOp::create(b, loc, type, m.token, addr));
  }
  /// Nothing is known of the slot from here on.
  static void loseSlot(Memory &m, int64_t slot) {
    if (!isGlobal(slot)) {
      m.bytes[slot] = Byte{};
      return;
    }
    m.globals.erase(globalAt(slot));
    m.addresses.insert(globalAt(slot));
  }
  static void setSlot(Memory &m, int64_t slot, const Byte &byte,
                      bool address) {
    if (!isGlobal(slot)) {
      m.bytes[slot] = byte;
      return;
    }
    setGlobal(m, globalAt(slot), byte, address);
  }
  /// A store of `byte` to a global, of a stack address or not.
  static void setGlobal(Memory &m, uint64_t at, const Byte &byte,
                        bool address) {
    m.globals[at] = byte;
    if (address)
      m.addresses.insert(at);
    else
      m.addresses.erase(at);
  }
  /// A global that holds, or held, a stack address and is no longer tracked:
  /// what the memory has there is not recognized as one.
  static bool lostAddress(const Memory &m, uint64_t at, unsigned n) {
    for (unsigned i = 0; i < n; ++i)
      if (m.addresses.count(at + i) && !m.globals.count(at + i))
        return true;
    return false;
  }

  /// The program point `blk` is entered at, without control values, and what
  /// these are there.
  LoopPlan::Control controlAt(ArrayRef<LV> state, Block *blk,
                              const Frame &frame, LoopPlan::Key &base) const {
    base = {uint64_t(reinterpret_cast<uintptr_t>(blk)), lastData.data,
            uint64_t(frame.entered), lastData.code};
    for (auto [i, lv] : llvm::enumerate(state))
      if (lv.kind == LV::Stack) {
        base.push_back(i);
        base.push_back(uint64_t(lv.off) * 2 + (lv.scale < 0));
      }
    constexpr unsigned kSeveral = 3;
    LoopPlan::Control shared;
    if (lastData.data && !frame.entered) {
      // Between the virtual instructions of a machine that is entered for
      // each (its entry code runs again and again): what tells one
      // instruction from the next, learnt at one point of it, counts at all.
      // Numbers of the program only at that one: a loop's counter is not
      // what tells apart the instructions of others. A stack address in a
      // register of the machine once it was needed behind several.
      std::map<int64_t, std::set<uint64_t>> stackAt;
      std::set<int64_t> walks;
      for (auto &[other, c] : plan->control)
        if (other[1] == lastData.data && other[2] == 0) {
          const bool here = other[3] == lastData.code;
          const auto &regs = here ? c.regs : c.addressRegs;
          const auto &bytes = here ? c.bytes : c.addressBytes;
          shared.regs.insert(regs.begin(), regs.end());
          shared.bytes.insert(bytes.begin(), bytes.end());
          walks.insert(c.walks.begin(), c.walks.end());
          for (int64_t off : c.stackBytes)
            if (auto &at = stackAt[off];
                at.insert(other[3]).second && (here || at.size() >= kSeveral))
              shared.stackBytes.insert(off);
        }
      for (int64_t off : walks)
        shared.stackBytes.erase(off);
    } else if (auto it = plan->control.find(base); it != plan->control.end()) {
      shared = it->second;
    }
    // Code gone through for one piece of data after the other (a search in a
    // list): what tells the ways apart at several of them does at each. Else
    // a round would learn one.
    std::map<unsigned, unsigned> regs;
    std::map<int64_t, unsigned> bytes;
    for (auto it = plan->control.lower_bound({base[0]});
         it != plan->control.end() && it->first[0] == base[0]; ++it) {
      const LoopPlan::Key &other = it->first;
      if (other.size() != base.size() ||
          other[2] != base[2] ||
          !std::equal(base.begin() + LoopPlan::kState, base.end(),
                      other.begin() + LoopPlan::kState))
        continue;
      for (unsigned r : it->second.regs)
        if (++regs[r] == kSeveral)
          shared.regs.insert(r);
      for (int64_t off : it->second.bytes)
        if (++bytes[off] == kSeveral)
          shared.bytes.insert(off);
    }
    return shared;
  }

  /// At the point `base` with `state`: what tells the ways apart there is known
  /// of the path from now on, until something else is in the slot or, if that
  /// is where it is needed, the path gets there.
  void carryOn(ArrayRef<LV> state, Block *blk, const LoopPlan::Key &base) {
    lastPlace = {addrOf(blk->front().getLoc()).value_or(0), lastData.at()};
    const Memory &m = *state[arch->memIdx].mem;
    auto it = plan->control.find(base);
    const LoopPlan::Control *control =
        it != plan->control.end() && !it->second.bytes.empty() ? &it->second
                                                               : nullptr;
    if (!control &&
        (!carried || llvm::none_of(*carried, [&](const auto &slot) {
           return slot.second.until.count(lastPlace) ||
                  slotConstant(m, slot.first) != slot.second.value;
         })))
      return;
    auto now = carried ? std::make_shared<std::map<int64_t, Carried>>(*carried)
                       : std::make_shared<std::map<int64_t, Carried>>();
    for (auto at = now->begin(); at != now->end();) {
      Carried &of = at->second;
      const bool there = of.until.erase(lastPlace) && of.until.empty();
      at = there || slotConstant(m, at->first) != of.value ? now->erase(at)
                                                           : std::next(at);
    }
    if (control)
      for (int64_t off : control->bytes)
        if (auto value = slotConstant(m, off)) {
          Carried &of = (*now)[off];
          of.value = uint8_t(*value);
          of.from = base;
          if (auto until = control->until.find(off);
              until != control->until.end())
            of.until.insert(until->second.begin(), until->second.end());
        }
    carried = now->empty() ? nullptr : std::move(now);
  }

  LoopPlan::Key pointKey(ArrayRef<LV> state, Block *blk, const Frame &frame,
                         LoopPlan::Key &base) const {
    const LoopPlan::Control control = controlAt(state, blk, frame, base);
    LoopPlan::Key key = base;
    auto add = [&](uint64_t slot, std::optional<uint64_t> value) {
      key.push_back(slot);
      key.push_back(value.has_value());
      key.push_back(value.value_or(0));
    };
    for (unsigned r : control.regs) {
      auto c = constOf(state[r]);
      add(r, c ? std::optional<uint64_t>(c->getLimitedValue()) : std::nullopt);
    }
    const Memory &m = *state[arch->memIdx].mem;
    for (int64_t off : control.bytes)
      add(uint64_t(off), slotConstant(m, off));
    if (carried)
      for (auto &[off, what] : *carried)
        if (!what.until.empty() && !control.bytes.count(off) &&
            slotConstant(m, off) == what.value)
          add(uint64_t(off), uint64_t(what.value));
    for (int64_t off : control.stackBytes) {
      if (control.walks.count(off))
        continue;
      add(uint64_t(off), slotStackAddress(m, off));
      if (key[key.size() - 2])
        key[key.size() - 2] = 2; // not the number it is otherwise
    }
    return key;
  }
  /// Entry sp + a number, as a stack address or what `stackBits` makes of it:
  /// the number.
  std::optional<int64_t> stackNumber(Value v) const {
    if (!v)
      return std::nullopt;
    APInt k(64, 0);
    if (auto add = v.getDefiningOp<arith::AddIOp>(); add && v != stackBitsSym) {
      if (!matchPattern(add.getRhs(), m_ConstantInt(&k)))
        return std::nullopt;
      v = add.getLhs();
    }
    if (v != entrySp && v != stackBitsSym)
      return std::nullopt;
    return k.getSExtValue();
  }
  /// The byte at a slot, if it is of a stack address: which address, and which
  /// byte of it.
  std::optional<uint64_t> slotStackAddress(const Memory &m, int64_t off) const {
    const Byte *now = slotByte(m, off);
    if (!now || now->retAddr)
      return std::nullopt;
    std::optional<int64_t> at;
    if (!now->stackOff)
      at = stackNumber(now->v);
    else if (now->stackScale == 1)
      at = now->stackOff;
    return at ? std::optional<uint64_t>(uint64_t(*at) * 8 + now->idx)
              : std::nullopt;
  }
  /// Notes the stack addresses in the slots that tell the ways to `base`
  /// apart by them. True: one held too many and does not from now on.
  bool walksOn(ArrayRef<LV> state, Block *blk, const Frame &frame,
               const LoopPlan::Key &base) {
    constexpr unsigned kPlaces = 8;
    LoopPlan::Key same;
    const LoopPlan::Control control = controlAt(state, blk, frame, same);
    bool walks = false;
    for (int64_t off : control.stackBytes) {
      if (control.walks.count(off))
        continue;
      auto at = slotStackAddress(*state[arch->memIdx].mem, off);
      if (!at)
        continue;
      auto &places = stackPlaces[{base, off}];
      places.insert(*at);
      if (places.size() > kPlaces) {
        plan->control[base].walks.insert(off);
        plan->dirty = walks = true;
      }
    }
    return walks;
  }
  std::map<std::pair<LoopPlan::Key, int64_t>, std::set<uint64_t>> stackPlaces;
  /// The byte at a slot, if it is a constant.
  std::optional<uint64_t> slotConstant(const Memory &m, int64_t off) const {
    APInt k;
    if (const Byte *now = slotByte(m, off);
        now && now->v && !now->stackOff &&
        matchPattern(now->v, m_ConstantInt(&k)))
      return k.extractBitsAsZExtValue(8, now->idx * 8);
    return std::nullopt;
  }

  /// Whether `v` is one of a few addresses in the image (or 0, for a part that
  /// is not taken): what `cond ? here : there` makes of the bytecode address.
  bool choosesAddress(Value v) const {
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!type || type.getWidth() != arch->pointerBytes * 8u ||
        matchPattern(v, m_Constant()))
      return false;
    auto all = valuesOf(v);
    if (!all)
      return false;
    all->erase(0);
    return all->size() > 1 && llvm::all_of(*all, [&](uint64_t a) {
             return !image.mappedBytes(a, 1).empty();
           });
  }

  /// A value that tells the ways to a point apart is one of two by a
  /// condition: each of them is a way of its own (`pendingSplit`).
  bool splitsControl(ArrayRef<LV> state, Block *blk, const Frame &frame,
                     Location loc) {
    LoopPlan::Key base;
    const LoopPlan::Control control = controlAt(state, blk, frame, base);
    auto splits = [&](Value v) {
      if (!v || containsUntracked(v) || !choosesAddress(v))
        return false;
      auto tv = matchTwoValued(v, loc);
      if (!tv || !tv->cond || tv->cTrue == tv->cFalse ||
          containsUntracked(tv->cond))
        return false;
      pendingSplit = tv->cond;
      pendingValue = v;
      pendingValues = *tv;
      return true;
    };
    for (unsigned r : control.regs)
      if (state[r].kind == LV::Val && splits(state[r].v))
        return true;
    for (int64_t off : control.bytes)
      if (const Byte *now = slotByte(*state[arch->memIdx].mem, off);
          now && !now->stackOff && !now->retAddr && splits(now->v))
        return true;
    return false;
  }

  /// At the start `blk` of code a jump went to: merges with an earlier
  /// arrival at the same program point. False: this path ends here.
  bool enterPoint(func::FuncOp out, Block *&blk, DenseMap<Value, LV> &env,
                  Frame &frame) {
    SmallVector<LV> state;
    for (Value a : blk->getArguments())
      state.push_back(valueIn(env, a));
    if (state.size() <= arch->memIdx || state[arch->memIdx].kind != LV::Mem ||
        state[arch->spIdx].kind != LV::Stack)
      return true;
    Location loc = blk->getParentOp()->getLoc();
    if (splitsControl(state, blk, frame, loc))
      return false;
    // In a virtual machine: some bytecode was read.
    const bool isVirtual = lastData.at() != 0;
    if (isVirtual) {
      if (!std::exchange(sawEntry, true)) {
        auto m = std::make_shared<Memory>(*state[arch->memIdx].mem);
        for (unsigned r : plan->ownLoss.regs)
          state[r] = LV();
        for (int64_t off : plan->ownLoss.bytes)
          m->bytes[off] = Byte{};
        state[arch->memIdx] = LV::memory(m);
        for (auto [a, lv] : llvm::zip(blk->getArguments(), state))
          env[a] = lv;
        plan->own = describeEntry(state, blk);
        if (plan->probe)
          return failAt("the first virtual instruction", loc), false;
      } else if (plan->own && plan->own->block == blk &&
                 plan->own->data == lastData.atEntry() &&
                 isCallOf(*plan->own, nullptr, state, loc)) {
        pathFacts.clear(); // other ways come here too
        return virtualCall(*plan->own, plan->ownLoss, nullptr, state, blk, env,
                           frame, loc);
      }
      const bool entersMachine = plan->own && plan->own->block == blk &&
                                 plan->own->data == lastData.atEntry();
      if (entersMachine && entersItself(state))
        return plan->recursive[{blk, lastData}] = describeEntry(state, blk),
               failAt("a recursion of virtual code", loc), false;
      for (LoopPlan::Callee &c : plan->callees)
        if (c.entry.block == blk && c.entry.data == lastData.atEntry() &&
            isCallOf(c.entry, &c, state, loc)) {
          pathFacts.clear();
          return virtualCall(c.entry, c.loss, &c, state, blk, env, frame, loc);
        }
    }
    const CarriedSlots carriedHere = carried;
    const LoopPlan::Place placeBefore = lastPlace;
    LoopPlan::Key base, key = pointKey(state, blk, frame, base);
    if (walksOn(state, blk, frame, base))
      key = pointKey(state, blk, frame, base);
    carryOn(state, blk, base);
    if (isVirtual) {
      // A machine left and entered again (one entered for each instruction)
      // may have its operand stack on the native stack: deeper by what it
      // holds. Recursion through a handler's call does not leave it.
      constexpr unsigned kRecursive = 4;
      const unsigned kMaxDepths = !frame.exited ? 2 * kRecursive : 32;
      auto &depths = stackLayouts[{blk, lastData}];
      // By the depth of the stack pointer: other registers that point into
      // the stack come and go.
      for (size_t i = LoopPlan::kState; i + 1 < base.size(); i += 2)
        if (base[i] == arch->spIdx)
          depths.insert(LoopPlan::Key{base[i + 1]});
      if (depths.size() > kMaxDepths) {
        // Its entry point is among what each activation went through.
        std::map<std::pair<Block *, Position>, const Arrival *> deepest;
        for (auto &[of, all] : arrivals)
          for (const Arrival &a : all)
            if (const Arrival *&at = deepest[{a.blk, a.data}];
                !at || a.state[arch->spIdx].off < at->state[arch->spIdx].off)
              at = &a;
        for (auto &[point, layouts] : stackLayouts)
          if (layouts.size() >= kRecursive) {
            auto at = deepest.find(point);
            plan->recursive[point] =
                at == deepest.end()
                    ? EntryPoint()
                    : describeEntry(at->second->state, point.first);
          }
        return failAt("virtual code that runs ever deeper in the stack", loc), false;
      }
    }
    auto &here = arrivals[key];
    // (Another way into the same point starts where the first one did: it is
    // not behind it even if it came from there.)
    cameFrom.push_back(here.empty() ? onPath : cameFrom[here.front().path]);
    outdated.push_back(false);
    onPath = int(cameFrom.size()) - 1;
    here.push_back({onPath, blk, state, frame, lastFetch, lastData, wayLength(),
                    carriedHere, placeBefore});
    auto slots = plan->headers.find(key);
    if (slots == plan->headers.end()) {
      auto [first, fresh] = visited.try_emplace(key, state);
      if (fresh)
        return true;
      // What differs from the first arrival; `first` has no block to join.
      LoopPlan::Slots &found = plan->headers[key];
      plan->dirty = true;
      Header before;
      before.state = first->second;
      (void)joinHeader(out, before, found, state, loc);
      learnFromOthers(key, base, found);
      return explore(out, key, base, found, std::move(state), blk, env, loc);
    }
    auto it = headers.find(key);
    if (it == headers.end()) {
      Header &h = headers[key];
      h.base = base;
      h.key = key;
      // A loop header: the ways back in did not take the branches to here.
      pathFacts.clear();
      openHeader(out, h, slots->second, std::move(state), loc);
      for (auto [a, lv] : llvm::zip(blk->getArguments(), h.state))
        env[a] = lv;
      return true;
    }
    if (joinHeader(out, it->second, slots->second, state, loc))
      return false;
    plan->dirty = true;
    return explore(out, key, base, slots->second, std::move(state), blk, env,
                   loc);
  }

  /// A new header starts with the bits that differed between the ways into the
  /// same code for other data: each time one of them turns up, the loop is
  /// evaluated once more. (Not with what else differed there: that may have to
  /// stay a constant here, as where a jump goes to.)
  void learnFromOthers(const LoopPlan::Key &key, const LoopPlan::Key &base,
                       LoopPlan::Slots &slots) {
    for (auto it = plan->headers.lower_bound({key[0]});
         it != plan->headers.end() && it->first[0] == key[0]; ++it) {
      const LoopPlan::Key &other = it->first;
      if (&it->second == &slots || other.size() < base.size() ||
          (other[1] == base[1] && other[3] == base[3]) ||
          other[2] != base[2] ||
          !std::equal(base.begin() + LoopPlan::kState, base.end(),
                      other.begin() + LoopPlan::kState))
        continue;
      const LoopPlan::Slots &of = it->second;
      // The same loop: nothing differs here that does not there.
      if (!llvm::includes(of.regs, slots.regs) ||
          !llvm::includes(of.bytes, slots.bytes))
        continue;
      for (auto &[at, open] : of.open)
        slots.open[at].bits |= open.bits;
    }
  }

  /// The plan has changed at the header `key`, so this evaluation does not
  /// count. Goes on from there all the same, with the header opened again as
  /// the plan has it now: what else is to be learnt behind it is then learnt
  /// in this round, not in one round each. False: enough of that.
  bool explore(func::FuncOp out, const LoopPlan::Key &key,
               const LoopPlan::Key &base, LoopPlan::Slots &slots,
               SmallVector<LV> state, Block *blk, DenseMap<Value, LV> &env,
               Location loc) {
    // Loops in loops: opening the outer one again evaluates the inner ones as
    // often each time, unless they are settled.
    constexpr unsigned kMaxExplored = 8;
    lastLearnt = stats.evaluated;
    if (++explored[key] > kMaxExplored)
      return false;
    static const bool trace = tracing();
    if (trace)
      llvm::errs() << "vm-explore "
                   << llvm::utohexstr(
                          addrOf(blk->getParentOp()->getLoc()).value_or(0))
                   << " data " << llvm::utohexstr(base[1]) << ", "
                   << slots.regs.size() << " registers, " << slots.bytes.size()
                   << " bytes\n";
    forgetBehind(key);
    Header &h = headers[key];
    retire(std::move(h));
    h = Header();
    h.base = base;
    h.key = key;
    pathFacts.clear();
    openHeader(out, h, slots, std::move(state), loc);
    for (auto [a, lv] : llvm::zip(blk->getArguments(), h.state))
      env[a] = lv;
    return true;
  }

  static constexpr unsigned kMaxRegBytes = 64;
  /// What is known of the header arguments' bits, on all ways in.
  DenseMap<Value, llvm::KnownBits> argKnown;

  /// `arg` gets `in` on the way that opened its header: the bits known there
  /// count as known until another way in has others.
  void keepKnown(Value arg, Value in, const LoopPlan::Slots &slots, bool reg,
                 int64_t at) {
    if (!isa<IntegerType>(in.getType()))
      return;
    llvm::KnownBits known = knownBits(in);
    for (unsigned bit = 0; bit < known.getBitWidth(); ++bit) {
      auto it = slots.open.find({reg, at + bit / 8});
      if (it != slots.open.end() && it->second.bits >> (bit % 8) & 1) {
        known.Zero.clearBit(bit);
        known.One.clearBit(bit);
      }
    }
    if (!known.isUnknown())
      argKnown[arg] = known;
  }

  /// Whether `in` is `arg` with something added to or subtracted from it, or
  /// from a part of it.
  static bool counts(Value in, Value arg) {
    SmallVector<std::pair<Value, bool>> work{{in, false}};
    for (unsigned i = 0; i < work.size() && i < 64; ++i) {
      auto [v, added] = work[i];
      if (v == arg && added)
        return true;
      Operation *def = v.getDefiningOp();
      const bool adds = isa_and_nonnull<arith::AddIOp, arith::SubIOp>(def);
      if (adds || isa_and_nonnull<arith::ExtUIOp, arith::ExtSIOp,
                                  arith::TruncIOp, mach::SliceOp,
                                  mach::ConcatOp, mach::InsertOp>(def))
        for (Value o : def->getOperands())
          work.push_back({o, added || adds});
    }
    return false;
  }

  /// Whether `in` has the bits that count as known of `arg`; else notes which
  /// do not.
  bool agrees(Value arg, Value in, LoopPlan::Slots &slots, bool reg,
              int64_t at) {
    auto it = argKnown.find(arg);
    if (it == argKnown.end())
      return true;
    const llvm::KnownBits &there = it->second;
    llvm::KnownBits here = knownBits(in);
    APInt differ = (there.Zero & ~here.Zero) | (there.One & ~here.One);
    if (differ.isZero())
      return true;
    // Give up on what counts, and on what is different again.
    bool all = counts(in, arg);
    for (unsigned i = 0; i * 8 < differ.getBitWidth(); ++i)
      if (differ.extractBitsAsZExtValue(
              std::min(8u, differ.getBitWidth() - i * 8), i * 8))
        all |= ++slots.open[{reg, at + i}].times > 1;
    for (unsigned i = 0; i * 8 < differ.getBitWidth(); ++i) {
      unsigned n = std::min(8u, differ.getBitWidth() - i * 8);
      LoopPlan::Slots::Open &open = slots.open[{reg, at + i}];
      open.bits |= uint8_t(differ.extractBitsAsZExtValue(n, i * 8));
      if (all)
        open.bits = 0xff;
    }
    return false;
  }

  void openHeader(func::FuncOp out, Header &h, LoopPlan::Slots &slots,
                  SmallVector<LV> state, Location loc) {
    auto m = std::make_shared<Memory>(*state[arch->memIdx].mem);
    SmallVector<Value> values;
    h.block = out.addBlock();
    h.opened = onPath;
    auto addArg = [&](typename Header::Arg::Kind kind, int64_t at,
                      unsigned bytes, Value v) -> Value {
      h.args.push_back({kind, at, bytes});
      values.push_back(v);
      return h.block->addArgument(v.getType(), loc);
    };
    // The stack bytes, as wide as they come.
    auto passBytes = [&](int64_t at, unsigned n) {
      for (unsigned i = 0; i < n; ++i)
        if (!slots.bytes.count(at + i))
          return false;
      auto v = readSlot(*state[arch->memIdx].mem, at, n, loc);
      if (!v || !passable(*v))
        return false;
      Value in = passed(*v, loc);
      bool address = usesStackBits(in);
      for (unsigned i = 0; i < n; ++i)
        address |= slots.addressBytes.count(at + i) != 0;
      Value arg = addArg(Header::Arg::Bytes, at, n, in);
      if (address)
        stackArgs.insert(arg);
      keepKnown(arg, in, slots, /*reg=*/false, at);
      for (unsigned i = 0; i < n; ++i)
        setSlot(*m, at + i, Byte{arg, std::nullopt, 0, 0, i, false}, address);
      return true;
    };
    for (int64_t off : std::set<int64_t>(slots.bytes)) {
      if (!h.args.empty() && h.args.back().kind == Header::Arg::Bytes &&
          off < h.args.back().at + int64_t(h.args.back().bytes))
        continue;
      bool passed = false;
      for (unsigned n : {8u, 4u, 2u, 1u})
        if (off % n == 0 && passBytes(off, n)) {
          passed = true;
          break;
        }
      if (!passed) {
        slots.bytes.erase(off);
        slots.lostBytes.insert(off);
      }
    }
    for (int64_t off : slots.lostBytes)
      loseSlot(*m, off);
    for (unsigned r : std::set<unsigned>(slots.regs)) {
      if (passable(state[r])) {
        Value in = passed(state[r], loc);
        bool address = usesStackBits(in) || slots.addressRegs.count(r);
        Value arg = addArg(Header::Arg::Reg, r, 0, in);
        if (address)
          stackArgs.insert(arg);
        keepKnown(arg, in, slots, /*reg=*/true, int64_t(r) * kMaxRegBytes);
        state[r] = LV::val(arg);
      } else {
        slots.regs.erase(r);
        slots.lostRegs.insert(r);
      }
    }
    for (unsigned r : slots.lostRegs)
      state[r] = LV();
    m->token = addArg(Header::Arg::Token, 0, 0, m->token);
    m->addresses.insert(slots.addresses.begin(), slots.addresses.end());
    m->unknownStore |= slots.unknownStore;
    m->externalCall |= slots.externalCall;
    m->stackEscaped |= slots.stackEscaped;
    m->escapedFloor = std::min(m->escapedFloor, slots.escapedFloor);

    cf::BranchOp::create(b, loc, h.block, values);
    h.incoming.push_back(values);
    b.setInsertionPointToEnd(h.block);
    // Constants anew, so that they are there whichever way in is taken.
    DenseMap<Attribute, Value> constants;
    auto here = [&](Value &v) {
      APInt k;
      if (!v || !matchPattern(v, m_ConstantInt(&k)))
        return;
      Value &c = constants[b.getIntegerAttr(v.getType(), k)];
      if (!c)
        c = constant(k, loc);
      v = c;
    };
    for (LV &lv : state)
      if (lv.kind == LV::Val)
        here(lv.v);
    auto anew = [&](Byte byte) {
      here(byte.v);
      return byte;
    };
    m->bytes.update(anew);
    m->globals.update(anew);
    state[arch->memIdx] = LV::memory(m);
    h.state = std::move(state);
  }

  /// Arguments of headers taken to count up (`countsUp`).
  DenseSet<Value> counting;
  static std::pair<bool, int64_t> wildSlot(const Header::Arg &arg) {
    return {arg.kind == Header::Arg::Reg, arg.at};
  }
  const Header *headerOf(Block *block) const {
    for (const auto &[key, h] : headers)
      if (h.block == block)
        return &h;
    for (const Header &h : widened)
      if (h.block == block)
        return &h;
    return nullptr;
  }
  /// Whether `v` only counts up: from a number below 2^46, on each way around
  /// a loop by less than 2^16 at a time. It then stays below 2^57 for as long
  /// as any program runs. What is not known yet of a header's argument, the
  /// ways into it still to come, is assumed and added to `assumed`;
  /// `joinHeader` checks it.
  bool countsUp(Value v, DenseSet<Value> &assumed) {
    SmallVector<Value> work{v};
    while (!work.empty()) {
      Value x = work.pop_back_val();
      APInt k;
      if (matchPattern(x, m_ConstantInt(&k))) {
        if (k.getActiveBits() > 46 ||
            !image.mappedBytes(k.getZExtValue(), 1).empty())
          return false; // (an address is no number)
        continue;
      }
      if (auto arg = dyn_cast<BlockArgument>(x)) {
        if (counting.contains(x) || !assumed.insert(x).second)
          continue;
        const Header *h = headerOf(arg.getOwner());
        if (!h || !x.getType().isInteger(64))
          return false;
        const auto &slot = h->args[arg.getArgNumber()];
        if (!plan)
          return false;
        auto slots = plan->headers.find(h->key);
        if (slots == plan->headers.end() ||
            slots->second.wild.count(wildSlot(slot)))
          return false;
        for (const auto &in : h->incoming)
          work.push_back(in[arg.getArgNumber()]);
        continue;
      }
      Operation *def = x.getDefiningOp();
      if (auto ext = dyn_cast<arith::ExtUIOp>(def);
          ext && ext.getIn().getType().getIntOrFloatBitWidth() <= 32)
        continue;
      if (auto sel = dyn_cast<arith::SelectOp>(def)) {
        work.push_back(sel.getTrueValue());
        work.push_back(sel.getFalseValue());
        continue;
      }
      auto add = dyn_cast<arith::AddIOp>(def);
      if (!add || !matchPattern(add.getRhs(), m_ConstantInt(&k)) ||
          k.getActiveBits() > 16)
        return false;
      work.push_back(add.getLhs());
    }
    return true;
  }
  /// How many bits the number `v` has at most, if that is less than 62.
  std::optional<unsigned> bitsAtMost(Value v, DenseSet<Value> &assumed) {
    APInt k;
    std::optional<unsigned> bits;
    if (matchPattern(v, m_ConstantInt(&k))) {
      bits = k.getActiveBits();
    } else if (auto ext = v.getDefiningOp<arith::ExtUIOp>()) {
      bits = ext.getIn().getType().getIntOrFloatBitWidth();
    } else if (auto mul = v.getDefiningOp<arith::MulIOp>()) {
      auto a = bitsAtMost(mul.getLhs(), assumed);
      auto b = bitsAtMost(mul.getRhs(), assumed);
      if (a && b)
        bits = *a + *b;
    } else if (auto shl = v.getDefiningOp<arith::ShLIOp>()) {
      auto a = bitsAtMost(shl.getLhs(), assumed);
      if (a && matchPattern(shl.getRhs(), m_ConstantInt(&k)) && k.ult(62))
        bits = *a + k.getZExtValue();
    } else if (countsUp(v, assumed)) {
      bits = 57;
    }
    return bits && *bits < 62 ? bits : std::nullopt;
  }
  /// The lowest offset from the stack pointer at entry that `addr` can be at:
  /// that and numbers that are not negative added to it (an array in the
  /// frame, indexed by a loop's counter).
  std::optional<int64_t> lowestStackOffset(Value addr) {
    DenseSet<Value> assumed;
    int64_t low = 0;
    unsigned bases = 0, terms = 0;
    SmallVector<Value> work{addr};
    while (!work.empty()) {
      Value v = work.pop_back_val();
      APInt k;
      if (v == entrySp) {
        ++bases;
      } else if (matchPattern(v, m_ConstantInt(&k)) &&
                 k.getSignificantBits() <= 40) {
        low += k.getSExtValue();
      } else if (auto add = v.getDefiningOp<arith::AddIOp>();
                 add && (exprUsesValue(v, entrySp) ||
                         matchPattern(add.getRhs(), m_Constant()))) {
        work.push_back(add.getLhs());
        work.push_back(add.getRhs());
      } else if (exprUsesValue(v, entrySp) || ++terms > 2 ||
                 !bitsAtMost(v, assumed)) {
        return std::nullopt;
      }
    }
    if (bases != 1)
      return std::nullopt;
    counting.insert(assumed.begin(), assumed.end());
    return low;
  }

  /// Another way into a header: a branch to it if the state there covers
  /// `state`; else notes what differs and returns false. A header without a
  /// block is only compared with.
  bool joinHeader(func::FuncOp out, Header &h, LoopPlan::Slots &slots,
                  ArrayRef<LV> state, Location loc) {
    Block *from = b.getInsertionBlock();
    DominanceInfo dom(out);
    auto there = [&](Value v) {
      // (A header has its constants made anew.)
      return !v || v.getParentBlock() == h.block ||
             (!h.block && matchPattern(v, m_Constant())) ||
             dom.dominates(v.getParentBlock(), from);
    };
    const Memory &hm = *h.state[arch->memIdx].mem;
    const Memory &m = *state[arch->memIdx].mem;
    bool covered = true;
    SmallVector<Value> values;
    std::set<unsigned> regArgs;
    std::set<int64_t> byteArgs;
    for (auto [i, arg] : llvm::enumerate(h.args)) {
      // Bits of a stack address where none were expected.
      auto newAddress = [&, at = i](Value v) {
        return usesStackBits(v) &&
               !stackArgs.contains(h.block->getArgument(unsigned(at)));
      };
      if (arg.kind == Header::Arg::Token) {
        values.push_back(m.token);
      } else if (arg.kind == Header::Arg::Reg) {
        regArgs.insert(unsigned(arg.at));
        if (passable(state[arg.at])) {
          values.push_back(passed(state[arg.at], loc));
          if (newAddress(values.back())) {
            slots.addressRegs.insert(unsigned(arg.at));
            covered = false;
          }
          covered &= agrees(h.block->getArgument(unsigned(i)), values.back(),
                            slots, /*reg=*/true, arg.at * kMaxRegBytes);
        } else {
          slots.regs.erase(unsigned(arg.at));
          slots.lostRegs.insert(unsigned(arg.at));
          covered = false;
        }
      } else {
        for (unsigned i = 0; i < arg.bytes; ++i)
          byteArgs.insert(arg.at + i);
        auto v = readSlot(m, arg.at, arg.bytes, loc);
        if (v && passable(*v)) {
          values.push_back(passed(*v, loc));
          if (newAddress(values.back())) {
            for (unsigned i = 0; i < arg.bytes; ++i)
              slots.addressBytes.insert(arg.at + i);
            covered = false;
          }
          covered &= agrees(h.block->getArgument(unsigned(i)), values.back(),
                            slots, /*reg=*/false, arg.at);
          continue;
        }
        covered = false;
        for (unsigned i = 0; i < arg.bytes; ++i) {
          const Byte *now = slotByte(m, arg.at + i);
          if (now ? passable(*now) : slotReadable(m, arg.at + i))
            continue;
          slots.bytes.erase(arg.at + i);
          slots.lostBytes.insert(arg.at + i);
        }
      }
    }
    for (unsigned r = 0; r < state.size(); ++r) {
      if (r == arch->memIdx || regArgs.count(r) ||
          h.state[r].kind == LV::None)
        continue;
      if (equalLV(h.state[r], state[r]) && there(h.state[r].v))
        continue;
      covered = false;
      (passable(h.state[r]) && passable(state[r]) ? slots.regs
                                                  : slots.lostRegs)
          .insert(r);
    }
    std::set<int64_t> offsets;
    for (const Memory *of : {&hm, &m}) {
      for (auto &[off, byte] : of->bytes)
        offsets.insert(off);
      for (auto &[at, byte] : of->globals)
        offsets.insert(globalSlot(at));
    }
    for (int64_t off : offsets) {
      if (byteArgs.count(off))
        continue;
      const Byte *was = slotByte(hm, off), *now = slotByte(m, off);
      // Untracked in the header anyway.
      if (was ? !was->v && !was->stackOff && !was->retAddr
              : !slotReadable(hm, off))
        continue;
      // Read from the memory there, as no initial values are assumed.
      if (!was && isGlobal(off) && slotReadable(m, off) &&
          (!assume || hm.unknownStore))
        continue;
      if (was && now && equalByte(*was, *now) && there(was->v))
        continue;
      covered = false;
      bool pass = (was ? passable(*was) : slotReadable(hm, off)) &&
                  (now ? passable(*now) : slotReadable(m, off));
      (pass ? slots.bytes : slots.lostBytes).insert(off);
    }
    for (uint64_t at : m.addresses)
      if (!hm.addresses.count(at) && !byteArgs.count(globalSlot(at)) &&
          !slots.lostBytes.count(globalSlot(at)))
        covered = false, slots.addresses.insert(at);
    if (m.unknownStore && !hm.unknownStore)
      covered = false, slots.unknownStore = true;
    if (m.externalCall && !hm.externalCall)
      covered = false, slots.externalCall = true;
    if (m.stackEscaped && !hm.stackEscaped)
      covered = false, slots.stackEscaped = true;
    if (m.escapedFloor < hm.escapedFloor)
      covered = false, slots.escapedFloor = m.escapedFloor;
    if (!covered)
      return false;
    if (!h.block)
      return true;
    cf::BranchOp::create(b, loc, h.block, values);
    h.incoming.push_back(values);
    for (auto [arg, value] : llvm::zip(h.block->getArguments(), values)) {
      if (!counting.contains(arg))
        continue;
      DenseSet<Value> assumed;
      if (countsUp(value, assumed)) {
        counting.insert(assumed.begin(), assumed.end());
        continue;
      }
      // Not a counter: this evaluation took it for one.
      slots.wild.insert(wildSlot(h.args[arg.getArgNumber()]));
      plan->dirty = true;
    }
    return true;
  }

  /// The state at the first virtual instruction, as EntryPoint has it.
  EntryPoint describeEntry(ArrayRef<LV> state, Block *blk) {
    using Slot = EntryPoint::Slot;
    Block *entry = entrySp.getParentBlock();
    auto input = [&](Value v) -> std::optional<unsigned> {
      auto arg = dyn_cast<BlockArgument>(v);
      if (!arg || arg.getOwner() != entry)
        return std::nullopt;
      return arg.getArgNumber();
    };
    EntryPoint e;
    e.function = rootEntry;
    e.block = blk;
    e.data = lastData.atEntry();
    for (const LV &lv : state) {
      Slot slot;
      APInt k;
      if (lv.kind == LV::Stack) {
        slot.kind = Slot::Stack;
        slot.at = lv.off;
        slot.scale = lv.scale;
      } else if (lv.kind == LV::Val && matchPattern(lv.v, m_ConstantInt(&k))) {
        slot.kind = Slot::Const;
        slot.value = k;
      } else if (lv.kind == LV::Val && input(lv.v)) {
        slot.kind = Slot::Arg;
        slot.arg = *input(lv.v);
      } else if (lv.kind != LV::None && lv.kind != LV::Mem) {
        slot.kind = Slot::Opaque;
      }
      e.regs.push_back(slot);
    }
    for (auto &[off, byte] : state[arch->memIdx].mem->bytes) {
      Slot slot;
      APInt k;
      slot.idx = byte.idx;
      if (byte.retAddr) {
        slot.kind = Slot::Ret;
      } else if (byte.stackOff) {
        slot.kind = byte.stackScale == 2 ? Slot::Opaque : Slot::Stack;
        slot.at = *byte.stackOff;
        slot.scale = byte.stackScale;
      } else if (!byte.v) {
        slot.kind = Slot::Any;
      } else if (matchPattern(byte.v, m_ConstantInt(&k))) {
        slot.kind = Slot::Const;
        slot.value = k.extractBits(8, byte.idx * 8);
      } else if (auto arg = input(byte.v)) {
        slot.kind = Slot::Arg;
        slot.arg = *arg;
      } else {
        slot.kind = Slot::Bits;
        for (unsigned i = 0; i < 8 && slot.kind == Slot::Bits; ++i) {
          BitInfo bit = extractBit(byte.v, byte.idx * 8 + i);
          if (bit.known)
            slot.bits.push_back(*bit.known ? -2 : -1);
          else if (bit.sym && !bit.inverted && input(bit.sym))
            slot.bits.push_back(int(*input(bit.sym)));
          else
            slot.kind = Slot::Opaque;
        }
      }
      e.bytes[off] = slot;
    }
    for (auto &[at, byte] : state[arch->memIdx].mem->globals)
      e.globals[at] = constOf(byte);
    return e;
  }

  /// `state` is at the first virtual instruction of `e.function` again: emits
  /// a call of it with the inputs for which its state there is this one, and
  /// goes on at the return address. False: the path ends here (or `failure`).
  /// Whether `state`, at the point of `e`, is in a call of it: a return
  /// address deeper in the stack. Not so in a machine entered for each
  /// instruction, whose points are the same for each run of a handler.
  bool isCallOf(const EntryPoint &e, const LoopPlan::Callee *callee,
                ArrayRef<LV> state, Location loc) {
    int64_t top = 0;
    std::set<int64_t> moved;
    auto deeper = callDepth(e, callee, state, loc, top, moved);
    return deeper && !ofAnother(e, *deeper, state);
  }

  /// How deep in the stack functions entered the machine, by their address.
  std::map<uint64_t, std::set<int64_t>> activations;
  /// The machine is entered with `state`, for a function that has its address
  /// where this one had its own: whether it did twice before, each time by as
  /// much higher in the stack, so calls itself.
  bool entersItself(ArrayRef<LV> state) {
    using Slot = EntryPoint::Slot;
    const EntryPoint &own = *plan->own;
    const Slot &sp = own.regs[arch->spIdx];
    const Memory &m = *state[arch->memIdx].mem;
    if (sp.kind != Slot::Stack)
      return false;
    auto functionAt = [&](int64_t at) -> std::optional<uint64_t> {
      uint64_t function = 0;
      for (unsigned i = 0; i < arch->pointerBytes; ++i) {
        auto now = slotConstant(m, at + i);
        if (!now)
          return std::nullopt;
        function |= *now << (i * 8);
      }
      return function;
    };
    const int64_t depth = state[arch->spIdx].off;
    for (auto &[at, first] : own.bytes) {
      bool is = true;
      for (unsigned i = 0; i < arch->pointerBytes && is; ++i) {
        auto it = own.bytes.find(at + i);
        is = it != own.bytes.end() && it->second.kind == Slot::Const &&
             it->second.value == (own.function >> (i * 8) & 0xff);
      }
      auto function = is ? functionAt(at + depth - sp.at) : std::nullopt;
      if (!function)
        continue;
      auto &depths = activations[*function];
      if (depths.insert(depth).second && tracing())
        llvm::errs() << "vm-entry " << llvm::utohexstr(*function) << " at "
                     << depth << "\n";
      return llvm::any_of(depths, [&](int64_t outer) {
        return outer > depth && depths.count(2 * outer - depth);
      });
    }
    return false;
  }
  /// Whether `state`, `deeper` in the stack than at `e`, has another address
  /// where the state at `e` has what says which function it is: it is in a call
  /// of another one, that enters the machine at the same point.
  bool ofAnother(const EntryPoint &e, int64_t deeper,
                 ArrayRef<LV> state) const {
    using Slot = EntryPoint::Slot;
    for (auto [r, slot] : llvm::enumerate(e.regs))
      if (slot.kind == Slot::Const && slot.value == e.function)
        if (auto now = constOf(state[r]); now && *now != slot.value)
          return true;
    const Slot &sp = e.regs[arch->spIdx];
    if (sp.kind != Slot::Stack)
      return false;
    auto isCode = [&](uint64_t a) { return image.isExecutable(a); };
    const Memory &m = *state[arch->memIdx].mem;
    for (auto &[at, first] : e.bytes) {
      auto own = identityAt(e, at, sp.at, *arch, isCode);
      if (!own)
        continue;
      uint64_t other = 0;
      bool known = true;
      for (unsigned i = 0; i < arch->pointerBytes && known; ++i) {
        auto now = slotConstant(m, at + i + deeper);
        known = now.has_value();
        other |= now.value_or(0) << (i * 8);
      }
      if (known && other != *own && (*own == e.function || isCode(other)))
        return true;
    }
    return false;
  }

  /// How much deeper `state` is than at `e`: the stack pointer that has a
  /// return address on top; also the slot at `e` it was, and how far each
  /// pointer into the stack moved.
  std::optional<int64_t> callDepth(const EntryPoint &e,
                                   const LoopPlan::Callee *callee,
                                   ArrayRef<LV> state, Location loc,
                                   int64_t &top, std::set<int64_t> &moved) {
    using Slot = EntryPoint::Slot;
    const Memory &m = *state[arch->memIdx].mem;
    const unsigned pw = arch->pointerBytes;
    Type word = b.getIntegerType(pw * 8);
    std::optional<int64_t> deeper;
    for (auto [r, slot] : llvm::enumerate(e.regs)) {
      if (slot.kind != Slot::Stack || state[r].kind != LV::Stack ||
          slot.scale != 1 || state[r].scale != 1)
        continue;
      int64_t d = state[r].off - slot.at;
      moved.insert(d);
      if (deeper || (!callee && d == 0))
        continue;
      auto ret = readStack(m, d, pw, word, loc, nullptr);
      if (!ret)
        continue;
      auto pc = constOf(*ret);
      if (ret->kind == LV::RetAddr ||
          (pc && image.isExecutable(pc->getZExtValue()))) {
        deeper = d;
        top = slot.at;
      }
    }
    return deeper;
  }

  bool virtualCall(const EntryPoint &e, EntryLoss &loss, LoopPlan::Callee *callee,
                   ArrayRef<LV> state, Block *&blk, DenseMap<Value, LV> &env,
                   Frame &frame, Location loc) {
    using Slot = EntryPoint::Slot;
    const Memory &m = *state[arch->memIdx].mem;
    const unsigned pw = arch->pointerBytes;
    Type word = b.getIntegerType(pw * 8);
    int64_t top = 0;
    std::set<int64_t> moved;
    std::optional<int64_t> deeper = callDepth(e, callee, state, loc, top, moved);
    if (!deeper)
      return failAt("a recursion of virtual code whose return address is not "
                    "found",
                    loc),
             false;
    // Globals the function stores on its way there, and those it may take to
    // hold their initial value.
    for (auto &[at, value] : e.globals) {
      auto it = m.globals.find(at);
      if (!value || it == m.globals.end() || constOf(it->second) != value)
        return failAt("a recursion of virtual code whose context in a global "
                      "differs",
                      loc),
               false;
    }
    AtCalls &atCalls = calls[callee ? e.function : 0];
    for (auto &[at, byte] : m.globals)
      if (!e.globals.count(at)) {
        auto now = constOf(byte);
        auto [it, fresh] = atCalls.stored.try_emplace(at, now);
        if (!fresh && it->second != now)
          it->second = std::nullopt;
      }
    atCalls.forgot |= m.unknownStore || (m.externalCall && !image.isSnapshot());
    bool more = false; // something else differs
    static const bool trace = tracing();
    if (trace) {
      auto ret = readStack(m, *deeper, pw, word, loc, nullptr);
      auto to = ret ? constOf(*ret) : std::nullopt;
      llvm::errs() << "vm-call " << llvm::utohexstr(e.function) << " at "
                   << *deeper << ", returns to "
                   << (to ? llvm::toString(*to, 16, false) : "?") << "\n";
    }
    auto loseByte = [&](int64_t off) {
      more |= loss.bytes.insert(off).second;
      if (trace)
        llvm::errs() << "vm-call " << llvm::utohexstr(e.function)
                     << " differs at stack byte " << off << " (kind "
                     << int(e.bytes.at(off).kind) << ")";
      if (trace) {
        const auto &slot = e.bytes.at(off);
        if (slot.kind == Slot::Const)
          llvm::errs() << " was " << slot.value;
        auto it = m.bytes.find(off + *deeper);
        if (it == m.bytes.end())
          llvm::errs() << " not written";
        else if (it->second.stackOff)
          llvm::errs() << " stack " << *it->second.stackOff;
        else if (it->second.v)
          llvm::errs() << " now byte " << it->second.idx << " of "
                       << it->second.v;
        else
          llvm::errs() << (it->second.retAddr ? " return address" : " untracked");
        llvm::errs() << "\n";
      }
    };
    auto loseReg = [&](unsigned r) {
      more |= loss.regs.insert(r).second;
      if (trace)
        llvm::errs() << "vm-call " << llvm::utohexstr(e.function)
                     << " differs in " << arch->valueName(r) << " (kind "
                     << int(e.regs[r].kind) << ")\n";
    };
    SmallVector<LV> args(state.size());
    std::map<unsigned, std::map<unsigned, Byte>> parts; // input -> its bytes
    for (auto &[off, slot] : e.bytes) {
      if (slot.kind == Slot::Any || slot.kind == Slot::Ret ||
          loss.bytes.count(off))
        continue;
      auto it = m.bytes.find(off + *deeper);
      if (off < top || slot.kind == Slot::Opaque || it == m.bytes.end()) {
        loseByte(off);
        continue;
      }
      const Byte &now = it->second;
      bool same = false;
      APInt k;
      if (slot.kind == Slot::Arg) {
        auto [known, first] = parts[slot.arg].try_emplace(slot.idx, now);
        same = first || equalByte(known->second, now);
      } else if (slot.kind == Slot::Stack) {
        same = now.stackOff && now.stackScale == slot.scale &&
               now.idx == slot.idx && moved.count(*now.stackOff - slot.at);
      } else if (slot.kind == Slot::Const) {
        same = now.v && !now.stackOff && matchPattern(now.v, m_ConstantInt(&k)) &&
               k.extractBits(8, now.idx * 8) == slot.value;
      } else if (now.v && !now.stackOff && !containsUntracked(now.v)) {
        same = true;
        for (unsigned i = 0; i < 8; ++i) {
          BitInfo bit = extractBit(now.v, now.idx * 8 + i);
          if (slot.bits[i] < 0) {
            same &= bit.known && *bit.known == (slot.bits[i] == -2);
            continue;
          }
          if (!bit.known && !bit.sym)
            bit.sym = mach::SliceOp::create(b, loc, b.getI1Type(), now.v,
                                            now.idx * 8 + i);
          args[unsigned(slot.bits[i])] = LV::val(materializeBit(bit, loc));
        }
      }
      if (!same)
        loseByte(off);
    }
    Block *entry = entrySp.getParentBlock();
    for (auto &[arg, bytes] : parts) {
      Type type = entry->getArgument(arg).getType();
      SmallVector<Byte> raw(type.getIntOrFloatBitWidth() / 8);
      for (auto &[i, byte] : bytes)
        raw[i] = byte;
      if (auto v = compose(raw, type, loc))
        args[arg] = *v;
    }
    for (auto [r, slot] : llvm::enumerate(e.regs)) {
      if (slot.kind == Slot::Any || loss.regs.count(r))
        continue;
      bool same = false;
      if (slot.kind == Slot::Arg) {
        if (args[slot.arg].kind == LV::None)
          args[slot.arg] = state[r];
        same = args[slot.arg].kind != LV::None &&
               equalLV(args[slot.arg], state[r]);
      } else if (slot.kind == Slot::Const) {
        auto c = constOf(state[r]);
        same = c && *c == slot.value;
      } else if (slot.kind == Slot::Stack) {
        same = state[r].kind == LV::Stack && state[r].scale == slot.scale &&
               moved.count(state[r].off - slot.at);
      }
      if (!same)
        loseReg(r);
    }
    if (more) {
      if (callee)
        callee->verified = false;
      plan->dirty = true;
      return false;
    }
    std::string name = image.symbolAt(e.function)
                           .value_or(llvm::formatv("sub_{0:x-}", e.function).str());
    assumedCalls.insert(name);
    plan->calledItself |= !callee;
    // Inputs its state there has nothing of (or only what `loss` names) are
    // overwritten or irrelevant.
    for (auto [i, arg] : llvm::enumerate(args))
      if (arg.kind == LV::None && i != arch->spIdx && i != arch->memIdx)
        arg = LV::val(mach::UndefOp::create(
            b, loc, entry->getArgument(unsigned(i)).getType()));
    args[arch->spIdx] = LV::stack(*deeper);
    args[arch->memIdx] = state[arch->memIdx];
    LV target = LV::val(constant(APInt(pw * 8, e.function), loc));
    forcedCall = ImportTarget{target.v, std::move(name), e.function, {}};
    forcedCall->summary = callee ? callee->summary : plan->ownSummary;
    // The return address, for the function as for any other call of it.
    auto ret = readStack(m, *deeper, pw, word, loc, nullptr);
    if (ret && passable(*ret)) {
      auto pushed = std::make_shared<Memory>(m);
      pushed->token = mach::StoreOp::create(
          b, loc, m.token.getType(), ret->v, m.token,
          materializeStackAddr(*deeper, 1, loc));
      args[arch->memIdx] = LV::memory(pushed);
    }
    Block *next = nullptr;
    switch (handleIndirectJump(loc, /*isRet=*/true, target, args, frame, env,
                               next)) {
    case JumpOutcome::Failed:
    case JumpOutcome::Fork: // not asked for here
      return false;
    case JumpOutcome::Returned:
      emitReturn(loc, args);
      return false;
    case JumpOutcome::Continue:
      blk = next;
      return true;
    }
    return false;
  }

  /// The value that the `w` bits of `v` at `off` are bits of, at `off` then:
  /// looks through slices, insertions, concatenations, zero extensions and
  /// shifts by a constant.
  static Value partOf(Value v, unsigned &off, unsigned w) {
    while (Operation *def = v.getDefiningOp()) {
      if (auto sl = dyn_cast<mach::SliceOp>(def)) {
        off += sl.getOffset();
        v = sl.getInput();
        continue;
      }
      if (auto ins = dyn_cast<mach::InsertOp>(def)) {
        unsigned at = ins.getOffset();
        unsigned n = ins.getValue().getType().getIntOrFloatBitWidth();
        if (off >= at && off + w <= at + n) {
          off -= at;
          v = ins.getValue();
          continue;
        }
        if (off + w <= at || off >= at + n) {
          v = ins.getDest();
          continue;
        }
        return v;
      }
      if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
        if (off + w > ext.getIn().getType().getIntOrFloatBitWidth())
          return v;
        v = ext.getIn();
        continue;
      }
      if (isa<arith::ShLIOp, arith::ShRUIOp>(def)) {
        const unsigned width = v.getType().getIntOrFloatBitWidth();
        APInt by;
        if (!matchPattern(def->getOperand(1), m_ConstantInt(&by)) ||
            by.uge(width))
          return v;
        const unsigned n = by.getZExtValue();
        if (isa<arith::ShRUIOp>(def) && off + w + n <= width)
          off += n;
        else if (isa<arith::ShLIOp>(def) && off >= n)
          off -= n;
        else
          return v;
        v = def->getOperand(0);
        continue;
      }
      auto cat = dyn_cast<mach::ConcatOp>(def);
      if (!cat)
        return v;
      unsigned pos = 0;
      Value inside;
      for (Value part : cat.getParts()) {
        unsigned n = part.getType().getIntOrFloatBitWidth();
        if (off >= pos && off + w <= pos + n) {
          inside = part;
          break;
        }
        pos += n;
      }
      if (!inside)
        return v;
      off -= pos;
      v = inside;
    }
    return v;
  }

  /// The slots of the address in the image that the byte at `off` is of, on a
  /// way into `key`. The ways met so far may differ in its lowest bytes only
  /// (the next instruction of a machine); by these alone, others that are
  /// 64 KB apart would be one.
  SmallVector<int64_t> addressAround(const LoopPlan::Key &key, int64_t off) {
    SmallVector<int64_t> out;
    auto it = arrivals.find(key);
    if (it == arrivals.end())
      return out;
    for (Arrival &a : it->second) {
      const Memory &m = *a.state[arch->memIdx].mem;
      // As it lies in memory, however it was put together.
      const int64_t word = arch->pointerBytes;
      const int64_t aligned = off - (off % word + word) % word;
      uint64_t address = 0;
      bool whole = true;
      for (unsigned i = 0; i < word && whole; ++i) {
        auto byte = slotConstant(m, aligned + i);
        whole = byte.has_value();
        address |= byte.value_or(0) << (i * 8);
      }
      if (whole && !image.mappedBytes(address, 1).empty()) {
        for (unsigned i = 0; i < word; ++i)
          out.push_back(aligned + i);
        return out;
      }
      const Byte *now = slotByte(m, off);
      APInt k;
      if (!now || !now->v || now->stackOff ||
          !matchPattern(now->v, m_ConstantInt(&k)) ||
          k.getBitWidth() != arch->pointerBytes * 8u ||
          image.mappedBytes(k.getZExtValue(), 1).empty())
        continue;
      const int64_t start = off - int64_t(now->idx);
      for (unsigned i = 0; i < arch->pointerBytes; ++i) {
        const Byte *other = slotByte(m, start + i);
        if (!other || other->v != now->v || other->idx != i)
          break;
        out.push_back(start + i);
      }
      if (out.size() == arch->pointerBytes)
        return out;
      out.clear();
    }
    return out;
  }

  /// `lv` was needed as a constant: the constants merged into it belong into
  /// the keys of the points that merged them. Something read from memory
  /// again may only be unknown because of stores to an address that is not (an
  /// array indexed by a loop's counter): if there is nothing else, the
  /// constants merged into these addresses do.
  void blame(const LV &lv) {
    if (!blame(lv, /*stores=*/false))
      blame(lv, /*stores=*/true);
  }
  bool blame(const LV &lv, bool stores) {
    if (!plan || !lv.v)
      return false;
    bool learnt = false;
    int earliest = INT_MAX; // opening of a header with something new
    const Header *first = nullptr; // of those with something new to tell apart
    typename Header::Arg firstSlot;
    resume.clear();
    DenseMap<Block *, Header *> byBlock;
    for (auto &[key, h] : headers)
      byBlock[h.block] = &h;
    for (Header &h : widened)
      byBlock[h.block] = &h;
    // Slots the value came through, and whether a stack address came into one:
    // told apart there, they come to the next one apart, that would merge them.
    std::vector<std::pair<Header *, typename Header::Arg>> onWay;
    bool someStack = false;
    SmallVector<Value> work{lv.v};
    DenseSet<Value> seen;
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (!seen.insert(v).second)
        continue;
      if (Operation *def = v.getDefiningOp()) {
        auto isMemory = [](Value x) { return isa<mach::MemType>(x.getType()); };
        if (isMemory(v)) {
          if (auto st = dyn_cast<mach::StoreOp>(def))
            work.push_back(st.getAddr());
          llvm::copy_if(def->getOperands(), std::back_inserter(work), isMemory);
          continue;
        }
        for (Value x : def->getOperands())
          if (stores || !isMemory(x))
            work.push_back(x);
        continue;
      }
      auto arg = cast<BlockArgument>(v);
      Header *h = byBlock.lookup(arg.getOwner());
      if (!h)
        continue;
      if (isa<mach::MemType>(v.getType())) {
        for (auto &in : h->incoming)
          work.push_back(in[arg.getArgNumber()]);
        continue;
      }
      bool constantIn = false;
      std::set<int64_t> stackIn;
      for (auto &in : h->incoming) {
        Value part = in[arg.getArgNumber()]; // some bytes of an address
        if (auto slice = part.getDefiningOp<mach::SliceOp>())
          part = slice.getInput();
        if (auto at = stackNumber(part))
          stackIn.insert(*at);
        constantIn |= matchPattern(in[arg.getArgNumber()], m_Constant()) ||
                      choosesAddress(in[arg.getArgNumber()]);
        work.push_back(in[arg.getArgNumber()]);
      }
      const auto &slot = h->args[arg.getArgNumber()];
      auto known = plan->control.find(h->base);
      const bool mayTell =
          slot.kind != Header::Arg::Reg &&
          (known == plan->control.end() || !known->second.walks.count(slot.at));
      if (mayTell) {
        onWay.push_back({h, slot});
        someStack |= !stackIn.empty();
      }
      const bool stackHere = mayTell && !stackIn.empty();
      if (!constantIn && !stackHere)
        continue;
      LoopPlan::Control &c = plan->control[h->base];
      bool fresh = false;
      if (stackHere)
        for (unsigned i = 0; i < slot.bytes; ++i)
          fresh |= c.stackBytes.insert(slot.at + i).second;
      const size_t had = c.bytes.size();
      if (slot.kind == Header::Arg::Reg) {
        const unsigned reg = unsigned(slot.at);
        fresh |= c.regs.insert(reg).second;
        if (auto it = arrivals.find(h->key); it != arrivals.end())
          for (const Arrival &a : it->second)
            if (auto k = constOf(a.state[reg]);
                k && !image.mappedBytes(k->getLimitedValue(), 1).empty())
              fresh |= c.addressRegs.insert(reg).second;
      } else if (constantIn) {
        for (unsigned i = 0; i < slot.bytes; ++i) {
          fresh |= c.bytes.insert(slot.at + i).second;
          staysApart(*h, slot.at + i);
          for (int64_t off : addressAround(h->key, slot.at + i)) {
            fresh |= c.bytes.insert(off).second;
            fresh |= c.addressBytes.insert(off).second;
          }
        }
      }
      if (!fresh)
        continue;
      earliest = std::min(earliest, h->opened);
      plan->dirty = learnt = true;
      static const bool trace = tracing();
      if (trace)
        llvm::errs() << "vm-blame data " << llvm::utohexstr(h->base[1])
                     << (slot.kind == Header::Arg::Reg ? " register "
                                                       : " byte ")
                     << llvm::utohexstr(uint64_t(slot.at)) << ", "
                     << c.bytes.size() - had << " bytes more\n";
      auto since = [&](const Header &of) {
        auto it = arrivals.find(of.key);
        return it == arrivals.end() ? INT_MAX : it->second.front().path;
      };
      if (since(*h) != INT_MAX && (!first || since(*h) < since(*first))) {
        first = h;
        firstSlot = slot;
      }
    }
    if (someStack)
      for (auto &[h, slot] : onWay)
        for (unsigned i = 0; i < slot.bytes; ++i)
          if (plan->control[h->base].stackBytes.insert(slot.at + i).second)
            plan->dirty = learnt = true;
    if (learnt)
      lastLearnt = stats.evaluated;
    if (!first)
      return resumeBefore(earliest), learnt;
    // The ways into it, now told apart. (Those that have a merged value
    // there already come again from the others.)
    const LoopPlan::Key key = first->key;
    forgetBehind(key);
    for (Arrival &a : arrivals[key]) {
      bool constant = true; // or splits into ways where it is one
      if (firstSlot.kind == Header::Arg::Reg) {
        const LV &lv = a.state[firstSlot.at];
        constant = constOf(lv) || (lv.kind == LV::Val && choosesAddress(lv.v));
      } else {
        const Memory &m = *a.state[arch->memIdx].mem;
        for (unsigned i = 0; i < firstSlot.bytes; ++i) {
          const Byte *now = slotByte(m, firstSlot.at + i);
          constant &= slotConstant(m, firstSlot.at + i) ||
                      slotStackAddress(m, firstSlot.at + i) ||
                      (now && now->v && !now->stackOff && choosesAddress(now->v));
        }
      }
      if (!constant)
        continue;
      resume.push_back(a);
      resume.back().path = cameFrom[a.path];
    }
    if (resume.empty())
      return resumeBefore(earliest), learnt;
    dropPoint(key);
    return learnt;
  }

  /// The stack byte or global `off` tells the ways into `h` apart from now on.
  /// Those that already were at a point before, by the same value, have been
  /// merged for nothing since: they stay apart until here, where it is needed.
  /// (Else each point between is found out by one failure.)
  void staysApart(const Header &h, int64_t off) {
    auto it = arrivals.find(h.key);
    if (it == arrivals.end())
      return;
    for (const Arrival &a : it->second) {
      if (!a.carried)
        continue;
      auto was = a.carried->find(off);
      if (was != a.carried->end() && was->second.from != h.base &&
          slotConstant(*a.state[arch->memIdx].mem, off) == was->second.value)
        plan->control[was->second.from].until[off].insert(lastPlace);
    }
  }

  void dropPoint(const LoopPlan::Key &key) {
    arrivals.erase(key);
    visited.erase(key);
    if (auto h = headers.find(key); h != headers.end()) {
      retire(std::move(h->second));
      headers.erase(h);
    }
  }

  /// `blame`, if there is no way into the header it is about to go on with,
  /// as what came in is of one opened again since: goes on from the last point
  /// on this path before `opened`, the arrival that opened that one.
  void resumeBefore(int opened) {
    if (opened == INT_MAX)
      return; // nothing new: it would only fail again
    DenseSet<int> way;
    for (int path = onPath; path >= 0; path = cameFrom[path])
      if (path < opened)
        way.insert(path);
    int last = -1;
    LoopPlan::Key key;
    for (auto &[at, all] : arrivals)
      for (const Arrival &a : all)
        if (a.path > last && !outdated[a.path] && way.contains(a.path)) {
          last = a.path;
          key = at;
        }
    if (last < 0)
      return;
    forgetBehind(key);
    for (Arrival &a : arrivals[key]) {
      resume.push_back(a);
      resume.back().path = cameFrom[a.path];
    }
    dropPoint(key);
  }

  /// Whether `addr` is a constant address among the globals that hold stack
  /// addresses (the context of a virtual machine), and something added to it.
  bool inContext(const Memory &m, Value addr) const {
    constexpr uint64_t kAround = 4096;
    auto add = addr.getDefiningOp<arith::AddIOp>();
    if (m.addresses.empty())
      return false;
    if (!add) {
      auto all = valuesOf(addr);
      return all && *all->begin() + kAround >= *m.addresses.begin() &&
             *all->rbegin() <= *m.addresses.rbegin() + kAround;
    }
    for (Value part : add->getOperands()) {
      APInt k;
      if (matchPattern(part, m_ConstantInt(&k)) &&
          k.getZExtValue() + kAround >= *m.addresses.begin() &&
          k.getZExtValue() <= *m.addresses.rbegin() + kAround)
        return true;
    }
    return false;
  }

  /// Whether `addr` is one of a few addresses in the image (a choice of the
  /// obfuscation between slots of its own data).
  bool fewGlobals(Value addr) const {
    constexpr size_t kFew = 8;
    auto all = valuesOf(addr);
    return all && all->size() > 1 && all->size() <= kFew &&
           llvm::all_of(*all,
                         [&](uint64_t a) { return !image.bytesAt(a).empty(); });
  }

  /// All values `v` can have, if they are few constants behind selects.
  using Values = std::optional<std::set<uint64_t>>;
  Values valuesOf(Value v) const {
    return valuesOf(v, valuesIn, 0);
  }
  /// Whether these are known, without a copy of them.
  bool hasFewValues(Value v) const {
    if (auto it = valuesIn.find(v); it != valuesIn.end())
      return it->second.has_value();
    return valuesOf(v).has_value();
  }
  mutable DenseMap<Value, Values> valuesIn; // kept: see forget
  Values valuesOf(Value v, DenseMap<Value, Values> &done, unsigned depth) const {
    if (auto it = done.find(v); it != done.end())
      return it->second;
    Values out = valuesOfOp(v, done, depth);
    done[v] = out;
    return out;
  }
  Values valuesOfOp(Value v, DenseMap<Value, Values> &done,
                    unsigned depth) const {
    constexpr unsigned kMost = 32;
    using Set = std::set<uint64_t>;
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!type || type.getWidth() > 64 || depth > 256)
      return std::nullopt;
    const unsigned w = type.getWidth();
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return Set{k.getZExtValue()};
    if (w == 1)
      return Set{0, 1};
    Operation *def = v.getDefiningOp();
    if (!def) {
      auto known = argKnown.find(v); // see matchTwoValuedOp
      if (known == argKnown.end())
        return std::nullopt;
      const APInt &one = known->second.One, open = ~(known->second.Zero | one);
      if (!open.isPowerOf2())
        return std::nullopt;
      return Set{one.getZExtValue(), (one | open).getZExtValue()};
    }
    auto of = [&](Value x) { return valuesOf(x, done, depth + 1); };
    Set out;
    if (auto sel = dyn_cast<arith::SelectOp>(def)) {
      auto t = of(sel.getTrueValue());
      auto f = t ? of(sel.getFalseValue()) : std::nullopt;
      if (!f)
        return std::nullopt;
      out = std::move(*t);
      out.insert(f->begin(), f->end());
    } else if (isa<arith::ExtUIOp, arith::ExtSIOp, arith::TruncIOp,
                   mach::SliceOp>(def)) {
      auto in = of(def->getOperand(0));
      if (!in)
        return std::nullopt;
      const unsigned from = def->getOperand(0).getType().getIntOrFloatBitWidth();
      auto slice = dyn_cast<mach::SliceOp>(def);
      for (uint64_t x : *in) {
        APInt one(from, x);
        out.insert((slice                       ? one.extractBits(w, slice.getOffset())
                    : isa<arith::ExtSIOp>(def) ? one.sext(w)
                                               : one.zextOrTrunc(w))
                       .getZExtValue());
      }
    } else if (isa<arith::AddIOp, arith::SubIOp, arith::XOrIOp, arith::AndIOp,
                   arith::OrIOp, arith::ShLIOp, arith::MulIOp>(def)) {
      auto x = of(def->getOperand(0));
      auto y = x ? of(def->getOperand(1)) : std::nullopt;
      if (!y)
        return std::nullopt;
      const uint64_t ones = ~0ull >> (64 - w);
      for (uint64_t p : *x)
        for (uint64_t q : *y)
          out.insert((isa<arith::AddIOp>(def)   ? p + q
                      : isa<arith::SubIOp>(def) ? p - q
                      : isa<arith::XOrIOp>(def) ? p ^ q
                      : isa<arith::AndIOp>(def) ? p & q
                      : isa<arith::OrIOp>(def)  ? p | q
                      : isa<arith::MulIOp>(def) ? p * q
                      : q < w                   ? p << q
                                                : 0) &
                     ones);
    } else if (isa<mach::ConcatOp, mach::InsertOp>(def)) {
      // Put together from parts (`sete cl` of rcx).
      auto put = [&](Value part, unsigned at) {
        auto in = of(part);
        if (!in)
          return false;
        const unsigned n = part.getType().getIntOrFloatBitWidth();
        Set with;
        for (uint64_t x : out)
          for (uint64_t y : *in) {
            APInt whole(w, x);
            whole.insertBits(APInt(n, y), at);
            with.insert(whole.getZExtValue());
          }
        out = std::move(with);
        return out.size() <= kMost;
      };
      out = {0};
      if (auto ins = dyn_cast<mach::InsertOp>(def)) {
        if (!put(ins.getDest(), 0) || !put(ins.getValue(), ins.getOffset()))
          return std::nullopt;
      } else {
        unsigned at = 0;
        for (Value part : def->getOperands()) {
          if (!put(part, at))
            return std::nullopt;
          at += part.getType().getIntOrFloatBitWidth();
        }
      }
    } else {
      return std::nullopt;
    }
    if (out.size() > kMost)
      return std::nullopt;
    return out;
  }

  /// Whether `v`, which has few values, is `k`.
  Value isValue(Value v, uint64_t k, Location loc) {
    if (isDecision(v))
      if (Value out = onSides(
              v,
              [&](Value side) -> Value {
                APInt one;
                if (!matchPattern(side, m_ConstantInt(&one)))
                  return {};
                return smallConstant(one == k, 1, loc);
              },
              loc))
        return out;
    Value to = constant(APInt(v.getType().getIntOrFloatBitWidth(), k), loc);
    if (Value known = compareTwoValued(arith::CmpIPredicate::eq, v, to, loc))
      return known;
    return arith::CmpIOp::create(b, loc, arith::CmpIPredicate::eq, v, to);
  }

  /// The slots of a context `addr` can be, if there are a few that do not
  /// overlap.
  std::optional<std::set<uint64_t>> slotsOf(const Memory &m, Value addr,
                                            unsigned n) const {
    if (!inContext(m, addr) || containsUntracked(addr))
      return std::nullopt;
    auto at = valuesOf(addr);
    if (!at)
      return std::nullopt;
    for (auto it = at->begin(); it != at->end(); ++it)
      if (auto next = std::next(it); next != at->end() && *it + n > *next)
        return std::nullopt;
    return at;
  }

  /// `cond ? t : f` for what a slot of a context holds. A stack address on one
  /// side only, or two different ones the same way, are no address any more:
  /// their bits are merged.
  std::optional<LV> mergeSlot(Value cond, const LV &t, const LV &f,
                              Location loc) {
    if (equalLV(t, f))
      return t;
    if (!cond || containsUntracked(cond))
      return std::nullopt;
    if (t.kind == LV::Stack && f.kind == LV::Stack && t.scale == 1 &&
        f.scale == 1)
      return LV::stackSelect(cond, t.off, f.off);
    for (const LV *side : {&t, &f})
      if ((side->kind != LV::Val && side->kind != LV::Stack &&
           side->kind != LV::StackSelect) ||
          (side->v && containsUntracked(side->v)))
        return std::nullopt;
    Value tv = passed(t, loc), fv = passed(f, loc);
    if (tv.getType() != fv.getType())
      return std::nullopt;
    return LV::val(makeSelect(cond, tv, fv, loc));
  }
  /// The value memory gets for `lv` (null: it is not known).
  Value storable(const LV &lv, Location loc) {
    if (lv.kind == LV::Val)
      return lv.v && !containsUntracked(lv.v) ? lv.v : Value();
    if (lv.kind == LV::Stack)
      return materializeStackAddr(lv.off, lv.scale, loc);
    if (lv.kind == LV::StackSelect)
      return containsUntracked(lv.v)
                 ? Value()
                 : Value(arith::SelectOp::create(
                       b, loc, lv.v, materializeStackAddr(lv.off, 1, loc),
                       materializeStackAddr(lv.off2, 1, loc)));
    return lv.kind == LV::RetAddr ? getRetAddrSym(loc) : Value();
  }
  /// Byte `i` of `lv` in memory.
  Byte byteOf(const LV &lv, unsigned i) const {
    return lv.kind == LV::Val ? stackByteOf(lv.v, i)
           : lv.kind == LV::Stack
               ? Byte{Value(), lv.off, 0, lv.scale, i, false}
           : lv.kind == LV::StackSelect
               ? Byte{lv.v, lv.off, lv.off2, 2, i, false}
           : lv.kind == LV::RetAddr
               ? Byte{Value(), std::nullopt, 0, 0, i, true}
               : Byte{};
  }
  /// Whether a global that holds `lv` is one of Memory::addresses.
  bool isAddress(const LV &lv) const {
    return lv.kind != LV::Val || usesStackBits(lv.v);
  }

  /// A load from one of several slots.
  std::optional<LV> loadEither(const Memory &m, Value addr, unsigned n,
                               Location loc) {
    auto slots = slotsOf(m, addr, n);
    if (!slots ||
        llvm::any_of(m.pendingStores, [](auto &ps) { return !constAddress(ps); }))
      return std::nullopt;
    std::optional<LV> out;
    for (uint64_t at : *slots) {
      auto v = readSlot(m, globalSlot(at), n, loc);
      if (v && out)
        v = mergeSlot(isValue(addr, at, loc), *v, *out, loc);
      if (!v || v->kind == LV::None)
        return std::nullopt;
      out = v;
    }
    return out;
  }


  /// A copy of a computation in plain arithmetic, as the prover takes it, in a
  /// block of its own. What it starts from (loads, flags, arguments) stays what
  /// it is; equal values are one. Conditions of selects count as inputs: what
  /// holds whichever way they go does not depend on what they are made of.
  struct ForProof {
    const Evaluator &ev;
    Location loc;
    /// Copies of conditions, apart: what they are made of is not an input of
    /// the value. Before `block`, which uses them, so it goes after it.
    std::unique_ptr<ForProof> apart;
    Block block;
    OpBuilder tb;
    DenseMap<unsigned, Value> done;
    SmallVector<Value> inputs;
    unsigned ops = 0;
    unsigned maxOps = 2000;
    static constexpr unsigned kNarrow = 12; // inputs proveConstantValue takes

    ForProof(const Evaluator &ev, Location loc, MLIRContext *ctx)
        : ev(ev), loc(loc), tb(ctx) {
      tb.setInsertionPointToEnd(&block);
    }
    Value number(unsigned width, uint64_t k) {
      return arith::ConstantOp::create(
          tb, loc, tb.getIntegerAttr(tb.getIntegerType(width), APInt(width, k)));
    }
    Value input(Value v) {
      inputs.push_back(v);
      return v == ev.entrySp ? alignedSp() : v;
    }
    /// The stack pointer at entry with the low bits the convention fixes set
    /// as it says (they are what they are): for code that aligns the stack.
    /// In 64-bit user-mode code it is also where a user stack is: in the
    /// lower half, above the first megabyte (`kUserStackLow + x`, x < 2^47),
    /// so that a small offset from it neither wraps nor reaches the sign
    /// bit (junk branches on the flags of `add rsp, k`).
    Value spAligned;
    Value alignedSp() {
      if (spAligned)
        return spAligned;
      auto [align, bias] = ev.entryAlignment();
      auto type = dyn_cast<IntegerType>(ev.entrySp.getType());
      if (!align || !llvm::isPowerOf2_32(align) || !type)
        return spAligned = ev.entrySp;
      const unsigned w = type.getWidth();
      OpBuilder::InsertionGuard g(tb);
      tb.setInsertionPointToStart(&block);
      APInt keepBits = ~APInt(w, align - 1);
      const bool user = w == 64 && !ev.image.isKernelMode();
      if (user)
        keepBits &= APInt::getLowBitsSet(w, 47);
      Value keep =
          arith::ConstantOp::create(tb, loc, tb.getIntegerAttr(type, keepBits));
      Value low = arith::ConstantOp::create(
          tb, loc,
          tb.getIntegerAttr(type, APInt(w, uint64_t(bias) & (align - 1))));
      Value high = arith::AndIOp::create(tb, loc, ev.entrySp, keep);
      if (user)
        high = arith::AddIOp::create(
            tb, loc, high,
            arith::ConstantOp::create(
                tb, loc, tb.getIntegerAttr(type, APInt(w, kUserStackLow))));
      return spAligned = arith::OrIOp::create(tb, loc, high, low);
    }
    static constexpr uint64_t kUserStackLow = 0x100000;
    /// The condition `c` of a select: what it always is, when its computation
    /// proves that (junk decided by whatever the flags at entry hold), else an
    /// input of its own.
    DenseMap<unsigned, Value> conditions;
    bool usedFacts = false; // what is proven holds on this path only
    bool whole = false;     // conditions copied too, not inputs
    bool plain = false;     // conditions are inputs, not decided
    bool exact = false;     // all flags as the arithmetic they are
    Value condition(Value c) {
      const unsigned key = ev.numberOf(c);
      if (Value known = conditions.lookup(key))
        return known;
      if (plain)
        return conditions[key] = input(c);
      if (whole) // tied to what it is made of, for a proof on the path
        return conditions[key] = copy(c);
      // What it is made of, copied apart (inner conditions inputs there).
      if (!apart) {
        apart = std::make_unique<ForProof>(ev, loc, tb.getContext());
        apart->plain = true;
      }
      Value x = apart->copy(c);
      Value out = x ? decided(x, c) : Value();
      if (out)
        return conditions[key] = out;
      return conditions[key] = input(c);
    }
    /// What the condition `x` (copied from `c`) always is, if the prover
    /// decides it.
    Value decided(Value x, Value c) {
      // What the prover said of the same condition before, for all inputs.
      const unsigned key = ev.numberOf(c);
      auto [it, fresh] = ev.condApart.try_emplace(key, -1);
      if (fresh)
        if (auto k = ev.opts.resolve.proveConstantValue(x, 0))
          it->second = *k ? 1 : 0;
      return it->second >= 0 ? number(1, it->second) : Value();
    }
    Value copy(Value v) {
      if (matchPattern(v, m_Constant()))
        return v;
      Value &known = done[ev.numberOf(v)];
      if (known)
        return known;
      if (++ops > maxOps)
        return {};
      Value out = copyOp(v);
      return done[ev.numberOf(v)] = out;
    }
    /// Whether the operands of `fl` are computed from the stack pointer at
    /// entry, or from constants alone, but for the conditions of choices
    /// (which the copy takes as conditions).
    bool ofConstantsAndStack(mach::FlagOpOp fl) {
      bool sp = false, other = false;
      SmallVector<Value> work(fl.getArgs());
      DenseSet<Value> seen;
      constexpr unsigned kLook = 64;
      while (!work.empty()) {
        Value v = work.pop_back_val();
        if (!seen.insert(v).second)
          continue;
        if (seen.size() > kLook)
          return false;
        if (v == ev.entrySp || v == ev.stackBitsSym) {
          sp = true;
          continue;
        }
        if (matchPattern(v, m_Constant()))
          continue;
        Operation *def = v.getDefiningOp();
        if (!def ||
            !(isa_and_nonnull<arith::ArithDialect>(def->getDialect()) ||
              isa<mach::SliceOp, mach::InsertOp, mach::ConcatOp,
                  mach::FlagOpOp>(def))) {
          other = true;
          continue;
        }
        if (auto sel = dyn_cast<arith::SelectOp>(def)) {
          work.push_back(sel.getTrueValue());
          work.push_back(sel.getFalseValue());
          continue;
        }
        work.append(def->operand_begin(), def->operand_end());
      }
      return sp || !other;
    }
    Value copyOp(Value v) {
      Operation *def = v.getDefiningOp();
      auto type = dyn_cast<IntegerType>(v.getType());
      if (!def || !type || v == ev.stackBitsSym)
        return input(v == ev.stackBitsSym ? ev.entrySp : v);
      auto resized = [&](Value x, unsigned w) -> Value {
        const unsigned from = x.getType().getIntOrFloatBitWidth();
        Type to = tb.getIntegerType(w);
        return from == w  ? x
               : from < w ? Value(arith::ExtUIOp::create(tb, loc, to, x))
                          : Value(arith::TruncIOp::create(tb, loc, to, x));
      };
      const unsigned w = type.getWidth();
      if (auto slice = dyn_cast<mach::SliceOp>(def)) {
        if (!isa<IntegerType>(slice.getInput().getType()))
          return input(v);
        Value in = copy(slice.getInput());
        if (in && slice.getOffset())
          in = arith::ShRUIOp::create(
              tb, loc, in,
              number(in.getType().getIntOrFloatBitWidth(), slice.getOffset()));
        return in ? resized(in, w) : in;
      }
      if (auto insert = dyn_cast<mach::InsertOp>(def)) {
        if (!isa<IntegerType>(insert.getValue().getType()))
          return input(v);
        Value part = copy(insert.getValue()), rest = copy(insert.getDest());
        if (!part || !rest)
          return {};
        const unsigned n = part.getType().getIntOrFloatBitWidth();
        const APInt hole =
            APInt::getBitsSet(w, insert.getOffset(), insert.getOffset() + n);
        Value keep = arith::ConstantOp::create(tb, loc,
                                               tb.getIntegerAttr(type, ~hole));
        part = arith::ShLIOp::create(tb, loc, resized(part, w),
                                     number(w, insert.getOffset()));
        return arith::OrIOp::create(
            tb, loc, arith::AndIOp::create(tb, loc, rest, keep), part);
      }
      if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
        Value all;
        unsigned at = 0;
        for (Value part : cat.getParts()) {
          if (!isa<IntegerType>(part.getType()))
            return input(v);
          Value x = copy(part);
          if (!x)
            return {};
          const unsigned n = x.getType().getIntOrFloatBitWidth();
          x = resized(x, w);
          if (at)
            x = arith::ShLIOp::create(tb, loc, x, number(w, at));
          all = all ? Value(arith::OrIOp::create(tb, loc, all, x)) : x;
          at += n;
        }
        return all;
      }
      if (auto sel = dyn_cast<arith::SelectOp>(def)) {
        Value c = sel.getCondition();
        if (!matchPattern(c, m_Constant()))
          c = condition(c);
        if (!c)
          return {};
        // Decided: only that side (the other's inputs are not the value's).
        if (APInt k; matchPattern(c, m_ConstantInt(&k)))
          return copy(k.isZero() ? sel.getFalseValue() : sel.getTrueValue());
        Value t = copy(sel.getTrueValue()), f = copy(sel.getFalseValue());
        if (!t || !f)
          return {};
        if (t == f)
          return t;
        return arith::SelectOp::create(tb, loc, c, t, f);
      }
      // A status flag of arithmetic on the stack pointer or on constants
      // alone as the arithmetic it is: junk branches test them (`add rsp,
      // 32; jns`, `~(r9 | rsp) + k` that the alignment decides, or a shift of
      // one of two constants), and where the stack is or which constant
      // decides them. Flags of values from registers alone stay inputs
      // (expanded, junk on them makes proofs that reach the solver's limit).
      if (auto fl = dyn_cast<mach::FlagOpOp>(def)) {
        using mach::FlagKind;
        const FlagKind k = fl.getFlag();
        if (!exact && ((k != FlagKind::cf && k != FlagKind::zf && k != FlagKind::sf &&
             k != FlagKind::of) ||
            !ofConstantsAndStack(fl)))
          return input(v);
        SmallVector<Value> args;
        for (Value a : fl.getArgs()) {
          Value x = copy(a);
          if (!x)
            return {};
          args.push_back(x);
        }
        return mach::buildFlag(tb, loc, k, fl.getKind(), args);
      }
      if (!isa_and_nonnull<arith::ArithDialect>(def->getDialect()) ||
          def->getNumResults() != 1)
        return input(v);
      IRMapping map;
      for (Value o : def->getOperands()) {
        Value x = copy(o);
        if (!x)
          return {};
        map.map(o, x);
      }
      return tb.clone(*def, map)->getResult(0);
    }
    /// What `v` is above `base` (null: `v` itself), if that is constant.
    std::optional<uint64_t> constant(Value v, Value base) {
      if (base)
        v = arith::SubIOp::create(tb, loc, v,
                                  base == ev.entrySp ? alignedSp() : base);
      return ev.opts.resolve.proveConstantValue(v, 0);
    }
    /// What `v` (not copied) is above `base`, if constant where the branches
    /// taken to here went as they did. For a copy that is `whole`.
    std::optional<uint64_t> constantOnPath(Value v, Value base) {
      if (!whole || ev.pathFacts.empty() ||
          !ev.opts.resolve.proveConstantValueUnder)
        return std::nullopt;
      usedFacts = true;
      SmallVector<std::pair<Value, bool>> facts;
      for (auto &[fact, holds] : ev.pathFacts) {
        Value f = copy(fact);
        if (!f)
          return std::nullopt;
        facts.push_back({f, holds});
      }
      if (!(v = copy(v)))
        return std::nullopt;
      if (base)
        v = arith::SubIOp::create(tb, loc, v,
                                  base == ev.entrySp ? alignedSp() : base);
      // Briefly: the junk on the stack pointer is mostly decided without
      // the branches taken; what they do decide is small.
      constexpr unsigned kOnPathMs = 250;
      return ev.opts.resolve.proveConstantValueUnder(v, facts, kOnPathMs);
    }
  };

  struct Proven {
    std::optional<uint64_t> by;
    Value base; // null: the value is `by`
  };
  /// Which way `cond` goes on this path, if that is decided: by the
  /// alignment of the stack pointer at entry and the inputs cancelling, or by
  /// the branches taken to here.
  std::optional<bool> decidedOnPath(Value cond, Location loc) {
    if (!cond || containsUntracked(cond))
      return std::nullopt;
    const unsigned key = numberOf(cond);
    if (auto it = condAlways.find(key); it != condAlways.end())
      return it->second >= 0 ? std::optional<bool>(it->second == 1)
                             : underFacts(cond, loc);
    auto out = decidedAlways(cond, loc);
    condAlways[key] = out ? int8_t(*out) : int8_t(-1);
    return out ? out : underFacts(cond, loc);
  }
  /// Which way `cond` always goes: by the alignment of the stack pointer at
  /// entry and the inputs cancelling.
  std::optional<bool> decidedAlways(Value cond, Location loc) {
    if (!cond || containsUntracked(cond))
      return std::nullopt;
    if (auto k = constOf(LV::val(cond)))
      return !k->isZero();
    if (opts.resolve.proveConstantValue) {
      ForProof copy(*this, loc, b.getContext());
      Value x = copy.copy(cond);
      if (x && !copy.inputs.empty())
        if (auto k = opts.resolve.proveConstantValue(x, 0))
          return *k != 0;
    }
    return std::nullopt;
  }
  /// What the i1 `cond` is where the branches taken to here went as they did:
  /// it and they copied as the prover takes them (slices as shifts, the stack
  /// pointer's low bits as the convention sets them).
  std::optional<bool> underFacts(Value cond, Location loc) const {
    // The entry to a virtual machine comes before branches that need proofs:
    // looking for it in each function of a program, these took minutes.
    if (pathFacts.empty() || !opts.resolve.proveConstantValueUnder ||
        (plan && plan->probe))
      return std::nullopt;
    auto [it, fresh] = condOnPath.try_emplace({numberOf(cond), factsKey()}, -1);
    if (!fresh)
      return it->second >= 0 ? std::optional<bool>(it->second == 1)
                             : std::nullopt;
    auto out = underFactsUncached(cond, loc);
    condOnPath[{numberOf(cond), factsKey()}] = out ? int8_t(*out) : int8_t(-1);
    return out;
  }
  /// What `v` is computed from: block arguments and results of other than
  /// arithmetic (at most `budget` operations looked at; false: more).
  static bool leavesOf(Value v, DenseSet<Value> &out, unsigned budget) {
    SmallVector<Value> todo{v};
    DenseSet<Value> seen;
    while (!todo.empty()) {
      Value x = todo.pop_back_val();
      if (!seen.insert(x).second)
        continue;
      Operation *def = x.getDefiningOp();
      if (!def || (!isa<arith::ArithDialect>(def->getDialect()) &&
                   !isa<mach::SliceOp, mach::InsertOp, mach::ConcatOp>(def))) {
        out.insert(x);
        continue;
      }
      if (!budget--)
        return false;
      for (Value o : def->getOperands())
        todo.push_back(o);
    }
    return true;
  }
  /// Whether a fact of the path may say something of `v`: false only if
  /// none shares an input with it.
  bool factsShareInputs(Value v) const {
    constexpr unsigned kLook = 4000;
    DenseSet<Value> of, from;
    if (!leavesOf(v, of, kLook))
      return true;
    for (auto &[fact, holds] : pathFacts)
      if (!leavesOf(fact, from, kLook))
        return true;
    return llvm::any_of(of, [&](Value l) { return from.contains(l); });
  }
  std::optional<bool> underFactsUncached(Value cond, Location loc) const {
    if (!factsShareInputs(cond))
      return std::nullopt;
    ForProof copy(*this, loc, cond.getContext());
    copy.whole = true;
    Value x = copy.copy(cond);
    if (!x)
      return std::nullopt;
    SmallVector<std::pair<Value, bool>> facts;
    for (auto &[fact, holds] : pathFacts) {
      Value f = copy.copy(fact);
      if (!f)
        return std::nullopt;
      facts.push_back({f, holds});
    }
    // Briefly: a branch on data is the usual case, and it is not decided.
    constexpr unsigned kBriefMs = 100;
    if (auto k = opts.resolve.proveConstantValueUnder(x, facts, kBriefMs))
      return *k != 0;
    return std::nullopt;
  }

  /// `lv`, or what it is for all inputs: a constant, a stack address, or what
  /// something else is and a constant. For obfuscated arithmetic whose inputs
  /// cancel (junk computed from whatever a register holds).
  LV provenConstant(const LV &lv, Location loc) {
    if (lv.kind != LV::Val || !lv.v || constOf(lv) ||
        !opts.resolve.proveConstantValue || containsUntracked(lv.v))
      return lv;
    // Pushes are at one such address and a constant.
    APInt add;
    if (auto sum = lv.v.getDefiningOp<arith::AddIOp>();
        sum && matchPattern(sum.getRhs(), m_ConstantInt(&add))) {
      LV of = provenConstant(LV::val(sum.getLhs()), loc);
      if (of.kind == LV::Stack)
        return LV::stack(int64_t(uint64_t(of.off) + add.getZExtValue()));
      if (auto k = constOf(of))
        return LV::val(constant(*k + add, loc));
      return of.v == sum.getLhs()
                 ? lv
                 : LV::val(arith::AddIOp::create(b, loc, of.v, sum.getRhs()));
    }
    if (unproven.contains(numberOf(lv.v)))
      return lv;
    // Proofs that took what the path decided hold for the same path.
    const auto onPath = std::make_pair(numberOf(lv.v), factsKey());
    if (auto it = provenOnPath.find(onPath); it != provenOnPath.end())
      return provenAs(lv, it->second, loc);
    auto [it, fresh] = proven.try_emplace(lv.v);
    if (fresh) {
      Proven out;
      ForProof copy(*this, loc, b.getContext());
      if (Value v = copy.copy(lv.v); v && !copy.inputs.empty()) {
        const bool ofStack = llvm::is_contained(copy.inputs, entrySp);
        if (!ofStack) {
          out.by = copy.constant(v, Value());
        } else if (v.getType() == entrySp.getType()) {
          SmallVector<Value> bases{entrySp};
          for (Value in : copy.inputs)
            if (in != entrySp && in.getType() == v.getType())
              bases.push_back(in);
          for (Value base : bases)
            if ((out.by = copy.constant(v, base))) {
              out.base = base;
              kept.insert(base);
              break;
            }
        }
        // A stack address where the branches taken to here decide the junk
        // (other values stay what they are: a loop's ways in keep agreeing).
        if (!out.by && ofStack && v.getType() == entrySp.getType() &&
            !pathFacts.empty() && onPathFailures < kMaxOnPathFailures &&
            factsShareInputs(lv.v)) {
          ForProof onPath(*this, loc, b.getContext());
          onPath.whole = true;
          if ((out.by = onPath.constantOnPath(lv.v, entrySp)))
            out.base = entrySp;
          onPathFailures = out.by ? 0 : onPathFailures + 1;
          copy.usedFacts = true;
        }
      }
      if (copy.usedFacts) {
        proven.erase(lv.v);
        return provenAs(lv, provenOnPath[onPath] = out, loc);
      }
      it = proven.insert_or_assign(lv.v, out).first;
      if (!out.by)
        unproven.insert(numberOf(lv.v));
    }
    return provenAs(lv, it->second, loc);
  }
  /// A constant `lv` is with more inputs than provenConstant allows (junk
  /// with many conditions it cannot decide, that cancel), or `lv`.
  LV provenWide(const LV &lv, Location loc) {
    constexpr unsigned kWide = 40;
    if (!opts.resolve.proveConstantValueWide)
      return lv;
    APInt add;
    if (auto sum = lv.v.getDefiningOp<arith::AddIOp>();
        sum && matchPattern(sum.getRhs(), m_ConstantInt(&add))) {
      LV of = provenWide(LV::val(sum.getLhs()), loc);
      if (auto k = constOf(of))
        return LV::val(constant(*k + add, loc));
      return lv;
    }
    auto [it, fresh] = provenWideOf.try_emplace(numberOf(lv.v));
    if (fresh) {
      ForProof copy(*this, loc, b.getContext());
      if (Value v = copy.copy(lv.v);
          v && copy.inputs.size() > ForProof::kNarrow && !copy.usedFacts)
        it->second = opts.resolve.proveConstantValueWide(v, kWide, 0);
    }
    if (!it->second)
      return lv;
    return LV::val(constant(
        APInt(lv.v.getType().getIntOrFloatBitWidth(), *it->second), loc));
  }
  DenseMap<unsigned, std::optional<uint64_t>> provenWideOf; // by number
  /// The last try: `lv` a constant, or one above the stack pointer at entry,
  /// by all it is computed from.
  LV provenExactly(const LV &lv, Location loc) {
    constexpr unsigned kInputs = 96, kOps = 8000;
    if (lv.kind != LV::Val || !lv.v ||
        constOf(lv) || containsUntracked(lv.v))
      return lv;
    auto [it, fresh] = provenExactlyOf.try_emplace(numberOf(lv.v));
    if (fresh) {
      ForProof copy(*this, loc, b.getContext());
      copy.whole = copy.exact = true;
      copy.maxOps = kOps;
      Value v = copy.copy(lv.v);
      if (v == lv.v) return lv;
      size_t terms = 0; // TMPCONC
      if (v) {
        CaseSplit split(copy.block);
        const Value sp = alignedInput(copy, split);
        if (auto is = split.sumOf(v);
            is && (!is->base || is->base.getType() == entrySp.getType())) {
          it->second = {is->by, is->base == sp ? entrySp : is->base};
          if (it->second.base)
            kept.insert(it->second.base);
          swapsByJunk = true;
        }
        terms = split.size();
        if (getenv("KRAFTWERK_CONC") && !it->second.by) llvm::errs() << "why " << split.why.substr(0, 3000) << "\n", copy.ops < 30 ? traceValue("inexact", lv) : void(); // TMPCONC
      }
      if (getenv("KRAFTWERK_CONC")) llvm::errs() << "exact split " << terms << " terms " << (it->second.by ? "yes" : "no") << "\n"; // TMPCONC
      if (!it->second.by && v && getenv("KRAFTWERK_Z3X") && opts.resolve.proveConstantValueWide) {
        SmallVector<Value> bases;
        if (v.getType() == entrySp.getType())
          for (Value in : copy.inputs)
            if (in.getType() == v.getType() && !llvm::is_contained(bases, in))
              bases.push_back(in);
        std::stable_partition(bases.begin(), bases.end(),
                              [&](Value in) { return in == entrySp; });
        for (Value base : bases) {
          Value diff = arith::SubIOp::create(
              copy.tb, loc, v, base == entrySp ? copy.alignedSp() : base);
          it->second.by =
              opts.resolve.proveConstantValueWide(diff, kInputs, kOps);
          it->second.base = base;
          if (it->second.by) {
            kept.insert(base);
            break;
          }
        }
        if (!it->second.by)
          it->second = {opts.resolve.proveConstantValueWide(v, kInputs, kOps),
                        Value()};
      }
      if (getenv("KRAFTWERK_CONC")) llvm::errs() << "exact at " << loc << ": " << copy.inputs.size() << " inputs, " << copy.ops << " ops: " << (it->second.by ? llvm::utohexstr(*it->second.by) : "no") << (it->second.base ? it->second.base == entrySp ? " sp" : " other" : "") << "\n"; // TMPCONC
    }
    return provenAs(lv, it->second, loc);
  }
  /// `lv` as `is` says it is.
  LV provenAs(const LV &lv, const Proven is, Location loc) {
    if (!is.by)
      return lv;
    if (is.base == entrySp)
      return LV::stack(int64_t(*is.by));
    Value k = constant(APInt(lv.v.getType().getIntOrFloatBitWidth(), *is.by), loc);
    return LV::val(is.base ? Value(arith::AddIOp::create(b, loc, is.base, k))
                           : k);
  }
  DenseMap<unsigned, Proven> provenExactlyOf; // by number

  /// Set once an address or a target was a large formula that does not depend
  /// on its choices (provenExactly): this code swaps what it holds back and
  /// forth by junk, and what is read from its slots is looked at.
  bool swapsByJunk = false;
  /// `lv`, read from memory, without the junk choices in it if they cancel.
  /// Tried where it is deep, and again when that much was added.
  LV withoutJunk(const LV &lv, Location loc, bool always = false) {
    constexpr unsigned kDeep = 48, kOps = 8000, kSmall = 200;
    if (!swapsByJunk || lv.kind != LV::Val || !lv.v || constOf(lv) ||
        !lv.v.getType().isIntOrFloat() ||
        lv.v.getType().getIntOrFloatBitWidth() > 64 ||
        (!always && depthOf(lv.v) < kDeep) || containsUntracked(lv.v))
      return lv;
    ForProof copy(*this, loc, b.getContext());
    copy.whole = copy.exact = true;
    copy.maxOps = kOps;
    if (Value v = copy.copy(lv.v)) {
      CaseSplit split(copy.block);
      const Value sp = alignedInput(copy, split);
      Value out = split.simplified(v, b, loc, std::min(kSmall, copy.ops / 2),
                                   [&](Value in) {
                                     return in == sp ? stackBits(0, 1, loc)
                                            : in.getParentBlock() == &copy.block
                                                ? Value()
                                                : in;
                                   });
      if (getenv("KRAFTWERK_CONC")) llvm::errs() << "junk at " << loc << " " << copy.ops << " ops, terms " << split.size() << (out ? " reduced to " : " kept ") << (out ? depthOf(out) : 0) << " " << split.why.substr(0, 1000) << "\n"; // TMPCONC
      if (out)
        return addressOr(out);
    }
    depths[lv.v] = 0;
    return lv;
  }
  /// `v`, as a stack address if it is the stack pointer at entry and more.
  LV addressOr(Value v) const {
    if (v == stackBitsSym)
      return LV::stack(0);
    APInt k;
    if (auto add = v.getDefiningOp<arith::AddIOp>();
        add && add.getLhs() == stackBitsSym &&
        matchPattern(add.getRhs(), m_ConstantInt(&k)))
      return LV::stack(k.getSExtValue());
    return LV::val(v);
  }
  /// The stack pointer at entry as `split` gets to know it.
  Value alignedInput(ForProof &copy, CaseSplit &split) const {
    const Value sp = copy.alignedSp();
    if (sp != entrySp) {
      auto [align, bias] = entryAlignment();
      split.input(sp, llvm::Log2_32(align), uint64_t(bias));
    }
    return sp;
  }
  /// How many operations follow each other in `root` (withoutJunk starts
  /// again at values it kept).
  unsigned depthOf(Value root) {
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value v = work.back();
      if (depths.contains(v)) {
        work.pop_back();
        continue;
      }
      Operation *def = v.getDefiningOp();
      unsigned deepest = 0;
      bool open = false;
      if (def && isMemoryEffectFree(def))
        for (Value x : def->getOperands()) {
          if (auto it = depths.find(x); it != depths.end()) {
            deepest = std::max(deepest, it->second + 1);
          } else {
            work.push_back(x);
            open = true;
          }
        }
      if (open)
        continue;
      depths[v] = deepest;
      work.pop_back();
    }
    return depths.lookup(root);
  }
  DenseMap<Value, unsigned> depths; // kept: see forget
  DenseMap<Value, Proven> proven;
  DenseSet<unsigned> unproven; // by number
  /// By value and the facts (by number, and which way).
  std::map<std::pair<unsigned, std::vector<std::pair<unsigned, bool>>>,
           Proven>
      provenOnPath;
  /// The conditions of the last branches taken, and which way.
  using PathFacts = SmallVector<std::pair<Value, bool>, 4>;
  static constexpr size_t kMaxFacts = 4;
  PathFacts pathFacts;
  /// Proofs of stack addresses under the facts that failed in a row: where
  /// the branches decide nothing of them, each costs the solver's limit.
  static constexpr unsigned kMaxOnPathFailures = 8;
  unsigned onPathFailures = 0;
  /// Conditions decided (0, 1) or not (-1): for all inputs, by value number,
  /// and where the facts hold, by value number and facts.
  mutable DenseMap<unsigned, int8_t> condAlways;
  mutable DenseMap<unsigned, int8_t> condApart; // its inner conditions inputs
  mutable std::map<std::pair<unsigned, std::vector<std::pair<unsigned, bool>>>,
                   int8_t>
      condOnPath;
  PathFacts withFact(Value cond, bool holds) const {
    PathFacts out = pathFacts;
    if (out.size() == kMaxFacts)
      out.erase(out.begin());
    out.push_back({cond, holds});
    return out;
  }
  /// Which facts hold, for the proofs that took them.
  std::vector<std::pair<unsigned, bool>> factsKey() const {
    std::vector<std::pair<unsigned, bool>> key;
    for (auto &[cond, holds] : pathFacts)
      key.push_back({numberOf(cond), holds});
    return key;
  }

  /// A store of `val` to one of several slots, as a store to each.
  std::shared_ptr<Memory> storeToEither(const Memory &m, Value addr,
                                        const LV &val, unsigned n,
                                        Location loc) {
    auto slots = slotsOf(m, addr, n);
    if (!slots || (val.kind != LV::Val && n != arch->pointerBytes))
      return nullptr;
    auto out = std::make_shared<Memory>(m);
    for (uint64_t at : *slots) {
      auto was = readSlot(*out, globalSlot(at), n, loc);
      if (!was)
        return nullptr;
      auto now = mergeSlot(isValue(addr, at, loc), val, *was, loc);
      Value stored = now ? storable(*now, loc) : Value();
      if (!stored)
        return nullptr;
      Value to = constant(APInt(arch->pointerBytes * 8, at), loc);
      if (diamondDepth > 0)
        out->pendingStores.push_back(PendingStore{to, stored, loc});
      else
        out->token = mach::StoreOp::create(b, loc, out->token.getType(), stored,
                                           out->token, to);
      for (unsigned i = 0; i < n; ++i)
        setGlobal(*out, at + i, byteOf(*now, i), isAddress(*now));
    }
    return out;
  }

  /// The condition of some select that `v` is computed from.
  Value someCondition(Value v) const {
    SmallVector<Value> work{v};
    DenseSet<Value> seen;
    for (unsigned i = 0; i < work.size() && i < 256; ++i) {
      Operation *def = work[i].getDefiningOp();
      if (!def || isa<mach::LoadOp, mach::CallOp>(def))
        continue;
      if (auto sel = dyn_cast<arith::SelectOp>(def);
          sel && !containsUntracked(sel.getCondition()))
        return sel.getCondition();
      for (Value o : def->getOperands())
        if (seen.insert(o).second)
          work.push_back(o);
    }
    return {};
  }

  bool equalPendingStores(ArrayRef<PendingStore> a,
                          ArrayRef<PendingStore> b) const {
    if (a.size() != b.size())
      return false;
    for (size_t i = 0; i < a.size(); ++i)
      if (!sameValue(a[i].addr, b[i].addr) || !sameValue(a[i].val, b[i].val))
        return false;
    return true;
  }

  bool equalLV(const LV &a, const LV &b) const {
    if (a.kind != b.kind)
      return false;
    switch (a.kind) {
    case LV::None:
    case LV::RetAddr:
      return true;
    case LV::Stack:
      return a.off == b.off && a.scale == b.scale;
    case LV::StackSelect:
      return a.off == b.off && a.off2 == b.off2 && sameValue(a.v, b.v);
    case LV::Val:
      return sameValue(a.v, b.v);
    case LV::Mem: {
      if (a.mem == b.mem)
        return true;
      if (a.mem->token != b.mem->token ||
          a.mem->unknownStore != b.mem->unknownStore ||
          a.mem->externalCall != b.mem->externalCall ||
          a.mem->bytes.size() != b.mem->bytes.size() ||
          a.mem->globals.size() != b.mem->globals.size() ||
          a.mem->addresses != b.mem->addresses ||
          !equalPendingStores(a.mem->pendingStores, b.mem->pendingStores))
        return false;
      auto same = [&](const Byte &x, const Byte &y) { return equalByte(x, y); };
      return a.mem->bytes.equals(b.mem->bytes, same) &&
             a.mem->globals.equals(b.mem->globals, same);
    }
    }
    return false;
  }

  Value extractByteVal(const Byte &byte, Location loc) {
    unsigned vw = byte.v.getType().getIntOrFloatBitWidth();
    if (byte.idx == 0 && vw == 8)
      return byte.v;
    APInt k;
    if (matchPattern(byte.v, m_ConstantInt(&k)))
      return constant(k.extractBits(8, byte.idx * 8), loc);
    return mach::SliceOp::create(b, loc, b.getI8Type(), byte.v, byte.idx * 8);
  }

  static std::optional<uint64_t> constAddress(const PendingStore &ps) {
    APInt k;
    if (!matchPattern(ps.addr, m_ConstantInt(&k)))
      return std::nullopt;
    return k.getZExtValue();
  }

  /// What the arms of a diamond stored outside the stack, as stores of both:
  /// where only one arm or each another value was stored to a constant
  /// address, that of a select. False: they cannot be merged.
  bool mergeGlobals(Value cond, const Memory &t, const Memory &f, Memory &out,
                    Location loc) {
    out.globals = t.globals;
    out.addresses = t.addresses;
    out.pendingStores = t.pendingStores;
    if (t.globals == f.globals && t.addresses == f.addresses &&
        equalPendingStores(t.pendingStores, f.pendingStores))
      return true;
    if (!cond)
      return false;
    size_t common = 0;
    while (common < t.pendingStores.size() &&
           common < f.pendingStores.size() &&
           equalPendingStores(ArrayRef(t.pendingStores[common]),
                              ArrayRef(f.pendingStores[common])))
      ++common;
    out.pendingStores.resize(common, PendingStore{Value(), Value(), loc});
    std::map<uint64_t, unsigned> ranges; // address -> bytes
    for (const Memory *side : {&t, &f})
      for (const PendingStore &ps : ArrayRef(side->pendingStores).drop_front(common)) {
        auto at = constAddress(ps);
        if (!at)
          return false;
        unsigned n = ps.val.getType().getIntOrFloatBitWidth() / 8;
        auto [it, fresh] = ranges.try_emplace(*at, n);
        if (!fresh && it->second != n)
          return false;
      }
    uint64_t end = 0;
    for (auto [at, n] : ranges) {
      if (at < end)
        return false; // they overlap
      end = at + n;
    }
    auto covered = [&](uint64_t at) {
      auto it = ranges.upper_bound(at);
      return it != ranges.begin() && (--it, at < it->first + it->second);
    };
    for (const Memory *side : {&t, &f}) {
      const Memory &other = side == &t ? f : t;
      if (!side->globals.eachNotShared(
              other.globals, [&](uint64_t at, const Byte &byte) {
                auto there = other.globals.find(at);
                return covered(at) || (there != other.globals.end() &&
                                       equalByte(byte, there->second));
              }))
        return false;
    }
    out.addresses.insert(f.addresses.begin(), f.addresses.end());
    auto valueOn = [&](const Memory &side, uint64_t at,
                       unsigned n) -> std::optional<LV> {
      Type type = b.getIntegerType(n * 8);
      if (auto v = readGlobal(side, at, n, type, loc))
        return v;
      for (unsigned i = 0; i < n; ++i)
        if (side.globals.count(at + i) || side.addresses.count(at + i))
          return std::nullopt;
      for (const PendingStore &ps : side.pendingStores)
        if (!constAddress(ps))
          return std::nullopt;
      // As it was before the diamond.
      Value addr = constant(APInt(arch->pointerBytes * 8, at), loc);
      return LV::val(mach::LoadOp::create(b, loc, type, side.token, addr));
    };
    for (auto [at, n] : ranges) {
      auto tv = valueOn(t, at, n), fv = valueOn(f, at, n);
      if (!tv || !fv)
        return false;
      auto v = mergeSlot(cond, *tv, *fv, loc);
      Value stored = v ? storable(*v, loc) : Value();
      if (!stored || (v->kind != LV::Val && n != arch->pointerBytes))
        return false;
      out.pendingStores.push_back(PendingStore{
          constant(APInt(arch->pointerBytes * 8, at), loc), stored, loc});
      for (unsigned i = 0; i < n; ++i)
        setGlobal(out, at + i, byteOf(*v, i), isAddress(*v));
    }
    return true;
  }

  std::optional<LV> mergeLV(Value cond, const LV &t, const LV &f,
                            Location loc) {
    if (equalLV(t, f))
      return t;
    if (t.kind == LV::None || f.kind == LV::None)
      return LV();
    if (t.kind == LV::Val && f.kind == LV::Val &&
        t.v.getType() == f.v.getType()) {
      if (!cond || containsUntracked(t.v) || containsUntracked(f.v))
        return LV();
      return LV::val(makeSelect(cond, t.v, f.v, loc));
    }
    if (t.kind == LV::Mem && f.kind == LV::Mem) {
      if (t.mem->token != f.mem->token ||
          t.mem->unknownStore != f.mem->unknownStore ||
          t.mem->externalCall != f.mem->externalCall ||
          t.mem->stackEscaped != f.mem->stackEscaped ||
          t.mem->escapedFloor != f.mem->escapedFloor)
        return std::nullopt;
      auto merged = std::make_shared<Memory>();
      merged->token = t.mem->token;
      if (!mergeGlobals(cond, *t.mem, *f.mem, *merged, loc))
        return std::nullopt;
      merged->unknownStore = t.mem->unknownStore;
      merged->externalCall = t.mem->externalCall;
      merged->stackEscaped = t.mem->stackEscaped;
      merged->escapedFloor = t.mem->escapedFloor;
      // Merge stack bytes present in either arm.
      DenseMap<std::pair<Value, Value>, Value> wholes;
      // Written on one arm only: on the other it is as before both, which is
      // not how it is after them.
      auto oneArm = [&](const std::pair<int64_t, Byte> &at, bool inTrue) {
        const auto &[off, byte] = at;
        Byte &out = merged->bytes[off];
        if (!cond || !byte.v || byte.stackOff || containsUntracked(byte.v) ||
            !neverWritten(*merged, off))
          return;
        Value now = extractByteVal(byte, loc), before = unwritten(off, loc);
        out = Byte{arith::SelectOp::create(b, loc, cond, inTrue ? now : before,
                                           inTrue ? before : now),
                   std::nullopt, 0, 0, 0, false};
      };
      auto itT = t.mem->bytes.begin(), endT = t.mem->bytes.end();
      auto itF = f.mem->bytes.begin(), endF = f.mem->bytes.end();
      while (itT != endT && itF != endF) {
        if (itT.sameChunk(itF)) {
          merged->bytes.appendChunk(itT);
          itT.skipChunk();
          itF.skipChunk();
        } else if (itT->first < itF->first) {
          oneArm(*itT++, true);
        } else if (itF->first < itT->first) {
          oneArm(*itF++, false);
        } else {
          int64_t off = itT->first;
          if (equalByte(itT->second, itF->second)) {
            merged->bytes[off] = itT->second;
          } else if (cond && itT->second.v && itF->second.v &&
                     !containsUntracked(itT->second.v) &&
                     !containsUntracked(itF->second.v)) {
            const Byte &bt = itT->second, &bf = itF->second;
            if (bt.idx == bf.idx && bt.v.getType() == bf.v.getType()) {
              // Bytes of the same two values stay together.
              Value &whole = wholes[{bt.v, bf.v}];
              if (!whole)
                whole = makeSelect(cond, bt.v, bf.v, loc);
              merged->bytes[off] =
                  Byte{whole, std::nullopt, 0, 0, bt.idx, false};
            } else {
              Value sel = makeSelect(cond, extractByteVal(bt, loc),
                                     extractByteVal(bf, loc), loc);
              merged->bytes[off] = Byte{sel, std::nullopt, 0, 0, 0, false};
            }
          } else if (cond && itT->second.stackOff && itF->second.stackOff &&
                     itT->second.stackScale == 1 &&
                     itF->second.stackScale == 1 &&
                     itT->second.idx == itF->second.idx) {
            merged->bytes[off] =
                Byte{cond, *itT->second.stackOff, *itF->second.stackOff, 2,
                     itT->second.idx, false};
          } else {
            // Written on both arms with unmergeable/untracked values: mark as
            // written-but-untracked rather than dropping the slot.
            merged->bytes[off] = Byte{};
          }
          ++itT;
          ++itF;
        }
      }
      for (; itT != endT; ++itT)
        oneArm(*itT, true);
      for (; itF != endF; ++itF)
        oneArm(*itF, false);
      return LV::memory(merged);
    }
    return std::nullopt;
  }

  struct SideState {
    enum Kind { Running, Stopped, Return, IndirectJump } status = Running;
    Block *cur = nullptr;
    SmallVector<LV> vals;
    DenseMap<Value, LV> senv;
    Frame sframe;
    Location termLoc;
    bool isRet = false, cut = false;
    LV target;
    std::map<Block *, SmallVector<LV>> visited;
    std::optional<std::pair<uint64_t, uint64_t>> fetch;
    Position data; // `lastData` there
    Operation *stopped = nullptr;
    // Stopped at a branch on input data whose sides did not join.
    cf::CondBranchOp split;
    Value splitOn;
    // The state at each address jumped to.
    struct Hop {
      SmallVector<LV> vals;
      Location loc;
      bool isRet, cut;
      std::optional<std::pair<uint64_t, uint64_t>> fetch;
      Position data;
    };
    std::map<uint64_t, Hop> hops;
    SmallVector<uint64_t> followed;
    SideState(Location l, const Frame &f) : sframe(f), termLoc(l) {}
  };

  void stepSide(SideState &st, unsigned depth) {
    if (st.status != SideState::Running)
      return;
    lastFetch = st.fetch;
    lastData = st.data;
    st.visited.try_emplace(st.cur, st.vals);
    for (auto [arg, lv] : llvm::zip(st.cur->getArguments(), st.vals))
      st.senv[arg] = lv;
    for (Operation &op : st.cur->without_terminator()) {
      if (!evalOp(op, st.senv, st.sframe, depth)) {
        st.status = SideState::Stopped;
        st.stopped = &op;
        return;
      }
    }
    st.fetch = lastFetch;
    st.data = lastData;
    Operation *term = st.cur->getTerminator();
    if (auto ret = dyn_cast<func::ReturnOp>(term)) {
      st.status = SideState::Return;
      st.termLoc = ret.getLoc();
      st.vals.clear();
      for (Value v : ret.getOperands())
        st.vals.push_back(valueIn(st.senv, v));
      return;
    }
    if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
      if (jmp->hasAttr("kraftwerk.down")) {
        st.status = SideState::Stopped;
        return;
      }
      st.status = SideState::IndirectJump;
      st.termLoc = jmp.getLoc();
      st.isRet = jmp->hasAttr("kraftwerk.ret");
      st.cut = jmp->hasAttr("kraftwerk.cut");
      st.target = valueIn(st.senv, jmp.getTarget());
      st.vals.clear();
      for (Value v : jmp.getState())
        st.vals.push_back(valueIn(st.senv, v));
      return;
    }
    if (auto br = dyn_cast<cf::BranchOp>(term)) {
      st.vals.clear();
      for (Value v : br.getDestOperands())
        st.vals.push_back(valueIn(st.senv, v));
      st.cur = br.getDest();
      return;
    }
    if (auto icbr = dyn_cast<cf::CondBranchOp>(term)) {
      LV clv = valueIn(st.senv, icbr.getCondition());
      auto c = constOf(clv);
      if (!c && clv.kind == LV::Val && !containsUntracked(clv.v) &&
          opts.resolve.proveCondition) {
        if (auto proven = opts.resolve.proveCondition(clv.v))
          c = APInt(1, *proven ? 1 : 0);
      }
      if (c) {
        bool taken = !c->isZero();
        st.vals.clear();
        auto ops = taken ? icbr.getTrueDestOperands()
                         : icbr.getFalseDestOperands();
        for (Value v : ops)
          st.vals.push_back(valueIn(st.senv, v));
        st.cur = taken ? icbr.getTrueDest() : icbr.getFalseDest();
        return;
      }
      Value nestedCond =
          (clv.kind == LV::Val && !containsUntracked(clv.v)) ? clv.v : Value();
      if (auto nested =
              evalDiamond(icbr, nestedCond, st.senv, st.sframe, depth)) {
          st.fetch = lastFetch;
          st.data = lastData;
          if (nested->kind == DiamondMerge::Block) {
            st.cur = nested->blk;
            st.vals = std::move(nested->vals);
            return;
          }
          if (nested->kind == DiamondMerge::Return) {
            st.status = SideState::Return;
            st.termLoc = nested->loc;
            st.vals = std::move(nested->vals);
            return;
          }
          st.status = SideState::IndirectJump;
          st.termLoc = nested->loc;
          st.isRet = nested->isRet;
          st.cut = nested->cut;
          st.target = nested->target;
          st.vals = std::move(nested->vals);
          return;
        }
      st.status = SideState::Stopped;
      st.split = nestedCond ? icbr : cf::CondBranchOp();
      st.splitOn = nestedCond;
      return;
    }
    st.status = SideState::Stopped;
  }

  /// Code is torn into pieces that jump to each other: goes on behind the jump
  /// `st` ended at. Not into other handlers, that is, not after reading
  /// bytecode (`before`: what was read last before the branch).
  bool followJump(SideState &st,
                  const std::optional<std::pair<uint64_t, uint64_t>> &before) {
    constexpr unsigned kMaxHops = 24;
    auto to = st.status == SideState::IndirectJump ? constOf(st.target)
                                                    : std::nullopt;
    if (!to || st.hops.size() > kMaxHops)
      return false;
    const uint64_t dst = to->getZExtValue();
    if (!st.cut &&
        (st.fetch != before || !image.isExecutable(dst) ||
         (st.isRet && !flat) || matchImportTarget(st.target) ||
         llvm::is_contained(st.followed, dst) ||
         std::binary_search(image.functions().begin(),
                            image.functions().end(), dst)))
      return false;
    auto frag = liftFragment(dst, st.sframe.down, st.vals[arch->memIdx]);
    if (!frag)
      return false;
    st.followed.push_back(dst);
    st.status = SideState::Running;
    st.cur = &frag->front();
    st.cut = false;
    return true;
  }

  /// The addresses in `stats.assumptions` in the order they came, to take the
  /// last ones back (there are many, and speculations are frequent).
  std::vector<uint64_t> assumedInOrder;

  /// What was emitted since the last jump to other code (all of the block, if
  /// `last` is null), and the memory as it was there.
  struct Emitted {
    Block *block = nullptr;
    Operation *last = nullptr;
    MemoryPtr memory;
    void startAt(Block *now, unsigned memIdx, const DenseMap<Value, LV> &env,
                 Block *code) {
      block = now;
      last = now->empty() ? nullptr : &now->back();
      memory = env.lookup(code->getArgument(memIdx)).mem;
    }
  };

  /// From how many operations on that is worth its time (decisions already
  /// made are made again after it): memory is short for large functions only.
  /// KRAFTWERK_VM_ERASE_AFTER: another number, for tests.
  static uint64_t eraseAfter() {
    static const uint64_t after = [] {
      const char *given = getenv("KRAFTWERK_VM_ERASE_AFTER");
      return given ? strtoull(given, nullptr, 10) : 1'000'000;
    }();
    return after;
  }

  /// At a jump to other code, `env` is all that goes on: erases what was
  /// emitted for the code before and is in nothing it holds. (99 of 100
  /// operations; before the point is entered, as that keeps the state.)
  void eraseUnused(const Emitted &emitted, const DenseMap<Value, LV> &env) {
    Block *block = b.getInsertionBlock();
    if (block != emitted.block)
      return;
    DenseSet<Value> held;
    auto hold = [&](Value v) {
      if (v)
        held.insert(v);
    };
    for (auto &[of, lv] : env) {
      hold(lv.v);
      if (!lv.mem)
        continue;
      const Memory *before = emitted.memory.get();
      auto byte = [&](const Byte &one) { hold(one.v); };
      lv.mem->bytes.forChanged(before ? &before->bytes : nullptr, byte);
      lv.mem->globals.forChanged(before ? &before->globals : nullptr, byte);
      for (const PendingStore &ps : lv.mem->pendingStores)
        hold(ps.addr), hold(ps.val);
      hold(lv.mem->token);
    }
    for (auto &[cond, holds] : pathFacts)
      hold(cond);
    hold(stackBitsSym);
    hold(retAddrSym);
    bool erased = false;
    for (Operation *op = block->empty() ? nullptr : &block->back();
         op && op != emitted.last;) {
      Operation *before = op->getPrevNode();
      if (op->use_empty() && !op->hasTrait<OpTrait::IsTerminator>() &&
          isMemoryEffectFree(op) && !isShared(op) &&
          llvm::none_of(op->getResults(), [&](Value v) {
            return held.contains(v) || kept.contains(v) || atomOrder.count(v);
          })) {
        if (!std::exchange(erased, true)) {
          // These have values that are in no operation.
          argBits.clear();
          forgetDecisions();
          forgetAnswers();
        }
        forget(op);
        op->erase();
      }
      op = before;
    }
    b.setInsertionPointToEnd(block);
  }
  /// Values that are known of others, for as long as these are there.
  DenseSet<Value> kept;

  /// What was emitted and noted since, to take it back.
  struct Speculation {
    Evaluator &ev;
    Block *outBlk;
    Operation *mark;
    unsigned evaluated, depth;
    std::optional<std::pair<uint64_t, uint64_t>> fetch;
    Position data;
    std::string failure;
    size_t assumed, found;
    explicit Speculation(Evaluator &ev)
        : ev(ev), outBlk(ev.b.getInsertionBlock()),
          mark(outBlk->empty() ? nullptr : &outBlk->back()),
          evaluated(ev.stats.evaluated), depth(ev.diamondDepth),
          fetch(ev.lastFetch), data(ev.lastData), failure(ev.failure),
          assumed(ev.assumedInOrder.size()), found(ev.found.size()) {
      ++ev.speculations;
    }
    Speculation(const Speculation &) = delete;
    ~Speculation() {
      if (!--ev.speculations)
        ev.found.clear();
    }
    std::nullopt_t rollback() {
      ev.takeBack(found);
      ev.takesBack = true;
      while (!outBlk->empty() && &outBlk->back() != mark) {
        Operation *tail = &outBlk->back();
        if (ev.isShared(tail)) // these come first
          break;
        ev.forget(tail);
        for (Value r : tail->getResults()) {
          if (r == ev.stackBitsSym)
            ev.stackBitsSym = Value();
          if (r == ev.retAddrSym)
            ev.retAddrSym = Value();
        }
        tail->dropAllUses();
        tail->erase();
      }
      ev.takesBack = false;
      ev.forgetDecisions(); // the older ones as well: much faster
      ev.b.setInsertionPointToEnd(outBlk);
      ev.stats.evaluated = evaluated;
      ev.lastFetch = fetch;
      ev.lastData = data;
      ev.failure = failure;
      for (auto &order = ev.assumedInOrder; order.size() > assumed;
           order.pop_back())
        ev.stats.assumptions.erase(order.back());
      ev.diamondDepth = depth;
      return std::nullopt;
    }
  };

  /// The states of two sides as one after both; with stores held back while
  /// it is not known whether they join, written now unless inside another one.
  std::optional<SmallVector<LV>> mergeStates(Value cond, ArrayRef<LV> ts,
                                             ArrayRef<LV> fs, Location loc) {
    if (ts.size() != fs.size())
      return std::nullopt;
    SmallVector<LV> out;
    out.reserve(ts.size());
    for (auto [tv, fv] : llvm::zip(ts, fs)) {
      auto m = mergeLV(cond, tv, fv, loc);
      if (!m)
        return std::nullopt;
      if (diamondDepth == 0 && m->kind == LV::Mem &&
          !m->mem->pendingStores.empty()) {
        auto flushed = std::make_shared<Memory>(*m->mem);
        for (const PendingStore &ps : flushed->pendingStores)
          flushed->token = mach::StoreOp::create(
              b, ps.loc, flushed->token.getType(), ps.val, flushed->token,
              ps.addr);
        flushed->pendingStores.clear();
        m = LV::memory(flushed);
      }
      out.push_back(std::move(*m));
    }
    return out;
  }

  /// Bounded speculative evaluation of a diamond `cf.cond_br` whose condition
  /// is symbolic: if both arms reconverge to the same block (or to the same
  /// `return` / `mach.jump_indirect` target) without side effects, merges
  /// their states with `arith.select` and continues evaluation.
  std::optional<DiamondMerge>
  evalDiamond(cf::CondBranchOp cbr, Value cond, const DenseMap<Value, LV> &env,
              const Frame &frame, unsigned depth) {
    if (diamondDepth >= 4)
      return std::nullopt;

    Speculation spec(*this);
    auto rollback = [&] { return spec.rollback(); };
    const auto savedFetch = lastFetch;
    const Position savedData = lastData;
    const unsigned savedDepth = diamondDepth;

    SideState sideT(cbr.getLoc(), frame);
    sideT.cur = cbr.getTrueDest();
    sideT.senv = env;
    sideT.fetch = savedFetch;
    sideT.data = savedData;
    for (Value v : cbr.getTrueDestOperands())
      sideT.vals.push_back(valueIn(env, v));

    SideState sideF(cbr.getLoc(), frame);
    sideF.cur = cbr.getFalseDest();
    sideF.senv = env;
    sideF.fetch = savedFetch;
    sideF.data = savedData;
    for (Value v : cbr.getFalseDestOperands())
      sideF.vals.push_back(valueIn(env, v));

    ++diamondDepth;
    Block *mergeBlk = nullptr;
    SmallVector<LV> trueMergeVals, falseMergeVals;
    constexpr unsigned kMaxSteps = 256;
    std::optional<uint64_t> joined; // where both arms jump to
    for (unsigned step = 0; step < kMaxSteps; ++step) {
      if (sideT.status == SideState::Running &&
          sideF.status == SideState::Running && sideT.cur == sideF.cur) {
        mergeBlk = sideT.cur;
        trueMergeVals = sideT.vals;
        falseMergeVals = sideF.vals;
        break;
      }
      if (sideT.status == SideState::Running) {
        if (auto it = sideF.visited.find(sideT.cur); it != sideF.visited.end()) {
          mergeBlk = sideT.cur;
          trueMergeVals = sideT.vals;
          falseMergeVals = it->second;
          break;
        }
        stepSide(sideT, depth);
      }
      if (sideF.status == SideState::Running) {
        if (auto it = sideT.visited.find(sideF.cur); it != sideT.visited.end()) {
          mergeBlk = sideF.cur;
          trueMergeVals = it->second;
          falseMergeVals = sideF.vals;
          break;
        }
        stepSide(sideF, depth);
      }
      if (sideT.status == SideState::Running ||
          sideF.status == SideState::Running)
        continue;
      // Both end: an arm goes on behind a jump until it gets to where the
      // other one has been.
      for (SideState *st : {&sideT, &sideF}) {
        auto to = st->status == SideState::IndirectJump ? constOf(st->target)
                                                        : std::nullopt;
        if (to)
          st->hops.try_emplace(to->getZExtValue(),
                               typename SideState::Hop{st->vals, st->termLoc,
                                                       st->isRet, st->cut,
                                                       st->fetch, st->data});
      }
      for (bool ofT : {true, false}) {
        SideState &st = ofT ? sideT : sideF, &other = ofT ? sideF : sideT;
        auto to = st.status == SideState::IndirectJump ? constOf(st.target)
                                                       : std::nullopt;
        if (!to || joined)
          continue;
        if (other.hops.count(to->getZExtValue()))
          joined = to->getZExtValue();
      }
      if (joined)
        break;
      bool resumed = false;
      for (SideState *st : {&sideT, &sideF}) {
        resumed |= followJump(*st, savedFetch);
      }
      if (!resumed)
        break;
    }
    if (joined)
      for (SideState *st : {&sideT, &sideF}) {
        const auto &hop = st->hops.find(*joined)->second;
        st->status = SideState::IndirectJump;
        st->vals = hop.vals;
        st->termLoc = hop.loc;
        st->isRet = sideT.hops.find(*joined)->second.isRet &&
                    sideF.hops.find(*joined)->second.isRet;
        st->cut = hop.cut;
        st->fetch = hop.fetch;
        st->data = hop.data;
        st->target = LV::val(
            constant(APInt(arch->pointerBytes * 8, *joined), hop.loc));
      }
    diamondDepth = savedDepth;

    // Preserve lastFetch if both arms agreed on it.
    lastFetch = (sideT.fetch == sideF.fetch) ? sideT.fetch : savedFetch;
    lastData = sideT.data == sideF.data ? sideT.data : savedData;

    static const bool trace = tracing();
    auto traceArms = [&] {
      if (!trace)
        return;
      for (const SideState *st : {&sideT, &sideF}) {
        llvm::errs() << "vm-arm of " << cbr.getLoc() << ": state "
                     << int(st->status) << " at " << st->termLoc << " in "
                     << st->cur->front().getLoc();
        if (st->status == SideState::Stopped && !st->stopped)
          llvm::errs() << " at the end of its block, "
                       << st->cur->getTerminator()->getName() << " at "
                       << st->cur->getTerminator()->getLoc();
        if (st->stopped)
          llvm::errs() << " stopped by " << st->stopped->getName() << " at "
                       << st->stopped->getLoc();
        if (auto to = constOf(st->target))
          llvm::errs() << " target " << llvm::toString(*to, 16, false);
        llvm::errs() << "\n";
      }
    };

    // Case 1: Both arms reconverged at a common block.
    if (mergeBlk) {
      auto merged =
          mergeStates(cond, trueMergeVals, falseMergeVals, cbr.getLoc());
      if (!merged)
        return traceArms(), rollback();
      DiamondMerge dm(cbr.getLoc());
      dm.kind = DiamondMerge::Block;
      dm.blk = mergeBlk;
      dm.vals = std::move(*merged);
      return dm;
    }

    // Case 2: Both arms reached `func.return`.
    if (sideT.status == SideState::Return &&
        sideF.status == SideState::Return) {
      auto merged = mergeStates(cond, sideT.vals, sideF.vals, sideT.termLoc);
      if (!merged)
        return rollback();
      DiamondMerge dm(sideT.termLoc);
      dm.kind = DiamondMerge::Return;
      dm.vals = std::move(*merged);
      return dm;
    }

    // Case 3: Both arms reached `mach.jump_indirect` with the same target.
    if (sideT.status == SideState::IndirectJump &&
        sideF.status == SideState::IndirectJump &&
        sideT.isRet == sideF.isRet) {
      bool sameTarget = false;
      LV mergedTarget = sideT.target;
      if (sideT.target.kind == LV::RetAddr &&
          sideF.target.kind == LV::RetAddr) {
        sameTarget = true;
      } else if (auto ct = constOf(sideT.target),
                 cf = constOf(sideF.target);
                 ct && cf && *ct == *cf) {
        sameTarget = true;
      } else if (auto it = matchImportTarget(sideT.target),
                 if_ = matchImportTarget(sideF.target);
                 it && if_ && it->key == if_->key) {
        sameTarget = true;
      } else if (sideT.target.kind == LV::Val && sideF.target.kind == LV::Val &&
                 equalLV(sideT.target, sideF.target)) {
        sameTarget = true;
      }
      if (sameTarget) {
        auto merged = mergeStates(cond, sideT.vals, sideF.vals, sideT.termLoc);
        if (!merged)
          return rollback();
        DiamondMerge dm(sideT.termLoc);
        dm.kind = DiamondMerge::IndirectJump;
        dm.isRet = sideT.isRet;
        dm.cut = sideT.cut && sideF.cut;
        dm.target = mergedTarget;
        dm.vals = std::move(*merged);
        return dm;
      }
    }

    traceArms();
    return rollback();
  }

  /// A branch whose sides `evalDiamond` cannot join: the inner branches do not
  /// close by themselves but jump into the middle of each other (junk that
  /// overlaps). Follows all paths from it, each with the branches it took, and
  /// merges the states at the first point that is on all of them: a block of
  /// the code lifted, or an address jumped to.
  std::optional<DiamondMerge>
  evalWeb(cf::CondBranchOp cbr, Value cond, const DenseMap<Value, LV> &env,
          const Frame &frame, unsigned depth) {
    constexpr unsigned kMaxPaths = 32, kMaxSteps = 1024, kMaxFailures = 3;
    if (!cond || diamondDepth || webFailures.lookup(cbr) >= kMaxFailures)
      return std::nullopt;
    using Point = std::pair<Block *, uint64_t>; // block, or address jumped to
    struct Path {
      SideState st;
      PathFacts facts;
      std::map<Point, unsigned> points; // in the order it gets there
      bool ended = false;
    };
    // The branches, as a tree: a path, or a condition and two others.
    struct Node {
      Value cond;
      unsigned sides[2] = {0, 0}; // true, false
      std::unique_ptr<Path> path;
    };
    std::vector<Node> nodes(1);
    Speculation spec(*this);
    const PathFacts factsBefore = pathFacts;
    const auto fetchBefore = lastFetch;
    unsigned paths = 1;
    ++diamondDepth;
    llvm::scope_exit restore([&] { pathFacts = factsBefore; });
    auto giveUp = [&] {
      ++webFailures[cbr];
      return spec.rollback();
    };

    // `from` goes both ways at `at`.
    auto split = [&](unsigned node, cf::CondBranchOp at, Value on,
                     const SideState &from) {
      std::unique_ptr<Path> before = std::move(nodes[node].path);
      nodes[node].cond = on;
      for (bool holds : {true, false}) {
        auto p = before ? std::make_unique<Path>(*before)
                        : std::make_unique<Path>(Path{from, {}, {}, false});
        pathFacts = before ? before->facts : factsBefore;
        p->facts = withFact(on, holds);
        SideState &st = p->st;
        st.status = SideState::Running;
        st.split = {};
        st.cur = holds ? at.getTrueDest() : at.getFalseDest();
        st.vals.clear();
        for (Value v :
             holds ? at.getTrueDestOperands() : at.getFalseDestOperands())
          st.vals.push_back(valueIn(st.senv, v));
        nodes[node].sides[holds ? 0 : 1] = unsigned(nodes.size());
        nodes.emplace_back();
        nodes.back().path = std::move(p);
      }
      ++paths;
    };
    {
      SideState st(cbr.getLoc(), frame);
      st.senv = env;
      st.fetch = fetchBefore;
      st.data = lastData;
      split(0, cbr, cond, st);
    }

    auto step = [&](unsigned node) {
      Path &p = *nodes[node].path;
      SideState &st = p.st;
      pathFacts = p.facts;
      if (st.status == SideState::Running) {
        p.points.try_emplace(Point{st.cur, 0}, unsigned(p.points.size()));
        stepSide(st, depth);
        return;
      }
      if (st.status == SideState::Stopped && st.split) {
        // Decided by the branches taken before it, on this path?
        cf::CondBranchOp at = st.split;
        if (auto known = decidedOnPath(st.splitOn, at.getLoc())) {
          st.status = SideState::Running;
          st.split = {};
          st.cur = *known ? at.getTrueDest() : at.getFalseDest();
          st.vals.clear();
          for (Value v :
               *known ? at.getTrueDestOperands() : at.getFalseDestOperands())
            st.vals.push_back(valueIn(st.senv, v));
          return;
        }
        split(node, at, st.splitOn, st);
        return;
      }
      if (st.status == SideState::IndirectJump)
        if (auto to = constOf(st.target)) {
          const uint64_t dst = to->getZExtValue();
          p.points.try_emplace(Point{nullptr, dst}, unsigned(p.points.size()));
          st.hops.try_emplace(dst, SideState::Hop{st.vals, st.termLoc, st.isRet,
                                                  st.cut, st.fetch, st.data});
          if (followJump(st, fetchBefore))
            return;
        }
      p.ended = true;
    };
    auto common = [&]() -> std::optional<Point> {
      const Path *few = nullptr;
      for (const Node &n : nodes)
        if (n.path && (!few || n.path->points.size() < few->points.size()))
          few = n.path.get();
      std::optional<Point> best;
      for (auto &[point, at] : few->points)
        if ((!best || at < few->points.at(*best)) &&
            llvm::all_of(nodes, [&, &point = point](const Node &n) {
              return !n.path || (n.path->points.count(point) &&
                                 (!point.first ||
                                  n.path->st.visited.count(point.first)));
            }))
          best = point;
      return best;
    };

    std::optional<Point> meet;
    for (unsigned steps = 0; !meet; meet = common()) {
      bool any = false;
      for (unsigned i = 0, e = unsigned(nodes.size()); i < e; ++i)
        if (nodes[i].path && !nodes[i].path->ended) {
          any = true;
          step(i);
          if (paths > kMaxPaths || ++steps > kMaxSteps)
            return giveUp();
        }
      if (!any)
        return giveUp();
    }

    pathFacts = factsBefore;
    std::optional<SideState::Hop> hop; // where they jump there
    std::function<std::optional<SmallVector<LV>>(unsigned)> merge =
        [&](unsigned node) -> std::optional<SmallVector<LV>> {
      Node &n = nodes[node];
      if (n.path) {
        const SideState &st = n.path->st;
        if (meet->first)
          return st.visited.find(meet->first)->second;
        const auto &here = st.hops.find(meet->second)->second;
        if (!hop) {
          hop = here;
        } else {
          hop->isRet &= here.isRet;
          hop->cut &= here.cut;
          if (hop->fetch != here.fetch)
            hop->fetch = fetchBefore;
          if (!(hop->data == here.data))
            hop->data = spec.data;
        }
        return here.vals;
      }
      auto t = merge(n.sides[0]);
      auto f = t ? merge(n.sides[1]) : std::nullopt;
      if (!f)
        return std::nullopt;
      if (!node)
        diamondDepth = spec.depth; // write the stores held back
      return mergeStates(n.cond, *t, *f, cbr.getLoc());
    };
    auto merged = merge(0);
    if (!merged)
      return giveUp();
    failure = spec.failure;
    lastFetch = hop ? hop->fetch : fetchBefore;
    lastData = hop ? hop->data : spec.data;
    webFailures.erase(cbr);
    static const bool trace = tracing();
    if (trace)
      llvm::errs() << "vm-web " << cbr.getLoc() << ": " << paths
                   << " paths meet at "
                   << llvm::utohexstr(meet->second) << "\n";
    DiamondMerge dm(hop ? hop->loc : cbr.getLoc());
    dm.vals = std::move(*merged);
    if (meet->first) {
      dm.kind = DiamondMerge::Block;
      dm.blk = meet->first;
      return dm;
    }
    dm.kind = DiamondMerge::IndirectJump;
    dm.isRet = hop->isRet;
    dm.cut = hop->cut;
    dm.target = LV::val(
        constant(APInt(arch->pointerBytes * 8, meet->second), hop->loc));
    return dm;
  }
  /// How often in a row `evalWeb` failed at a branch.
  DenseMap<Operation *, unsigned> webFailures;

  /// Extracts bit `bit` of integer SSA value `v`, returning either a known
  /// constant bit (`known`), a symbolic i1 `sym`, or neither if unknown.
  struct BitInfo {
    std::optional<bool> known;
    Value sym;
    bool inverted = false; // if sym is set: value is (inverted ? !sym : sym)
  };

  /// The bits of `v` that are 0, and those that are 1, whatever the inputs.
  /// Both have to be followed: the flag merges of some virtual machines are
  /// `~(~f | mask)`, where the zeros come from ones below the complement.
  llvm::KnownBits knownBits(Value v) const { return knownBits(v, knownIn, 0); }
  mutable DenseMap<Value, llvm::KnownBits> knownIn; // kept: see forget
  llvm::KnownBits knownBits(Value v, DenseMap<Value, llvm::KnownBits> &memo,
                            unsigned depth) const {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return llvm::KnownBits(1);
    unsigned w = it.getWidth();
    llvm::KnownBits out(w);
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return llvm::KnownBits::makeConstant(k);
    if (auto known = memo.find(v); known != memo.end())
      return known->second;
    if (auto known = argKnown.find(v); known != argKnown.end())
      return known->second;
    if (v == stackBitsSym || v == entrySp) {
      // The calling convention fixes the low bits at entry.
      auto [align, bias] = entryAlignment();
      if (align && llvm::isPowerOf2_32(align)) {
        const APInt low = APInt::getLowBitsSet(w, llvm::Log2_32(align));
        out.One = APInt(w, uint64_t(bias)) & low;
        out.Zero = ~out.One & low;
      }
      return out;
    }
    Operation *def = v.getDefiningOp();
    if (!def || depth > kMaxBitDepth)
      return out;
    auto of = [&](Value x) { return knownBits(x, memo, depth + 1); };
    if (isa<arith::AndIOp>(def)) {
      out = of(def->getOperand(0)) & of(def->getOperand(1));
    } else if (isa<arith::OrIOp>(def)) {
      out = of(def->getOperand(0)) | of(def->getOperand(1));
    } else if (isa<arith::XOrIOp>(def)) {
      out = of(def->getOperand(0)) ^ of(def->getOperand(1));
    } else if (isa<arith::AddIOp>(def)) {
      out = llvm::KnownBits::add(of(def->getOperand(0)), of(def->getOperand(1)));
    } else if (isa<arith::SubIOp>(def)) {
      out = llvm::KnownBits::sub(of(def->getOperand(0)), of(def->getOperand(1)));
    } else if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      out = of(ext.getIn()).zext(w);
    } else if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      out = of(ext.getIn()).sext(w);
    } else if (auto tr = dyn_cast<arith::TruncIOp>(def)) {
      out = of(tr.getIn()).trunc(w);
    } else if (isa<arith::ShLIOp, arith::ShRUIOp>(def)) {
      if (matchPattern(def->getOperand(1), m_ConstantInt(&k))) {
        uint64_t sh = k.getLimitedValue(w);
        llvm::KnownBits x = of(def->getOperand(0));
        if (isa<arith::ShLIOp>(def)) {
          out.Zero = x.Zero.shl(sh) | APInt::getLowBitsSet(w, sh);
          out.One = x.One.shl(sh);
        } else {
          out.Zero = x.Zero.lshr(sh) | APInt::getHighBitsSet(w, sh);
          out.One = x.One.lshr(sh);
        }
      }
    } else if (auto sel = dyn_cast<arith::SelectOp>(def)) {
      out = of(sel.getTrueValue()).intersectWith(of(sel.getFalseValue()));
    } else if (auto sl = dyn_cast<mach::SliceOp>(def)) {
      out = of(sl.getInput()).extractBits(w, sl.getOffset());
    } else if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      out = of(ins.getDest());
      out.insertBits(of(ins.getValue()), ins.getOffset());
    } else if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        llvm::KnownBits p = of(part);
        out.insertBits(p, pos);
        pos += p.getBitWidth();
      }
    }
    memo.insert({v, out});
    return out;
  }

  /// The result of a comparison, if the known bits decide it.
  std::optional<bool> compare(arith::CmpIPredicate pred, Value x,
                              Value y) const {
    using P = arith::CmpIPredicate;
    if (!isa<IntegerType>(x.getType()))
      return std::nullopt;
    llvm::KnownBits l = knownBits(x), r = knownBits(y);
    if (l.isUnknown() || r.isUnknown())
      return std::nullopt;
    switch (pred) {
    case P::eq:
      return llvm::KnownBits::eq(l, r);
    case P::ne:
      return llvm::KnownBits::ne(l, r);
    case P::ult:
      return llvm::KnownBits::ult(l, r);
    case P::ule:
      return llvm::KnownBits::ule(l, r);
    case P::ugt:
      return llvm::KnownBits::ugt(l, r);
    case P::uge:
      return llvm::KnownBits::uge(l, r);
    case P::slt:
      return llvm::KnownBits::slt(l, r);
    case P::sle:
      return llvm::KnownBits::sle(l, r);
    case P::sgt:
      return llvm::KnownBits::sgt(l, r);
    case P::sge:
      return llvm::KnownBits::sge(l, r);
    }
    return std::nullopt;
  }

  /// Nothing is known but that it is a bit of `v`.
  static bool isBitItself(const BitInfo &bi, Value v) {
    auto slice = bi.sym ? bi.sym.getDefiningOp<mach::SliceOp>() : nullptr;
    return slice && !bi.inverted && slice.getInput() == v;
  }

  Value materializeBit(const BitInfo &bi, Location loc) {
    if (bi.known)
      return constant(APInt(1, *bi.known ? 1 : 0), loc);
    if (!bi.inverted)
      return bi.sym;
    return arith::XOrIOp::create(b, loc, bi.sym, constant(APInt(1, 1), loc));
  }

  DenseMap<std::pair<Value, unsigned>, Value> argBits;
  /// Bit `bit` of `v`: known, or a symbol (inverted or not); the bit itself if
  /// nothing more can be said. Neither: `v` holds something untracked.
  BitInfo extractBit(Value v, unsigned bit) {
    checkAnswers();
    return extractBit(v, bit, bitsIn, 0);
  }
  /// The same, through selects: the bit as a decision (see below).
  BitInfo decidedBit(Value v, unsigned bit) {
    checkAnswers();
    return extractBit(v, bit, decidedBits, 0);
  }
  struct BitSearch { // kept: see forget
    explicit BitSearch(bool selects) : selects(selects) {}
    DenseMap<Value, llvm::SmallDenseMap<unsigned, BitInfo, 1>> bits;
    const bool selects; // go through them
  };
  BitInfo extractBit(Value v, unsigned bit, BitSearch &search, unsigned depth) {
    if (!v)
      return {};
    if (auto it = search.bits.find(v); it != search.bits.end())
      if (auto at = it->second.find(bit); at != it->second.end())
        return at->second;
    BitInfo out = depth > kMaxBitDepth ? BitInfo{}
                                       : bitOf(v, bit, search, depth);
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!out.known && !out.sym && type) {
      llvm::KnownBits known = knownBits(v);
      if (bit < known.getBitWidth() && (known.Zero | known.One)[bit])
        out.known = bool(known.One[bit]);
    }
    if (!out.known && !out.sym && type && v != entrySp &&
        !containsUntracked(v)) {
      if (auto arg = dyn_cast<BlockArgument>(v)) {
        Value &sym = argBits[{v, bit}];
        if (!sym) {
          OpBuilder::InsertionGuard g(b);
          b.setInsertionPointToStart(arg.getOwner());
          sym = mach::SliceOp::create(b, arg.getLoc(), b.getI1Type(), v, bit);
          note(Found::ArgBit, keyOf(v), bit);
        }
        out.sym = sym;
      } else {
        out.sym =
            mach::SliceOp::create(b, v.getLoc(), b.getI1Type(), v, bit);
      }
    }
    search.bits[v][bit] = out;
    note(search.selects ? Found::DecidedBit : Found::Bit, keyOf(v), bit);
    return out;
  }
  BitSearch bitsIn{false}, decidedBits{true};
  static constexpr unsigned kMaxBitDepth = 256;
  BitInfo bitOf(Value v, unsigned bit, BitSearch &search, unsigned depth) {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return {};
    unsigned w = it.getWidth();
    if (bit >= w)
      return {false, Value(), false};
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return {k[bit], Value(), false};
    if (w == 1 && bit == 0 &&
        !isa_and_nonnull<mach::SliceOp, arith::TruncIOp>(v.getDefiningOp()))
      return containsUntracked(v) ? BitInfo{} : BitInfo{std::nullopt, v, false};
    Operation *def = v.getDefiningOp();
    if (!def)
      return {};
    Location loc = def->getLoc();
    if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      unsigned sw = ext.getIn().getType().getIntOrFloatBitWidth();
      if (bit >= sw)
        return {false, Value(), false};
      return extractBit(ext.getIn(), bit, search, depth + 1);
    }
    if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      unsigned sw = ext.getIn().getType().getIntOrFloatBitWidth();
      return extractBit(ext.getIn(), bit >= sw ? sw - 1 : bit, search, depth + 1);
    }
    if (auto tr = dyn_cast<arith::TruncIOp>(def))
      return extractBit(tr.getIn(), bit, search, depth + 1);
    if (auto sl = dyn_cast<mach::SliceOp>(def))
      return extractBit(sl.getInput(), bit + sl.getOffset(), search, depth + 1);
    if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      unsigned io = ins.getOffset();
      unsigned iw = ins.getValue().getType().getIntOrFloatBitWidth();
      if (bit >= io && bit < io + iw)
        return extractBit(ins.getValue(), bit - io, search, depth + 1);
      return extractBit(ins.getDest(), bit, search, depth + 1);
    }
    if (auto shl = dyn_cast<arith::ShLIOp>(def)) {
      if (matchPattern(shl.getRhs(), m_ConstantInt(&k))) {
        uint64_t sh = k.getZExtValue();
        if (sh >= w || bit < sh)
          return {false, Value(), false};
        return extractBit(shl.getLhs(), bit - unsigned(sh), search, depth + 1);
      }
      return {};
    }
    if (auto shr = dyn_cast<arith::ShRUIOp>(def)) {
      if (matchPattern(shr.getRhs(), m_ConstantInt(&k))) {
        uint64_t sh = k.getZExtValue();
        if (sh >= w || bit + sh >= w)
          return {false, Value(), false};
        return extractBit(shr.getLhs(), bit + unsigned(sh), search, depth + 1);
      }
      return {};
    }
    if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        unsigned pw = part.getType().getIntOrFloatBitWidth();
        if (bit >= pos && bit < pos + pw)
          return extractBit(part, bit - pos, search, depth + 1);
        pos += pw;
      }
      return {};
    }
    auto xorOfBits = [&](Value x, Value y) -> BitInfo {
      BitInfo a = extractBit(x, bit, search, depth + 1);
      BitInfo b2 = extractBit(y, bit, search, depth + 1);
      if (a.known && b2.known)
        return {*a.known ^ *b2.known, Value(), false};
      if (a.known) {
        if (*a.known && b2.sym)
          b2.inverted = !b2.inverted;
        return b2;
      }
      if (b2.known) {
        if (*b2.known && a.sym)
          a.inverted = !a.inverted;
        return a;
      }
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return {a.inverted != b2.inverted, Value(), false};
        return {std::nullopt, arith::XOrIOp::create(b, loc, a.sym, b2.sym),
                a.inverted != b2.inverted};
      }
      return {};
    };
    if (isa<arith::AddIOp, arith::SubIOp>(def)) {
      // A flag made a mask (`neg`, `sbb`, flag - 1): with one unknown bit in
      // one operand there are two results.
      llvm::KnownBits x = knownBits(def->getOperand(0)),
                      y = knownBits(def->getOperand(1));
      bool left = !x.isConstant();
      const llvm::KnownBits &open = left ? x : y;
      APInt unknown = ~(open.Zero | open.One);
      if (left != !y.isConstant() && unknown.isPowerOf2()) {
        auto result = [&](const APInt &value) {
          const APInt &p = left ? value : x.getConstant();
          const APInt &q = left ? y.getConstant() : value;
          return isa<arith::AddIOp>(def) ? p + q : p - q;
        };
        bool one = result(open.One | unknown)[bit], zero = result(open.One)[bit];
        if (one == zero)
          return {one, Value(), false};
        BitInfo flag = extractBit(def->getOperand(left ? 0 : 1),
                                  unknown.logBase2(), search, depth + 1);
        if (flag.known)
          return {*flag.known ? one : zero, Value(), false};
        if (flag.sym && zero)
          flag.inverted = !flag.inverted;
        return flag;
      }
    }
    if (auto addOp = dyn_cast<arith::AddIOp>(def)) {
      // No carry into `bit` if the bits below are disjoint: it is the
      // exclusive or of both (two flags added up: `SF + OF` for `jl`).
      APInt overlap = ~knownBits(addOp.getLhs()).Zero &
                      ~knownBits(addOp.getRhs()).Zero;
      if ((overlap & APInt::getLowBitsSet(w, bit)).isZero())
        return xorOfBits(addOp.getLhs(), addOp.getRhs());
      return {};
    }
    if (auto orOp = dyn_cast<arith::OrIOp>(def)) {
      BitInfo a = extractBit(orOp.getLhs(), bit, search, depth + 1);
      if (a.known && *a.known)
        return {true, Value(), false};
      BitInfo b2 = extractBit(orOp.getRhs(), bit, search, depth + 1);
      if (b2.known && *b2.known)
        return {true, Value(), false};
      if (a.known && !*a.known)
        return b2;
      if (b2.known && !*b2.known)
        return a;
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return a.inverted == b2.inverted ? a : BitInfo{true, Value(), false};
        Value va = materializeBit(a, loc), vb = materializeBit(b2, loc);
        return {std::nullopt, arith::OrIOp::create(b, loc, va, vb), false};
      }
      return {};
    }
    if (auto andOp = dyn_cast<arith::AndIOp>(def)) {
      BitInfo a = extractBit(andOp.getLhs(), bit, search, depth + 1);
      if (a.known && !*a.known)
        return {false, Value(), false};
      BitInfo b2 = extractBit(andOp.getRhs(), bit, search, depth + 1);
      if (b2.known && !*b2.known)
        return {false, Value(), false};
      if (a.known && *a.known)
        return b2;
      if (b2.known && *b2.known)
        return a;
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return a.inverted == b2.inverted ? a : BitInfo{false, Value(), false};
        Value va = materializeBit(a, loc), vb = materializeBit(b2, loc);
        return {std::nullopt, arith::AndIOp::create(b, loc, va, vb), false};
      }
      return {};
    }
    if (auto xorOp = dyn_cast<arith::XOrIOp>(def))
      return xorOfBits(xorOp.getLhs(), xorOp.getRhs());
    if (auto sel = dyn_cast<arith::SelectOp>(def); sel && search.selects) {
      // Of a flag kept in a byte, not of data: most bits are known.
      const llvm::KnownBits known = knownBits(v);
      if ((~(known.Zero | known.One)).popcount() > 8 && !valuesOf(v))
        return {};
      BitInfo t = extractBit(sel.getTrueValue(), bit, search, depth + 1),
              f = extractBit(sel.getFalseValue(), bit, search, depth + 1);
      if (t.known && f.known && *t.known == *f.known)
        return t;
      if ((!t.known && !t.sym) || (!f.known && !f.sym) ||
          containsUntracked(sel.getCondition()))
        return {};
      Value out = makeSelect(sel.getCondition(), materializeBit(t, loc),
                             materializeBit(f, loc), loc);
      if (matchPattern(out, m_ConstantInt(&k)))
        return {!k.isZero(), Value(), false};
      return {std::nullopt, out, false};
    }
    return {};
  }

  /// Whether one of two i1 values is the other, negated.
  bool areOpposite(Value x, Value y) {
    auto isNot = [&](Value c1, Value c2) {
      auto xo = c1.getDefiningOp<arith::XOrIOp>();
      APInt k;
      return xo && ((matchPattern(xo.getRhs(), m_ConstantInt(&k)) &&
                     k.isAllOnes() && sameValue(xo.getLhs(), c2)) ||
                    (matchPattern(xo.getLhs(), m_ConstantInt(&k)) &&
                     k.isAllOnes() && sameValue(xo.getRhs(), c2)));
    };
    // Compares of the same operands with inverse predicates (`sete` and
    // `cmovne` after one `cmp`).
    auto cx = x.getDefiningOp<arith::CmpIOp>(),
         cy = y.getDefiningOp<arith::CmpIOp>();
    if (cx && cy && sameValue(cx.getLhs(), cy.getLhs()) &&
        sameValue(cx.getRhs(), cy.getRhs()) &&
        cy.getPredicate() == arith::invertPredicate(cx.getPredicate()))
      return true;
    return isNot(x, y) || isNot(y, x);
  }

  /// `x` compared with a constant `y`, if `x` has two values: what decides
  /// between them, or a constant.
  Value compareTwoValued(arith::CmpIPredicate pred, Value x, Value y,
                         Location loc) {
    APInt k;
    if (!matchPattern(y, m_ConstantInt(&k)) || k.getBitWidth() == 1)
      return {};
    auto tv = matchTwoValued(x, loc);
    if (!tv) {
      auto all = valuesOf(x);
      if (!all)
        return {};
      unsigned holds = llvm::count_if(*all, [&](uint64_t one) {
        return arith::applyCmpPredicate(pred, APInt(k.getBitWidth(), one), k);
      });
      return holds == 0 || holds == all->size()
                 ? constant(APInt(1, holds != 0), loc)
                 : Value();
    }
    const bool onTrue = arith::applyCmpPredicate(pred, tv->cTrue, k),
               onFalse = arith::applyCmpPredicate(pred, tv->cFalse, k);
    if (onTrue == onFalse)
      return constant(APInt(1, onTrue), loc);
    if (containsUntracked(tv->cond))
      return {};
    if (onTrue)
      return tv->cond;
    return arith::XOrIOp::create(b, loc, tv->cond, constant(APInt(1, 1), loc));
  }

  std::map<void *, std::optional<TwoValued>> twoValued; // of this search
  std::optional<TwoValued> matchTwoValued(Value v, Location loc,
                                          unsigned depth = 0) {
    if (!v || depth > kMaxBitDepth)
      return std::nullopt;
    if (!depth)
      checkAnswers();
    if (auto it = twoValued.find(v.getAsOpaquePointer()); it != twoValued.end())
      return it->second;
    auto out = matchTwoValuedOp(v, loc, depth);
    // By more than one condition.
    if (!out && isDecision(v) && !v.getType().isInteger(1))
      if (auto all = valuesOf(v); all && all->size() == 2) {
        const unsigned w = v.getType().getIntOrFloatBitWidth();
        if (Value is = decidedCompare(arith::CmpIPredicate::eq, v,
                                      constant(APInt(w, *all->begin()), loc),
                                      loc))
          out = TwoValued{is, APInt(w, *all->begin()), APInt(w, *all->rbegin())};
      }
    twoValued[v.getAsOpaquePointer()] = out;
    note(Found::Two, keyOf(v));
    return out;
  }
  /// What the condition `c` is where `known` is `holds`, if that decides it.
  std::optional<bool> impliedBy(Value known, bool holds, Value c,
                                unsigned depth = 0) {
    APInt k;
    if (matchPattern(c, m_ConstantInt(&k)))
      return k.isOne();
    if (sameValue(c, known))
      return holds;
    if (areOpposite(c, known))
      return !holds;
    Operation *def = c.getDefiningOp();
    if (depth == 4 || !isa_and_nonnull<arith::OrIOp, arith::AndIOp,
                                       arith::XOrIOp>(def))
      return std::nullopt;
    auto x = impliedBy(known, holds, def->getOperand(0), depth + 1),
         y = impliedBy(known, holds, def->getOperand(1), depth + 1);
    if (isa<arith::XOrIOp>(def))
      return x && y ? std::optional(*x != *y) : std::nullopt;
    const bool decides = isa<arith::OrIOp>(def);
    if ((x && *x == decides) || (y && *y == decides))
      return decides;
    return x && y ? std::optional(!decides) : std::nullopt;
  }

  /// What is `tt`, `tf`, `ft` or `ff` by the conditions `x` and `y`, if these
  /// are two values only (`a <= b` as `a < b | a == b`): by one condition.
  std::optional<TwoValued> byBoth(Value x, Value y, const APInt &tt,
                                  const APInt &tf, const APInt &ft,
                                  const APInt &ff, Location loc) {
    if (containsUntracked(x) || containsUntracked(y))
      return std::nullopt;
    const APInt *other = nullptr; // than ff
    for (const APInt *one : {&tt, &tf, &ft}) {
      if (*one == ff)
        continue;
      if (other && *other != *one)
        return std::nullopt;
      other = one;
    }
    if (!other)
      return TwoValued{Value(), ff, ff};
    const bool both = tt != ff, onlyX = tf != ff, onlyY = ft != ff;
    if (onlyX && !onlyY && both)
      return TwoValued{x, *other, ff};
    if (onlyY && !onlyX && both)
      return TwoValued{y, *other, ff};
    auto no = [&](Value c) -> Value {
      return arith::XOrIOp::create(b, loc, c, constant(APInt(1, 1), loc));
    };
    Value is;
    if (onlyX && onlyY)
      is = both ? arith::OrIOp::create(b, loc, x, y).getResult()
                : arith::XOrIOp::create(b, loc, x, y).getResult();
    else
      is = arith::AndIOp::create(b, loc, onlyY ? no(x) : x, onlyX ? no(y) : y);
    return TwoValued{is, *other, ff};
  }

  std::optional<TwoValued> matchTwoValuedOp(Value v, Location loc,
                                            unsigned depth) {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return std::nullopt;
    unsigned w = it.getWidth();
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return TwoValued{Value(), k, k};
    Operation *def = v.getDefiningOp();
    if (w == 1) {
      // A bit of something that has two values itself: by its condition.
      if (auto sl = dyn_cast_or_null<mach::SliceOp>(def))
        if (auto of = matchTwoValued(sl.getInput(), loc, depth + 1)) {
          APInt t = of->cTrue.extractBits(1, sl.getOffset()),
                f = of->cFalse.extractBits(1, sl.getOffset());
          return TwoValued{t == f ? Value() : of->cond, t, f};
        }
      return TwoValued{v, APInt(1, 1), APInt(1, 0)};
    }
    if (!def) {
      // An argument of a header, of which all bits but one are known (a
      // virtual condition kept over a merge).
      auto known = argKnown.find(v);
      if (known == argKnown.end())
        return std::nullopt;
      const llvm::KnownBits is = known->second;
      const APInt open = ~(is.Zero | is.One);
      if (!open.isPowerOf2())
        return std::nullopt;
      const BitInfo bit = extractBit(v, open.logBase2());
      if (!bit.sym)
        return std::nullopt;
      const APInt set = is.One | open;
      return bit.inverted ? TwoValued{bit.sym, is.One, set}
                          : TwoValued{bit.sym, set, is.One};
    }

    auto collapse = [](TwoValued tv) -> TwoValued {
      if (tv.cond && tv.cTrue == tv.cFalse)
        tv.cond = Value();
      return tv;
    };

    auto combine = [&](Value x, Value y, auto fn) -> std::optional<TwoValued> {
      auto a = matchTwoValued(x, loc, depth + 1);
      if (!a)
        return std::nullopt;
      auto b2 = matchTwoValued(y, loc, depth + 1);
      if (!b2)
        return std::nullopt;
      if (!a->cond)
        return collapse(
            TwoValued{b2->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      if (!b2->cond)
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      if (sameValue(a->cond, b2->cond))
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      if (areOpposite(a->cond, b2->cond))
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cFalse), fn(a->cFalse, b2->cTrue)});
      return byBoth(a->cond, b2->cond, fn(a->cTrue, b2->cTrue),
                    fn(a->cTrue, b2->cFalse), fn(a->cFalse, b2->cTrue),
                    fn(a->cFalse, b2->cFalse), loc);
    };

    if (auto sel = dyn_cast<arith::SelectOp>(def)) {
      APInt kt, kf;
      if (matchPattern(sel.getTrueValue(), m_ConstantInt(&kt)) &&
          matchPattern(sel.getFalseValue(), m_ConstantInt(&kf)))
        return collapse(TwoValued{sel.getCondition(), kt, kf});
      // Both arms have values by the same condition.
      auto armT = matchTwoValued(sel.getTrueValue(), loc, depth + 1);
      if (!armT)
        return std::nullopt;
      auto armF = matchTwoValued(sel.getFalseValue(), loc, depth + 1);
      if (!armF)
        return std::nullopt;
      Value cond = sel.getCondition();
      // What is known on a side may decide the condition of its arm.
      auto under = [&](TwoValued tv, bool holds) {
        if (!tv.cond)
          return tv;
        if (auto is = impliedBy(cond, holds, tv.cond)) {
          (*is ? tv.cFalse : tv.cTrue) = *is ? tv.cTrue : tv.cFalse;
          tv.cond = Value();
        }
        return collapse(tv);
      };
      TwoValued t = under(*armT, true), f = under(*armF, false);
      if (!t.cond && !f.cond)
        return collapse(TwoValued{cond, t.cTrue, f.cTrue});
      if (t.cond && f.cond && !sameValue(t.cond, f.cond)) {
        if (!areOpposite(t.cond, f.cond))
          return std::nullopt;
        std::swap(f.cTrue, f.cFalse);
      }
      return byBoth(cond, t.cond ? t.cond : f.cond, t.cTrue, t.cFalse, f.cTrue,
                    f.cFalse, loc);
    }
    if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      if (auto sub = matchTwoValued(ext.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.zext(w),
                                  sub->cFalse.zext(w)});
      return std::nullopt;
    }
    if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      if (auto sub = matchTwoValued(ext.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.sext(w),
                                  sub->cFalse.sext(w)});
      return std::nullopt;
    }
    if (auto tr = dyn_cast<arith::TruncIOp>(def)) {
      if (auto sub = matchTwoValued(tr.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.trunc(w),
                                  sub->cFalse.trunc(w)});
      return std::nullopt;
    }
    if (auto sl = dyn_cast<mach::SliceOp>(def)) {
      unsigned off = sl.getOffset();
      if (auto cat = sl.getInput().getDefiningOp<mach::ConcatOp>()) {
        unsigned pos = 0;
        for (Value part : cat.getParts()) {
          unsigned pw = part.getType().getIntOrFloatBitWidth();
          if (off >= pos && off + w <= pos + pw) {
            if (auto sub = matchTwoValued(part, loc, depth + 1))
              return collapse(TwoValued{
                  sub->cond, sub->cTrue.extractBits(w, off - pos),
                  sub->cFalse.extractBits(w, off - pos)});
            return std::nullopt;
          }
          pos += pw;
        }
      }
      if (auto sub = matchTwoValued(sl.getInput(), loc, depth + 1)) {
        return collapse(TwoValued{sub->cond, sub->cTrue.extractBits(w, off),
                                  sub->cFalse.extractBits(w, off)});
      }
      return std::nullopt;
    }
    if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      unsigned off = ins.getOffset();
      return combine(ins.getDest(), ins.getValue(),
                     [off](const APInt &d, const APInt &s) {
                       APInt r = d;
                       r.insertBits(s, off);
                       return r;
                     });
    }
    if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      APInt tAll(w, 0), fAll(w, 0);
      Value commonCond;
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        auto sub = matchTwoValued(part, loc, depth + 1);
        if (!sub)
          return std::nullopt;
        unsigned pw = part.getType().getIntOrFloatBitWidth();
        APInt pt = sub->cTrue, pf = sub->cFalse;
        if (sub->cond) {
          if (!commonCond) {
            commonCond = sub->cond;
          } else if (!sameValue(commonCond, sub->cond)) {
            // Check inverted condition.
            auto xo = sub->cond.getDefiningOp<arith::XOrIOp>();
            APInt ck;
            bool inv = false;
            if (xo && ((matchPattern(xo.getRhs(), m_ConstantInt(&ck)) &&
                        ck.isAllOnes() && sameValue(xo.getLhs(), commonCond)) ||
                       (matchPattern(xo.getLhs(), m_ConstantInt(&ck)) &&
                        ck.isAllOnes() && sameValue(xo.getRhs(), commonCond))))
              inv = true;
            if (!inv)
              return std::nullopt;
            std::swap(pt, pf);
          }
        }
        tAll.insertBits(pt, pos);
        fAll.insertBits(pf, pos);
        pos += pw;
      }
      return collapse(TwoValued{commonCond, tAll, fAll});
    }
    if (auto andOp = dyn_cast<arith::AndIOp>(def)) {
      Value x = andOp.getLhs(), y = andOp.getRhs();
      APInt mask;
      bool hasConst = matchPattern(y, m_ConstantInt(&mask));
      if (!hasConst && matchPattern(x, m_ConstantInt(&mask))) {
        std::swap(x, y);
        hasConst = true;
      }
      if (hasConst && mask.isPowerOf2()) {
        unsigned bit = mask.logBase2();
        BitInfo bi = extractBit(x, bit);
        if (bi.known) {
          APInt val = *bi.known ? mask : APInt(w, 0);
          return TwoValued{Value(), val, val};
        }
        if (bi.sym) {
          Value cond = bi.sym;
          if (bi.inverted)
            return TwoValued{cond, APInt(w, 0), mask};
          return TwoValued{cond, mask, APInt(w, 0)};
        }
      }
      return combine(andOp.getLhs(), andOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a & b2; });
    }
    if (auto sh = dyn_cast<arith::ShRUIOp>(def)) {
      return combine(sh.getLhs(), sh.getRhs(), [w](const APInt &a, const APInt &b2) {
        uint64_t n = b2.getZExtValue();
        return n >= w ? APInt(w, 0) : a.lshr(n);
      });
    }
    if (auto sh = dyn_cast<arith::ShLIOp>(def)) {
      return combine(sh.getLhs(), sh.getRhs(), [w](const APInt &a, const APInt &b2) {
        uint64_t n = b2.getZExtValue();
        return n >= w ? APInt(w, 0) : a.shl(n);
      });
    }
    if (auto addOp = dyn_cast<arith::AddIOp>(def))
      return combine(addOp.getLhs(), addOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a + b2; });
    if (auto subOp = dyn_cast<arith::SubIOp>(def))
      return combine(subOp.getLhs(), subOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a - b2; });
    if (auto mulOp = dyn_cast<arith::MulIOp>(def))
      return combine(mulOp.getLhs(), mulOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a * b2; });
    if (auto xorOp = dyn_cast<arith::XOrIOp>(def))
      return combine(xorOp.getLhs(), xorOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a ^ b2; });
    if (auto orOp = dyn_cast<arith::OrIOp>(def)) {
      Value x = orOp.getLhs(), y = orOp.getRhs();
      if (matchPattern(x, m_ConstantInt(&k)))
        std::swap(x, y);
      if (matchPattern(y, m_ConstantInt(&k))) {
        APInt neg = ~k;
        if (neg.isPowerOf2()) {
          BitInfo bi = extractBit(x, neg.logBase2());
          APInt all1 = APInt::getAllOnes(w);
          if (bi.known) {
            APInt val = *bi.known ? all1 : k;
            return TwoValued{Value(), val, val};
          }
          if (bi.sym)
            return bi.inverted ? TwoValued{bi.sym, k, all1}
                               : TwoValued{bi.sym, all1, k};
        }
      }
      return combine(orOp.getLhs(), orOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a | b2; });
    }
    return std::nullopt;
  }

  /// For traces, a value's name by its address: numbering the values, as
  /// printing one does, takes a walk over the whole function each time.
  static std::string traceName(Value v) {
    return "%" + llvm::utohexstr(
                     reinterpret_cast<uintptr_t>(v.getAsOpaquePointer()));
  }
  static void traceOp(Value v) {
    llvm::errs() << traceName(v);
    Operation *def = v.getDefiningOp();
    if (!def)
      return;
    llvm::errs() << " = " << def->getName() << "(";
    llvm::interleaveComma(def->getOperands(), llvm::errs(),
                          [&](Value o) { llvm::errs() << traceName(o); });
    llvm::errs() << ") " << def->getAttrDictionary() << " : " << v.getType();
  }

  /// The result of an operation on numbers only (about half of them are):
  /// without making an operation of it to fold.
  std::optional<APInt> computed(Operation &op,
                                const DenseMap<Value, LV> &env) const {
    if (op.getNumResults() != 1 || op.getNumRegions() || !op.getNumOperands() ||
        op.getNumOperands() > 8 || !isa<IntegerType>(op.getResult(0).getType()) ||
        isa<mach::LoadOp>(op))
      return std::nullopt;
    SmallVector<APInt, 4> k;
    for (Value v : op.getOperands()) {
      APInt one;
      if (auto c = v.getDefiningOp<arith::ConstantOp>()) {
        auto attr = dyn_cast<IntegerAttr>(c.getValue());
        if (!attr)
          return std::nullopt;
        one = attr.getValue();
      } else {
        auto it = env.find(v);
        if (it == env.end() || it->second.kind != LV::Val || !it->second.v ||
            !matchPattern(it->second.v, m_ConstantInt(&one)))
          return std::nullopt;
      }
      k.push_back(std::move(one));
    }
    const unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
    if (isa<arith::AddIOp>(op))
      return k[0] + k[1];
    if (isa<arith::SubIOp>(op))
      return k[0] - k[1];
    if (isa<arith::MulIOp>(op))
      return k[0] * k[1];
    if (isa<arith::XOrIOp>(op))
      return k[0] ^ k[1];
    if (isa<arith::OrIOp>(op))
      return k[0] | k[1];
    if (isa<arith::AndIOp>(op))
      return k[0] & k[1];
    if (isa<arith::ShLIOp, arith::ShRUIOp, arith::ShRSIOp>(op)) {
      if (k[1].uge(w))
        return std::nullopt;
      const unsigned n = k[1].getZExtValue();
      return isa<arith::ShLIOp>(op)   ? k[0].shl(n)
             : isa<arith::ShRUIOp>(op) ? k[0].lshr(n)
                                       : k[0].ashr(n);
    }
    if (isa<arith::ExtUIOp>(op))
      return k[0].zext(w);
    if (isa<arith::ExtSIOp>(op))
      return k[0].sext(w);
    if (isa<arith::TruncIOp>(op))
      return k[0].trunc(w);
    if (isa<arith::SelectOp>(op))
      return k[0].isZero() ? k[2] : k[1];
    if (auto cmp = dyn_cast<arith::CmpIOp>(op))
      return APInt(1, arith::applyCmpPredicate(cmp.getPredicate(), k[0], k[1]));
    if (auto slice = dyn_cast<mach::SliceOp>(op))
      return k[0].extractBits(w, slice.getOffset());
    if (isa<mach::InsertOp>(op)) { // value, into
      k[1].insertBits(k[0], cast<mach::InsertOp>(op).getOffset());
      return k[1];
    }
    if (isa<mach::ConcatOp>(op)) {
      APInt whole(w, 0);
      unsigned at = 0;
      for (const APInt &part : k) {
        whole.insertBits(part, at);
        at += part.getBitWidth();
      }
      return whole;
    }
    if (isa<mach::FlagOpOp>(op)) {
      SmallVector<Attribute, 4> in;
      for (auto [v, one] : llvm::zip(op.getOperands(), k))
        in.push_back(IntegerAttr::get(v.getType(), one));
      SmallVector<OpFoldResult, 1> out;
      if (succeeded(op.fold(in, out)) && out.size() == 1)
        if (auto attr = dyn_cast<Attribute>(out[0]))
          if (auto number = dyn_cast<IntegerAttr>(attr))
            return number.getValue();
    }
    return std::nullopt;
  }

  uint64_t lastTraced = 0;
  // TMPCONC begin
  struct Concrete {
    const Evaluator &ev;
    std::mt19937_64 rng;
    DenseMap<Value, APInt> known;
    bool failed = false;
    unsigned leaves = 0;
    Block scratch;
    std::vector<Value> undefs, loads;
    Concrete(const Evaluator &ev, uint64_t seed) : ev(ev), rng(seed) {}
    APInt random(unsigned w) {
      APInt v(w, 0);
      for (unsigned q = 0; q < (w + 63) / 64; ++q)
        v |= APInt(64, rng()).zextOrTrunc(w).shl(64 * q);
      return v;
    }
    APInt at(Value v) {
      SmallVector<Value> work{v};
      while (!work.empty()) {
        Value x = work.back();
        if (known.count(x)) { work.pop_back(); continue; }
        Operation *def = x.getDefiningOp();
        bool ready = true;
        if (def && !isa<mach::LoadOp, mach::CallOp, mach::OpaqueOp>(def))
          for (Value o : def->getOperands())
            if (!known.count(o) && !isa<mach::MemType>(o.getType()))
              work.push_back(o), ready = false;
        if (!ready) continue;
        known.insert({x, one(x)});
        work.pop_back();
      }
      return known.find(v)->second;
    }
    APInt one(Value x) {
      const unsigned w = x.getType().isIntOrFloat() ? x.getType().getIntOrFloatBitWidth() : 1;
      APInt k;
      if (matchPattern(x, m_ConstantInt(&k)))
        return k;
      if (x == ev.entrySp) {
        auto [align, bias] = ev.entryAlignment();
        uint64_t sp = (rng() & 0x7fffffff0000ull) | 0x10000;
        sp |= (rng() & 0xffff & ~uint64_t(align - 1)) | (uint64_t(bias) & (align - 1));
        return APInt(64, sp).zextOrTrunc(w);
      }
      Operation *def = x.getDefiningOp();
      if (!def) {
        ++leaves;
        if (w == 1 && known.empty()) {}
        return random(w);
      }
      auto g = [&](unsigned i) { return known.find(def->getOperand(i))->second; };
      auto a = [&] { return g(0); };
      if (isa<arith::AddIOp>(def)) return a() + g(1);
      if (isa<arith::SubIOp>(def)) return a() - g(1);
      if (isa<arith::MulIOp>(def)) return a() * g(1);
      if (isa<arith::AndIOp>(def)) return a() & g(1);
      if (isa<arith::OrIOp>(def)) return a() | g(1);
      if (isa<arith::XOrIOp>(def)) return a() ^ g(1);
      if (isa<arith::ShLIOp>(def)) return a().shl(g(1));
      if (isa<arith::ShRUIOp>(def)) return a().lshr(g(1));
      if (isa<arith::ShRSIOp>(def)) return a().ashr(g(1));
      if (isa<arith::DivUIOp>(def)) return g(1).isZero() ? APInt(w, 0) : a().udiv(g(1));
      if (isa<arith::RemUIOp>(def)) return g(1).isZero() ? APInt(w, 0) : a().urem(g(1));
      if (isa<arith::ExtUIOp>(def)) return a().zext(w);
      if (isa<arith::ExtSIOp>(def)) return a().sext(w);
      if (isa<arith::TruncIOp>(def)) return a().trunc(w);
      if (isa<arith::SelectOp>(def)) return a().getBoolValue() ? g(1) : g(2);
      if (auto c = dyn_cast<arith::CmpIOp>(def))
        return APInt(1, arith::applyCmpPredicate(c.getPredicate(), a(), g(1)));
      if (auto sl = dyn_cast<mach::SliceOp>(def)) return a().extractBits(w, sl.getOffset());
      if (auto in = dyn_cast<mach::InsertOp>(def)) {
        APInt r = known.find(in.getDest())->second;
        r.insertBits(known.find(in.getValue())->second, in.getOffset());
        return r;
      }
      if (isa<mach::ConcatOp>(def)) {
        APInt r(w, 0); unsigned at = 0;
        for (Value o : def->getOperands()) {
          APInt q = known.find(o)->second;
          r.insertBits(q, at); at += q.getBitWidth();
        }
        return r;
      }
      if (auto m = dyn_cast<arith::MulUIExtendedOp>(def)) {
        APInt p = a().zext(2 * w) * g(1).zext(2 * w);
        return x == m.getLow() ? p.trunc(w) : p.lshr(w).trunc(w);
      }
      if (auto m = dyn_cast<arith::MulSIExtendedOp>(def)) {
        APInt p = a().sext(2 * w) * g(1).sext(2 * w);
        return x == m.getLow() ? p.trunc(w) : p.lshr(w).trunc(w);
      }
      if (auto fl = dyn_cast<mach::FlagOpOp>(def)) {
        OpBuilder tb(def->getContext());
        tb.setInsertionPointToEnd(&scratch);
        SmallVector<Value> args;
        for (Value o : def->getOperands())
          args.push_back(arith::ConstantOp::create(tb, def->getLoc(), tb.getIntegerAttr(o.getType(), known.find(o)->second)));
        Value f = mach::buildFlag(tb, def->getLoc(), fl.getFlag(), fl.getKind(), args);
        Concrete sub(ev, 1);
        APInt r = sub.at(f);
        failed |= sub.failed;
        return r;
      }
      if (def->getName().getStringRef() == "math.ctpop") return APInt(w, a().popcount());
      ++leaves;
      if (isa<mach::UndefOp>(def)) undefs.push_back(x);
      else loads.push_back(x);
      return random(w);
    }
  };
  void traceConcrete(const char *what, Value v) const {
    if (!getenv("KRAFTWERK_CONC") || !v || !v.getType().isIntOrFloat())
      return;
    if (getenv("KRAFTWERK_CONCDUMP")) {
      ForProof c(*this, v.getLoc(), v.getContext());
      c.whole = c.exact = true; c.maxOps = 20000;
      if (Value x = c.copy(v)) {
        x = arith::SubIOp::create(c.tb, v.getLoc(), x, c.alignedSp());
        llvm::errs() << "conc exact copy: " << c.inputs.size() << " inputs, " << c.ops << " ops\n";
        static int n = 0;
        std::error_code ec;
        llvm::raw_fd_ostream os(std::string(getenv("KRAFTWERK_CONCDUMP")) + std::to_string(n++), ec);
        DenseMap<Value, unsigned> id;
        for (Operation &op : c.block) {
          unsigned me = id.size();
          for (Value r : op.getResults()) id[r] = id.size();
          os << me << " " << op.getName();
          for (Value r : op.getResults()) os << " " << r.getType();
          os << " :";
          for (Value o : op.getOperands()) {
            if (!id.count(o)) {
              APInt k;
              if (matchPattern(o, m_ConstantInt(&k))) { os << " #" << llvm::toString(k, 10, false) << ":" << k.getBitWidth(); continue; }
              os << " in" << c.ev.numberOf(o) << ":" << o.getType().getIntOrFloatBitWidth();
              continue;
            }
            os << " " << id[o];
          }
          if (auto k = dyn_cast<arith::ConstantOp>(&op)) { APInt q; if (matchPattern(k.getResult(), m_ConstantInt(&q))) os << " #" << llvm::toString(q, 10, false) << ":" << q.getBitWidth(); }
          if (auto k = dyn_cast<arith::CmpIOp>(&op)) os << " " << arith::stringifyCmpIPredicate(k.getPredicate());
          os << "\n";
        }
        APInt q;
        os << "root " << (id.count(x) ? std::to_string(id[x]) : "?") << "\n";
      } else llvm::errs() << "conc exact copy: too big, " << c.ops << "\n";
    }
    std::map<std::string, unsigned> seen;
    for (unsigned k = 0; k < 40; ++k) {
      Concrete c(*this, 77 + k);
      APInt r = c.at(v), sp = c.at(entrySp);
      std::string t = "0x" + llvm::toString(r, 16, false);
      if (r.getBitWidth() == 64) t = "sp" + llvm::toString(r - sp, 10, true);
      ++seen[t];
      if (k == 0) {
        llvm::errs() << "conc " << what << ": " << c.leaves << " leaves, " << c.known.size() << " values, " << c.undefs.size() << " undefs, failed " << c.failed << "\n";
        for (Value l : c.undefs) llvm::errs() << "conc   undef at " << l.getLoc() << "\n";
        for (Value l : c.loads) llvm::errs() << "conc   " << l.getDefiningOp()->getName() << " at " << l.getLoc() << "\n";
      }
    }
    if (seen.size() > 1 && v.getType() == entrySp.getType()) { // above an input?
      std::map<unsigned, std::set<uint64_t>> diffs;
      std::map<unsigned, Value> which;
      for (unsigned k = 0; k < 12; ++k) {
        Concrete c(*this, 77 + k);
        APInt r = c.at(v);
        for (auto &[x, y] : c.known)
          if (y.getBitWidth() == 64 && !matchPattern(x, m_Constant()) && (!x.getDefiningOp() || isa<mach::LoadOp>(x.getDefiningOp())))
            diffs[numberOf(x)].insert((r - y).getZExtValue()), which[numberOf(x)] = x;
      }
      for (auto &[x, d] : diffs) if (d.size() == 1)
        llvm::errs() << "conc above " << (which[x].getDefiningOp() ? "load" : "arg") << (which[x].getDefiningOp() ? 0 : cast<BlockArgument>(which[x]).getArgNumber()) << " by " << *d.begin() << "\n";
    }
    unsigned n = 0;
    for (auto &[t, k] : seen) if (++n < 9) llvm::errs() << "conc   " << t << " x" << k << "\n";
    llvm::errs() << "conc   " << seen.size() << " different\n";
  }
  // TMPCONC end
  /// With KRAFTWERK_VM_TRACE=1: the ops that compute `lv`, which stopped the
  /// evaluation.
  void traceValue(const char *what, const LV &lv) const {
    static const bool trace = tracing();
    if (!trace)
      return;
    static const unsigned limit =
        std::max(60, atoi(getenv("KRAFTWERK_VM_TRACE"))); // operations
    static const char *kinds[] = {"none", "value", "stack", "stack select",
                                  "memory", "return address"};
    llvm::errs() << "vm-stop " << what << ": " << kinds[lv.kind] << " "
                 << lv.off << " " << lv.off2 << "\n";
    SmallVector<Value> todo;
    DenseSet<Operation *> seen;
    DenseSet<Value> args;
    if (!lv.v)
      return;
    todo.push_back(lv.v);
    // Then what comes into the headers' arguments among them.
    SmallVector<Value> incoming;
    size_t most = limit;
    for (unsigned i = 0;; ++i) {
      if (i >= todo.size() || seen.size() >= most) {
        if (incoming.empty() || most > 8 * size_t(limit))
          break;
        llvm::errs() << "vm-stop  which comes in as\n";
        todo.assign(1, incoming.front());
        incoming.erase(incoming.begin());
        most = seen.size() + limit;
        i = 0;
      }
      Operation *def = todo[i].getDefiningOp();
      if (!def) {
        llvm::errs() << "vm-stop   argument "
                     << cast<BlockArgument>(todo[i]).getArgNumber() << " "
                     << traceName(todo[i]);
        if (args.insert(todo[i]).second)
          traceArgument(cast<BlockArgument>(todo[i]), incoming);
        llvm::errs() << "\n";
        continue;
      }
      if (!seen.insert(def).second)
        continue;
      llvm::errs() << "vm-stop   ";
      traceOp(todo[i]);
      if (isa<mach::LoadOp>(def))
        llvm::errs() << " at " << def->getLoc();
      llvm::errs() << "\n";
      for (Value v : def->getOperands()) {
        if (!isa<mach::MemType>(v.getType())) {
          todo.push_back(v);
          continue;
        }
        // Where the memory comes from, not what made it (calls, exits).
        if (Operation *m = v.getDefiningOp()) {
          llvm::errs() << "vm-stop     memory from " << m->getName() << " at "
                       << m->getLoc();
          if (auto c = dyn_cast<mach::CallOp>(m))
            if (auto callee = c->getAttrOfType<StringAttr>("callee"))
              llvm::errs() << " (" << callee.getValue() << ")";
          llvm::errs() << "\n";
        }
      }
    }
  }
  /// Which slot a header's argument stands for, and the constants that come in.
  void traceArgument(BlockArgument arg, SmallVectorImpl<Value> &others) const {
    auto print = [&](const Header &h) {
      if (h.block != arg.getOwner())
        return false;
      const auto &slot = h.args[arg.getArgNumber()];
      llvm::errs() << " of the header at data " << llvm::utohexstr(h.base[1])
                   << (slot.kind == Header::Arg::Reg ? ", register "
                                                     : ", bytes ")
                   << llvm::utohexstr(uint64_t(slot.at)) << ", from";
      for (auto &in : h.incoming) {
        APInt k;
        if (matchPattern(in[arg.getArgNumber()], m_ConstantInt(&k)))
          llvm::errs() << " " << llvm::toString(k, 16, /*Signed=*/false);
        else if (auto few = valuesOf(in[arg.getArgNumber()])) {
          // A choice between constants.
          llvm::errs() << " (";
          llvm::interleave(
              *few, llvm::errs(),
              [&](uint64_t x) { llvm::errs() << llvm::utohexstr(x); }, "|");
          llvm::errs() << ")";
        } else {
          llvm::errs() << " (value)";
          others.push_back(in[arg.getArgNumber()]);
        }
      }
      return true;
    };
    for (auto &[key, h] : headers)
      if (print(h))
        return;
    for (const Header &h : widened)
      if (print(h))
        return;
  }
  /// With KRAFTWERK_VM_TRACE=1: an operation that made an untracked value from
  /// tracked ones, or put one on the stack.
  void traceLost(Operation &op, const DenseMap<Value, LV> &env) const {
    static const bool trace = tracing();
    if (!trace)
      return;
    auto lost = [&](Value v) { return valueIn(env, v).kind == LV::None; };
    auto st = dyn_cast<mach::StoreOp>(op);
    if (st ? !lost(st.getValue()) &&
                 !containsUntracked(valueIn(env, st.getValue()).v)
           : llvm::none_of(op.getResults(), lost) ||
                 llvm::any_of(op.getOperands(), lost))
      return;
    llvm::errs() << "vm-lost " << op.getName();
    for (Value o : op.getOperands()) {
      LV lv = valueIn(env, o);
      llvm::errs() << " [kind " << int(lv.kind) << " at " << lv.off;
      if (lv.kind == LV::Val)
        llvm::errs() << " " << lv.v;
      llvm::errs() << "]";
    }
    // Where the bytes of a load came from: written by nothing, the return
    // address, a stack address (or one of two), a value.
    if (auto ld = dyn_cast<mach::LoadOp>(op)) {
      LV mem = valueIn(env, ld.getMem()), addr = valueIn(env, ld.getAddr());
      if (mem.kind == LV::Mem && addr.kind == LV::Stack)
        for (unsigned i = 0; i < ld.getType().getIntOrFloatBitWidth() / 8; ++i) {
          auto it = mem.mem->bytes.find(addr.off + i);
          llvm::errs() << (it == mem.mem->bytes.end() ? " unwritten"
                           : it->second.retAddr       ? " return-address"
                           : it->second.stackOff      ? " stack-address"
                           : it->second.v             ? " value"
                                                      : " untracked");
        }
    }
    llvm::errs() << "\n";
  }
  // Flat mode: the call evalOp stopped at (target, state), for runTop.
  std::optional<std::pair<uint64_t, SmallVector<LV>>> pendingCall;
  bool evalOp(Operation &op, DenseMap<Value, LV> &env, Frame &frame,
              unsigned depth) {
    if (isa<arith::ConstantOp>(op))
      return true; // see valueIn
    if (learntEnough())
      return failAt("nothing more to learn for the loop plan", op.getLoc()),
             false;
    if (opts.resolve.cancel && opts.resolve.cancel->load(std::memory_order_relaxed))
      return fail("cancelled"), false;
    if (++stats.evaluated >
        (plan ? opts.maxEvaluated
              : std::min(opts.maxUnrolled, opts.maxEvaluated))) {
      // Perhaps a loop that is long before it has repeated often, or
      // branches that join again: their paths multiply.
      unrolled |= mostSplits >= 3 || splits >= 8 || lastData.at() != 0;
      return fail("the evaluation budget ran out"), false;
    }
    Location loc = op.getLoc();
    // KRAFTWERK_VM_TRACE=1: the addresses evaluated, with the call depth, to
    // compare with a run of the code. "stops": without them, which for a large
    // function are millions.
    static const bool trace =
        tracing() && llvm::StringRef(getenv("KRAFTWERK_VM_TRACE")) != "stops";
    if (trace)
      if (auto at = addrOf(loc);
          at && *at != lastTraced) {
        lastTraced = *at;
        llvm::errs() << "vm " << depth << " " << llvm::utohexstr(*at)
                     << (isa<mach::CallOp>(op) ? " call\n" : "\n");
      }
    auto get = [&](Value v) { return valueIn(env, v); };
    if (auto known = computed(op, env)) {
      env[op.getResult(0)] = LV::val(constant(*known, loc));
      return true;
    }

    if (auto ld = dyn_cast<mach::LoadOp>(op)) {
      LV mem = get(ld.getMem()), addr = provenConstant(get(ld.getAddr()), loc);
      if (mem.kind != LV::Mem)
        return fail("a load from an untracked memory state", &op), false;
      if (addr.kind == LV::Val && addr.v && !constOf(addr) &&
          diamondDepth == 0 && !inContext(*mem.mem, addr.v) &&
          !fewGlobals(addr.v))
        addr = provenExactly(addr, loc);
      unsigned w = ld.getType().getIntOrFloatBitWidth();
      if (w % 8)
        return fail("a load that is not whole bytes", &op), false;
      if (addr.kind == LV::Stack && addr.scale == 1) {
        auto v = readStack(*mem.mem, addr.off, w / 8, ld.getType(), loc, &op);
        if (!v)
          return false;
        env[ld.getResult()] = withoutJunk(*v, loc);
        return true;
      }
      if (addr.kind == LV::StackSelect) {
        auto vt = readStack(*mem.mem, addr.off, w / 8, ld.getType(), loc, &op);
        if (!vt)
          return false;
        auto vf = readStack(*mem.mem, addr.off2, w / 8, ld.getType(), loc, &op);
        if (!vf)
          return false;
        auto merged = mergeLV(addr.v, *vt, *vf, loc);
        if (!merged)
          return blame(addr),
                 fail("a conditional stack load with unmergeable values", &op),
                 false;
        env[ld.getResult()] = *merged;
        return true;
      }
      if (addr.kind == LV::RetAddr && assume) {
        // VMProtect inspects *(uint8_t*)ret_addr for software breakpoints
        // (0xCC). Represent [entry_sp] lazily so the anti-breakpoint check
        // on ret_addr + offset can recognize it.
        Value ra = getRetAddrSym(loc);
        env[ld.getResult()] = LV::val(
            mach::LoadOp::create(b, loc, ld.getType(), mem.mem->token, ra));
        return true;
      }
      if (addr.kind != LV::Val || containsUntracked(addr.v))
        return blame(addr), traceValue("load address", addr),
               traceConcrete("load address", addr.v), // TMPCONC
               fail("a load through an untracked address", &op), false;
      if (auto a = constOf(addr)) {
        uint64_t at = a->getZExtValue();
        if (auto v = readGlobal(*mem.mem, at, w / 8, ld.getType(), loc)) {
          APInt k;
          if (w == 8 && v->kind == LV::Val &&
              matchPattern(v->v, m_ConstantInt(&k)))
            lastFetch = {at, k.getZExtValue()};
          if (v->kind == LV::Val && !rewritten.count(at) &&
              matchPattern(v->v, m_ConstantInt(&k)))
            readData(at, k, loc);
          env[ld.getResult()] = withoutJunk(*v, loc);
          return true;
        }
        if (lostAddress(*mem.mem, at, w / 8))
          return fail("a stack address read back from memory that may have "
                      "changed",
                      &op),
                 false;
      } else if (auto v = loadEither(*mem.mem, addr.v, w / 8, loc)) {
        env[ld.getResult()] = withoutJunk(*v, loc);
        return true;
      } else if (auto tv = matchTwoValued(addr.v, loc);
                 tv && !tv->cond &&
                 !image.mappedBytes(tv->cTrue.getZExtValue(), w / 8).empty()) {
        // The same address whichever way its condition went (two branch
        // targets that decode to the same handler): a constant one.
        if (auto v = readGlobal(*mem.mem, tv->cTrue.getZExtValue(), w / 8,
                                ld.getType(), loc)) {
          env[ld.getResult()] = *v;
          return true;
        }
      } else if (tv && tv->cond && !containsUntracked(tv->cond) &&
                 tv->cTrue != tv->cFalse) {
        uint64_t atT = tv->cTrue.getZExtValue();
        uint64_t atF = tv->cFalse.getZExtValue();
        if (!image.mappedBytes(atT, w / 8).empty() &&
            !image.mappedBytes(atF, w / 8).empty()) {
          if (allowSplit && diamondDepth == 0 && depth == 0 && frame.entered) {
            pendingSplit = tv->cond;
            pendingValue = addr.v;
            pendingValues = *tv;
            return false;
          }
          auto vt = readGlobal(*mem.mem, atT, w / 8, ld.getType(), loc);
          auto vf = readGlobal(*mem.mem, atF, w / 8, ld.getType(), loc);
          if (vt && vf) {
            if (auto merged = mergeLV(tv->cond, *vt, *vf, loc)) {
              env[ld.getResult()] = *merged;
              return true;
            }
          }
        }
      }
      if (usesStackBits(addr.v))
        return blame(addr), traceValue("load address", addr),
               traceConcrete("load address", addr.v), // TMPCONC
               fail("a load through an untracked address", &op), false;
      // With stores pending, only if none of them can have written there (those
      // to constant addresses are remembered in `globals`).
      if (diamondDepth > 0 && !mem.mem->pendingStores.empty()) {
        auto at = constOf(addr);
        if (!at || llvm::any_of(mem.mem->pendingStores,
                                [](auto &ps) { return !constAddress(ps); }))
          return false;
        for (unsigned i = 0; i < w / 8; ++i)
          if (mem.mem->globals.count(at->getZExtValue() + i))
            return false;
      }
      Value loadTok = mem.mem->token;
      if (minMaterializedStackOff != INT64_MAX &&
          exprUsesValue(addr.v, entrySp)) {
        traceValue("a load that may read the stack", addr);
        if (diamondDepth > 0)
          return false;
        bool dummy = false;
        loadTok = flushStackToMem(*mem.mem, minMaterializedStackOff, loadTok,
                                  loc, dummy);
        // Later stores come after those.
        auto flushed = std::make_shared<Memory>(*mem.mem);
        flushed->token = loadTok;
        env[ld.getMem()] = LV::memory(flushed);
      }
      env[ld.getResult()] =
          LV::val(mach::LoadOp::create(b, loc, ld.getType(), loadTok, addr.v));
      return true;
    }
    if (auto st = dyn_cast<mach::StoreOp>(op)) {
      LV mem = get(st.getMem()),
         addr = provenConstant(get(st.getAddr()), loc),
         val = get(st.getValue());
      if (mem.kind != LV::Mem)
        return fail("a store to an untracked memory state", &op), false;
      // Else it may write any global, and all are forgotten.
      if (addr.kind == LV::Val && addr.v && !constOf(addr) &&
          diamondDepth == 0 && !containsUntracked(addr.v) &&
          !usesStackBits(addr.v) && !inContext(*mem.mem, addr.v) &&
          !fewGlobals(addr.v))
        addr = provenWide(addr, loc);
      if (addr.kind == LV::Val && addr.v && !constOf(addr) &&
          diamondDepth == 0 && !inContext(*mem.mem, addr.v) &&
          !fewGlobals(addr.v))
        addr = provenExactly(addr, loc);
      // One of two stack slots: each path stores to its own.
      if (addr.kind == LV::StackSelect && addr.v && !containsUntracked(addr.v) &&
          allowSplit && diamondDepth == 0 && depth == 0 && frame.entered) {
        pendingSplit = addr.v;
        pendingValue = Value();
        return false;
      }
      // A VM context in a global holds the virtual stack pointer, spilled
      // addresses and the return address: the store stays, with the real
      // value, and the bytes are remembered for what they are.
      Value stored = val.v;
      const bool several = addr.kind == LV::Val && !constOf(addr) &&
                           inContext(*mem.mem, addr.v);
      bool tracked = false;
      if (addr.kind == LV::Val && (several || constOf(addr)) &&
          (val.kind == LV::Val ||
           st.getValue().getType().isInteger(arch->pointerBytes * 8)) &&
          val.kind != LV::Mem && val.kind != LV::None)
        if (Value real = storable(val, loc)) {
          stored = real;
          tracked = true;
        }
      if (addr.kind != LV::Stack && !tracked &&
          (val.kind == LV::Stack ||
           (val.kind == LV::Val && usesStackBits(val.v))))
        return traceValue("store address", addr), traceValue("stored value", val),
               fail("a stack address escapes into memory", &op), false;
      if (addr.kind != LV::Stack && !tracked &&
          (val.kind != LV::Val || containsUntracked(val.v)))
        return traceValue("stored value", val), traceValue("store address", addr),
               fail("a store of an untracked value", &op), false;
      if (val.kind == LV::Mem)
        return fail("a store of a memory state", &op), false;
      // One of several slots of a context: every slot stays what it was or
      // becomes the value.
      if (several) {
        const unsigned n = st.getValue().getType().getIntOrFloatBitWidth() / 8;
        if (auto next = storeToEither(*mem.mem, addr.v, val, n, loc)) {
          env[st.getResult()] = LV::memory(next);
          return true;
        }
        if (Value cond = someCondition(addr.v);
            cond && allowSplit && diamondDepth == 0 && depth == 0 &&
            frame.entered) {
          pendingSplit = cond;
          pendingValue = Value();
          return false;
        }
        if (isAddress(val)) {
          if (diamondDepth > 0)
            return false;
          return traceValue("store address", addr),
                 traceValue("stored value", val),
                 fail("a stack address escapes into memory", &op), false;
        }
      }
      unsigned w = st.getValue().getType().getIntOrFloatBitWidth();
      if (w % 8)
        return fail("a store that is not whole bytes", &op), false;
      // The state before the store is usually not needed again: write in place.
      if (auto it = env.find(st.getMem());
          it != env.end() && isLastUse(st.getMem(), st))
        it->second = LV();
      auto next = mem.mem.use_count() == 1
                      ? std::const_pointer_cast<Memory>(mem.mem)
                      : std::make_shared<Memory>(*mem.mem);
      if (addr.kind == LV::Stack && addr.scale == 1) {
        for (unsigned i = 0; i < w / 8; ++i)
          next->bytes[addr.off + i] = byteOf(val, i);
      } else if (addr.kind == LV::Val && !containsUntracked(addr.v) &&
                 !usesStackBits(addr.v)) {
        bool writesStack = (minMaterializedStackOff != INT64_MAX &&
                            exprUsesValue(addr.v, entrySp));
        if (diamondDepth > 0) {
          if (writesStack)
            return false;
          next->pendingStores.push_back(PendingStore{addr.v, stored, loc});
        } else {
          if (writesStack) {
            bool dummy = false;
            int64_t floor = minMaterializedStackOff;
            if (auto low = lowestStackOffset(addr.v))
              floor = std::max(floor, *low);
            next->token =
                flushStackToMem(*next, floor, next->token, loc, dummy);
            next->stackEscaped = true;
            next->escapedFloor = std::min(next->escapedFloor, floor);
            for (auto it = next->bytes.lower_bound(floor);
                 it != next->bytes.end();) {
              if (!it->second.retAddr)
                it = next->bytes.erase(it);
              else
                ++it;
            }
          }
          next->token = mach::StoreOp::create(b, loc, next->token.getType(),
                                              stored, next->token, addr.v);
        }
        if (auto a = constOf(addr)) {
          const bool address = isAddress(val);
          for (unsigned i = 0; i < w / 8; ++i)
            setGlobal(*next, a->getZExtValue() + i, byteOf(val, i), address);
          for (unsigned i = 0; i < w / 8; ++i)
            storedBytes.insert(a->getZExtValue() + i);
          if (address)
            if (const auto *segment = segmentAt(a->getZExtValue()))
              contextSegments.insert(segment->addr);
          if (!storedOnce.insert(a->getZExtValue()).second)
            rewritten.insert(a->getZExtValue());
        } else if (diamondDepth == 0 && !isAddress(val) &&
                   fewGlobals(addr.v)) {
          // One of a few addresses of the image: what each holds now is
          // read back from memory; the other globals stay known.
          Type type = stored.getType();
          const auto few = valuesOf(addr.v);
          for (uint64_t at : *few) {
            Value from = constant(APInt(arch->pointerBytes * 8, at), loc);
            LV now = LV::val(
                mach::LoadOp::create(b, loc, type, next->token, from));
            for (unsigned i = 0; i < w / 8; ++i)
              setGlobal(*next, at + i, byteOf(now, i), false);
          }
        } else {
          // It may have written any global: what was stored is no longer
          // known, and initial values can no longer be assumed.
          if (plan && inContext(*next, addr.v)) {
            blame(addr);
            if (plan->dirty)
              return fail("a store to an unknown part of the context", &op),
                     false;
          }
          // Whether it is one of several slots can be decided on each path.
          if (diamondDepth > 0 && inContext(*next, addr.v))
            return false;
          SmallVector<uint64_t> globalsHit;
          if (!isAddress(val) && inFreshBlock(addr.v)) {
            // In a block an allocator returned: no global, no stack byte.
          } else {
            traceValue("unknown store address", addr);
            if (assume && opts.assumeArgumentsOutsideImage && !isAddress(val) &&
                fromEntryRegisters(addr.v, globalsHit)) {
              // A pointer the caller passed: taken not to point into the
              // image (stated, see recordEnvAssumptions). Globals it may be
              // instead are read back from memory.
              const uint64_t at = addrOf(loc).value_or(0);
              if (assumedArgumentStores.insert(at).second &&
                  assumedArgumentStores.size() == 1)
                firstArgumentStore = at;
              Type type = stored.getType();
              for (uint64_t at : globalsHit) {
                Value from = constant(APInt(arch->pointerBytes * 8, at), loc);
                LV now = LV::val(
                    mach::LoadOp::create(b, loc, type, next->token, from));
                for (unsigned i = 0; i < w / 8; ++i)
                  setGlobal(*next, at + i, byteOf(now, i), false);
              }
            } else {
              next->globals.clear();
              next->unknownStore = true;
            }
          }
        }
      } else {
        return blame(addr), traceValue("store address", addr),
               traceConcrete("store address", addr.v), // TMPCONC
               fail("a store through an untracked address", &op), false;
      }
      env[st.getResult()] = LV::memory(next);
      return true;
    }
    if (auto call = dyn_cast<mach::CallOp>(op)) {
      if (diamondDepth > 0)
        return false;
      if (frame.down && !(flat && depth == 0))
        return fail("a call with the direction flag set", &op), false;
      LV tgtLV = get(call.getTarget());
      // External import call (IAT load or import thunk).
      if (auto imp = matchImportTarget(tgtLV)) {
        SmallVector<LV> args;
        for (Value a : call.getArgs())
          args.push_back(get(a));
        auto res = emitExternalCall(loc, *imp, args, call.getResultTypes());
        if (!res)
          return false;
        for (auto [r, lv] : llvm::zip(call.getResults(), *res))
          env[r] = lv;
        return true;
      }
      auto t = constOf(tgtLV);
      if (!t)
        return fail("an indirect call", &op), false;
      uint64_t calleeAddr = t->getZExtValue();
      if (stats.interpreters == 0)
        interpreterCallees.insert(calleeAddr);
      // A direct call outside the VM to another known function in the binary
      // (after we already devirtualized a VM run, and not a previously-seen
      // interpreter callee) is a real function call — emit `mach.call` rather
      // than trying to symbolically inline the callee's entire body.
      if (!frame.entered && calleeAddr != rootEntry && stats.interpreters > 0 &&
          !interpreterCallees.count(calleeAddr) && besideRoot(calleeAddr)) {
        const auto &funcs = image.functions();
        if (std::binary_search(funcs.begin(), funcs.end(), calleeAddr) &&
            !isSmallLeaf(calleeAddr)) {
          std::string name =
              image.symbolAt(calleeAddr)
                  .value_or(llvm::formatv("sub_{0:x-}", calleeAddr).str());
          ImportTarget localImp{tgtLV.v, std::move(name), calleeAddr, {}};
          SmallVector<LV> args;
          for (Value a : call.getArgs())
            args.push_back(get(a));
          auto res =
              emitExternalCall(loc, localImp, args, call.getResultTypes());
          if (!res)
            return false;
          for (auto [r, lv] : llvm::zip(call.getResults(), *res))
            env[r] = lv;
          return true;
        }
      }
      if (flat && depth == 0) {
        SmallVector<LV> state;
        for (Value a : call.getArgs())
          state.push_back(get(a));
        pendingCall = {calleeAddr, std::move(state)};
        return false;
      }
      if (depth + 1 > opts.maxDepth)
        return fail("calls nested too deep", &op), false;
      auto callee = liftCallee(calleeAddr);
      if (!callee)
        return fail(llvm::formatv("a call to {0:x} that cannot be lifted",
                                  calleeAddr)
                        .str(),
                    &op),
               false;
      SmallVector<LV> args;
      for (Value a : call.getArgs())
        args.push_back(get(a));
      unsigned beforeInterps = stats.interpreters;
      auto res = run(*callee, args, depth + 1, calleeAddr);
      if (!res)
        return false;
      if (stats.interpreters > beforeInterps)
        interpreterCallees.insert(calleeAddr);
      if (res->size() != call.getNumResults())
        return fail("a callee with another state shape", &op), false;
      for (auto [r, lv] : llvm::zip(call.getResults(), *res))
        env[r] = lv;
      return true;
    }
    if (auto opq = dyn_cast<mach::OpaqueOp>(op)) {
      if (diamondDepth > 0)
        return false;
      // Under assumptions, environment queries like `rdtsc` (used by VMProtect
      // to select a random CRC integrity-check table entry) can be fixed to a
      // concrete sample value (recorded in stats.envAssumptions).
      if (assume && opq.getKind() == "rdtsc" && opq.getNumOperands() == 0) {
        env[opq.getResult()] = LV::val(constant(APInt(64, 0), loc));
        ++assumedRdtsc;
        return true;
      }
      if (assume && opq.getKind() == "cpuid" && opq.getNumOperands() >= 1 &&
          opq.getType().isInteger(128)) {
        if (auto leaf = constOf(get(opq.getOperand(0)))) {
          uint32_t l = uint32_t(leaf->getZExtValue());
          if (auto regs = image.cpuidFor(l)) {
            APInt v(128, 0);
            for (unsigned i = 0; i < 4; ++i)
              v.insertBits(APInt(32, (*regs)[i]), i * 32);
            env[opq.getResult()] = LV::val(constant(v, loc));
            assumedCpuid.insert(l);
            return true;
          }
        }
      }
      SmallVector<Value> operands;
      for (Value v : opq.getOperands()) {
        LV lv = get(v);
        if (lv.kind != LV::Val || containsUntracked(lv.v))
          return fail("an opaque operation with untracked operand", &op), false;
        operands.push_back(lv.v);
      }
      auto c = mach::OpaqueOp::create(b, loc, opq.getType(), opq.getKind(),
                                      operands);
      env[opq.getResult()] = LV::val(c.getResult());
      return true;
    }
    if (op.getNumRegions() || !isMemoryEffectFree(&op))
      return fail(("an operation it does not evaluate: " +
                   op.getName().getStringRef())
                      .str(),
                  &op),
             false;

    // arith.select: constant condition picks the arm even for Stack/Mem/None.
    if (auto sel = dyn_cast<arith::SelectOp>(op)) {
      LV c = get(sel.getCondition());
      LV tv = get(sel.getTrueValue());
      LV fv = get(sel.getFalseValue());
      if (auto ck = constOf(c)) {
        env[sel.getResult()] = ck->isZero() ? fv : tv;
        return true;
      }
      if (equalLV(tv, fv)) {
        env[sel.getResult()] = tv;
        return true;
      }
      if (c.kind != LV::Val || containsUntracked(c.v)) {
        env[sel.getResult()] = LV();
        return true;
      }
      if (tv.kind == LV::Val && fv.kind == LV::Val &&
          !containsUntracked(tv.v) && !containsUntracked(fv.v)) {
        env[sel.getResult()] =
            LV::val(makeSelect(c.v, tv.v, fv.v, loc));
        return true;
      }
      // A choice the path decides (junk on the stack pointer's alignment, or
      // a test a branch taken to here made) between kinds that do not merge.
      if (auto known = decidedOnPath(c.v, loc)) {
        env[sel.getResult()] = *known ? tv : fv;
        return true;
      }
      env[sel.getResult()] = LV();
      return true;
    }

    // mach.insert: preserve known bits even when the untouched base (or
    // inserted part) is untracked (e.g. junk `movw %sp, %ax; movb (%rsi), %al`).
    if (auto ins = dyn_cast<mach::InsertOp>(op)) {
      LV val = get(ins.getValue());
      LV dst = get(ins.getDest());
      if (dst.kind == LV::Stack && dst.scale == 1 && val.kind == LV::Val &&
          ins.getOffset() == 0)
        if (auto off = alignedPart(val.v, dst.off))
          return env[ins.getResult()] = LV::stack(*off), true;
      // The rest of a register that held a stack address: the address's bits.
      if (val.kind == LV::Stack)
        val = LV::val(stackBits(val.off, val.scale, loc));
      if (dst.kind == LV::Stack)
        dst = LV::val(stackBits(dst.off, dst.scale, loc));
      if ((val.kind == LV::Val && dst.kind != LV::Val) ||
          (val.kind != LV::Val && dst.kind == LV::Val)) {
        Value vv = val.kind == LV::Val
                       ? val.v
                       : makeUntrackedUndef(ins.getValue().getType(), loc);
        Value dv = dst.kind == LV::Val
                       ? dst.v
                       : makeUntrackedUndef(ins.getDest().getType(), loc);
        Operation *c =
            mach::InsertOp::create(b, loc, ins.getType(), vv, dv, ins.getOffset());
        env[ins.getResult()] = LV::val(c->getResult(0));
        return true;
      }
    }

    // RetAddr + anti-breakpoint offset: `ret_addr + (*ret_addr == 0xCC ? 2 : 0)`
    // stays `LV::RetAddr` under assumptions (no software breakpoint on caller).
    if (isa<arith::AddIOp>(op) && assume) {
      LV lhs = get(op.getOperand(0)), rhs = get(op.getOperand(1));
      if (rhs.kind == LV::RetAddr)
        std::swap(lhs, rhs);
      if (lhs.kind == LV::RetAddr && rhs.kind == LV::Val &&
          !containsUntracked(rhs.v)) {
        if (auto c = constOf(rhs); c && c->isZero())
          return env[op.getResult(0)] = LV::retAddr(), true;
        if (auto tv = matchTwoValued(rhs.v, loc)) {
          if ((tv->cTrue.isZero() || tv->cFalse.isZero()) &&
              (!tv->cond || (retAddrSym && exprReadsAddr(tv->cond, retAddrSym)))) {
            assumedNoBreakpoints.insert("return address");
            return env[op.getResult(0)] = LV::retAddr(), true;
          }
        }
      }
    }

    // One of two stack slots, moved by a constant.
    if (isa<arith::AddIOp, arith::SubIOp>(op)) {
      LV lhs = get(op.getOperand(0)), rhs = get(op.getOperand(1));
      if (isa<arith::AddIOp>(op) && rhs.kind == LV::StackSelect)
        std::swap(lhs, rhs);
      if (auto c = constOf(rhs); c && lhs.kind == LV::StackSelect) {
        uint64_t by = uint64_t(c->getSExtValue());
        if (isa<arith::SubIOp>(op))
          by = -by;
        return env[op.getResult(0)] =
                   LV::stackSelect(lhs.v, int64_t(uint64_t(lhs.off) + by),
                                   int64_t(uint64_t(lhs.off2) + by)),
               true;
      }
    }

    // Stack addresses (scale * entry_sp + off, scale in {+1, -1}): closed
    // under +c, -c, c-x, ~x, x&x, x|x, x^x, x-y (same scale), x+y (opposite
    // scale), and alignment masks. This lets VMProtect's NOR-based subtraction
    // (~((~sp) + c) == sp - c) stay exact.
    bool anyStack = llvm::any_of(op.getOperands(), [&](Value v) {
      return get(v).kind == LV::Stack;
    });
    if (anyStack) {
      auto lhs = get(op.getOperand(0));
      auto rhs = op.getNumOperands() > 1 ? get(op.getOperand(1)) : LV();
      if (isa<arith::AddIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(lhs.off) +
                             uint64_t(constOf(rhs)->getSExtValue())),
                     lhs.scale),
                 true;
        if (rhs.kind == LV::Stack && constOf(lhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(rhs.off) +
                             uint64_t(constOf(lhs)->getSExtValue())),
                     rhs.scale),
                 true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == -rhs.scale)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(),
                           uint64_t(lhs.off) + uint64_t(rhs.off)),
                     loc)),
                 true;
        // Stack + two-valued offset (e.g. VMProtect vSelect / vJmp:
        // (sp + base) + ((rflags & bit) >> shift)).
        auto addTwoVal = [&](const LV &s, const LV &valLV) -> bool {
          if (s.scale != 1 || valLV.kind != LV::Val ||
              containsUntracked(valLV.v))
            return false;
          auto tv = matchTwoValued(valLV.v, loc);
          if (!tv)
            return false;
          int64_t tOff = int64_t(uint64_t(s.off) + uint64_t(tv->cTrue.getSExtValue()));
          int64_t fOff = int64_t(uint64_t(s.off) + uint64_t(tv->cFalse.getSExtValue()));
          if (!tv->cond || tOff == fOff)
            env[op.getResult(0)] = LV::stack(fOff, 1);
          else
            env[op.getResult(0)] = LV::stackSelect(tv->cond, tOff, fOff);
          return true;
        };
        if (lhs.kind == LV::Stack && addTwoVal(lhs, rhs))
          return true;
        if (rhs.kind == LV::Stack && addTwoVal(rhs, lhs))
          return true;
        // Stack + dynamic value (e.g. indexing a local stack buffer `&buf[i]`):
        // materialize `(entry_sp + off) + idx` as an SSA value and record the
        // floor so loads/stores through it flush tracked stack slots soundly.
        auto addDynamic = [&](const LV &s, const LV &valLV) -> bool {
          if (s.scale != 1 || valLV.kind != LV::Val ||
              containsUntracked(valLV.v) ||
              op.getResult(0).getType().getIntOrFloatBitWidth() !=
                  arch->pointerBytes * 8)
            return false;
          minMaterializedStackOff = std::min(minMaterializedStackOff, s.off);
          Value base = materializeStackAddr(s.off, 1, loc);
          env[op.getResult(0)] =
              LV::val(arith::AddIOp::create(b, loc, base, valLV.v));
          return true;
        };
        if (lhs.kind == LV::Stack && addDynamic(lhs, rhs))
          return true;
        if (rhs.kind == LV::Stack && addDynamic(rhs, lhs))
          return true;
      }
      if (isa<arith::SubIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(lhs.off) - constOf(rhs)->getZExtValue()),
                     lhs.scale),
                 true;
        if (constOf(lhs) && rhs.kind == LV::Stack)
          return env[op.getResult(0)] = LV::stack(
                     int64_t(constOf(lhs)->getZExtValue() - uint64_t(rhs.off)),
                     int8_t(-rhs.scale)),
                 true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(),
                           uint64_t(lhs.off) - uint64_t(rhs.off)),
                     loc)),
                 true;
        if (lhs.kind == LV::Stack && lhs.scale == 1 && rhs.kind == LV::Val &&
            !containsUntracked(rhs.v) &&
            op.getResult(0).getType().getIntOrFloatBitWidth() ==
                arch->pointerBytes * 8) {
          minMaterializedStackOff = std::min(minMaterializedStackOff, lhs.off);
          Value base = materializeStackAddr(lhs.off, 1, loc);
          env[op.getResult(0)] =
              LV::val(arith::SubIOp::create(b, loc, base, rhs.v));
          return true;
        }
      }
      if (isa<arith::XOrIOp>(op)) {
        auto applyXor = [&](const LV &s, const APInt &k) -> bool {
          if (k.isZero()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (k.isAllOnes()) {
            // ~(scale * sp + off) = -scale * sp + (-off - 1)
            env[op.getResult(0)] =
                LV::stack(int64_t(~uint64_t(s.off)), int8_t(-s.scale));
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) && applyXor(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) && applyXor(rhs, *constOf(lhs)))
          return true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(), 0),
                     loc)),
                 true;
      }
      if (isa<arith::AndIOp>(op)) {
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = lhs, true;
        // Stack alignment: (entry_sp + off) & -align under ABI entry alignment.
        const unsigned align = entryAlignment().first;
        const int64_t bias = entryAlignment().second;
        auto applyMask = [&](const LV &s, const APInt &mask) -> bool {
          if (mask.isZero()) {
            env[op.getResult(0)] = LV::val(constant(mask, loc));
            return true;
          }
          if (mask.isAllOnes()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (s.scale != 1)
            return false;
          int64_t k = mask.getSExtValue();
          if (align && k < 0 && uint64_t(-k) <= align &&
              (uint64_t(-k) & (uint64_t(-k) - 1)) == 0) {
            env[op.getResult(0)] = LV::stack(((bias + s.off) & k) - bias);
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) &&
            applyMask(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) &&
            applyMask(rhs, *constOf(lhs)))
          return true;
      }
      if (isa<arith::OrIOp>(op)) {
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = lhs, true;
        auto applyOr = [&](const LV &s, const APInt &k) -> bool {
          if (k.isZero()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (k.isAllOnes()) {
            env[op.getResult(0)] = LV::val(constant(k, loc));
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) && applyOr(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) && applyOr(rhs, *constOf(lhs)))
          return true;
      }
      if (isa<arith::ShLIOp, arith::ShRUIOp, arith::ShRSIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs) && constOf(rhs)->isZero())
          return env[op.getResult(0)] = lhs, true;
      }
      if (auto cmp = dyn_cast<arith::CmpIOp>(op);
          cmp && lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
          lhs.scale == 1 && rhs.scale == 1) {
        int64_t x = lhs.off, y = rhs.off;
        bool r = false;
        switch (cmp.getPredicate()) {
        case arith::CmpIPredicate::eq: r = x == y; break;
        case arith::CmpIPredicate::ne: r = x != y; break;
        case arith::CmpIPredicate::slt: case arith::CmpIPredicate::ult: r = x < y; break;
        case arith::CmpIPredicate::sle: case arith::CmpIPredicate::ule: r = x <= y; break;
        case arith::CmpIPredicate::sgt: case arith::CmpIPredicate::ugt: r = x > y; break;
        case arith::CmpIPredicate::sge: case arith::CmpIPredicate::uge: r = x >= y; break;
        }
        return env[op.getResult(0)] = LV::val(constant(APInt(1, r), loc)), true;
      }
      if (auto known = ofAnyStack(op, lhs, rhs))
        return env[op.getResult(0)] = LV::val(constant(APInt(1, *known), loc)),
               true;
      // Otherwise compute with the bits of the address.
      bool known = llvm::all_of(op.getOperands(), [&](Value v) {
        LV lv = get(v);
        return lv.kind == LV::Stack ||
               (lv.kind == LV::Val && !containsUntracked(lv.v));
      });
      if (!known) {
        // Flags of stack pointer arithmetic: represent as untracked i1 undefs so
        // bit-exact operations on RFLAGS (e.g. pushfq + checking TF/bit 8 = 0)
        // preserve the known constant bits while keeping the unknown flag bits
        // untracked.
        if ((op.getName().getStringRef() == "mach.flag" ||
             isa<arith::CmpIOp>(op)) &&
            op.getNumResults() == 1 && op.getResult(0).getType().isInteger(1)) {
          env[op.getResult(0)] =
              LV::val(makeUntrackedUndef(op.getResult(0).getType(), loc));
          return true;
        }
        // Untracked: fine while nothing uses it; a use that matters stops the
        // evaluation.
        for (Value r : op.getResults())
          env[r] = LV();
        return true;
      }
    }

    // Everything else: the operation on the emitted operands, folded.
    IRMapping map;
    for (Value v : op.getOperands()) {
      LV lv = get(v);
      if (lv.kind == LV::None || lv.kind == LV::RetAddr) {
        for (Value r : op.getResults())
          env[r] = LV();
        return true;
      }
      if (lv.kind == LV::Stack)
        lv = LV::val(stackBits(lv.off, lv.scale, loc));
      if (lv.kind == LV::StackSelect && lv.v && !containsUntracked(lv.v))
        lv = LV::val(passed(lv, loc));
      if (lv.kind != LV::Val)
        return fail("an operand that is not a value", &op), false;
      map.map(v, lv.v);
    }

    // Algebraic & known-bits folds that MLIR's single-op fold() misses
    // (crucial for VMProtect's NOR-based NOT (~x & ~x -> ~x), double-NOT
    // (~(~x) -> x), self-complement (~x & x -> 0), packed-32-bit NOR slices
    // through concat, and single-bit RFLAGS extraction avoiding undef AF).
    auto isBitwiseNotOf = [&](Value a, Value b2) -> bool {
      auto check = [&](Value x, Value y) -> bool {
        auto xo = x.getDefiningOp<arith::XOrIOp>();
        if (!xo)
          return false;
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes() &&
            sameValue(xo.getLhs(), y))
          return true;
        if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) && k.isAllOnes() &&
            sameValue(xo.getRhs(), y))
          return true;
        return false;
      };
      return check(a, b2) || check(b2, a);
    };

    // Shifts of 0 always produce 0 (x86 semantics guard shift amounts < width).
    if (isa<arith::ShLIOp, arith::ShRUIOp, arith::ShRSIOp>(op)) {
      Value a = map.lookup(op.getOperand(0));
      APInt ka;
      if (matchPattern(a, m_ConstantInt(&ka)) && ka.isZero())
        return env[op.getResult(0)] = LV::val(a), true;
    }

    // `x << 32 >> 32`: the low half of x (and all of it, if the rest is 0).
    if (isa<arith::ShRUIOp>(op))
      if (auto up = map.lookup(op.getOperand(0)).getDefiningOp<arith::ShLIOp>()) {
        const unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        APInt by, back;
        if (matchPattern(up.getRhs(), m_ConstantInt(&by)) &&
            matchPattern(map.lookup(op.getOperand(1)), m_ConstantInt(&back)) &&
            by == back && by.ult(w)) {
          const unsigned kept = w - by.getZExtValue();
          Value x = up.getLhs();
          if (knownBits(x).countMinLeadingZeros() >= w - kept)
            return env[op.getResult(0)] = LV::val(x), true;
          if (kept == 8 || kept == 16 || kept == 32) {
            unsigned off = 0;
            Value low = partOf(x, off, kept);
            Type part = b.getIntegerType(kept);
            if (low.getType() != part)
              low = mach::SliceOp::create(b, loc, part, low, off);
            return env[op.getResult(0)] = LV::val(arith::ExtUIOp::create(
                       b, loc, op.getResult(0).getType(), low)),
                   true;
          }
        }
      }

    if (auto sl = dyn_cast<mach::SliceOp>(op)) {
      Value in = map.lookup(sl.getInput());
      unsigned off = sl.getOffset();
      unsigned w = sl.getType().getIntOrFloatBitWidth();
      // Through partial register writes to what is there.
      Value from = partOf(in, off, w);
      if (w <= 64) {
        // Of `in`, so at the slice's own offset: `off` is that in `from`.
        const llvm::KnownBits known =
            knownBits(in).extractBits(w, sl.getOffset());
        if (known.isConstant())
          return env[sl.getResult()] = LV::val(constant(known.getConstant(), loc)),
                 true;
      }
      APInt pk;
      if (matchPattern(from, m_ConstantInt(&pk)))
        return env[sl.getResult()] =
                   LV::val(constant(pk.extractBits(w, off), loc)),
               true;
      if (from != in || off != sl.getOffset()) {
        if (from.getType() == sl.getType())
          return env[sl.getResult()] = LV::val(from), true;
        return env[sl.getResult()] = LV::val(mach::SliceOp::create(
                   b, loc, sl.getType(), from, off)),
               true;
      }
    }

    if (auto tr = dyn_cast<arith::TruncIOp>(op)) {
      Value in = map.lookup(tr.getIn());
      unsigned dstW = tr.getType().getIntOrFloatBitWidth();
      // Peel optional `shrui(x, constBitOff)` + `xor(x, -1)` over `mach.concat`.
      unsigned bitOff = 0;
      bool inv = false;
      Value cur = in;
      if (auto sh = cur.getDefiningOp<arith::ShRUIOp>()) {
        APInt k;
        if (matchPattern(sh.getRhs(), m_ConstantInt(&k)) &&
            k.getZExtValue() < 128) {
          bitOff = unsigned(k.getZExtValue());
          cur = sh.getLhs();
        }
      }
      if (auto xo = cur.getDefiningOp<arith::XOrIOp>()) {
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes()) {
          inv = true;
          cur = xo.getLhs();
        } else if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) &&
                   k.isAllOnes()) {
          inv = true;
          cur = xo.getRhs();
        }
      }
      if (auto cat = cur.getDefiningOp<mach::ConcatOp>()) {
        unsigned po = 0;
        for (Value part : cat.getParts()) {
          unsigned pw = part.getType().getIntOrFloatBitWidth();
          if (bitOff == po && dstW == pw) {
            Value res = part;
            if (inv) {
              APInt rk;
              if (matchPattern(res, m_ConstantInt(&rk)))
                res = constant(~rk, loc);
              else
                res = arith::XOrIOp::create(
                    b, loc, res, constant(APInt::getAllOnes(dstW), loc));
            }
            return env[tr.getResult()] = LV::val(res), true;
          }
          po += pw;
        }
      }
    }

    if (isa<arith::AndIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2))
        return env[op.getResult(0)] = LV::val(a), true;
      if (isBitwiseNotOf(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] = LV::val(constant(APInt(w, 0), loc)), true;
      }
      APInt mask;
      Value x = a;
      bool hasMask = matchPattern(b2, m_ConstantInt(&mask));
      if (!hasMask && matchPattern(a, m_ConstantInt(&mask))) {
        x = b2;
        hasMask = true;
      }
      if (hasMask && mask.isPowerOf2()) {
        unsigned bit = mask.logBase2();
        BitInfo bi = extractBit(x, bit);
        if (bi.known) {
          APInt val = *bi.known ? mask : APInt(mask.getBitWidth(), 0);
          return env[op.getResult(0)] = LV::val(constant(val, loc)), true;
        }
        if (bi.sym && !isBitItself(bi, x)) {
          Value bitVal = bi.sym;
          if (bi.inverted)
            bitVal = arith::XOrIOp::create(b, loc, bitVal,
                                           constant(APInt(1, 1), loc));
          Value ext = arith::ExtUIOp::create(
              b, loc, op.getResult(0).getType(), bitVal);
          if (bit > 0)
            ext = arith::ShLIOp::create(
                b, loc, ext, constant(APInt(mask.getBitWidth(), bit), loc));
          return env[op.getResult(0)] = LV::val(ext), true;
        }
      }
      if (hasMask && mask.popcount() <= 16) {
        APInt res(mask.getBitWidth(), 0);
        bool allKnown = true;
        APInt rem = mask;
        while (!rem.isZero()) {
          unsigned bit = rem.countr_zero();
          rem.clearBit(bit);
          BitInfo bi = extractBit(x, bit);
          if (!bi.known) {
            allKnown = false;
            break;
          }
          if (*bi.known)
            res.setBit(bit);
        }
        if (allKnown)
          return env[op.getResult(0)] = LV::val(constant(res, loc)), true;
      }
    } else if (isa<arith::OrIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2))
        return env[op.getResult(0)] = LV::val(a), true;
      if (isBitwiseNotOf(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] =
                   LV::val(constant(APInt::getAllOnes(w), loc)),
               true;
      }
      APInt mask;
      Value x = a;
      bool hasMask = matchPattern(b2, m_ConstantInt(&mask));
      if (!hasMask && matchPattern(a, m_ConstantInt(&mask))) {
        x = b2;
        hasMask = true;
      }
      if (hasMask) {
        APInt zeros = ~mask;
        if (zeros.isPowerOf2()) {
          unsigned bit = zeros.logBase2();
          BitInfo bi = extractBit(x, bit);
          if (bi.known) {
            APInt val = *bi.known ? APInt::getAllOnes(mask.getBitWidth()) : mask;
            return env[op.getResult(0)] = LV::val(constant(val, loc)), true;
          }
          if (bi.sym && !isBitItself(bi, x)) {
            Value bitVal = bi.sym;
            if (bi.inverted)
              bitVal = arith::XOrIOp::create(b, loc, bitVal,
                                             constant(APInt(1, 1), loc));
            Value ext = arith::ExtUIOp::create(
                b, loc, op.getResult(0).getType(), bitVal);
            if (bit > 0)
              ext = arith::ShLIOp::create(
                  b, loc, ext, constant(APInt(mask.getBitWidth(), bit), loc));
            return env[op.getResult(0)] =
                       LV::val(arith::OrIOp::create(b, loc, ext,
                                                    constant(mask, loc))),
                   true;
          }
        }
        if (zeros.popcount() <= 16) {
          APInt res = mask;
          bool allKnown = true;
          APInt rem = zeros;
          while (!rem.isZero()) {
            unsigned bit = rem.countr_zero();
            rem.clearBit(bit);
            BitInfo bi = extractBit(x, bit);
            if (!bi.known) {
              allKnown = false;
              break;
            }
            if (*bi.known)
              res.setBit(bit);
          }
          if (allKnown)
            return env[op.getResult(0)] = LV::val(constant(res, loc)), true;
        }
      }
    } else if (isa<arith::XOrIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] = LV::val(constant(APInt(w, 0), loc)), true;
      }
      APInt k1, k2;
      auto peelXor = [&](Value x, const APInt &k) -> std::optional<Value> {
        auto inner = x.getDefiningOp<arith::XOrIOp>();
        if (!inner)
          return std::nullopt;
        Value ix = inner.getLhs(), iy = inner.getRhs();
        if (matchPattern(ix, m_ConstantInt(&k1)))
          std::swap(ix, iy);
        if (!matchPattern(iy, m_ConstantInt(&k1)))
          return std::nullopt;
        APInt comb = k1 ^ k;
        if (comb.isZero())
          return ix;
        APInt ixk;
        if (matchPattern(ix, m_ConstantInt(&ixk)))
          return constant(ixk ^ comb, loc);
        return Value(arith::XOrIOp::create(b, loc, ix, constant(comb, loc)));
      };
      if (matchPattern(b2, m_ConstantInt(&k2))) {
        if (auto r = peelXor(a, k2))
          return env[op.getResult(0)] = LV::val(*r), true;
      } else if (matchPattern(a, m_ConstantInt(&k2))) {
        if (auto r = peelXor(b2, k2))
          return env[op.getResult(0)] = LV::val(*r), true;
      }
    }

    if (Value v = foldEqual(op, map, loc))
      return env[op.getResult(0)] = LV::val(v), true;
    if (Value v = decided(op, map, loc))
      return env[op.getResult(0)] = LV::val(v), true;
    if (auto cmp = dyn_cast<arith::CmpIOp>(op)) {
      if (Value v = compareTwoValued(cmp.getPredicate(),
                                     map.lookup(cmp.getLhs()),
                                     map.lookup(cmp.getRhs()), loc))
        return env[op.getResult(0)] = LV::val(v), true;
      if (auto known = compare(cmp.getPredicate(), map.lookup(cmp.getLhs()),
                               map.lookup(cmp.getRhs())))
        return env[op.getResult(0)] =
                   LV::val(constant(APInt(1, *known ? 1 : 0), loc)),
               true;
    }

    Operation *c = b.clone(op, map);
    for (unsigned round = 0; round < 8; ++round) {
      SmallVector<OpFoldResult> folded;
      if (failed(c->fold(folded)))
        break;
      if (folded.empty())
        continue; // changed in place (a constant moved to the right)
      if (folded.size() != c->getNumResults())
        break;
      bool inPlace = false;
      for (auto [fr, r] : llvm::zip(folded, c->getResults()))
        if (auto v = dyn_cast<Value>(fr); v == r)
          inPlace = true;
      if (inPlace)
        continue; // folded in-place: keep `c` alive and try folding again
      SmallVector<Value> vals;
      bool ok = true;
      for (auto [fr, r] : llvm::zip(folded, c->getResults())) {
        if (auto v = dyn_cast<Value>(fr)) {
          vals.push_back(v);
          continue;
        }
        auto attr = dyn_cast<IntegerAttr>(cast<Attribute>(fr));
        if (!attr || !isa<IntegerType>(r.getType())) {
          ok = false;
          break;
        }
        vals.push_back(constant(attr.getValue().zextOrTrunc(
                                    r.getType().getIntOrFloatBitWidth()),
                                loc));
      }
      if (ok) {
        for (auto [orig, v] : llvm::zip(op.getResults(), vals))
          env[orig] = untrackedUndefs.contains(v) ? LV() : LV::val(v);
        forget(c);
        c->erase();
        return true;
      }
      break;
    }
    if (c->getNumResults() == 1)
      if (Value v = simplerStep(c->getResult(0), loc)) {
        env[op.getResult(0)] = LV::val(v);
        if (c->use_empty()) {
          forget(c);
          c->erase();
        }
        return true;
      }
    for (auto [orig, r] : llvm::zip(op.getResults(), c->getResults()))
      env[orig] = LV::val(r);
    return true;
  }

  // --- Decisions ----------------------------------------------------------
  //
  // Selects are kept as ordered decision diagrams: along every path the
  // conditions (`atoms`) come in one order, and equal sides are one value. So
  // what is the same whichever way a decision went is recognized as such: some
  // virtual machines have junk decide which of two cache entries holds a
  // register, and write both back later.

  struct Decision {
    Value atom, hi, lo; // atom ? hi : lo; no atom: not a decision
  };
  DenseMap<Value, unsigned> atomOrder;
  std::map<std::pair<Block *, unsigned>, Value> atoms; // by number
  unsigned nextAtom = 0;
  DenseMap<std::tuple<Block *, void *, void *, void *>, Value> decisions;
  DenseMap<std::tuple<Block *, unsigned, uint64_t>, Value> smallConstants;

  void forgetDecision(Value gone) {
    if (atomOrder.erase(gone))
      atoms.erase({gone.getParentBlock(), numberOf(gone)});
  }
  void forgetDecisions() {
    decisions.clear();
    smallConstants.clear();
  }

  Value smallConstant(uint64_t k, unsigned width, Location loc) {
    Value &v = smallConstants[{b.getInsertionBlock(), width, k}];
    if (!v)
      v = constant(APInt(width, k), loc);
    return v;
  }

  /// The value that stands for the condition `v`.
  Value atomFor(Value v) {
    if (atomOrder.count(v))
      return v;
    Value &atom = atoms[{v.getParentBlock(), numberOf(v)}];
    if (!atom) {
      atom = v;
      atomOrder[v] = nextAtom++;
    }
    return atom;
  }

  bool isDecision(Value v) const {
    return v.getDefiningOp<arith::SelectOp>() != nullptr && !opaque.contains(v);
  }
  DenseMap<Value, Decision> exclusive; // atom ^ lo, with hi = !lo
  DenseSet<Value> opaque; // selects of data that are kept as they are

  struct DecisionSearch {
    unsigned budget;
  };
  /// What was decided before, by the numbers of condition and sides.
  DenseMap<std::tuple<unsigned, unsigned, unsigned>, Value> iteDone;
  DenseSet<Value> inIteDone;

  /// Answers that may be operations of their own hold in the block these are
  /// in, and as long as they are there.
  void forgetAnswers() {
    iteDone.clear();
    inIteDone.clear();
    twoValued.clear();
    bitsIn.bits.clear();
    decidedBits.bits.clear();
    expandedIn.clear();
  }
  Block *answersIn = nullptr;
  void checkAnswers() {
    if (std::exchange(answersIn, b.getInsertionBlock()) !=
        b.getInsertionBlock())
      forgetAnswers();
  }

  Value negated(Value v, DecisionSearch &search, Location loc) {
    return ite(v, smallConstant(0, 1, loc), smallConstant(1, 1, loc), search,
               loc);
  }

  Decision decisionOf(Value v, DecisionSearch &search, Location loc) {
    const bool bit = v.getType().isInteger(1);
    if (matchPattern(v, m_Constant()))
      return {};
    if (auto it = exclusive.find(v); it != exclusive.end())
      return it->second;
    if (isDecision(v)) {
      auto sel = v.getDefiningOp<arith::SelectOp>();
      Value c = sel.getCondition();
      if (c.getDefiningOp<arith::SelectOp>() || matchPattern(c, m_Constant()) ||
          isNegation(c)) {
        Value again = search.budget
                          ? ite(c, sel.getTrueValue(), sel.getFalseValue(),
                                search, loc)
                          : v;
        sel = again.getDefiningOp<arith::SelectOp>();
        if (!sel)
          return again == v ? Decision{} : decisionOf(again, search, loc);
        c = sel.getCondition();
        if (c.getDefiningOp<arith::SelectOp>() || isNegation(c))
          return {};
      }
      return {atomFor(c), sel.getTrueValue(), sel.getFalseValue()};
    }
    if (!bit)
      return {};
    if (Value of = isNegation(v)) {
      Decision inner = decisionOf(of, search, loc);
      if (inner.atom && (inner.hi != of && inner.lo != of))
        return {inner.atom, negated(inner.hi, search, loc),
                negated(inner.lo, search, loc)};
    }
    if (Value more = expanded(v, loc); more != v)
      return decisionOf(more, search, loc);
    return {atomFor(v), smallConstant(1, 1, loc), smallConstant(0, 1, loc)};
  }
  /// The decisions a condition is made of; `v`: it is one itself.
  Value expanded(Value v, Location loc) {
    if (auto it = expandedIn.find(v); it != expandedIn.end())
      return it->second;
    Value out = v;
    DecisionSearch search{512};
    Operation *def = v.getDefiningOp();
    if (isa_and_nonnull<arith::XOrIOp, arith::AndIOp, arith::OrIOp>(def)) {
      Value x = def->getOperand(0), y = def->getOperand(1);
      Value zero = smallConstant(0, 1, loc), one = smallConstant(1, 1, loc);
      out = isa<arith::AndIOp>(def)  ? ite(x, y, zero, search, loc)
            : isa<arith::OrIOp>(def) ? ite(x, one, y, search, loc)
                                     : ite(x, negated(y, search, loc), y,
                                           search, loc);
    } else if (auto slice = dyn_cast_or_null<mach::SliceOp>(def)) {
      BitInfo bit = decidedBit(slice.getInput(), slice.getOffset());
      if ((bit.known || bit.sym) && !sameValue(bit.sym, v))
        out = materializeBit(bit, loc);
    } else if (auto cmp = dyn_cast_or_null<arith::CmpIOp>(def)) {
      if (Value bit = decidedCompare(cmp.getPredicate(), cmp.getLhs(),
                                     cmp.getRhs(), loc))
        out = bit;
    }
    if (!search.budget)
      out = v; // too much
    note(Found::Expanded, keyOf(v));
    return expandedIn[v] = out;
  }
  DenseMap<Value, Value> expandedIn; // kept: see forget

  /// `x` as a constant, or one of two by the only bit of it that is unknown.
  Value fewValued(Value x, Location loc) {
    if (matchPattern(x, m_Constant()))
      return x;
    if (!isa<IntegerType>(x.getType()) || containsUntracked(x))
      return {};
    llvm::KnownBits known = knownBits(x);
    const unsigned w = known.getBitWidth();
    APInt open = ~(known.Zero | known.One);
    if (w > 64 || w == 1 || open.popcount() > 1)
      return {};
    const uint64_t base = known.One.getZExtValue();
    if (open.isZero())
      return smallConstant(base, w, loc);
    BitInfo bit = decidedBit(x, open.logBase2());
    if (bit.known)
      return smallConstant(*bit.known ? base | open.getZExtValue() : base, w,
                           loc);
    if (!bit.sym)
      return {};
    return makeSelect(materializeBit(bit, loc),
                      smallConstant(base | open.getZExtValue(), w, loc),
                      smallConstant(base, w, loc), loc);
  }

  /// A comparison with a constant of a value that is one of a few constants
  /// on each path to it.
  Value decidedCompare(arith::CmpIPredicate pred, Value x, Value y,
                       Location loc) {
    APInt k;
    if (!isa<IntegerType>(x.getType()) || !matchPattern(y, m_ConstantInt(&k)) ||
        k.getBitWidth() == 1 || k.getBitWidth() > 64)
      return {};
    std::function<Value(Value)> leaf = [&](Value side) -> Value {
      APInt one;
      if (matchPattern(side, m_ConstantInt(&one)))
        return smallConstant(arith::applyCmpPredicate(pred, one, k), 1, loc);
      Value few = fewValued(side, loc);
      if (!few)
        return {};
      return onSides(few, leaf, loc);
    };
    return onSides(x, leaf, loc);
  }
  /// x, if `v` is `!x`.
  static Value isNegation(Value v) {
    auto xo = v.getDefiningOp<arith::XOrIOp>();
    APInt k;
    if (!xo || !v.getType().isInteger(1) ||
        !matchPattern(xo.getRhs(), m_ConstantInt(&k)) || k.isZero())
      return {};
    return xo.getLhs();
  }

  Value decide(Value atom, Value hi, Value lo, Location loc) {
    if (sameValue(hi, lo))
      return hi;
    APInt h, l;
    const bool bits = hi.getType().isInteger(1) &&
                      matchPattern(hi, m_ConstantInt(&h)) &&
                      matchPattern(lo, m_ConstantInt(&l));
    if (bits && h.isOne())
      return atom;
    Value &out = decisions[{b.getInsertionBlock(), atom.getAsOpaquePointer(),
                            hi.getAsOpaquePointer(), lo.getAsOpaquePointer()}];
    if (out)
      return out;
    if (bits)
      return out = arith::XOrIOp::create(b, loc, atom,
                                         smallConstant(1, 1, loc));
    if (hi.getType().isInteger(1) && areOpposite(hi, lo)) {
      // SF != OF or the negation of that, as everyone knows them.
      Value other = isNegation(lo);
      out = arith::XOrIOp::create(b, loc, atom, other ? other : lo);
      if (other) {
        exclusive[out] = {atom, lo, hi};
        kept.insert(hi);
        kept.insert(lo);
        out = arith::XOrIOp::create(b, loc, out, smallConstant(1, 1, loc));
      }
      exclusive[out] = {atom, hi, lo};
      kept.insert(hi);
      kept.insert(lo);
      return out;
    }
    return out = arith::SelectOp::create(b, loc, atom, hi, lo);
  }

  Value ite(Value c, Value t, Value f, DecisionSearch &search, Location loc) {
    APInt k, kt, kf;
    if (matchPattern(c, m_ConstantInt(&k)))
      return k.isZero() ? f : t;
    if (sameValue(t, f))
      return t;
    if (matchPattern(t, m_ConstantInt(&kt)))
      t = smallConstant(kt.getLimitedValue(), kt.getBitWidth(), loc);
    if (matchPattern(f, m_ConstantInt(&kf)))
      f = smallConstant(kf.getLimitedValue(), kf.getBitWidth(), loc);
    if (t.getType().isInteger(1) && matchPattern(t, m_One()) &&
        matchPattern(f, m_Zero()))
      return c;
    const auto key = std::make_tuple(numberOf(c), numberOf(t), numberOf(f));
    if (auto it = iteDone.find(key); it != iteDone.end())
      return it->second;
    if (!search.budget)
      return arith::SelectOp::create(b, loc, c, t, f);
    --search.budget;
    Decision dc = decisionOf(c, search, loc), dt = decisionOf(t, search, loc),
             df = decisionOf(f, search, loc);
    Value top;
    for (const Decision *d : {&dc, &dt, &df})
      if (d->atom && (!top || atomOrder.lookup(d->atom) > atomOrder.lookup(top)))
        top = d->atom;
    auto side = [&](Value v, const Decision &d, bool hi) {
      return d.atom && d.atom == top ? (hi ? d.hi : d.lo) : v;
    };
    if (!top)
      return arith::SelectOp::create(b, loc, c, t, f);
    Value hi = ite(side(c, dc, true), side(t, dt, true), side(f, df, true),
                   search, loc),
          lo = ite(side(c, dc, false), side(t, dt, false), side(f, df, false),
                   search, loc);
    Value out = decide(top, hi, lo, loc);
    if (search.budget) { // else it may be less than it could be
      note(Found::Ite, std::get<0>(key), std::get<1>(key), std::get<2>(key));
      iteDone[key] = out;
      inIteDone.insert(out);
    }
    return out;
  }

  /// `c ? t : f`.
  Value makeSelect(Value c, Value t, Value f, Location loc) {
    APInt k;
    if (matchPattern(c, m_ConstantInt(&k)))
      return k.isZero() ? f : t;
    if (sameValue(t, f))
      return t;
    auto type = dyn_cast<IntegerType>(t.getType());
    if (!type || type.getWidth() > 64)
      return arith::SelectOp::create(b, loc, c, t, f);
    checkAnswers();
    // Data merges many times, and only now and then is the same on both sides.
    const bool few = hasFewValues(t) && hasFewValues(f);
    DecisionSearch search{few ? 4096u : 64u};
    Value out = ite(c, t, f, search, loc);
    if (search.budget || few)
      return out;
    out = arith::SelectOp::create(b, loc, c, t, f);
    opaque.insert(out);
    return out;
  }

  /// An operation on one value, done on what the decisions in it lead to.
  struct Sides {
    llvm::SmallDenseMap<void *, std::pair<Value, bool>, 8> done;
    unsigned budget = 1024;
  };
  /// The result, and whether its decisions are in the order of those of `v`.
  std::pair<Value, bool> onSides(Value v, llvm::function_ref<Value(Value)> op,
                                 Sides &sides, Location loc) {
    if (auto it = sides.done.find(v.getAsOpaquePointer());
        it != sides.done.end())
      return it->second;
    std::pair<Value, bool> out;
    if (!isDecision(v)) {
      out.first = op(v);
      out.second = out.first && matchPattern(out.first, m_Constant());
    } else {
      auto sel = v.getDefiningOp<arith::SelectOp>();
      if (!sides.budget)
        return {};
      --sides.budget;
      auto hi = onSides(sel.getTrueValue(), op, sides, loc);
      auto lo = hi.first ? onSides(sel.getFalseValue(), op, sides, loc) : hi;
      if (!lo.first)
        return {};
      out.second = hi.second && lo.second && atomOrder.count(sel.getCondition());
      out.first = out.second
                      ? decide(sel.getCondition(), hi.first, lo.first, loc)
                      : makeSelect(sel.getCondition(), hi.first, lo.first, loc);
    }
    if (out.first)
      sides.done[v.getAsOpaquePointer()] = out;
    return out;
  }
  Value onSides(Value v, llvm::function_ref<Value(Value)> op, Location loc) {
    Sides sides;
    return onSides(v, op, sides, loc).first;
  }

  /// `op` on a decision (or between one and a constant, or two whose sides
  /// are constants), as a decision.
  Value decided(Operation &op, IRMapping &map, Location loc) {
    auto type = op.getNumResults() == 1
                    ? dyn_cast<IntegerType>(op.getResult(0).getType())
                    : IntegerType();
    if (!type || type.getWidth() > 64)
      return {};
    const unsigned w = type.getWidth();
    if (isa<mach::SliceOp, arith::ExtUIOp, arith::TruncIOp, arith::ExtSIOp>(op)) {
      Value in = map.lookup(op.getOperand(0));
      const unsigned from = in.getType().getIntOrFloatBitWidth();
      if (!isDecision(in) || from > 64)
        return {};
      auto slice = dyn_cast<mach::SliceOp>(op);
      return onSides(
          in,
          [&](Value x) -> Value {
            APInt k;
            if (!matchPattern(x, m_ConstantInt(&k))) {
              IRMapping one;
              one.map(op.getOperand(0), x);
              if (w == 1 && slice) {
                BitInfo bit = decidedBit(x, slice.getOffset());
                if (bit.known || bit.sym)
                  return materializeBit(bit, loc);
              }
              return b.clone(op, one)->getResult(0);
            }
            return smallConstant((slice ? k.extractBits(w, slice.getOffset())
                                  : isa<arith::ExtSIOp>(op)
                                      ? k.sext(w)
                                      : k.zextOrTrunc(w))
                                     .getZExtValue(),
                                 w, loc);
          },
          loc);
    }
    auto cmp = dyn_cast<arith::CmpIOp>(op);
    if (!cmp && !isa<arith::AddIOp, arith::SubIOp, arith::XOrIOp, arith::AndIOp,
                     arith::OrIOp, arith::ShLIOp, arith::ShRUIOp>(op))
      return {};
    Value x = map.lookup(op.getOperand(0)), y = map.lookup(op.getOperand(1));
    if (!isDecision(x) && !isDecision(y))
      return {};
    const unsigned from = x.getType().getIntOrFloatBitWidth();
    if (cmp)
      if (Value v = decidedCompare(cmp.getPredicate(), x, y, loc))
        return v;
    if (from > 64 || !hasFewValues(x) || !hasFewValues(y))
      return {};
    return onSides(
        x,
        [&](Value p) -> Value {
          APInt kp;
          if (!matchPattern(p, m_ConstantInt(&kp)))
            return {};
          return onSides(
              y,
              [&](Value q) -> Value {
                APInt kq;
                if (!matchPattern(q, m_ConstantInt(&kq)))
                  return {};
                if (cmp)
                  return smallConstant(
                      arith::applyCmpPredicate(cmp.getPredicate(), kp, kq), 1,
                      loc);
                APInt out =
                    isa<arith::AddIOp>(op)   ? kp + kq
                    : isa<arith::SubIOp>(op) ? kp - kq
                    : isa<arith::XOrIOp>(op) ? kp ^ kq
                    : isa<arith::AndIOp>(op) ? kp & kq
                    : isa<arith::OrIOp>(op)  ? kp | kq
                    : kq.uge(from)           ? APInt(from, 0)
                    : isa<arith::ShLIOp>(op) ? kp.shl(kq)
                                             : kp.lshr(kq);
                return smallConstant(out.getZExtValue(), w, loc);
              },
              loc);
        },
        loc);
  }

  // --- Obfuscated steps of one variable ------------------------------------

  /// A sum of bitwise functions of `y` and constants: what `v` is, as code
  /// to evaluate for a value of y.
  struct Step {
    enum Op { Const, Var, Var2, And, Or, Xor, Add, Sub, Mul, Shl } op;
    uint64_t k = 0;
    unsigned a = 0, b = 0; // earlier steps
    bool bitwise = true;   // else a sum
  };
  static constexpr unsigned kMaxSteps = 24;

  /// `v` as sign * base + offset.
  struct Affine {
    Value base;
    bool negative = false;
    uint64_t offset = 0;
  };
  static Affine affineOf(Value v) {
    APInt k;
    if (auto add = v.getDefiningOp<arith::AddIOp>();
        add && matchPattern(add.getRhs(), m_ConstantInt(&k)))
      return {add.getLhs(), false, k.getZExtValue()};
    if (auto sub = v.getDefiningOp<arith::SubIOp>();
        sub && matchPattern(sub.getLhs(), m_ConstantInt(&k)))
      return {sub.getRhs(), true, k.getZExtValue()};
    return {v, false, 0};
  }

  /// Adds `v` as a function of `y` (and `z`); its index, or nullopt.
  std::optional<unsigned>
  addSteps(Value v, Value y, Value z, SmallVectorImpl<Step> &steps,
           llvm::SmallDenseMap<Value, unsigned, 16> &at) const {
    if (auto it = at.find(v); it != at.end())
      return it->second;
    if (steps.size() >= kMaxSteps)
      return std::nullopt;
    auto add = [&](Step step) {
      steps.push_back(step);
      return at[v] = steps.size() - 1;
    };
    // The limit is checked on the way in: a step comes after its operands'.
    auto within = [&](std::optional<unsigned> i) {
      return steps.size() <= kMaxSteps ? i : std::nullopt;
    };
    APInt k;
    if (sameValue(v, y))
      return add({Step::Var});
    if (sameValue(v, z))
      return add({Step::Var2});
    if (matchPattern(v, m_ConstantInt(&k)))
      return add({Step::Const, k.getZExtValue()});
    const uint64_t ones = ~0ull >> (64 - v.getType().getIntOrFloatBitWidth());
    // The complement of a sum is written as a difference.
    for (Value var : {y, z}) {
      if (!var)
        continue;
      Affine now = affineOf(v), of = affineOf(var);
      if (!sameValue(now.base, of.base) || now.negative == of.negative ||
          ((now.offset + of.offset) & ones) != ones)
        continue;
      unsigned x = add({var == y ? Step::Var : Step::Var2});
      steps.push_back({Step::Const, ones});
      return within(add({Step::Xor, 0, x, unsigned(steps.size() - 1)}));
    }
    Operation *def = v.getDefiningOp();
    if (!isa_and_nonnull<arith::AndIOp, arith::OrIOp, arith::XOrIOp,
                         arith::AddIOp, arith::SubIOp, arith::MulIOp,
                         arith::ShLIOp>(def))
      return std::nullopt;
    auto a = addSteps(def->getOperand(0), y, z, steps, at);
    if (!a)
      return std::nullopt;
    auto b2 = addSteps(def->getOperand(1), y, z, steps, at);
    if (!b2)
      return std::nullopt;
    const Step &l = steps[*a], &r = steps[*b2];
    const bool bitwise = l.bitwise && r.bitwise;
    if (isa<arith::AndIOp, arith::OrIOp>(def)) {
      if (!bitwise)
        return std::nullopt;
      return within(
          add({isa<arith::AndIOp>(def) ? Step::And : Step::Or, 0, *a, *b2}));
    }
    if (isa<arith::XOrIOp>(def)) {
      // ~x is -x - 1 of a sum, too.
      if (!bitwise && !(l.op == Step::Const && l.k == ones) &&
          !(r.op == Step::Const && r.k == ones))
        return std::nullopt;
      return within(add({Step::Xor, 0, *a, *b2, bitwise}));
    }
    if (isa<arith::MulIOp>(def) && l.op != Step::Const && r.op != Step::Const)
      return std::nullopt;
    if (isa<arith::ShLIOp>(def) && r.op != Step::Const)
      return std::nullopt;
    Step::Op op = isa<arith::AddIOp>(def)   ? Step::Add
                  : isa<arith::SubIOp>(def) ? Step::Sub
                  : isa<arith::MulIOp>(def) ? Step::Mul
                                            : Step::Shl;
    return within(add({op, 0, *a, *b2, false}));
  }

  static uint64_t evaluate(ArrayRef<Step> steps, uint64_t y, uint64_t ones,
                           uint64_t z = 0) {
    SmallVector<uint64_t, kMaxSteps + 4> val(steps.size());
    for (auto [i, s] : llvm::enumerate(steps)) {
      uint64_t a = val[s.a], c = val[s.b], r = 0;
      switch (s.op) {
      case Step::Const: r = s.k; break;
      case Step::Var: r = y; break;
      case Step::Var2: r = z; break;
      case Step::And: r = a & c; break;
      case Step::Or: r = a | c; break;
      case Step::Xor: r = a ^ c; break;
      case Step::Add: r = a + c; break;
      case Step::Sub: r = a - c; break;
      case Step::Mul: r = a * c; break;
      case Step::Shl: r = c < 64 ? a << c : 0; break;
      }
      val[i] = r & ones;
    }
    return val[steps.size() - 1];
  }

  /// `v` as one operation on a value it is computed from and a constant, or
  /// a constant, if it is written in a longer way (`(x ^ k) + 2 * (x & k)` is
  /// `x + k`). Sums of bitwise functions of x and constants are sums over the
  /// bits of x, so two of them are equal for every x if they are for 0 and
  /// for each single bit.
  Value simplerStep(Value v, Location loc, unsigned depth = 0) {
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!type || type.getWidth() < 8 || type.getWidth() > 64 ||
        !isa_and_nonnull<arith::AndIOp, arith::OrIOp, arith::XOrIOp,
                         arith::AddIOp, arith::SubIOp>(v.getDefiningOp()))
      return {};
    const unsigned w = type.getWidth();
    const uint64_t ones = ~0ull >> (64 - w);
    SmallVector<Value, 16> bases{v};
    for (unsigned i = 0; i < bases.size() && bases.size() < 12; ++i)
      if (Operation *def = bases[i].getDefiningOp();
          isa_and_nonnull<arith::AndIOp, arith::OrIOp, arith::XOrIOp,
                          arith::AddIOp, arith::SubIOp, arith::MulIOp,
                          arith::ShLIOp>(def))
        for (Value o : def->getOperands())
          if (!matchPattern(o, m_Constant()) &&
              llvm::none_of(bases, [&](Value x) { return sameValue(x, o); }))
            bases.push_back(o);
    // The deepest first: the shortest result.
    for (Value y : llvm::reverse(ArrayRef(bases).drop_front())) {
      SmallVector<Step, kMaxSteps + 1> steps;
      llvm::SmallDenseMap<Value, unsigned, 16> at;
      if (!addSteps(v, y, Value(), steps, at))
        continue;
      if (steps.size() <= 3 && steps.back().op != Step::Sub)
        continue; // as short already
      const uint64_t zero = evaluate(steps, 0, ones),
                     all = evaluate(steps, ones, ones);
      auto holds = [&](auto fn) {
        for (unsigned bit = 0; bit < w; ++bit)
          if (evaluate(steps, 1ull << bit, ones) != (fn(1ull << bit) & ones))
            return false;
        return (fn(uint64_t(0)) & ones) == zero && (fn(ones) & ones) == all;
      };
      auto k = [&](uint64_t value) { return constant(APInt(w, value), loc); };
      if (holds([&](uint64_t) { return zero; }))
        return k(zero);
      if (holds([&](uint64_t x) { return x + zero; })) {
        uint64_t sum = zero;
        APInt more;
        if (auto add = y.getDefiningOp<arith::AddIOp>();
            add && matchPattern(add.getRhs(), m_ConstantInt(&more))) {
          y = add.getLhs();
          sum = (sum + more.getZExtValue()) & ones;
        }
        return sum ? Value(arith::AddIOp::create(b, loc, y, k(sum))) : y;
      }
      if (steps.size() <= 3)
        continue;
      if (holds([&](uint64_t x) { return zero - x; }))
        return arith::SubIOp::create(b, loc, k(zero), y);
      if (holds([&](uint64_t x) { return x ^ zero; }))
        return arith::XOrIOp::create(b, loc, y, k(zero));
      if (holds([&](uint64_t x) { return x & all; }))
        return arith::AndIOp::create(b, loc, y, k(all));
      if (holds([&](uint64_t x) { return x | zero; }))
        return arith::OrIOp::create(b, loc, y, k(zero));
    }
    // One operation on two values (`(x | y) + (x & y)` is `x + y`): the same
    // with the four ways to set a bit of each.
    for (unsigned i = 1; i < bases.size(); ++i)
      for (unsigned j = i + 1; j < bases.size(); ++j) {
        Value x = bases[i], y = bases[j];
        SmallVector<Step, kMaxSteps + 1> steps;
        llvm::SmallDenseMap<Value, unsigned, 16> at;
        if (!addSteps(v, x, y, steps, at) || steps.size() <= 3)
          continue;
        auto holds = [&](auto fn) {
          if (evaluate(steps, 0, ones, 0) != (fn(uint64_t(0), uint64_t(0)) & ones))
            return false;
          for (unsigned bit = 0; bit < w; ++bit)
            for (unsigned set = 1; set < 4; ++set) {
              uint64_t one = set & 1 ? 1ull << bit : 0,
                       two = set & 2 ? 1ull << bit : 0;
              if (evaluate(steps, one, ones, two) != (fn(one, two) & ones))
                return false;
            }
          return true;
        };
        Value out;
        if (holds([](uint64_t p, uint64_t q) { return p + q; }))
          out = arith::AddIOp::create(b, loc, x, y);
        else if (holds([](uint64_t p, uint64_t q) { return p - q; }))
          out = arith::SubIOp::create(b, loc, x, y);
        else if (holds([](uint64_t p, uint64_t q) { return q - p; }))
          out = arith::SubIOp::create(b, loc, y, x);
        else if (holds([](uint64_t p, uint64_t q) { return p ^ q; }))
          out = arith::XOrIOp::create(b, loc, x, y);
        else if (holds([](uint64_t p, uint64_t q) { return p & q; }))
          out = arith::AndIOp::create(b, loc, x, y);
        else if (holds([](uint64_t p, uint64_t q) { return p | q; }))
          out = arith::OrIOp::create(b, loc, x, y);
        else
          continue;
        Value again = depth < 4 ? simplerStep(out, loc, depth + 1) : Value();
        return again ? again : out;
      }
    return {};
  }

  /// Whether the byte of the stack at entry sp + `off`, of which `m` has
  /// nothing, was not written since the function was entered.
  bool neverWritten(const Memory &m, int64_t off) const {
    return off < int64_t(arch->pointerBytes) && !m.externalCall &&
           !m.stackEscaped;
  }
  /// A byte `m` has nothing of that readStack has a value for.
  bool readable(const Memory &m, int64_t off) const {
    return inMemory(m, off) || neverWritten(m, off);
  }
  /// Its value before any store to it.
  std::map<int64_t, Value> unwrittenBytes;
  Value unwritten(int64_t off, Location loc) {
    Value &v = unwrittenBytes[off];
    if (!v) {
      OpBuilder::InsertionGuard g(b);
      b.setInsertionPointToStart(entrySp.getParentBlock());
      v = mach::UndefOp::create(b, loc, b.getI8Type());
    }
    return v;
  }

  /// `n` bytes of the stack at entry sp + `off`, rebuilt from the values
  /// the stores left there (slices of them, concatenated low bytes first).
  /// For bytes in the caller's frame (`off >= pointerBytes`) or bytes that
  /// escaped into an external call (`m.stackEscaped && off >= m.escapedFloor`),
  /// missing bytes are loaded directly from `m.token`.
  std::optional<LV> readStack(const Memory &m, int64_t off, unsigned n,
                              Type type, Location loc, Operation *at) {
    auto canLoadFromToken = [&](int64_t o) {
      return o >= int64_t(arch->pointerBytes) ||
             (m.stackEscaped && o >= m.escapedFloor);
    };
    bool anyPresent = false;
    bool allCanLoad = true;
    for (unsigned i = 0; i < n; ++i) {
      int64_t o = off + int64_t(i);
      if (m.bytes.count(o))
        anyPresent = true;
      else if (!canLoadFromToken(o))
        allCanLoad = false;
    }
    if (!anyPresent && allCanLoad) {
      if (diamondDepth > 0 && !m.pendingStores.empty())
        return std::nullopt;
      Value addr = materializeStackAddr(off, 1, loc);
      return LV::val(mach::LoadOp::create(b, loc, type, m.token, addr));
    }
    SmallVector<Byte> raw;
    for (unsigned i = 0; i < n; ++i) {
      int64_t o = off + int64_t(i);
      auto it = m.bytes.find(o);
      if (it == m.bytes.end()) {
        if (canLoadFromToken(o)) {
          if (diamondDepth > 0 && !m.pendingStores.empty())
            return std::nullopt;
          Value addr = materializeStackAddr(o, 1, loc);
          Value bv = mach::LoadOp::create(b, loc, b.getI8Type(), m.token, addr);
          raw.push_back(Byte{bv, std::nullopt, 0, 0, 0, false});
          continue;
        }
        // Never written: whatever is there, the same each time it is read
        // (until a callee may have written there).
        raw.push_back(neverWritten(m, o) ? Byte{unwritten(o, loc), std::nullopt,
                                                0, 0, 0, false}
                                         : Byte{});
        continue;
      }
      raw.push_back(it->second);
    }
    return compose(raw, type, loc);
  }

  /// `n` bytes at the constant address `at` outside the stack, if known:
  /// read-only image bytes, bytes a store left there, or (with assumptions)
  /// writable image bytes no store wrote yet. Else nullopt: the caller
  /// emits a load from the memory token, which every store went to.
  std::optional<LV> readGlobal(const Memory &m, uint64_t at, unsigned n,
                               Type type, Location loc) {
    bool stored = false;
    for (unsigned i = 0; i < n && !stored; ++i)
      stored = m.globals.count(at + i);
    if (!stored) {
      ArrayRef<uint8_t> ro = image.readOnlyBytes(at, n);
      if (ro.size() == n) {
        APInt v(n * 8, 0);
        for (unsigned i = 0; i < n; ++i)
          v.insertBits(APInt(8, ro[i]), 8 * i);
        return LV::val(constant(v, loc));
      }
    }
    SmallVector<Byte> raw;
    SmallVector<std::pair<uint64_t, uint8_t>> assumed;
    for (unsigned i = 0; i < n; ++i) {
      if (auto it = m.globals.find(at + i); it != m.globals.end()) {
        raw.push_back(it->second);
        continue;
      }
      ArrayRef<uint8_t> init = image.readOnlyBytes(at + i, 1);
      if (init.empty()) {
        bool allowMapped =
            assume &&
            (image.isExecutable(at + i) || isLoaderHeap(at + i) ||
             (!m.unknownStore && (!m.externalCall || image.isSnapshot())));
        if (!allowMapped && assume && !m.unknownStore && isMachineData(at + i)) {
          assumedKeptByCalls.insert(at + i);
          allowMapped = true;
        }
        if (!allowMapped)
          return std::nullopt;
        init = image.mappedBytes(at + i, 1);
        if (init.size() != 1)
          return std::nullopt;
        assumed.push_back({at + i, init[0]});
      }
      raw.push_back(
          Byte{constant(APInt(8, init[0]), loc), std::nullopt, 0, 0, 0, false});
    }
    for (auto [a, v] : assumed)
      if (stats.assumptions.try_emplace(a, v).second)
        assumedInOrder.push_back(a);
    return compose(raw, type, loc);
  }

  /// A value of `type` from bytes (low byte first): slices of the values
  /// they came from, concatenated; untracked if any byte is not a value
  /// (a stack address or caller return address read back whole is preserved).
  std::optional<LV> compose(ArrayRef<Byte> raw, Type type, Location loc) {
    unsigned n = raw.size();
    // A stack address or return address read back whole; anything else mixed
    // with stack/return/untracked bytes is untracked.
    if (llvm::any_of(raw, [](const Byte &x) { return !x.v || x.stackOff; })) {
      if (n == arch->pointerBytes && raw[0].retAddr &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().retAddr && e.value().idx == e.index();
          }))
        return LV::retAddr();
      if (n == arch->pointerBytes && raw[0].stackOff && raw[0].stackScale == 2 &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().stackScale == 2 &&
                   e.value().stackOff == raw[0].stackOff &&
                   e.value().stackOff2 == raw[0].stackOff2 &&
                   e.value().v == raw[0].v && e.value().idx == e.index();
          }))
        return LV::stackSelect(raw[0].v, *raw[0].stackOff, raw[0].stackOff2);
      if (n == arch->pointerBytes && raw[0].stackOff &&
          raw[0].stackScale != 2 &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().stackOff == raw[0].stackOff &&
                   e.value().stackScale == raw[0].stackScale &&
                   e.value().idx == e.index();
          }))
        return LV::stack(*raw[0].stackOff, raw[0].stackScale);
      if (llvm::any_of(raw, [](const Byte &x) {
            return x.stackOff ? x.stackScale == 2 : !x.v;
          }))
        return LV();
    }
    // Parts of a stack address are read as bits of it.
    std::map<std::pair<int64_t, int>, Value> addresses;
    SmallVector<std::pair<Value, unsigned>> bytes;
    for (const Byte &x : raw) {
      Value v = x.v;
      if (x.stackOff) {
        Value &bits = addresses[{*x.stackOff, x.stackScale}];
        if (!bits)
          bits = stackBits(*x.stackOff, x.stackScale, loc);
        v = bits;
      }
      bytes.push_back({v, x.idx});
    }
    SmallVector<Value> parts;
    for (unsigned i = 0; i < n;) {
      Value v = bytes[i].first;
      unsigned first = bytes[i].second, len = 1;
      while (i + len < n && bytes[i + len].first == v &&
             bytes[i + len].second == first + len)
        ++len;
      unsigned vw = v.getType().getIntOrFloatBitWidth();
      Value piece = v;
      if (first != 0 || len * 8 != vw) {
        APInt k;
        if (matchPattern(v, m_ConstantInt(&k)))
          piece = constant(k.extractBits(len * 8, first * 8), loc);
        else
          piece = mach::SliceOp::create(b, loc, b.getIntegerType(len * 8), v,
                                        first * 8);
      }
      parts.push_back(piece);
      i += len;
    }
    if (parts.size() == 1)
      return LV::val(parts[0]);
    // All constant: one constant.
    APInt all(n * 8, 0);
    unsigned pos = 0;
    bool allConst = true;
    for (Value p : parts) {
      APInt k;
      if (!matchPattern(p, m_ConstantInt(&k))) {
        allConst = false;
        break;
      }
      all.insertBits(k, pos);
      pos += k.getBitWidth();
    }
    if (allConst)
      return LV::val(constant(all, loc));
    return LV::val(mach::ConcatOp::create(b, loc, type, parts).getResult());
  }

  std::set<uint64_t> calleesUsed;
  std::optional<func::FuncOp> liftCallee(uint64_t addr) {
    if (calleesUsed.insert(addr).second)
      ++stats.callees;
    if (auto it = lifted.find(addr); it != lifted.end())
      return it->second;
    x86::LiftOptions lo;
    lo.stubUntranslatable = true;
    auto f = x86::liftFunctionResolved(
        *callees, image, addr, llvm::formatv("callee_{0:x}", addr).str(), lo,
        opts.resolve);
    if (failed(f))
      return std::nullopt;
    PassManager pm(b.getContext(), func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addPass(createCanonicalizerPass());
    (void)pm.run(*f);
    lifted[addr] = *f;
    return *f;
  }

  std::optional<func::FuncOp> liftFragment(uint64_t addr, bool down) {
    return liftFragmentOf(code, image, addr, down);
  }
  /// The fragment at `addr`, from the code the evaluation stored there if it
  /// stored constant bytes there (a trampoline it builds), else the image's.
  std::optional<func::FuncOp> liftFragment(uint64_t addr, bool down,
                                           const LV &mem) {
    std::vector<uint8_t> bytes;
    if (mem.kind == LV::Mem)
      for (uint64_t a = addr; bytes.size() < 4096; ++a) {
        auto it = mem.mem->globals.find(a);
        auto c = it == mem.mem->globals.end() ? std::nullopt
                                              : constOf(it->second);
        if (!c)
          break;
        bytes.push_back(*c);
      }
    if (bytes.empty())
      return liftFragment(addr, down);
    return liftWrittenFragment(code, image, addr, down, std::move(bytes));
  }

  /// Whether the image's function at `addr` is a small leaf: no calls or
  /// indirect jumps (but returns), at most kSmallLeafOps lifted operations.
  /// Called outside virtual code, it is evaluated inline like code of the
  /// function itself (the helpers of a protector's VM entry and exit), not
  /// emitted as a call that would lose what is known of memory.
  /// Whether `addr` is in the section of the function devirtualized: the
  /// program's code, which a known function there is part of. Functions in
  /// other sections are the protector's (a VM entered per instruction calls
  /// its allocator's slow path only in some runs): evaluated, not called.
  bool besideRoot(uint64_t addr) const {
    return image.segmentFor(addr) == image.segmentFor(rootEntry);
  }
  bool isSmallLeaf(uint64_t addr) {
    if (auto it = smallLeaves.find(addr); it != smallLeaves.end())
      return it->second;
    bool &small = smallLeaves[addr];
    x86::LiftOptions lo;
    lo.maxBlocks = 64;
    auto f = x86::liftFunction(*code.module, image, addr,
                               llvm::formatv("leaf_{0:x}", addr).str(), lo);
    if (failed(f))
      return small = false;
    unsigned ops = 0;
    bool leaf = true;
    f->walk([&](Operation *op) {
      ++ops;
      leaf &= !isa<mach::CallOp, mach::JumpIndirectOp>(op);
    });
    return small = leaf && ops <= kSmallLeafOps;
  }
  static constexpr unsigned kSmallLeafOps = 400;
  std::map<uint64_t, bool> smallLeaves;
};

struct StripVMPass : PassWrapper<StripVMPass, OperationPass<>> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(StripVMPass)
  StringRef getArgument() const override { return "vm-strip"; }
  StringRef getDescription() const override {
    return "Erase the vm dialect's records of recovered virtual machines";
  }
  void runOnOperation() override {
    SmallVector<Operation *> dead;
    getOperation()->walk([&](Operation *op) {
      if (isa<EnterOp, InsnOp, ExitOp>(op))
        dead.push_back(op);
    });
    for (Operation *op : dead)
      op->erase();
  }
};

} // namespace

namespace {

/// Erases `rdtsc` whose result nothing uses (junk between handlers, seeds
/// of decisions that turned out constant): reading the counter changes no
/// state.
void eraseDeadTimeReads(func::FuncOp fn) {
  for (bool changed = true; changed;) {
    changed = false;
    PassManager pm(fn.getContext(), func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    (void)pm.run(fn);
    fn.walk([&](mach::OpaqueOp op) {
      if (op.getKind() == "rdtsc" && op->use_empty()) {
        op->erase();
        changed = true;
      }
    });
  }
}

LogicalResult attempt(func::FuncOp fn, const BinaryImage &image,
                      const DevirtualizeOptions &options,
                      DevirtualizeStats &stats, const common::ArchInfo *arch,
                      uint64_t entryAddr, bool assume, bool flat,
                      LiftedCode &code, LoopPlan *plan, bool &unrolled) {
  OpBuilder mb(fn);
  auto out = func::FuncOp::create(mb, fn.getLoc(),
                                  (fn.getName() + ".devirt").str(),
                                  fn.getFunctionType());
  Block *entry = out.addEntryBlock();
  OpBuilder b = OpBuilder::atBlockEnd(entry);
  SmallVector<LV> args;
  for (BlockArgument a : entry->getArguments()) {
    unsigned i = a.getArgNumber();
    if (i == arch->spIdx) {
      args.push_back(LV::stack(0));
    } else if (i == arch->memIdx) {
      auto m = std::make_shared<Memory>();
      m->token = a;
      // The caller's return address sits at [entry_sp + 0 .. pointerBytes - 1].
      if (arch->callPushBytes == arch->pointerBytes) {
        for (unsigned j = 0; j < arch->pointerBytes; ++j)
          m->bytes[int64_t(j)] = Byte{Value(), std::nullopt, 0, 0, j, true};
      }
      args.push_back(LV::memory(m));
    } else {
      args.push_back(LV::val(a));
    }
  }
  Evaluator ev(image, arch, options, stats, b,
               entry->getArgument(arch->spIdx),
               entry->getArgument(arch->memIdx), assume, flat, code, plan);
  bool ok = ev.runTop(fn, out, args, entryAddr);
  unrolled = ev.unrolled;
  auto giveUp = [&](const std::string &why) {
    stats.failure = why;
    out.erase();
    return failure();
  };
  if (!ok) {
    bool dispatches = false;
    fn.walk([&](cf::SwitchOp sw) {
      dispatches |= Evaluator::isDispatch(sw.getFlag());
    });
    if (!stats.interpreters && dispatches)
      return giveUp("this function is the interpreter itself (" + ev.failure +
                    "): it dispatches on bytecode it is given, so there is "
                    "no fixed program to recover; devirtualize a function "
                    "that calls it with constant bytecode (see its xrefs)");
    return giveUp(ev.failure);
  }
  if (!stats.interpreters && ev.wideDispatches.size() > 1) {
    stats.interpreters = 1;
    stats.insns = ev.wideDispatches.size();
  }
  if (!stats.interpreters)
    return giveUp("no interpreter run (no dispatch over fetched bytecode)");
  // What is assumed of initial memory must hold where virtual calls enter the
  // function again, and what another one assumes where it is called; that is
  // assumed here, too, unless it was stored.
  bool changed = false;
  if (auto own = ev.calls.find(0); own != ev.calls.end())
    for (auto [at, was] : stats.assumptions)
      changed |= !ev.holdsAtCalls(own->second, at, was);
  if (plan)
    for (const LoopPlan::Callee &c : plan->callees) {
      auto of = ev.calls.find(c.entry.function);
      if (of == ev.calls.end())
        continue;
      for (auto [at, was] : c.assumptions) {
        changed |= !ev.holdsAtCalls(of->second, at, was);
        if (!of->second.stored.count(at))
          stats.assumptions.try_emplace(at, was);
      }
    }
  if (changed)
    return giveUp("a recursion of virtual code that changes memory the "
                  "evaluation takes to hold its initial value");
  ev.recordEnvAssumptions();
  if (plan)
    for (const LoopPlan::Callee &c : plan->callees)
      if (ev.calls.count(c.entry.function))
        for (const std::string &one : c.envAssumptions)
          if (!llvm::is_contained(stats.envAssumptions, one))
            stats.envAssumptions.push_back(one);
  fn.getBody().dropAllReferences();
  fn.getBody().getBlocks().clear();
  fn.getBody().takeBody(out.getBody());
  out.erase();
  return success();
}

/// What the evaluated function `fn` (at `addr`) does, for calls of it. Its
/// calls of itself are taken to do the same: by induction over their depth.
CallSummary summarize(func::FuncOp fn, uint64_t addr,
                      const common::ArchInfo *arch, const BinaryImage &image) {
  eraseDeadTimeReads(fn);
  Value sp = fn.getArgument(arch->spIdx);
  auto inFrame = [&](Value at) {
    auto add = at.getDefiningOp<arith::AddIOp>();
    APInt k;
    return add && add.getLhs() == sp &&
           matchPattern(add.getRhs(), m_ConstantInt(&k)) && k.isNegative();
  };
  auto ofItself = [&](Operation *op) -> mach::CallOp {
    auto call = dyn_cast_or_null<mach::CallOp>(op);
    APInt to;
    return call && matchPattern(call.getTarget(), m_ConstantInt(&to)) &&
                   to == addr
               ? call
               : mach::CallOp();
  };
  // An API that uses no memory of the program (nor sets what the evaluation
  // follows across calls).
  auto harmless = [&](StringRef name) {
    return importSummary(name, arch->pointerBytes).pure &&
           !name.ends_with("lsSetValue");
  };
  auto ofPureImport = [&](mach::CallOp call) {
    APInt to;
    if (auto ld = call.getTarget().getDefiningOp<mach::LoadOp>()) {
      if (!matchPattern(ld.getAddr(), m_ConstantInt(&to)))
        return false;
      auto name = image.importAt(to.getZExtValue());
      return name && harmless(*name);
    }
    if (!matchPattern(call.getTarget(), m_ConstantInt(&to)))
      return false;
    auto it = image.importThunks().find(to.getZExtValue());
    return it != image.importThunks().end() && harmless(it->second);
  };
  auto global = [&](Value at) -> std::optional<uint64_t> {
    APInt k;
    if (!matchPattern(at, m_ConstantInt(&k)) ||
        image.mappedBytes(k.getZExtValue(), 1).empty())
      return std::nullopt;
    return k.getZExtValue();
  };
  CallSummary out;
  // Whether `v`, stored to a global, may be computed from the stack pointer.
  // Notes the arguments it may be computed from: all, if it was in memory.
  auto usesStack = [&](Value v) {
    SmallVector<Value> work{v};
    DenseSet<Value> seen;
    while (!work.empty()) {
      Value x = work.pop_back_val();
      if (x == sp ||
          (isa<BlockArgument>(x) && x.getParentBlock() != &fn.front()))
        return true;
      if (!seen.insert(x).second)
        continue;
      Operation *def = x.getDefiningOp();
      if (!def) {
        out.leaks.insert(cast<BlockArgument>(x).getArgNumber());
        continue;
      }
      if (llvm::any_of(def->getOperands(), [](Value o) {
            return isa<mach::MemType>(o.getType());
          }))
        for (unsigned i = 0; i < fn.getNumArguments(); ++i)
          if (i != arch->spIdx && i != arch->memIdx)
            out.leaks.insert(i);
      for (Value o : def->getOperands())
        if (!isa<mach::MemType>(o.getType()))
          work.push_back(o);
    }
    return false;
  };
  out.pure = out.confined = true;
  for (unsigned i = 0; i < fn.getNumArguments(); ++i)
    if (i != arch->spIdx && i != arch->memIdx)
      out.preserved.insert(i);
  auto uses = [&](Value addr) {
    const bool own = inFrame(addr);
    out.pure &= own;
    out.confined &= own || global(addr);
    return !own;
  };
  fn.walk([&](Operation *op) {
    if (auto call = dyn_cast<mach::CallOp>(op)) {
      if (!ofItself(op) && !ofPureImport(call))
        out.pure = out.confined = false;
    } else if (auto st = dyn_cast<mach::StoreOp>(op)) {
      if (uses(st.getAddr()) && out.confined) {
        const unsigned n =
            st.getValue().getType().getIntOrFloatBitWidth() / 8;
        for (unsigned i = 0; i < n; ++i)
          out.writes.insert(*global(st.getAddr()) + i);
        out.confined &= !usesStack(st.getValue());
      }
    } else if (auto ld = dyn_cast<mach::LoadOp>(op)) {
      uses(ld.getAddr());
    } else if (isa<mach::OpaqueOp>(op))
      out.pure = out.confined = false;
    else if (auto ret = dyn_cast<func::ReturnOp>(op))
      for (unsigned i = 0; i < ret.getNumOperands(); ++i) {
        Value v = ret.getOperand(i), arg = fn.getArgument(i);
        auto call = ofItself(v.getDefiningOp());
        if (v != arg && !(call && v == call.getResult(i) &&
                          call.getArgs()[i] == arg))
          out.preserved.erase(i);
      }
  });
  if (out.pure || !out.confined) {
    out.confined = false;
    out.writes.clear();
    out.leaks.clear();
  }
  for (BlockArgument a : fn.getArguments()) {
    unsigned i = a.getArgNumber();
    bool read = false;
    for (OpOperand &use : a.getUses()) {
      auto call = ofItself(use.getOwner());
      bool handedOn = call && use.getOperandNumber() != 0 &&
                      call.getArgs()[i] == a &&
                      llvm::count(call->getOperands(), Value(a)) == 1;
      // Callers keep what it preserves.
      bool returned = isa<func::ReturnOp>(use.getOwner()) &&
                      use.getOperandNumber() == i && out.preserved.count(i);
      read |= !handedOn && !returned;
    }
    if (!read)
      out.unread.insert(i);
  }
  return out;
}

/// Where functions may start, to find the one some virtual code belongs to:
/// the known functions, and near `from` code after padding (the functions of
/// a protected program often have nothing else that names them).
std::vector<uint64_t> functionStarts(const BinaryImage &image, uint64_t from) {
  constexpr uint64_t kNear = 0x10000;
  constexpr unsigned kMost = 512;
  std::vector<uint64_t> out;
  auto near = [&](uint64_t at) { return at + kNear >= from && at < from + kNear; };
  for (uint64_t at : image.functions())
    if (near(at))
      out.push_back(at);
  for (uint64_t at = (from - std::min(from, kNear)) & ~uint64_t(15);
       at < from + kNear; at += 16) {
    auto bytes = image.mappedBytes(at - 1, 2);
    if (bytes.size() != 2 || !image.isExecutable(at) || bytes[0] != 0xCC)
      continue;
    // call, jmp or push: the ways into a virtual machine
    if (bytes[1] == 0xE8 || bytes[1] == 0xE9 || bytes[1] == 0x68)
      out.push_back(at);
  }
  llvm::sort(out, [&](uint64_t a, uint64_t b) {
    auto far = [&](uint64_t at) { return at > from ? at - from : from - at; };
    return std::make_pair(far(a), a) < std::make_pair(far(b), b);
  });
  out.erase(std::unique(out.begin(), out.end()), out.end());
  if (out.size() > kMost)
    out.resize(kMost);
  return out;
}

} // namespace

LogicalResult vm::devirtualize(func::FuncOp fn, const BinaryImage &image,
                               const DevirtualizeOptions &options,
                               DevirtualizeStats &stats) {
  MLIRContext *ctx = fn.getContext();
  ctx->loadDialect<VMDialect>();
  const common::ArchInfo *arch = common::archOf(fn);
  if (!arch || fn.getBody().empty()) {
    stats.failure = "not a lifted function";
    return failure();
  }
  uint64_t entryAddr = 0;
  if (auto e = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"))
    entryAddr = e.getValue().getZExtValue();

  // Canonicalize a private clone of `fn` so dead junk and identical diamond
  // arms collapse before evaluation without modifying `fn` on failure.
  OwningOpRef<ModuleOp> tmpMod = ModuleOp::create(fn.getLoc());
  func::FuncOp workFn = cast<func::FuncOp>(
      OpBuilder::atBlockEnd(tmpMod->getBody()).clone(*fn.getOperation()));
  {
    PassManager pm(ctx, func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addPass(createCanonicalizerPass());
    (void)pm.run(workFn);
    eraseOverwrittenStores(workFn, /*based=*/true);
  }

  // Exact first; then, if allowed, with writable memory read before it is
  // written holding its initial value (stated in stats.assumptions). Each with
  // calls evaluated as calls, through their resolved lifts, and then flat: a
  // call only pushes its return address and jumps, and every `ret` goes where
  // the popped value says (virtual machines whose entry is a call that never
  // returns).
  DevirtualizeStats best;
  LiftedCode code;
  code.module = ModuleOp::create(UnknownLoc::get(ctx));
  const bool trace = getenv("KRAFTWERK_VM_TRACE");
  // Entry points of functions, by address (none: no virtual machine there).
  std::map<uint64_t, std::optional<EntryPoint>> entries;
  auto fragment = [&](uint64_t addr) -> std::optional<func::FuncOp> {
    auto f = liftFragmentOf(code, image, addr);
    if (!f)
      return std::nullopt;
    return cast<func::FuncOp>(
        OpBuilder::atBlockEnd(tmpMod->getBody()).clone(*f->getOperation()));
  };
  auto entryPointOf = [&](uint64_t addr, bool assume) {
    auto [it, fresh] = entries.try_emplace(addr);
    if (!fresh)
      return it->second;
    DevirtualizeOptions few = options;
    few.maxEvaluated = 20'000;
    DevirtualizeStats probing;
    LoopPlan plan;
    plan.probe = true;
    bool unrolled = false;
    if (auto f = fragment(addr)) {
      (void)attempt(*f, image, few, probing, arch, addr, assume, /*flat=*/true,
                    code, &plan, unrolled);
      it->second = plan.own;
      if (trace)
        llvm::errs() << "vm-probe " << llvm::utohexstr(addr) << ": "
                     << probing.evaluated << " ops, "
                     << (plan.own ? "enters a virtual machine at data " +
                                        llvm::utohexstr(plan.own->data)
                                  : probing.failure)
                     << "\n";
      f->erase();
    }
    return it->second;
  };
  uint64_t inRounds = 0; // operations, of all attempts and callees
  // Loops are unrolled; where a branch on input data repeats they are kept.
  // Recursive virtual code becomes calls, if a function starts with it.
  std::function<bool(func::FuncOp, uint64_t, bool, bool, LoopPlan *,
                     DevirtualizeStats &, unsigned)>
      evaluate = [&](func::FuncOp f, uint64_t addr, bool assume, bool flat,
                     LoopPlan *given, DevirtualizeStats &stats,
                     unsigned depth) {
        // `f` is kept until the result is known to hold.
        func::FuncOp result;
        DevirtualizeOptions limits = options;
        // For tests: other limits to begin with.
        if (const char *given = getenv("KRAFTWERK_VM_EVALUATED"))
          limits.maxUnrolled = limits.maxEvaluated =
              std::max(1ull, strtoull(given, nullptr, 10));
        // And to see how far a function gets that takes too long.
        if (const char *given = getenv("KRAFTWERK_VM_ALL_ROUNDS"))
          limits.maxAllRounds = strtoull(given, nullptr, 10);
        auto once = [&](func::FuncOp from, LoopPlan *plan, bool &unrolled) {
          stats = DevirtualizeStats();
          if (result)
            result.erase();
          result = cast<func::FuncOp>(OpBuilder::atBlockEnd(tmpMod->getBody())
                                          .clone(*from.getOperation()));
          result.setName(f.getName());
          return succeeded(attempt(result, image, limits, stats, arch, addr,
                                   assume, flat, code, plan, unrolled));
        };
        // What a round learnt is of no use then either.
        auto cancelled = [&] {
          return options.resolve.cancel && options.resolve.cancel->load();
        };
        auto finish = [&](bool done) {
          if (done) {
            f.getBody().dropAllReferences();
            f.getBody().getBlocks().clear();
            f.getBody().takeBody(result.getBody());
          }
          result.erase();
          return done;
        };
        bool unrolled = false;
        if (!given) {
          if (once(f, nullptr, unrolled))
            return finish(true);
          if (!unrolled)
            return finish(false);
          if (trace)
            llvm::errs() << "vm-unroll " << llvm::utohexstr(addr) << ": "
                         << stats.evaluated << " ops, stopped: "
                         << stats.failure << "\n";
        }
        DevirtualizeStats first = stats;
        // Program points are where jumps go to: the code without the tables
        // and targets that were resolved before, which may have made blocks
        // of one function of them.
        std::optional<func::FuncOp> plain;
        if (!given && (plain = fragment(addr)) &&
            plain->getFunctionType() != f.getFunctionType()) {
          plain->erase();
          plain.reset();
        }
        func::FuncOp source = plain ? *plain : f;
        llvm::scope_exit cleanup([&] {
          if (plain)
            plain->erase();
        });
        LoopPlan plan;
        if (given)
          plan = *given;
        const char *kept = given ? nullptr : getenv("KRAFTWERK_VM_PLAN");
        if (kept)
          loadPlan(kept, plan, code, image);
        bool everything = false; // what calls of itself do: from everything
                                 // down, instead of from nothing up
        constexpr unsigned kMaxRounds = 64;
        for (unsigned round = 0; round < kMaxRounds; ++round) {
          plan.dirty = false;
          plan.recursive.clear();
          plan.calledItself = false;
          limits.maxEvaluated = std::min<uint64_t>(
              limits.maxEvaluated,
              limits.maxAllRounds > inRounds ? limits.maxAllRounds - inRounds
                                             : 1);
          bool done = once(source, &plan, unrolled);
          inRounds += stats.evaluated;
          if (cancelled())
            return finish(false);
          if (kept)
            savePlan(kept, plan, code);
          // Out of operations: twice as many for the next one, which is worth
          // it also if this one learnt nothing.
          const uint64_t had = limits.maxEvaluated;
          if (stats.evaluated > had)
            limits.maxEvaluated =
                std::max(had, std::min(2 * had, options.maxRound));
          const bool goesOn = limits.maxEvaluated > had;
          if (trace)
            llvm::errs() << "vm-loops " << llvm::utohexstr(addr) << " round "
                         << round << ": " << plan.headers.size()
                         << " headers, " << plan.control.size()
                         << " with control values, " << plan.callees.size()
                         << " callees, " << stats.evaluated << " ops"
                         << (plan.dirty || done ? ""
                                                : ", stopped: " + stats.failure)
                         << "\n";
          for (const auto &[point, state] : plan.recursive) {
            Block *blk = point.first;
            const uint64_t data = point.second.atEntry();
            for (uint64_t at : functionStarts(image, entryAddr)) {
              auto e = entryPointOf(at, assume);
              if (!e || e->block != blk || e->data != data ||
                  ofAnother(*e, state, *arch, [&](uint64_t a) {
                    return image.isExecutable(a);
                  }))
                continue;
              if (trace)
                llvm::errs() << "vm-callee " << llvm::utohexstr(at) << "\n";
              LoopPlan::Callee callee;
              callee.entry = *e;
              plan.callees.push_back(std::move(callee));
              plan.dirty = true;
              break;
            }
          }
          bool bad = false;
          for (LoopPlan::Callee &c : plan.callees) {
            // At once when it is found: what is behind its calls depends on
            // what it does. Then again when all else is settled.
            const bool first = !std::exchange(c.evaluated, true);
            if (c.verified || (plan.dirty && !first))
              continue;
            // It must not depend on what differs at its virtual calls.
            auto g = fragment(c.entry.function);
            LoopPlan of;
            of.ownLoss = c.loss;
            DevirtualizeStats its;
            c.verified = g && depth < 3 &&
                         evaluate(*g, c.entry.function, assume, true, &of,
                                  its, depth + 1);
            if (c.verified) {
              CallSummary now = summarize(*g, c.entry.function, arch, image);
              if (!(now == c.summary) || its.assumptions != c.assumptions ||
                  its.envAssumptions != c.envAssumptions) {
                c.summary = now;
                c.assumptions = std::move(its.assumptions);
                c.envAssumptions = std::move(its.envAssumptions);
                plan.dirty = true;
              }
            }
            if (g)
              g->erase();
            bad |= !c.verified && !plan.dirty;
          }
          if (bad) {
            stats.failure = "a recursive function that does not devirtualize";
            break;
          }
          if (done && !plan.dirty && plan.calledItself) {
            CallSummary now = summarize(result, addr, arch, image);
            CallSummary &was = plan.ownSummary;
            // (Pure is less than confined, that is less than neither.)
            bool holds = (now.pure || !was.pure) &&
                         (now.pure || !was.confined ||
                          (now.confined &&
                           llvm::includes(was.writes, now.writes) &&
                           llvm::includes(was.leaks, now.leaks))) &&
                         llvm::includes(now.unread, was.unread) &&
                         llvm::includes(now.preserved, was.preserved);
            if (everything) {
              // Less, until what is assumed is what comes out.
              if (!holds) {
                now.pure &= was.pure;
                if (!was.pure) {
                  now.confined &= was.confined;
                  now.writes.insert(was.writes.begin(), was.writes.end());
                  now.leaks.insert(was.leaks.begin(), was.leaks.end());
                }
                if (!now.confined)
                  now.writes.clear(), now.leaks.clear();
                llvm::set_intersect(now.unread, was.unread);
                llvm::set_intersect(now.preserved, was.preserved);
                was = now;
                plan.dirty = true;
              }
            } else if (!holds) {
              stats.failure = "a recursive function whose calls of itself are "
                              "not understood";
              break;
            } else if (!(now == was)) {
              was = now;
              plan.dirty = true;
            }
          }
          if (!done && !plan.dirty && plan.calledItself && !everything) {
            // Code behind an inner call may need to know what the call keeps
            // (the bytecode pointer): assume that it changes nothing first.
            everything = true;
            plan.ownSummary = CallSummary();
            plan.ownSummary.pure = true;
            for (unsigned i = 0; i < source.getNumArguments(); ++i)
              if (i != arch->spIdx && i != arch->memIdx) {
                plan.ownSummary.unread.insert(i);
                plan.ownSummary.preserved.insert(i);
              }
            plan.dirty = true;
          }
          if (done && !plan.dirty)
            return finish(true);
          if (!plan.dirty && !goesOn)
            break;
          if (inRounds >= limits.maxAllRounds) {
            stats.failure = "the evaluation budget of all rounds ran out";
            break;
          }
          if (round + 1 == kMaxRounds)
            stats.failure = llvm::formatv("the loop plan does not settle in {0} "
                                          "rounds ({1} headers)",
                                          kMaxRounds, plan.headers.size())
                                .str();
        }
        stats.evaluated = std::max(first.evaluated, stats.evaluated);
        return finish(false);
      };
  for (bool assume : {false, true}) {
    if (assume && !options.assumeInitialGlobals)
      break;
    for (bool flat : {false, true}) {
      if (flat && !arch->callPushBytes)
        break;
      if (!evaluate(workFn, entryAddr, assume, flat, nullptr, stats, 0)) {
        if (trace)
          llvm::errs() << "vm-attempt assume=" << assume << " flat=" << flat
                       << " ops=" << stats.evaluated << " " << stats.failure
                       << "\n";
        // All failed: the reason of whichever got furthest.
        if (!stats.assumptions.empty() || !stats.envAssumptions.empty())
          stats.failure += " (assuming initial memory / environment)";
        if (best.failure.empty() || stats.evaluated > best.evaluated)
          best = stats;
        if (options.resolve.cancel && options.resolve.cancel->load()) {
          stats = std::move(best);
          stats.failure = "cancelled";
          return failure();
        }
        continue;
      }
      fn.getBody().dropAllReferences();
      fn.getBody().getBlocks().clear();
      fn.getBody().takeBody(workFn.getBody());
      eraseOverwrittenStores(fn);
      eraseDeadTimeReads(fn);
      if (!stats.assumptions.empty() || !stats.envAssumptions.empty()) {
        // Recorded on the function too, for anyone reading the IR.
        SmallVector<Attribute> as;
        for (const auto &r : assumedRanges(stats))
          as.push_back(StringAttr::get(ctx, r));
        for (const auto &e : stats.envAssumptions)
          as.push_back(StringAttr::get(ctx, e));
        fn->setAttr("kraftwerk.vm.assumes", ArrayAttr::get(ctx, as));
      }
      return success();
    }
  }
  stats = best;
  if (stats.insns || stats.interpreters)
    stats.failure += llvm::formatv(" [after {0} insns in {1} run(s), {2} ops]",
                                   stats.insns, stats.interpreters,
                                   stats.evaluated)
                         .str();
  return failure();
}

std::vector<std::string> vm::assumedRanges(const DevirtualizeStats &stats) {
  std::vector<std::string> out;
  auto &m = stats.assumptions;
  for (auto it = m.begin(); it != m.end();) {
    uint64_t lo = it->first;
    std::string hex;
    uint64_t next = lo;
    while (it != m.end() && it->first == next) {
      if (next - lo < 16)
        hex.insert(0, llvm::formatv("{0:x-2}", it->second).str()); // low byte last
      ++next;
      ++it;
    }
    uint64_t len = next - lo;
    if (len <= 16)
      out.push_back(llvm::formatv("[{0:x}, {1} byte{2}] = 0x{3}", lo, len,
                                  len == 1 ? "" : "s", hex)
                        .str());
    else
      out.push_back(llvm::formatv("[{0:x}, {1} bytes]", lo, len).str());
  }
  return out;
}

std::unique_ptr<Pass> vm::createStripVMPass() {
  return std::make_unique<StripVMPass>();
}

void vm::registerVMPasses() { PassRegistration<StripVMPass>(); }
