# VM devirtualization: the `vm` dialect (design, with a sample)

Status: first cut implemented (see "Status" below); the pipeline after it is the design.

- Sample: `test/Inputs/vm/vm.c`, a stack VM with the parts of a virtualizing
  protector: a context (virtual stack, its pointer, the arguments), a virtual
  instruction pointer over constant bytecode, fetch / decode / dispatch
  through a handler table, and a variant whose bytecode is encrypted with a
  rolling key.
- `test/Lift/vm.test`: what works today. Both interpreters lift exactly with
  `--resolve` (difftest against Unicorn on random bytecode); `vm_run` is a
  loop over a resolved handler switch and `vm_mix` a call into it.
- `test/Lift/vm-devirt.test`: the goal, now passing. Devirtualized, `vm_mix` is
  `(x * 3 + y) ^ 0x55` and `vm_keyed` is `((x - y) << 4) ^ (x * y) + 1`: no
  loop, no switch, no call into the interpreter.

## Status (implemented, first cut)

- Dialect: `include/kraftwerk/Dialect/VM/VMOps.td` — `vm.enter {interpreter,
  bytecode}`, `vm.insn {vip, opcode, handler, dispatch}`, `vm.exit {insns}`.
  Records only; `vm-strip` (`createStripVMPass`) erases them before LLVM.
- Devirtualizer: `lib/VM/Devirtualize.cpp`, a partial evaluator over the
  lifted function rather than the handler-summary pipeline below. Inputs are
  symbolic, sp is "entry sp + offset", stack bytes are tracked exactly
  (values, stack addresses, untracked), read-only loads at constant
  addresses fold (bytecode, handler tables), direct calls are lifted
  (resolved) and evaluated inline, branches must decide on constants. A
  switch on a value loaded from the handler table after a byte fetch is a
  dispatch and becomes a `vm.insn`; the handler's code on real inputs is
  emitted after it. Anything inexact refuses with a reason (branch on input
  data, stack address escaping to non-stack memory, indirect calls, budget).
  Code is lifted in pieces of about 8 blocks as it is reached
  (`LiftOptions::maxBlocks`): behind junk branches there can be thousands.
- A stack byte that was never written has some value, the same at each read
  (one `mach.undef` at the entry); VMs copy such bytes of their registers
  around. Once a callee may have written there it is untracked.
- A byte written on one side of a merged branch is the choice between that and
  what was there. A store to one of two stack slots forks.
- A fork decides a bit: both the condition and every mask of the same bit fold
  in each arm (a VM computes the next bytecode address, its key and the stack
  slot from one flag, each time anew).
- `ret` to an address that does not follow a call, with a byte of bytecode
  fetched since the last dispatch, is a dispatch. A handler may be listed as a
  function: it is a call only with a return address on the stack.
- Calls: first evaluated as calls, through the callee's resolved lift; a
  callee that does not pop the address its call pushed is refused. Then
  "flat": a call is a push and a jump, and every `ret` goes where the popped
  value says. That follows VMs whose entry is a `call` that never returns
  (its return address is the bytecode pointer or key) and whose last `ret`
  goes to the caller of the whole function. Branches on input data fork at
  any depth there. `KRAFTWERK_VM_TRACE=1` prints the addresses evaluated, to
  compare with an emulator's trace. `KRAFTWERK_VM_TRACE=stops`
  prints only what stopped it and what the plan learnt, `rounds` one line for
  each round of the plan.
  `KRAFTWERK_VM_PLAN=FILE` keeps the plan in a file after each round, and a
  later run goes on from it (for the same binary and function only).
- Loops over constants are unrolled. Once a virtual branch forks more than 8
  times, the evaluation starts again and keeps loops (`LoopPlan`): where a
  jump goes to a handler is a point of the virtual program (handler, position
  in the bytecode, stack layout), and one reached twice becomes a block whose
  arguments are what differs between the ways in. Which parts differ is found
  by repeating the evaluation until no way in brings a new one. A merged
  constant that a jump needs (a state variable, a virtual return address) is
  made part of the point instead; so are the stack addresses in a slot, unless
  they are more than eight (a pointer that walks through the frame). The
  position is where the bytecode was last read, by a load of any width, lists
  of the machine's own that are read again and again aside. Ways told apart at
  a point and merged again behind it, by the same value, before the code that
  needs it, stay apart until there. The ways are gone along about equally far
  (the shortest one goes on): a loop is known before what is behind it is
  evaluated to the end. A round in which the plan changed goes on from there,
  to learn more, and makes no code; the last one, without a change, does. The bits of an argument that are the same
  on all ways in stay known (fixed bits of saved flags), checked at each way
  in like the rest; arguments that count are given up at once. A pointer into
  the frame merged with
  anything else is only a number: a store through it is refused. A store into an
  array in the frame, indexed by an argument that only counts up, changes
  nothing below the array; that the argument does is checked at each way in.
- Recursion: virtual code that keeps running deeper in the stack is looked for
  among the functions whose first virtual instruction it is (`EntryPoint`, the
  state there in terms of the function's inputs). Arriving there again is a
  call of that function, with the inputs that give this state. What differs
  and is no input (junk, copies of the stack pointer) is evaluated again as
  untracked, so the result cannot depend on it. What inner calls leave alone
  (`CallSummary`: memory, registers, inputs not read) is read off the result
  it was assumed for. Stated as an assumption: the virtual machine behaves
  the same deeper in the stack.
- Parts of stack addresses (a half read back, a byte overwritten) are computed
  with as bits of the entry stack pointer, since opaque values mix them in and
  cancel them out. An address built from them, a store of them outside the
  stack and a call argument are refused: they could alias the tracked frame.
- Writable globals: stores to constant addresses outside the stack are
  emitted (the side effect stays) and remembered byte by byte, so bytecode a
  run-once initializer decrypted into a global reads back as constants. If
  the exact evaluation fails, it runs again with **stated assumptions**:
  writable bytes read before any store wrote them hold their initial image
  value. Every such byte is listed (`DevirtualizeStats::assumptions`, the
  note "devirtualized assuming writable memory held its initial value at
  entry: [ADDR, N bytes] = VALUE", the function attribute
  `kraftwerk.vm.assumes`, and a line of `kraftwerk-difftest`). A store
  through an unknown address ends both the remembered bytes and the
  assumptions, except, in that retry, one through a pointer passed in a
  register (an output buffer: the address is computed from the registers at
  entry and what is read through them, no image address in it): it is taken
  not to write the image, stated as "stores through pointers passed in
  registers do not write the image" (`DevirtualizeStats::envAssumptions`);
  image addresses it chooses between (a select) are read back afterwards. With `--snapshot` the image is a dump, so "initial" means the
  dumped state.
- A context in a writable global: a stack address stored at a constant address
  is remembered as one, so a virtual stack pointer kept there is followed like
  one in a register. A function called later may find the frame through it: the
  frame counts as escaped then. Not after a call that writes none of the program's
  memory (known Windows APIs such as GetLastError and the TLS calls), and a
  critical section API writes only the CRITICAL_SECTION at its argument, so at
  a constant address the other globals stay known.
- Calls outside virtual code: after an interpreter run, a direct call of a known
  function is emitted as a call, except for functions called on the way to the
  first run (the VM's entry, entered again) and small leaf functions (no calls
  or indirect jumps, at most 400 lifted operations), which are evaluated.
- Code the evaluation wrote: a jump to constant bytes it stored lifts those
  bytes (from a copy of the image with them in place), not the image's. Both sides of a branch may store (what differs
  is merged per slot), and an address that is one of a few slots reads or
  writes each of them. A load or store whose address is none of that is proved
  to be a constant, or a constant above the stack pointer, or refused.
- Selects are ordered decision diagrams: conditions come in one order on every
  path and equal sides are one value. What is the same whichever way junk
  decided is recognized by that. Diagrams that get too large are left as plain
  selects.
- `vm.insn` marks dispatches through a table indexed by a fetched byte.
  `opcode` is that byte as fetched (before decoding, for encrypted
  bytecode). A handler the compiler moved out of the table into a compare
  (vm_keyed's SHL) has no `vm.insn` of its own: its code follows the
  previous one.
- Wiring: `LiftRequest::devirtualize`; `"devirtualize": true` in the lift tool
  and `/api/lift`; the Studio toolbar's "devirt" checkbox (`?devirt=1`);
  `kraftwerk-difftest --devirtualize`. The outcome is a Diagnostics note.
- `test/Lift/vm-devirt.test`: vm_mix becomes `(rdi * 3 + rsi) ^ 0x55`, the
  trace is the 8-instruction program with muli/addi/xori interleaved, and the
  difftest passes 200 trials. vm_keyed (bytecode decrypted by a run-once
  initializer behind the writable flag `keyed_ready`, then a rolling-key
  interpreter) devirtualizes under one assumption, `keyed_ready` = 0 at
  entry; its difftest passes too (every trial starts from the initial
  state).

Next: handler summaries so long programs need not re-evaluate handler
bodies, branches on user data inside the program (fork the trace into `vm`
regions), dispatches that are compares rather than tables (follow the
fetched byte), and the protected AArch64 dispatcher once an emulator
supplies the table state.

## Handler summaries (first cut, 2026-12-08)

For a threaded VM whose program is not fixed (no entry with constant
bytecode in sight), `service::summarizeHandlers` (`Service/VMHandlers.h`,
agent and one-shot tool `vm_handlers`) works per handler:

- `readHandlerTable`: int32 entries added to the table address (`rel32`) or
  absolute ones (`abs64`), from entry 0 while they point at code.
- Each handler is lifted like a function (resolution on, `returns: state`),
  with `LiftRequest::stopTargets` = the whole table, so a jump into the
  table (the dispatch) stays an exit instead of pulling the VM in
  (`ResolveOptions::stopTargets`). Snapshot and MBA as for lifts.
- The summary is read from the optimized IR: per exit (dispatch through
  `__kraftwerk_jump_indirect`, or return), the path condition, the registers
  changed, the stores in order (stack stores dropped unless `keep_stack`) and
  the next target, all as expressions over the registers at entry; a load
  reads memory as of its place among the stores.
- Liveness across the VM (`live_only`, default): a register is kept if a
  store, a dispatch target or a condition reads it, or a kept register's new
  value does (fixed point over the summarized handlers).
- `hash` of the summary text groups identical handlers, `shapeHash` (hex
  constants masked) groups textually equal copies.
- Behaviour (`HandlerSummary::behaviour`): the optimized handler runs in an
  IR interpreter (`lib/Service/IREvaluator.cpp`) on 8 random entry states
  over a memory that is a pseudo-random function of the address (every
  other run sparse: half the qwords read 0, so zero tests go both ways); the
  same states for every handler. Equal stores (outside the stack), exits,
  targets and VM-state registers in every run = one behaviour. Not run:
  vector values, loops over the step budget, calls (cpuid).
- VM-state registers: those that most dispatching handlers read in their
  stores, targets or conditions. Other registers a handler reads are listed
  as `reads host registers`.

Test `test/Service/vm-handlers.test` (`Inputs/threaded-vm.s`: three
handlers, two of them the same handler written with other registers).

On the minidump's VM (table 0x14e609052, 5176 entries): without MBA all
5176 in 333 s (5170 summarized; 3 without an exit, 1 instruction limit, 2
32-bit string instructions, perhaps not handlers); with MBA about 0.2 s per
handler (64 in 13 s). The summaries show the instruction format (20 bytes:
two 64-bit operands minus the key at r10 and r10+8, a 32-bit opcode at
r10+0x10 xor a key, r10 += 0x14), the rolling key at ctx+0xa8 updated per
handler, and a register file reached through ctx+0xc0. Open: without MBA
almost every handler has its own shape (the mutations differ in their MBA
noise) and the liveness keeps every register; with MBA the summaries are
smaller but the grouping barely improves (5054 shapes, 452 s). With
behaviours (no MBA, 329 s): VM state = rsi and r10, 4405 distinct
behaviours among 4778 handlers run (392 not run: 295 vector values, 84
step budget, 13 cpuid); the largest group (133) are conditional VM jumps
(`ctx[0xb0] == 0`: next instruction, else the operand's target) whose key
updates are the same MBA written differently. Most handlers still differ
because the key schedule (rotate/xor/bswap constants per handler) is part
of each handler's behaviour. Next: compare effects with the key slot
ctx+0xa8 masked and classify the key update on its own; host-register
reads beyond rsp/gsbase to find the bridge handlers; the trace (pipeline
step 4) from a VM state taken from a dump thread or a found entry.

## Pipeline

1. **Entry.** A function whose code enters an interpreter with a constant
   bytecode pointer (`vm_run(0x200240, args)`), or, in protected code, a
   stub that saves host registers into a context and jumps to the
   dispatcher. `vm.context` records the context layout (virtual registers or
   stack slots, the vip slot, the key slot) and the host state that went in.
2. **Dispatcher.** The block that fetches at vip, decodes (with the key) and
   jumps through the handler table: `vm.dispatch %vip, %key, table`. Found
   from the resolved jump whose index derives from a load at vip (the value
   sets of `Resolve.cpp` already follow it to the table).
3. **Handlers.** Each table target, lifted as its own region from the
   dispatcher's state to the next dispatch: `vm.handler` with its effect on
   the context (pure `mach`/`arith` on context slots, the vip/key update, the
   operand fetches). Mutated duplicates merge by a semantic hash of the
   canonical summary.
4. **Trace.** Starting from the entry state, with vip and key concrete and
   user data symbolic, evaluate fetch/decode and apply handler summaries:
   `vm.insn` per executed virtual instruction (opcode, operands, vip). A
   branch on user data forks the trace (a `cf.cond_br` between two `vm.insn`
   sequences); a target the trace cannot decide stays an explicit unresolved
   edge.
5. **Lowering.** `vm.insn` sequences become `mach` again: context slots act
   like private stack slots (stack promotion turns them into SSA), then the
   usual MBA simplification and export.

## The sample in `vm` IR (target)

```mlir
// vm_mix after steps 1-4: bytecode at 0x200240, context on the stack
%ctx = vm.context stack(16 x i64), sp, args(%x, %y)
vm.insn "ARG"(0)    // push x
vm.insn "IMM"(3)    // push 3
vm.insn "MUL"       // x * 3
vm.insn "ARG"(1)    // push y
vm.insn "ADD"
vm.insn "IMM"(85)
vm.insn "XOR"
vm.insn "RET"
// step 5: mach / arith after promotion
%0 = arith.muli %x, %c3 : i64
%1 = arith.addi %0, %y : i64
%2 = arith.xori %1, %c85 : i64
```

## What exists to build on

- Exact CFG resolution with value sets over dispatcher tables (selects,
  stack slots, concat), complete sets dropping the switch default.
- Stack promotion through hidden frame addresses and parked pointers.
- MBA simplification with proofs; differential testing of whole lifts with
  `--resolve --mba`.
