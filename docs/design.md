# Kraftwerk design

## Goals

- Lift user-mode x86-64 (incl. SSE/AVX2 integer) and AArch64 (incl. NEON integer) from PE, ELF and Mach-O.
- Recover control flow through indirect jumps, jump tables, opaque predicates and VM dispatchers.
- Simplify linear, polynomial and lane-shuffled MBA; every rewrite is exact by construction or solver-proven.
- Devirtualize stack- and register-based VMs (handler tables, rolling keys, mutated handler copies).
- Interactive speed; deterministic, byte-identical output.
- Export to LLVM IR and C-like pseudocode.

Non-goals (v1): floating-point semantics beyond moves, kernel mode, whole-program recompilation,
self-modifying code beyond decrypt-then-run stubs.

## Pipeline

loader/decoder -> `x86` / `a64` -> `mach` -> `cfg` recovery -> `vm` devirtualization (lowers back to `mach`) -> export.
`cfg` and `vm` call the `mba` simplifier on the slices they need; the simplifier calls the solver only for
rewrites that are not exact by construction.

## Dialects

| Dialect | Job | Key ops |
| --- | --- | --- |
| `x86` / `a64` | One op per instruction form, generated from the semantics spec | `x86.add`, `a64.ldp` |
| `mach` | Architecture-neutral SSA semantics: registers as block args, lazy flags, memory token chain | `mach.slice`, `mach.insert`, `mach.flags`, `mach.undef`, `mach.load`, `mach.store`, `mach.jump_indirect` |
| `mba` | MBA expressions in canonical form | `mba.linear`, `mba.poly`, `mba.lanes`, `mba.opaque` |
| `cfg` | Recovered control flow with proofs; unresolved edges keep candidate sets | `cfg.region`, `cfg.edge {proof}`, `cfg.unresolved` |
| `vm` | Recovered VM: context, dispatcher, handler summaries, bytecode program | `vm.context`, `vm.dispatch`, `vm.handler`, `vm.insn`, `vm.exit` |
| export | `arith`/`scf`/`llvm` plus a `pseudo` dialect for C-like output | |

Sub-registers are never separate storage: `EAX` is `mach.slice %rax[0:32]`.

## Design decisions (lessons from remill/LLVM-based lifting)

- Registers are SSA from the first lift: no in-memory State struct to clean up with store elimination and forwarding.
- One canonical sub-register form, fixed before any simplifier runs, so passes see one shape.
- Undefined values (`mach.undef`) are values with freeze semantics, never stores.
- Flags are lazy (`mach.flags {kind, operands}`).
- Next-PC resolution is incremental abstract interpretation over `cfg` with memoized block summaries;
  the solver sees only the branch-condition slice.
- Flattened control flow and shared `ret` gadgets are undone by copying blocks per edge (`LiftOptions::edgePaths`): the
  copy is the same code entered from one place, so it is exact whatever the analysis that asked for it believed.
- `push next; push target; ret` is a call only if the slot at the stack pointer is `next`: proven, or checked at run time
  with the plain indirect jump as the other side.
- No forward-progress assumption: exitless VM loops stay as cycles; the LLVM exporter never adds `mustprogress`.
- Solver calls carry budgets, a shape-keyed verdict cache, and a reduced budget for shapes that came back unknown.
- Deterministic iteration everywhere (no pointer-keyed ordering).

## MBA stack

1. Lane analysis (bit-level dataflow, exact).
2. PDLL identity rewrites (exact; each pattern proven once offline).
3. Linear MBA via the SiMBA truth-table method (exact).
4. Polynomial MBA: decomposition plus equality saturation (e-graph) with a node-count/depth cost.
5. Solver check (Bitwuzla primary, Z3 fallback) for anything else; unproven rewrites are dropped.

## Devirtualization

1. Find the VM entry (context spill, context pointer, computed jump).
2. Find the dispatcher: `table[f(fetch(vip))]`; name VIP, fetch, decode `f`, handler table.
3. Infer the VM context layout from handler accesses.
4. Summarize each handler as `vm.handler` effects; merge duplicates by semantic hash.
5. Trace bytecode by partial evaluation (concrete VIP/keys, symbolic data); fork on VM branches with proofs.
6. Lower the `vm.insn` program to `mach`, promote context slots to SSA, simplify.
7. Out of budget -> keep a `cfg.unresolved` edge with candidates, never a guessed target.

## Instruction semantics

Declarative TableGen specs (`Sem` records, compiled by `kraftwerk-tblgen`) generate the `mach` lowering of each
instruction; the `x86`/`a64` instruction-level ops will be generated from the same records when a pass needs them
(deferred until VM handler matching).
x86-64: Zydis decoder; semantics referenced from the Sail model (from ACL2 x86isa) and K x86-64 semantics.
VEX forms without a semantic of their own run the semantic of their legacy SSE form: operands remapped around the
VEX.vvvv source, bits above the result zeroed, 256-bit forms lifted once per 128-bit half (the machine state holds
the upper YMM halves as separate values).
AArch64: decoder and semantics from Arm's machine-readable specification (ASL / Sail ARM).
Every instruction form is differentially tested against hardware (`kraftwerk-difftest --forms`: Zydis-encoded forms,
lifted, JIT-compiled and compared with Unicorn, flags included; VEX forms, which Unicorn cannot execute, run on the
host CPU through a register-state trampoline; `kraftwerk-flagcheck` for the flag semantics).
Where Unicorn (an older QEMU) and the manuals disagree, the host CPU decides and the difference is recorded
(docs/HANDOVER.md). Coverage on real code is measured with `kraftwerk-lift --survey`.

## Validation

Hardware instruction tests, per-pass translation validation (random inputs + sampled solver checks),
audit mode (`mach.audit(old == new)`), Unicorn emulation diffs, a regression corpus with per-case status,
size and time (CI fails on status change or >20% slowdown), and double runs for determinism.

## Toolchain

LLVM/MLIR 23.1.6, built from source with assertions (see `docs/HANDOVER.md`).

## Milestones

1. Skeleton: CMake on LLVM/MLIR, `mach`, x86-64 front end for ~200 forms, LLVM export; round-trip tests pass.
2. Control flow: `cfg`, incremental target resolution, jump tables, opaque predicates.
3. MBA stack with solver tier; match or beat Saturn + SiMBA output at lower time.
4. Devirtualization; large VM entries lift to completion within budget.
5. AArch64, NEON integer, polynomial MBA via e-graphs, pseudo-C.

## Open questions

- Translate the Sail models automatically, or use them only as a reference?
- Reuse SiMBA as a library or reimplement the linear method on `mba.linear` (SiMBA is GPL)?
- Public or private repo; where the private VM corpus lives.
- Is equality saturation fast enough on 300+-node trees, or only on slices?
