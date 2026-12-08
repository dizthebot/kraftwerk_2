# Lean verification of deobfuscation steps

Status: built and checked against Lean 4.36.0 (2026-12-08). Over the x86
test inputs (`test/Inputs/*.c`, every function, `--resolve --mba`): 61 of
63 theorems proven, none failed; the two others are the 64-bit product
identity (x&y)*(x|y)+(x&~y)*(~x&y) = x*y (mba.c, wide-mba.c), which
bv_decide does not finish in 300 s. `kraftwerk-lift --lean-selftest`
checks a setup (one true theorem proven, one false one failed with
Lean's counterexample).

## What it checks

Deobfuscation keeps a result only when it is exact: resolution and MBA
simplification accept a step after Z3 answers `unsat` (or SiMBA builds the
result exactly). With Lean verification on, every such step is also stated
as a Lean 4 theorem over `BitVec`/`Bool` and proven with `bv_decide`, whose
LRAT certificate Lean checks. Wrong encodings, Z3 bugs or SiMBA bugs show up
as failed theorems with a counterexample.

Steps recorded (kind in the report):

| kind | where | statement |
|---|---|---|
| opaque predicate | `proveConstantCondition` | the condition never has the other value |
| constant value | `proveConstantValue` | the value (or its low bits) never differs from K |
| stack offset | `proveStackOffset` | the address never differs from sp + c (sp 16-aligned + bias) |
| path condition | `proveConditionUnder` | under the branch facts of the path, the condition never has value v |
| input guard | `conditionUnderInputPredicate`, `conditionUnderRelation` | under the guard, the condition never has value v |
| MBA rewrite | `SimplifyMBA` (`recordEquivalence`) | before != after never holds (also for SiMBA's exact linear results, which use no solver) |
| MBA rewrite / opaque predicate (LLVM IR) | `LLVMMBA.cpp` | the same at the LLVM level |

Every theorem has the form `theorem kw_N (x0 : BitVec 64) ... : (A1 && ... && An) = false := by bv_decide`,
where A1..An are the solver's assertions (facts plus the negated claim).
The theorems are true statements whether or not the step was used in the
end (a path query whose other side stayed unknown still records the side
that was proven).

## How

- `Support/Lean.h`: `Recording`, `RecordScope` (per thread; `processWide`
  for kraftwerk-lift, whose passes run on a thread pool), `run()` (writes
  `obligations_N.lean`, 40 theorems per file, checked in parallel by
  `lean FILE`; Lean's messages mapped back to theorems by line;
  counterexample -> failed, SAT/heartbeat timeouts -> timeout; a file gets
  max(600 s, theorems x SAT limit + 120 s)).
- `MBA/LeanExport.h`: Z3 term DAG -> Lean text. Free constants become
  `x0..`; terms over 4000 expanded nodes hoist shared subterms into
  `(tK : T) (h_tK : tK = ...)` binders. SMT-LIB semantics where Lean's
  differ: `smtUDiv`/`smtSDiv` unless the divisor is a nonzero numeral.
- Provers call `lean::check(solver, kind, addr, claim)` instead of
  `solver.check()`; while recording, the proof caches are bypassed so
  every step has its statement.
- MBA rewrites are stated over the values SiMBA used as variables
  (`recordEquivalence(..., conv.leaves)`): the identity SiMBA decided,
  which implies the expanded one and is far easier for SAT.
- `lean` is found as: `--lean-bin`, `$KRAFTWERK_LEAN`, `lean` on PATH,
  `~/.elan/bin/lean`. Files: `import Std.Tactic.BVDecide`,
  `set_option maxHeartbeats 0`; each proof is `bv_decide (timeout := N)`
  (Lean 4.36 has no `sat.timeout` option any more), N = 120 s by default
  (`--lean-sat-timeout`, lift option `leanSatTimeout`).

## Interfaces

- `kraftwerk-lift --resolve --mba --lean [--lean-dir=D] [--lean-bin=L]
  [--lean-sat-timeout=S]`: report on stderr, exit code 3 if a theorem
  fails.
- Server: lift option `"lean": true` (`LiftRequest::lean`, stored-lift key
  `:lean`); the result's `lean` object (theorems with status, claim, Lean
  text, Lean's message). Lifts whose check did not complete are not stored.
  Lift all never verifies. `--lean-bin` for the server.
- Studio: Deobfuscation > Verify with Lean; the Proofs tab (badge: failed
  count, or proven/total). Deep link `lean=1`.
- Agent tool `verify_lean` (addr, abi, resolve, mba, ...).

## Limits

- SAT cannot do multiplier equivalence: identities with products of two
  wide inputs time out (reported as timeout, not as failure). Linear MBA
  over 4-5 32-bit inputs takes about a minute.

- Only what Z3 or SiMBA decided is stated; jump-table bounds read from
  memory, loop evaluation and VM devirtualization traces are not (they are
  evaluations, not solver steps).
- `bv_decide` trusts Lean's compiler for the LRAT check
  (`Lean.ofReduceBool`), not only the kernel.
- At most 1000 theorems per lift (`Recording::maxTheorems`).
