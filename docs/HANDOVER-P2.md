# Handover - P2: readable stack frame (done 2026-12-27)

P2 asked for an honest frame size (P2a) and per-slot stack allocas (P2b) in
the optimized IR. Both are done, P2b in a different form than first planned.


## What was built

`lib/Service/StackFrame.cpp`, called from `runLift` (LiftPipeline.cpp) after
the last optimization:

- `compactStackFrame` cuts the unused low end off the 64 KB `stack` alloca.
  It follows every use of the frame's address (constant offsets, loads,
  stores, comparisons, call arguments, merges of one offset) and changes
  nothing if one is not understood.
- `nameFrameSlots` names buffers and locals like the pseudo C
  (`%buf_50 = getelementptr ... %stack`); addresses inside a slot are offsets
  from it.

`LiftRequest::readableFrame = false` turns both off (CVE matching: it reads
every number in the IR text as a constant of the code).

## Why it differs from the first plan

- The first plan shrank the frame before `-O2`, which risks silent
  miscompiles. After the last optimization nothing of ours can exploit the
  smaller object, and the `asm` view, made earlier, does not change.
- Slots with constant offsets whose address does not escape are gone after
  `-O2`. What is left escapes or is indexed, which the first plan excluded.
- Separate allocas would say that an overflow of one buffer cannot reach the
  next. The slots stay parts of one frame.

## Limits

- The size is what the optimized code still uses (plus up to 16 bytes, and
  the 64 bytes above the entry stack pointer), not the prologue's `sub sp`.
- 64 KB stays for a variable index, a pointer that walks through a buffer, or
  an address that cannot be traced. Not tested on i386 and ARM: addresses
  truncated to 32 bits are not followed, so those frames probably stay whole.

## Fixed along the way

Registers an unknown callee leaves behind were printed as arguments of the
next call and as parameters of the function ("Leftover registers are no
arguments" in `docs/HANDOVER.md`).

Tests: `test/Service/frame-slots.test`, `test/Service/leftover-args.test`,
`test/Service/var-names-stable.test` (its input relied on that bug).
Stored lifts: `kLiftFormat` 50.
