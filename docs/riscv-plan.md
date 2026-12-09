# RISC-V support: plan and handoff

Status (2026-12-09): planned, nothing implemented. Read `docs/HANDOVER.md`
first (build, rules, NDA), then `docs/design.md`, then
`docs/aarch64-plan.md` and `docs/x86-armv7-plan.md`: the AArch64 work made
the core arch-neutral (`ArchInfo`, `ConventionInfo`, `FrontEnd`,
`SemCore`), and RISC-V plugs into it the same way. The "Decisions to
settle" section lists what to confirm with the user before V1.

## Progress

(empty: fill in per phase, as in the AArch64 plan)

## Goal

Lift RISC-V user-mode code from ELF (Linux glibc/musl, Android Bionic) to
the `mach` dialect with the same guarantees as the other front ends: exact
semantics checked against an emulator, the cleanup pipeline (conventions,
stack promotion, resolution, MBA), the C view and Studio. RV64GC first
(the Linux/Android baseline), then the extensions compilers emit for
RVA22/RVA23 profiles (Zba/Zbb/Zbs, Zicond, Zfa, Zfh), then the vector
extension (RVV 1.0), then RV32.

## What exists and what is reusable

| Piece | State | RISC-V work |
| --- | --- | --- |
| `Target/Common/ArchState` | descriptors for x86-64, i386, AArch64, ARM, BPF | add `Arch::RISCV64` (and later `RISCV32`); `parseArch("riscv64"/"rv64")` |
| Flagless architectures | BPF already has `numFlags = 0` | nothing: RISC-V has no flags, compares are values |
| `Target/Common/Convention` | None, SysV, Win64, AAPCS64, AAPCS, Cdecl, EBPF | add `LP64D` (and `LP64` soft float, `ILP32D` later) |
| `Target/Common/Lifter` (`FrontEnd`) | driver for every ISA | `riscv::RVFrontEnd` |
| `SemCore` | value ops, FP helpers (frint, fcvtInt, itofp, fcmp, fabs) | add canonical-NaN mode and RISC-V `fcvt` saturation (NaN -> max) |
| `kraftwerk-tblgen` | `-gen-a64-semantics` keyed on MC opcode names | `-gen-rv-semantics` on the same scheme |
| MC decoding | AArch64 and ARM decoders (`Decoder.cpp`, per-thread MC objects, registers by MC name) | copy the pattern; LLVM must be built with the RISCV target |
| `BinaryImage` (ELF) | RELA for AArch64, REL for i386/ARM, PLT stubs, `_start` stubs | `EM_RISCV`: RELA relocations, PLT stubs, `_start`, `__global_pointer$` |
| `Service/Disassembler` | Zydis, MC for AArch64/ARM, BPF | an MC-based RISC-V listing incl. `auipc`/`lui` pair references |
| `LiftPipeline` C views | read the descriptors (return register, home space, special values) | `tp` as a special global, `gp` as a constant |
| Resolution (`x86/Resolve.cpp`, arch-neutral by now) | tables with extension/shift chains | RISC-V table shapes (see V5) |
| `kraftwerk-difftest` | Unicorn x86/ARM64/ARM, call bridges, forms mode | `RvDifftest.cpp`: Unicorn RISCV64 plus qemu-riscv64 as second reference |
| Pointer size | `X86_32 \|\| ARM ? 4 : 8` repeated in Session.cpp, BinaryImage.cpp, ... | replace with `pointerBytes(arch)` in V0 (needed for RV32 anyway) |

Tools on this machine: system clang 23.1.5 has the riscv32/riscv64
backends (lld too), the NDK (`~/Android/Sdk/ndk/30.0.16248370`) has
`riscv64-linux-android37-clang` with a Bionic sysroot (real libraries for
surveys: `libc.so`, `libm.so`, `libc++_shared.so`), `qemu-riscv64` 11.1.4
(user mode, `-cpu max`/`rv64`), Unicorn 2.1.4 with `UC_ARCH_RISCV`
(QEMU 5 based: RV64GC, no Zb*, no RVV 1.0). The kraftwerk LLVM
(`~/llvm/23.1.6/install`) is built with `X86;AArch64`, `install-arm` with
`X86;AArch64;ARM`: neither has RISCV.

## Decisions to settle with the user (recommendations first)

1. **LLVM build.** Rebuild 23.1.6 once with
   `-DLLVM_TARGETS_TO_BUILD="X86;AArch64;ARM;RISCV"` into
   `~/llvm/23.1.6/build-full` / `install-full` and point a new
   `build-full` kraftwerk tree at it (recommended: one tree for all
   targets; keep `install` and `install-arm` until it builds). The front end
   is optional like ARM (`KRAFTWERK_HAVE_RISCV`, lit feature `riscv`).
   Alternative: add RISCV to `build-arm` in place.
2. **Scope and order.** RV64GC (I, M, A, F, D, C, Zicsr, Zifencei) ->
   Zba/Zbb/Zbs/Zbc + Zicond + Zfa + Zfh -> RVV 1.0 -> RV32. Recommended:
   this order; RVV is the largest single piece (NEON-sized or more) and is
   rare in general Linux code today, so it comes after the C view works.
3. **Semantics source.** Hand-written TableGen keyed on MC opcode names (as
   AArch64), with the Sail RISC-V model and the unprivileged spec as
   reference (recommended: RISC-V is regular, about 300 scalar opcodes
   including compressed forms). Alternative: generate from Sail (more
   exact by construction, a new generator to build and maintain).
4. **Compressed instructions.** Semantics records for `C_*` opcodes as
   aliases of their uncompressed forms with an operand map (recommended:
   MC decodes `C_ADDI` etc. as opcodes of their own; LLVM's `uncompress`
   lives in a private header of the RISCV target). Alternative: include the
   private `RISCVBaseInfo.h` from the LLVM source tree and uncompress before
   lifting (fewer records, a dependency on non-installed headers).
5. **FP model.** f0-f31 as 64-bit values with exact NaN boxing (a single
   read from a register whose upper 32 bits are not all ones is the
   canonical NaN), results always the canonical NaN (RISC-V does not
   propagate payloads), `frm` as state (dynamic rounding mode; static
   rounding modes from the encoding), `fflags` not modelled (as FPSR on
   AArch64). Recommended: exact, checked against Unicorn and QEMU.
6. **Vector length (V7).** RVV state with a fixed VLEN chosen per lift
   (default 128, `--vlen=`), `vl`/`vtype` as state values, v0-v31 as
   VLEN-bit values (recommended: exact for one VLEN; most code is
   vector-length agnostic, so the output is valid C for that VLEN). Not
   recommended: a symbolic VLEN (the `mach` dialect has no scalable types).
7. **Platforms.** Linux glibc ELF and Android Bionic first (both
   ET_DYN/ET_EXEC RELA), no PE/Mach-O (they do not exist for RISC-V in
   practice).
8. **Obfuscated samples.** None known for RISC-V; build our own like
   `test/Inputs/aarch64/obf.c` (MBA, opaque predicates, flattening, string
   decryption) compiled for riscv64.

## Phases

Each phase ends with lit tests and, where it applies, the difftest. x86,
AArch64 and ARM output must stay byte-identical (compare against a baseline
build as in session 8; the comparison script is described in the AArch64
plan "Progress").

### V0: LLVM and small core changes (no new features)

- LLVM with RISCV (decision 1); CMake: `KRAFTWERK_HAVE_RISCV` when `RISCV`
  is in `LLVM_TARGETS_TO_BUILD`, a `KraftwerkRISCV` library under
  `lib/Target/RISCV`, `test/lit.site.cfg.py.in` passes it to lit.
- `pointerBytes(BinaryImage::Arch)` / `ArchInfo::pointerBytes` everywhere a
  `X86_32 || ARM ? 4 : 8` ternary stands (grep for it: Session.cpp,
  BinaryImage.cpp, LiftPipeline.cpp and others).
- The `BinaryImage::Arch` <-> `common::Arch` conversions in
  `kraftwerk-lift.cpp` (two ternary chains) and the "refused for this
  architecture" checks become one table, so a new architecture is one row.
- Done when: all lit tests pass in `build` and `build-full`, x86/AArch64/ARM
  output identical.

### V1: decoder, state, integer core (RV64I + M + C)

- `lib/Target/RISCV/Decoder.cpp`: MC disassembler for `riscv64` with the
  features of RVA23U64 plus `+c` (`+m,+a,+f,+d,+c,+zicsr,+zifencei,+zba,
  +zbb,+zbs,+zbc,+zicond,+zfa,+zfh,+v`); 2- and 4-byte lengths (the
  low two bits tell); `MCInstrAnalysis` for branches and calls; register
  classification by MC name (`X0`-`X31`, `F0_D`.., `V0`..).
- `MachineState` (`Arch::RISCV64`, name `riscv64`): x1-x31 as i64 (x0 is
  not state: reads are 0, writes are dropped in the operand model), pc is
  not state, f0-f31 as i64 (decision 5), `frm` (special), `tp` is x4 and
  `gp` x3 (ordinary GPRs, roles noted for the C view), memory. `sp` = x2,
  link register = x1 (`ra`), `callPushBytes = 0`, `numFlags = 0`.
- `SemBuilder` (subclass of `SemCore`): operands from MC (registers with
  x0 = zero, immediates already sign-extended by MC, `%pcrel` targets).
- `RISCVSemantics.td`: LUI/AUIPC, ADDI..ANDI, SLLI/SRLI/SRAI (6-bit
  shamt), the register forms, the W forms (ADDW/SUBW/SLLW/SRLW/SRAW/ADDIW/
  SLLIW/SRLIW/SRAIW: 32-bit result sign-extended), SLT/SLTU/SLTI/SLTIU,
  loads (LB/LH/LW/LD/LBU/LHU/LWU) and stores, JAL/JALR, the six branches,
  FENCE/FENCE.I (no-ops), ECALL (`mach.syscall`, Linux ABI: a7 number,
  a0-a5 arguments, result in a0), EBREAK (trap); M: MUL/MULH/MULHSU/MULHU/
  MULW, DIV/DIVU/REM/REMU and the W forms (x/0 = all ones, x%0 = x,
  INT_MIN/-1 = INT_MIN with remainder 0: no traps, unlike x86); C: every
  `C_*` opcode as an alias (decision 4), including `C_LUI`, `C_ADDI16SP`,
  `C_ADDI4SPN`, `C_J`, `C_JR`, `C_JALR`, `C_BEQZ`/`C_BNEZ`, `C_LDSP`/
  `C_SDSP`, `C_NOP`, `C_EBREAK`.
- Control flow: `jal ra, f` and `jalr ra, rs` are calls; `jalr x0, 0(ra)`
  (`ret`) returns; `jal x0` is a jump; `jalr x0, rs` with `rs != ra` is an
  indirect jump or a tail call (as `br` on AArch64: the driver's
  existing logic). Other link registers (`jal t0`, the millicode
  convention of `-msave-restore`, `__riscv_save_N`) are calls with a
  non-standard link: treat as call + jump through the convention later
  (V3), lift exactly in V1.
- `kraftwerk-lift` picks the front end from `EM_RISCV`; `--arch=riscv64`
  for `--hex`, `--list-semantics`, `--list-mc-opcodes` (and the lit check
  that every listed name is a known MC opcode, as for AArch64).
- Tests: `test/Lift/riscv-functions.test` (`test/Inputs/basic.c` and a
  `test/Inputs/riscv/more.c`, raw), lit substitution `%clang-rv64` =
  `clang --target=riscv64-linux-gnu -march=rv64gc -O2 -nostdlib -static
  -fuse-ld=lld -Wl,-e,0 -fno-asynchronous-unwind-tables`, feature
  `riscv-cross` detected as `aarch64-cross` is.
- Done when: those functions lift without gaps and pass the V2 difftest.

### V2: difftest and forms

- `tools/kraftwerk-difftest/RvDifftest.cpp`: Unicorn `UC_ARCH_RISCV`,
  `UC_MODE_RISCV64`, shared memory as for ARM64 (image, stack, scratch),
  random x1-x31/f0-f31 (NaN-boxed and not), the call bridge (callees run in
  Unicorn until they return to `ra`), the fake kernel for `ecall` on both
  sides, fault guard. `--abi=lp64d` compares a0/a1, s0-s11, sp, fs0-fs11.
- `--forms --arch=riscv64`: random 16- and 32-bit words decoded by MC
  (with mutation and seeds for encodings with many fixed bits), one
  instruction in a page of `ret`s; unsupported opcodes are counted.
  `sc.w/sc.d` are left out (no reservation in a single-instruction run, as
  `stxr` on AArch64).
- qemu-riscv64 as second reference (`test/Lift/riscv-qemu.test`, feature
  `qemu-riscv64`): user-mode programs printing results, for what Unicorn's
  QEMU 5 lacks or gets wrong (Zb*, Zicond, Zfa, RVV 1.0 are not in it at
  all). Check early whether Unicorn's FP canonical-NaN and fcvt saturation
  match the spec; trust QEMU 11 where they differ (as with LDSMAX on
  AArch64).
- A quarter of the register values from boundary constants (0, ±1,
  INT_MIN/MAX at 32 and 64 bits, 0xffffffff, values with bit 31 set) so
  the W forms and divisions hit their edges.
- Done when: forms pass every sampled encoding of the V1 opcodes.

### V3: A, F, D, conventions, calls, cleanup pipeline

- A: LR/SC (single-threaded: `sc` always succeeds and writes 0, the
  compiled `lr/sc` loop folds), AMOSWAP/ADD/AND/OR/XOR/MIN/MAX/MINU/MAXU
  in W and D, `.aq/.rl` ignored; Zacas (AMOCAS) if MC decodes it.
- F/D: FLW/FLD/FSW/FSD (NaN boxing on FLW), FADD/FSUB/FMUL/FDIV/FSQRT,
  FMADD/FMSUB/FNMADD/FNMSUB (one rounding), FSGNJ/FSGNJN/FSGNJX (FMV/FABS/
  FNEG aliases), FMIN/FMAX (IEEE 754-2019 minimumNumber: -0 < +0, a quiet
  NaN loses), FEQ/FLT/FLE (into a GPR), FCLASS, FCVT between S/D and
  W/WU/L/LU (rounding mode from the encoding or `frm`; NaN -> the maximum,
  saturating), FMV.X.W/FMV.W.X (no boxing check) and FMV.X.D/FMV.D.X,
  CSR access to `frm`, `fflags` (reads as 0), `fcsr`, `cycle`/`time`/
  `instret` (as `mach.opaque`, like `cntvct`). Results canonical NaN
  (`0x7fc00000`/`0x7ff8000000000000`, boxed for S).
- `Convention::LP64D` (`ConventionInfo`): arguments a0-a7 / fa0-fa7, results
  a0/a1 and fa0/fa1, callee-saved s0-s11 (x8, x9, x18-x27) and fs0-fs11,
  `ra` link register, `sp` 16-byte aligned, no red zone, `gp`/`tp`
  preserved (not allocatable); structs up to 2xXLEN in registers, larger
  by reference; variadic FP arguments in integer registers. `LP64` (soft
  float) as a variant for `-mabi=lp64` binaries (ELF flag
  `EF_RISCV_FLOAT_ABI_*` picks the default, like `EF_ARM_ABI_FLOAT_HARD`).
- PruneState / PromoteStack: read the descriptors (no code change expected
  beyond what AArch64 needed; `sd ra, off(sp)` is a save slot like
  `stp x29, x30`). The millicode save/restore calls (`call t0,
  __riscv_save_N`) as known prologue helpers or lifted through.
- `Session::defaultConvention()`/`defaultAbi()` give lp64d; the toolbar
  gets `lp64d`; `kraftwerk-lift --abi=lp64d`.
- C views: `computeCSignature`, `addCWrapper`, `rewriteStateCalls`,
  `typedImportCall`, `summaryFromPrototype` through the descriptors; `tp`
  as a special global like `tpidr_el0`/fs; `gp` replaced by its value
  (V4).
- Tests: `test/Lift/riscv-functions.test` also with `--abi=lp64d
  --promote-stack` (a `spills` function checks that promotion removes the
  callee-saved saves), `test/Lift/riscv-fp.test`, `test/Lift/riscv-cond.test`
  (every comparison at 32/64 bits as branch and as `slt`/`sltu`
  select: they must become one `arith.cmpi`; the W-form sign extensions
  must fold away).

### V4: ELF, real code, Studio

- `BinaryImage`: `Triple::riscv64` -> `Arch::RISCV64`; RELA relocations
  `R_RISCV_RELATIVE`, `R_RISCV_64`, `R_RISCV_JUMP_SLOT`; imports through
  `R_RISCV_JUMP_SLOT`/GOT. PLT stubs (`auipc t3, hi; ld t3, lo(t3); jalr
  t1, t3; nop`, 16 bytes; the PLT header is 32 bytes) named after their
  import (`addImportThunksRV`, bit-pattern decoding: Support does not link
  MC). `_start`: glibc (`la a0, main` ... `call __libc_start_main`; it also
  sets `gp` with `.option norelax` `la gp, __global_pointer$`) and Bionic
  (`_start` -> `__libc_init(.., .., main, ..)`) in
  `addEntryStubFunctionsRV`.
- The global pointer: linker relaxation turns `auipc+addi` into `addi rd,
  gp, off`. Take `gp`'s value from the `__global_pointer$` symbol, else from
  the `la gp` in `_start`, and give it to the lift as a known constant at
  function entry (an `ArchInfo`/`LiftOptions` "fixed register values" entry,
  folded like a read-only image load), so gp-relative addresses become
  globals. Without either, gp stays an input.
- Function discovery: `.eh_frame` FDEs (the usual source on RISC-V Linux),
  symbols, calls; prologue patterns (`addi sp, sp, -N` / `c.addi16sp`
  followed by `sd ra`) for stripped code; 2-byte alignment.
- `Service/Disassembler`: MC listing with ABI register names (`a0`, `sp`,
  `ra`); references from `auipc`/`lui` pairs: a small per-block tracker of
  the last `auipc`/`lui` per register, completed by the next `addi`/load/
  store/`jalr` that uses it (the pair may be split by other instructions;
  `%pcrel_lo` refers to the `auipc`'s address), and gp-relative operands.
  Call/jump targets and kinds from `MCInstrAnalysis`.
- Studio: sessions open RISC-V ELF, arch in the status bar, lift and C
  view, Find functions, xrefs (data pointers already arch-neutral), the
  strings pane. Function names from Bionic/glibc type libraries if a
  riscv64 type library is generated (optional; `docs/types-design.md`).
- Survey: the NDK's riscv64 `libc.so`, `libm.so`, `libc++_shared.so`,
  `libz.so` (`--survey` and `--survey-promote`); record functions without
  gaps and the missing opcodes, as in A4.
- Tests: `test/Lift/riscv-elf.test` (PLT, imports, `_start`, gp
  relaxation: link with relaxation on and check that a global is named),
  `test/Lift/riscv-ndk.test` (feature `ndk`), `test/Service/riscv.test`
  (listing, references from auipc pairs, C view).

### V5: extensions, resolution and deobfuscation

- Zba (sh1add/sh2add/sh3add and the `.uw` forms, add.uw, slli.uw), Zbb
  (andn/orn/xnor, clz/ctz/cpop and W forms, max/min[u], sext.b/h, zext.h,
  rol/ror[i][w], orc.b, rev8), Zbs (bclr/bext/binv/bset[i]), Zbc (clmul/
  clmulh/clmulr), Zicond (czero.eqz/nez: selects), Zfa (fli, fminm/fmaxm,
  fround/froundnx, fcvtmod.w.d, fleq/fltq), Zfh (half precision, at least
  loads/stores/moves/conversions), Zihintpause/Zihintntl (hints).
  Validated with qemu-riscv64 (decision in V2).
- Resolution: jump tables as clang/gcc emit them for RISC-V:
  `slli t0, a0, 2; add t0, t0, table; lw t0, 0(t0); add t0, t0, table;
  jr t0` (signed 32-bit offsets relative to the table) and absolute
  `ld`-tables in non-PIC code; with `-mcmodel=medany` the table address
  comes from an `auipc`/`addi` pair. The A6 work (chains of extensions and
  shifts between the load and the base) should cover these; check and add
  shapes as found.
- Our own protected sample `test/Inputs/riscv/obf.c` (the AArch64 one
  compiled for riscv64): MBA, opaque predicates, flattening, string
  decryption; `test/Lift/riscv-obf.test` with `--resolve --mba` against the
  difftest.

### V6: RV32

- `Arch::RISCV32` (32-bit values in 64-bit containers, as i386 and ARM),
  `ILP32D`/`ILP32` conventions, ELF32 RELA, PLT with `lw`; the semantics
  records are shared, with XLEN-dependent forms (no W forms, `SLLI` with a
  5-bit shamt, MULH on 32 bits). Embedded firmware without an OS is the
  main source of RV32 code: loading raw images at a base address may matter
  more than ELF here (ask the user).

### V7: RVV 1.0

- State: v0-v31 (VLEN bits, decision 6), `vl`, `vtype` (vsew, vlmul, vta,
  vma, vill), `vstart` (0); `vsetvli`/`vsetivli`/`vsetvl` compute `vl`
  from AVL and VLMAX exactly.
- Semantics depend on `vtype`: in compiled code it is a constant on almost
  every path (set by the dominating `vsetvli`), so lift with `vtype` as
  state and let constant folding pick the element width and LMUL; where it
  is not constant, a select over the legal configurations (bounded) or
  `NoSemantics`.
- Masked and tail-agnostic/undisturbed behaviour exact (agnostic: keep the
  old value, which the spec allows); register groups for LMUL > 1 as one
  wide value (as `Q0_Q1` tuples on AArch64); fractional LMUL.
- Families as TableGen loops (as `AArch64NEON.td`): integer arithmetic,
  widening/narrowing, compares into masks, mask ops, loads/stores (unit
  stride, strided, indexed, segment, fault-only-first: `vle*ff` truncates
  `vl` at the first fault; model as no fault), reductions, permutations
  (vslide, vrgather, vcompress), FP.
- Validation only with qemu-riscv64 (`-cpu max,vlen=128`) and forms run
  through QEMU; Unicorn has no RVV 1.0.

## Test strategy

- Every phase: lit tests under `test/Lift/riscv-*.test` and
  `test/Service/riscv.test`, `REQUIRES: riscv` (front end built) and
  `riscv-cross` (clang can build the inputs); QEMU-based ones also
  `qemu-riscv64`.
- The difftest is the main correctness check: functions (raw and LP64D)
  and forms; numbers recorded in "Progress".
- Surveys: NDK riscv64 libraries (V4), later any riscv64 distribution
  libraries the user has.
- x86/AArch64/ARM output byte-identical after V0 and V3 (the phases that
  touch shared code).

## Code layout (proposed)

```
include/kraftwerk/Target/RISCV/Lifter.h      RVFrontEnd, liftForArch hook
lib/Target/RISCV/Decoder.cpp                 MC objects, operand/register classification
lib/Target/RISCV/MachineState.cpp            state layout, names
lib/Target/RISCV/SemBuilder.cpp              operand model (x0, immediates, pcrel), FP boxing
lib/Target/RISCV/RISCVSemantics.td           scalar (I, M, A, F, D, C aliases, Zb*, Zicond, Zfa)
lib/Target/RISCV/RISCVVector.td              RVV (V7)
lib/Target/RISCV/Lifter.cpp                  front end, control flow, ecall
utils/kraftwerk-tblgen                       -gen-rv-semantics
tools/kraftwerk-difftest/RvDifftest.cpp      Unicorn RISCV64, call bridge, forms
test/Inputs/riscv/                           more.c, fp.c, obf.c, elf/ndk inputs
```

## Risks

- **Linker relaxation and gp**: without `gp`'s value, globals reached
  through `addi rd, gp, off` stay unresolved in both the listing and the
  lift. Stripped binaries may lack `__global_pointer$`; the `_start`
  fallback covers executables, not shared objects (which do not use gp
  relaxation, so that is fine).
- **Split `auipc` pairs** in the listing: compilers schedule other
  instructions between `auipc` and its `%pcrel_lo` user; a per-block
  tracker misses pairs across blocks (rare; acceptable).
- **Unicorn's QEMU 5 RISC-V** is old: FP edge cases (canonical NaN, fcvt
  saturation) may differ from the spec; every disagreement is checked with
  qemu-riscv64 11 before a semantics change.
- **Compressed aliases**: an operand-map mistake in a `C_*` alias is
  invisible in `-march=rv64g` tests; build all lit inputs with `rv64gc`
  and run forms on 16-bit words separately.
- **RVV**: vtype-dependent semantics and VLEN-sized state are new for the
  core (no fixed vector width per opcode); budget it like NEON.
- **LLVM rebuild**: about an hour and ~30 GB on `/home` (146 GB free at
  planning time).

## Starting the fresh session

1. Read `docs/HANDOVER.md`, `docs/design.md`, `docs/aarch64-plan.md`
   (especially A0-A3: the same steps apply), then this file.
2. Settle the decisions above with the user (or take the recommendations
   if they say to go ahead without waiting, and note that in "Progress").
3. Start the LLVM rebuild in the background first (decision 1); do V0's
   pointer-size cleanup in the existing `build` while it runs.
4. Look at the AArch64 front end as the template: `lib/Target/AArch64/
   Decoder.cpp`, `Lifter.cpp`, `SemBuilder.cpp`, `AArch64Semantics.td`, the
   `-gen-a64-semantics` backend in `utils/kraftwerk-tblgen`, and
   `tools/kraftwerk-difftest/A64Difftest.cpp`.
5. Keep x86/AArch64/ARM output identical: make a baseline build of the
   current `main` in a worktree before touching shared code.
