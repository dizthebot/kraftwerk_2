# Kraftwerk for .NET: lifting CIL on MLIR (plan)

Status: first cut built 2026-12-13 (N1-N4 in part, see `docs/HANDOVER.md`, Todo); N5 and N6 not started. Decisions settled 2026-12-08, see the end.
Read with `docs/design.md` (the native
lifter), `docs/dex-design.md` (the closest existing front end: managed
bytecode, its own dialects, deobfuscation, Studio session) and
`docs/vm-dialect.md`.

## Goal

Open .NET assemblies (`.dll`/`.exe` with a CLI header: IL code and
ECMA-335 metadata), lift the IL to MLIR, simplify and deobfuscate it
there, and emit:

1. **Pseudo-C#** (the default view): namespaces, types and members with
   C# syntax (`obj.Field`, `new List<int>()`, `foreach`, `using`, `lock`,
   `try/catch/finally`, `when` filters, `ref`/`out`, generics), for
   analysis in Kraftwerk Studio.
2. **IL** (an `ildasm`-style listing): the bytecode view, synced to file
   offsets and metadata tokens.
3. **`clr` IR** (typed SSA) and **LLVM IR** from it, for the existing
   tooling (`-O2` view, MBA at the LLVM level).

The same soundness rule as everywhere: every rewrite comes from exact
evaluation or a proof. What cannot be decided (a virtual call with an
unknown receiver type, a reflective call with a computed name) stays
explicit with a note.

Non-goals for v1: writing assemblies back (patching, saving a
deobfuscated assembly; possible later, see N6), running untrusted code
in the real runtime outside the test suite, WinRT/COM interop details,
Visual Basic-specific constructs beyond what C# prints.

## What the inputs look like

| Kind | Code to lift | Handled by |
| --- | --- | --- |
| IL-only assembly (C#, F#, VB) | IL | this front end |
| ReadyToRun (crossgen) | IL plus precompiled native code | IL here; native code linkable to the native lifter |
| C++/CLI mixed mode | IL and native methods | IL here, native methods through the native lifter (`BinaryImage` already loads the PE) |
| Single-file app (apphost bundle) | assemblies inside the host executable | bundle extraction (N1), then as above |
| NativeAOT | native only, no IL | the native lifter; runtime knowledge (method tables, type names from the image's metadata blobs) is a later milestone (N6) |
| Unity IL2CPP | native plus `global-metadata.dat` | later milestone (N6), names from the metadata file onto native functions |

## Why MLIR fits

- CIL integer arithmetic is two's complement on `int32`/`int64`/
  `native int`, with explicit unsigned forms (`div.un`, `shr.un`,
  `clt.un`) and overflow-checked forms (`add.ovf(.un)`, `conv.ovf.*`).
  The unchecked forms map onto `arith` exactly, so the MBA stack (SiMBA,
  `proveConstantCondition`, the path prover) and the opaque-predicate
  machinery apply unchanged; the checked forms become `clr` ops with an
  explicit overflow exception.
- The evaluation stack has a fixed depth and types at every instruction
  (ECMA-335 III.1.7.5): stack-to-SSA is one abstract-interpretation pass
  per method (as for Wasm), stack slots live across branches become
  block arguments.
- Managed memory is type-safe: fields of different types and names never
  alias, so per-field side-effect resources are sound, as in `jir`.
  Unmanaged pointers and `Unsafe`/`stackalloc` code get a conservative
  "unknown memory" resource.
- The DEX front end already solved the hard parts once: explicit
  exceptions in plain SSA, structuring into a high-level printer, a
  bytecode interpreter for string decryption with library models, and a
  per-format Studio session. Those are reused or generalized, not
  rewritten.

## Pipeline

```
PE + CLI header reader -> metadata (tables, heaps, signatures)
                       -> cil  (decoded IL, one op per opcode form)
                       -> clr  (typed SSA: values, objects, value types,
                                managed pointers, calls, explicit exceptions)
                       -> clr passes (types, cleanup, inlining,
                                      deobfuscation, MBA)
                       -> pseudo-C# (structuring in the printer, as
                                     PseudoJava does)
                       -> LLVM IR   (clr -> llvm, runtime calls declared)
```

## Front end

- **Metadata reader** (own C++, bounds-checked, like `lib/Dex`): CLI
  header, metadata root and streams (`#~`/`#-`, `#Strings`, `#US`,
  `#Blob`, `#GUID`, `#Pdb`), all ~45 tables with their coded indices and
  variable index widths, signature blobs (method, field, property,
  local, type specs with generics, custom modifiers, pinned, byref),
  custom attributes, method bodies (tiny/fat headers, extra sections:
  exception clauses small/fat), embedded and linked resources, the
  strong-name signature region. Tolerant of what protectors do: extra
  streams and duplicate stream names (which one the runtime takes),
  bogus table row counts in unused tables, `#-` uncompressed tables,
  invalid tokens in unused bodies, method bodies overlapping or outside
  sections, junk in the reserved header fields. Every inconsistency is a
  finding, not a failure.
- **PE**: the existing `BinaryImage` load (with the bounds-checked
  import reading of 2026-12-08); RVAs of method bodies and resources go
  through it. A PE with a CLI header opens as a .NET session; its native
  parts stay reachable through the native views.
- **Platform API**: the shared framework assemblies of the installed
  runtime (`/usr/share/dotnet/shared/Microsoft.NETCore.App/<ver>/*.dll`;
  also reference assemblies when an SDK is present) read by the same
  reader: signatures, type hierarchy and names for calls into the BCL,
  the analogue of `android.jar` for DEX. .NET Framework assemblies
  (`mscorlib` 4.x) when the input targets them and they are available.
- **Debug info**: portable PDB (its own metadata format: method debug
  information, local scopes, local names, sequence points; also embedded
  in the PE's debug directory) for local names and source lines; plugs
  into the existing debug-info layer (`docs/debuginfo-design.md`).
  Windows PDBs of managed code through the existing PDB reader.
- **Single-file bundles**: the bundle manifest in the apphost (header
  marker, file entries, compressed entries), extracted in memory.

## Dialects

### `cil`: decoded IL

One op per opcode form (~220 including the `0xFE` two-byte opcodes and
the prefixes `constrained.`, `readonly.`, `tail.`, `unaligned.`,
`volatile.`, `no.`), generated from a TableGen spec like
`DexOps.td` (which also generates the decoder table): operand kinds
(int8/int32/int64/float literals, tokens of the method/field/type/
string/signature kinds, branch targets, switch tables), stack behaviour
(pops/pushes), control behaviour. Tokens are resolved to text when
printed. This level prints the IL listing, round-trips against a
reference disassembler, and is where IL patterns are matched (protector
idioms, the dispatch loops of IL virtualizers).

### `clr`: typed SSA (the counterpart of `jir`)

- **Types**: builtin integers and floats for the primitive stack types
  (`int32`, `int64`, `native int` as `index`-sized or `i64` with an
  attribute, `float32/64`), `!clr.ref<T>` for object references,
  `!clr.value<T>` for value types (structs), `!clr.byref<T>` for managed
  pointers (`ref`, `out`, `in`), `!clr.ptr<T>` for unmanaged pointers,
  `!clr.typedref`, generic parameters (`!!0`, `!0`) kept symbolic with
  the instantiation as an attribute.
- **Ops**: `clr.newobj`, `clr.newarr`, `clr.ldlen`, `clr.ldelem`/
  `stelem`/`ldelema`, `clr.ldfld`/`stfld`/`ldflda`, `clr.ldsfld`/
  `stsfld`/`ldsflda`, `clr.call {kind = call|callvirt|calli,
  constrained = T, tail}`, `clr.ldftn`/`ldvirtftn` (delegates),
  `clr.box`/`unbox`/`unbox_any`, `clr.castclass`/`isinst`,
  `clr.initobj`/`cpobj`/`ldobj`/`stobj`, `clr.sizeof`, `clr.localloc`,
  `clr.ldtoken`, `clr.ldstr`, `clr.throw`/`rethrow`, `clr.ckfinite`,
  checked arithmetic and conversions (`clr.add_ovf`, `clr.conv_ovf`),
  `clr.cctor_trigger` (explicit static constructor runs, honouring
  `beforefieldinit`), plus `arith` and `cf`.
- **Value types and locals**: struct locals and fields whose address is
  not taken become SSA values (`clr.value`) with field insert/extract;
  address-taken ones stay as `clr.local_slot` with loads and stores (the
  counterpart of stack-slot promotion).
- **Exceptions**: explicit, as in `jir`: every op that can throw yields
  an optional exception result followed by a branch to the handler
  dispatch inside a protected region, or to the unwind block outside.
  CIL adds `finally`/`fault` (run on every exit path: `leave` targets and
  unwinding) and `filter` blocks (a predicate run before unwinding);
  `finally` is modelled as a region entered with the continuation as an
  argument (`clr.finally_enter`, `clr.endfinally` with the leave target),
  and duplicated only when the printer asks for it.

### Pseudo-C# printer

Generalized from `PseudoJava` (shared structuring: loops, if/else to the
post-dominator, switch with grouped cases, try regions, labeled breaks,
goto for the rest) with a C# surface: properties instead of `get_X()`/
`set_X()` calls, events, indexers, operators (`op_Addition`), `string`
concatenation and interpolation from `string.Concat`/
`DefaultInterpolatedStringHandler`, `foreach` over the enumerator pattern,
`using`/`lock`/`fixed` from their lowered shapes, nullable value types,
tuples (`ValueTuple`), lambdas and local functions from closure classes
(`<>c__DisplayClass`), and, in a later step, `async`/`await` and
`yield return` recovered from their compiler-generated state machines.
Names from metadata, portable PDB locals, and the project database.

## Passes on `clr`

1. **Type flow**: the stack and local types the verifier rules give,
   generic instantiation of callee signatures, `ldnull` typing,
   `native int` width (64-bit by default, 32-bit for x86-only
   assemblies), devirtualization of `callvirt` on sealed types and known
   receivers.
2. **Cleanup**: canonicalize, CSE, SCCP, null-check and bounds-check
   elimination where values are known, dead code, inlining of
   compiler-generated accessors and trivial properties.
3. **Deobfuscation** (the techniques IL protectors use, all decided by
   exact evaluation or proof):
   - **Renaming**: unreadable or invisible identifiers (control
     characters, homoglyphs, very long names) printed as stable readable
     names (`Class12.Method3`), the originals kept in hover and the
     project database.
   - **String and constant decryption**: calls of decryptors with
     constant arguments run by a `clr` interpreter (the `jir`
     interpreter's design: arithmetic, arrays, a `string`/
     `StringBuilder`/`Encoding`/`Convert`/`BitConverter`/`Buffer`
     model, `Aes`/`Rijndael`/`DES`/`TripleDES`, `MD5`/`SHA*`, static
     fields with `.cctor` run once, budgets); also decryptors reading an
     embedded resource or a static data blob (`<PrivateImplementationDetails>`
     fields with RVA data), read from the image.
   - **Proxy calls**: calls routed through generated delegates or small
     static forwarders (`Class.Method(a, b) => target(a, b)`), resolved to
     the direct call when the target is constant.
   - **Control-flow flattening**: `switch (state)` dispatchers with state
     arithmetic, unflattened by state propagation with the MBA prover
     (as for DEX and the native resolver).
   - **Reflection**: `Type.GetType("…").GetMethod("…").Invoke(…)` and
     `Delegate.CreateDelegate`/`MethodInfo` from constant names and
     tokens (`Module.ResolveMethod(0x06000012)`) to direct calls.
   - **MBA and opaque predicates**: the existing stack, unchanged.
   - **Method body encryption** ("anti-tamper"): bodies decrypted at
     startup by the module initializer (`<Module>..cctor`), often with
     native helpers. Handled by evaluating the initializer in the `clr`
     interpreter over an image memory model (`Marshal.Copy`,
     `VirtualProtect` as a no-op that records the request, pointer
     arithmetic on the mapped PE, the native helper through the
     existing x86/ARM64 emulator) and re-reading the method bodies from
     the decrypted image. When it cannot finish, the encrypted bodies
     are reported, not guessed.
   - **IL virtualization**: methods replaced by a call into an
     interpreter with a bytecode blob: the dispatch loop recognized on
     `cil`, then devirtualized through the existing VM dialect
     (`docs/vm-dialect.md`), the same approach as native VM handlers.
   - Anti-debug and anti-tamper checks (`Debugger.IsAttached`,
     `Environment.GetEnvironmentVariable` of profiler variables, module
     hash checks) shown with notes; their branches folded only when
     proved.
4. **Library recognition**: BCL and common NuGet packages by method
   fingerprints (IL shape plus called signatures), to name renamed
   library code.

## Studio integration

An `AssemblySession` (like `DexSession`):

| Native | DEX | .NET |
| --- | --- | --- |
| functions | classes and methods tree | assemblies, namespaces, types, members (methods, properties, events, fields) tree |
| disassembly | smali | IL |
| strings, imports | strings, framework references | user strings (`#US`), member references into other assemblies, P/Invoke imports (`DllImport`), resources |
| xrefs | method/field/class xrefs | method/field/type xrefs, delegate creation, `ldtoken` |
| lift views | jir / Java / JNI C / LLVM IR | clr / C# / LLVM IR |

Several assemblies can be open together (an app and its dependencies),
resolving references across them. Names, comments, the agent tools,
the project database (keyed by metadata token and assembly MVID) and the
jobs pane work as for DEX. Mixed-mode and ReadyToRun methods link to the
native disassembly and lift of their compiled code.

## Validation

- **Reader and IL listing**: compared against a reference on a corpus.
  The reference needs either the .NET SDK (a small dumper built on
  `System.Reflection.Metadata`, which ships in the runtime; it needs a
  compiler to build) or `ilspycmd`/`ildasm`. Only the runtime is
  installed on this machine (decision 1: the SDK comes when the work starts).
- **Methods (difftest)**: pure methods from our own test sources run on
  the installed runtime (`dotnet` host with a small harness assembly)
  against our `clr` interpreter and against LLVM IR compiled for the
  host, with the same random arguments; results and exception types
  compared. The counterpart of the JVM difftest.
- **Deobfuscation**: our own test sources protected with an open-source
  obfuscator (ConfuserEx, MIT) and hand-written protector-style
  patterns; the deobfuscated lift must print like the plain source and
  pass the difftest against the protected original. Commercial samples,
  if any, under NDA in `corpus-private/`.
- **Robustness**: every assembly of the installed shared framework and
  of any NuGet package cache present opened and lifted with 0
  failures (as the DEX front end was run over 1.1M methods).
- Test inputs only from our own sources (C#/IL written for the tests);
  framework assemblies are read where they are installed, never copied
  into the repository.

## Code layout

```
include/kraftwerk/Clr/        PE/CLI and metadata reader, signatures,
lib/Clr/                      bundles, portable PDB
include/kraftwerk/Dialect/Cil cil dialect (TableGen spec, decoder table)
include/kraftwerk/Dialect/Clr clr dialect, types, effects
lib/Target/Cil/               IL import, stack-to-SSA lift, type flow,
                              deobfuscation, interpreter
lib/Conversion/ClrToC/        pseudo-C# printer (shared structuring with
                              PseudoJava moved to a common place), LLVM IR
lib/Service/AssemblySession.cpp, lib/Service/ClrTools.cpp
web/src/components/ClrPanes.tsx
tools/kraftwerk-clr           command line: list, il, lift, decompile,
                              --deobfuscate, difftest
```

## Milestones

| | Contents | Done when |
| --- | --- | --- |
| N1 | Metadata reader, `cil` dialect (all opcodes, TableGen), IL printer, single-file bundles; Studio opens assemblies (tree, IL, strings, resources, xrefs) | our IL listing agrees with the reference on the framework assemblies and our test corpus |
| N2 | `clr` dialect, stack-to-SSA lift with type flow, value types, managed pointers, explicit exceptions incl. finally/fault/filter; `clr` interpreter; difftest harness | every method of the framework assemblies lifts to verified IR; our test methods pass the difftest |
| N3 | Pseudo-C# (structuring shared with PseudoJava, C# surface: properties, foreach, using, lock, lambdas, interpolation), portable PDB names; Studio C# view and agent tools | readable output for our test sources, all control-flow and exception forms |
| N4 | Deobfuscation: renaming, string/constant decryption, proxy calls, reflection, flattening, MBA | an obfuscated build of our test sources prints like the plain one and passes the difftest |
| N5 | Method body decryption (module initializer evaluation) and IL devirtualization through the VM dialect | protected test samples recover their method bodies |
| N6 | Optional: async/iterator state machines to `await`/`yield`; ReadyToRun native code links; NativeAOT and IL2CPP naming; writing a deobfuscated assembly back | each on its own when wanted |

## Risks

- **C# surface recovery** (async, iterators, pattern matching, records,
  closures) is the long tail; the plan prints correct lowered code first
  and lifts patterns one by one.
- **Generics** with reified types (shared code for references,
  specialized for value types) and constrained calls complicate the
  type flow; kept symbolic with attributes rather than expanded.
- **Anti-tamper evaluation** may need native emulation and a fair amount
  of `Marshal`/pointer modelling; bounded by budgets, reported when it
  stops.
- **No compiler on this machine** for test inputs: without the SDK,
  tests would need IL written by hand plus our own assembly writer
  (decision 1: the SDK is installed when the work starts).

## Decisions (settled with the user, 2026-12-08)

1. **.NET SDK**: installed by the user when the work starts (Roslyn for
   test sources, the reference metadata dumper, the difftest harness).
2. **Pseudo-C#** is the default view; IL is a second tab.
3. **A new `clr` dialect** next to `jir` (value types, managed pointers
   and finally/filter differ too much for one shared dialect).
4. **v1 is IL assemblies (N1–N4)**; method body decryption, IL VMs,
   NativeAOT and IL2CPP follow (N5, N6).
