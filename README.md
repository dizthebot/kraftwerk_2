<p align="center">
  <img src="docs/images/logo.svg" width="96" alt="Kraftwerk logo">
</p>

<h1 align="center">Kraftwerk™</h1>

<p align="center">
  An MLIR-based lifter and deobfuscator for obfuscated code.<br>
  x86-64 · i386 · AArch64 · ARMv7 · RISC-V · eBPF · .NET (CIL) · Android DEX · Java (JVM) · JavaScript · WebAssembly<br>
  ELF · PE · COFF .lib · Mach-O (macOS, iOS) · eBPF ELF · .NET / Single-File · APK / DEX · JAR / .class · JS / HTML · Wasm · ML Models
</p>

---

Kraftwerk lifts machine code (x86-64, i386, AArch64, ARMv7, RISC-V, eBPF), .NET CIL,
Dalvik and JVM bytecode, JavaScript and WebAssembly into MLIR, simplifies it
there, and gives you LLVM IR, pseudo C, pseudo C#, Java or deobfuscated
JavaScript back. It also performs static safety analysis on ML model files. It
is built for code that does not want to be read: computed jumps, opaque
predicates, mixed boolean-arithmetic (MBA), encrypted strings, flattened
control flow and virtual-machine protection.

- **Exact lifting.** Registers are SSA values from the first instruction;
  flags are lazy; memory is an explicit token chain. Semantics are
  differentially tested against Unicorn, real hardware, HotSpot JVM and
  Node/V8 WebAssembly.
- **Deobfuscation that proves what it does.** Jump tables and computed jumps
  are resolved exactly (unresolved edges stay visible), MBA expressions are
  simplified with [SiMBA++](https://github.com/pgarba/SiMBA-) and proven
  equivalent, eBPF programs (RFC 9669 v1–v4, little- and big-endian,
  relocatable `ET_REL` ELF) recover BTF struct layouts and Linux kernel helper
  signatures, Android DEX and Java `.class` / `.jar` archives decrypt strings,
  un-flatten control flow and simplify MBA through a shared `jir` pipeline,
  JavaScript is deobfuscated in a sandboxed evaluator and MLIR pipeline
  (string arrays including base64/RC4, proxy objects, control-flow
  unflattening, `eval`/`Function`/JSFuck unpacking, anti-debug/self-defending
  guards, embedded `.wasm` extraction, and int32 MBA / Z3 opaque predicates),
  and WebAssembly modules (core, Fixed-Width & Relaxed SIMD, Threads/Atomics,
  Exception Handling, Typed Function Refs, WasmGC and bulk memory/table ops)
  are lifted through a `wasm` dialect with shadow-stack promotion, `br_table`
  unflattening, constant data-segment folding, sandboxed `start`/constructor
  execution and SiMBA++/Z3 simplification.
- **.NET / CIL lifting & deobfuscation**: ECMA-335 metadata reader (including
  .NET single-file bundles and Portable PDBs), `clr` MLIR dialect, CIL lifter,
  abstract interpreter, string/control-flow deobfuscation and pseudo-C# output.
- **Crypto, GUID & C++ RTTI recovery**: detects common S-boxes, tables and IVs
  (AES, DES, SHA-256/512, etc.), crypto library structs (OpenSSL, mbedTLS,
  LibTomMath, wolfSSL, Crypto++), Windows GUIDs (binary and string forms),
  C++ RTTI/vtables, and PDB/DWARF debug info (types, prototypes, locals, lines).
- **ML model safety checks**: static inspection of pickle/PyTorch, TorchScript,
  NumPy/joblib, GGUF, safetensors, ONNX and Keras files without executing them.
- **VM devirtualization**: a native, JavaScript or WebAssembly function that
  runs an interpreter over constant bytecode is evaluated through it; the
  recovered program is kept in the IR as a `vm` dialect.
- **CVE matching & OSS library identification**: give a CVE id and Kraftwerk
  fetches the advisory and the fix commit, finds the changed functions in the
  binary (including fully stripped binaries via a local multi-version SQLite +
  semantic-embedding OSS index) and checks their lifted code for the fix.
  Guards the fix adds (`if (len > 260) return …`, `if (b->len >= b->cap) …`
  with struct layouts from DWARF, computed from the project's headers when
  there is no debug info, or inferred from the code's loads; sums, bitfields,
  `sizeof`) are proven present or missing with Z3 on the lifted CFG, so
  off-by-one fixes are decided too; for installed packages, the distribution's
  backported fixes count (dpkg / rpm version order).
- **Kraftwerk Studio**, a local web UI with a built-in LLM agent, local
  `llama-server` model manager, and OSS/CVE scanner.

How it is built, and why on MLIR, is the subject of a blog series:
[reversing.software](https://reversing.software/).

![Kraftwerk Studio](docs/images/studio.png)
<sub>Kraftwerk Studio on an obfuscated AArch64 function from an Android
library (binary and function names hidden): functions, listing and graph,
hex view, and the resolved, MBA-simplified pseudo C.</sub>

## Contents

- [Quick start](#quick-start)
- [Examples](#examples)
- [Current results](#current-results)
- [Kraftwerk Studio](#kraftwerk-studio)
- [Building from source](#building-from-source)
- [How it works](#how-it-works)
- [Documentation](#documentation)

## Quick start

Download a release (Linux x64, Windows x64 or macOS arm64), unpack it, and run:

```sh
# Kraftwerk Studio: open http://127.0.0.1:8765
kraftwerk-server path/to/binary

# Lift one function to the C view from the command line
kraftwerk-server path/to/binary --tool=lift \
  --tool-args='{"addr":"main","view":"c","abi":"sysv"}'

# Lift an Android app's classes to Java, deobfuscated
kraftwerk-dex --emit=java --deobfuscate app.apk

# Lift Java .class / .jar bytecode to Java, deobfuscated
kraftwerk-java --emit=java --deobfuscate app.jar

# Lift an eBPF object (.o) with BTF structs and kernel helper names
kraftwerk-server prog.o --tool=lift \
  --tool-args='{"addr":"xdp_counter","view":"c","abi":"ebpf"}'

# Deobfuscate JavaScript (or inline <script> blocks in HTML)
kraftwerk-js --deobfuscate obfuscated.js

# Lift and deobfuscate a WebAssembly module to pseudo C
kraftwerk-wasm --deobfuscate --emit=c module.wasm

# Lift and deobfuscate a .NET assembly to pseudo C#
kraftwerk-clr --deobfuscate --emit=cs app.dll

# Inspect an ML model file for unsafe payloads
kraftwerk-model model.pt
```

Every tool prints its options with `--help`.

## Examples

All output below is real, produced by the tools from the test inputs in
`test/Inputs`.

### Mixed boolean-arithmetic

`mba_mul` hides a multiplication behind ands, ors and nots:

```asm
mov  rax, rdi
and  rax, rsi
mov  rcx, rdi
or   rcx, rsi
imul rax, rcx
mov  rcx, rsi
not  rcx
and  rcx, rdi
mov  rdx, rdi
not  rdx
and  rdx, rsi
imul rcx, rdx
add  rax, rcx
ret
```

Lifted to the C view, as written:

```sh
kraftwerk-server mba --tool=lift --tool-args='{"addr":"mba_mul","view":"c","abi":"sysv"}'
```

```c
uint64_t mba_mul(uint64_t rdi, uint64_t rsi) {
    uint64_t t1 = (rsi & rdi) * (rsi | rdi) + (rdi & ~rsi) * (rsi & ~rdi);
    return t1;
}
```

With MBA simplification (`"mba":true`, or `--mba` for `kraftwerk-lift`),
the result is proven equal at 64 bits before it is used:

```c
uint64_t mba_mul(uint64_t rdi, uint64_t rsi) {
    return rsi * rdi;
}
```

### VM devirtualization

`vm_mix` calls a small bytecode interpreter (`vm_run`: fetch, decode,
dispatch through a jump table) with a constant program. With
`"devirtualize":true` it is evaluated through the interpreter:

```sh
kraftwerk-server vm --tool=lift \
  --tool-args='{"addr":"vm_mix","view":"c","abi":"sysv","devirtualize":true}'
```

```c
; devirtualized: 8 virtual instructions in 1 interpreter run(s), 1 callee(s) evaluated, 429 operations
uint64_t vm_mix(uint64_t rdi, uint64_t rsi) {
    return (rdi * 3 + rsi) ^ 0x55;
}
```

The `mach` view keeps the recovered bytecode program, each instruction
followed by what its handler computed:

```mlir
vm.enter {bytecode = …, interpreter = …}
vm.insn {opcode = 0, …}            // ARG 0
vm.insn {opcode = 1, …}            // IMM 3
vm.insn {opcode = 4, …}            // MUL
%0 = arith.muli %arg7, %c3_i64 : i64
vm.insn {opcode = 0, …}            // ARG 1
vm.insn {opcode = 2, …}            // ADD
%1 = arith.addi %0, %arg6 : i64
vm.insn {opcode = 1, …}            // IMM 0x55
vm.insn {opcode = 5, …}            // XOR
%2 = arith.xori %1, %c85_i64 : i64
vm.insn {opcode = 7, …}            // RET
vm.exit {insns = 8 : i64}
```

`vm_keyed` decrypts its bytecode in a run-once initializer behind a
writable flag and decodes each fetched byte with a rolling key. The exact
evaluation cannot decide the flag, so it is evaluated again under an
assumption that the output states (and the stores the initializer makes
stay):

```c
; devirtualized: 10 virtual instructions in 1 interpreter run(s), 1 callee(s) evaluated, 850 operations
; devirtualized assuming writable memory held its initial value at entry: [0x2025b0, 1 byte] = 0x00
uint64_t vm_keyed(uint64_t rdi, uint64_t rsi) {
    ...
    return (((rdi - rsi) << 4) ^ (rsi * rdi)) + 1;
}
```

![Devirtualization in Studio](docs/images/devirt.png)
<sub>The same in Studio: the listing still shows the call into the
interpreter, the pseudo C shows what it computes.</sub>

### Android DEX

`Obf.classify` is a flattened state machine whose strings are encrypted
byte arrays:

![Obf.classify before deobfuscation](docs/images/dex-before.png)

```sh
kraftwerk-dex --emit=java --deobfuscate --class='LObf;' --method=classify classes.dex
```

```java
// deobfuscation: 4 strings decrypted, 10 jumps threaded, 2 rounds
public static String classify(int p0) {
    String str0;
    if (p0 != 1) {
        if (p0 != 2) {
            if (p0 >= 0) {
                str0 = "many";
            } else {
                str0 = "neg";
            }
        } else {
            str0 = "two";
        }
    } else {
        str0 = "one";
    }
    return str0;
}
```

### JavaScript

`features.medium.js` (generated by `javascript-obfuscator`) hides an FNV-1a
checksum behind rotated/encoded string arrays, proxy objects, split numeric
constants, dead branches and self-defending wrappers:

```js
function checksum(_0x5bd287){function _0x3556b8(_0x5aef0d,_0x270184,_0x17686b,_0x2e34dd){return a0_0x1aa4(_0x270184-0x3b0,_0x5aef0d);}const _0x470392={};function _0x15348a(_0x51f6ad,_0x1f10c1,_0x32cf0e,_0x2ec72c){return a0_0x1aa4(_0x2ec72c- -0x1e1,_0x51f6ad);}_0x470392[_0x15348a(-0x6,-0x10,-0x9,-0x6)]=function(_0x4233a7,_0x532427){return _0x4233a7<_0x532427;},...
```

```sh
kraftwerk-js --deobfuscate --deobfuscate-stats test/Inputs/js/obfuscated/features.medium.js
```

```js
// 17 string-array functions, 80 calls decoded, machinery removed
// 18 proxy uses inlined, 3 proxy objects removed, 0 dispatch loops undone
// 1 protections disarmed, 0 unpacked, 0 MBA simplified, 0 opaque predicates proved
// 14 expressions, 47 folded, 2 literals printed plainly, 3 dead branches removed
function checksum(_0x5bd287) {
  var _0x32dd08 = 2166136261;
  for (var _0x56f302 = 0; _0x56f302 < _0x5bd287.length; _0x56f302++) {
    _0x32dd08 ^= _0x5bd287.charCodeAt(_0x56f302), _0x32dd08 = _0x32dd08 * 16777619 >>> 0;
  }
  return _0x32dd08.toString(16);
}
```

### WebAssembly

`test/Inputs/wasm/vm.c` compiles four bytecode VMs (a `br_table` stack VM, a
rolling-key XOR-encrypted VM, a branching register VM, and a `call_indirect`
handler-table VM) to `.wasm` with `clang --target=wasm32 -O2`. With
`--devirtualize`, each interpreter collapses directly to clean pseudo C and
difftests bit-for-bit against Node/V8:

```sh
kraftwerk-wasm vm.wasm --func=vm_abs_diff --devirtualize --emit=c
kraftwerk-wasm vm.wasm --func=vm_table --devirtualize --emit=c
```

```c
uint32_t vm_abs_diff(uint32_t a0, uint32_t a1) {
    return a0 < a1 ? a1 - a0 : a0 - a1;
}

uint32_t vm_table(uint32_t a0, uint32_t a1) {
    return (a1 ^ 3) * (a0 + 7);
}
```

### Java (`.class` / `.jar`)

`test/Inputs/java/Sample.java` compiles an XOR-encrypted string helper
(`greet`) and an MBA addition (`mbaAdd`) with `javac`. `kraftwerk-java` lifts
JVM bytecode directly to `jir` and runs the shared deobfuscation pipeline:

```sh
kraftwerk-java --deobfuscate --emit=java --class='LSample;' --method=greet sample.jar
kraftwerk-java --deobfuscate --emit=java --class='LSample;' --method=mbaAdd sample.jar
```

```java
public static String greet(String who) {
    return "kraft" + ":" + who;
}

public static int mbaAdd(int x, int y) {
    return x + y;
}
```

### eBPF

`test/Inputs/bpf/ebpf.c` compiles an XDP packet counter (`clang --target=bpf
-mcpu=v4 -O2 -g`). Kraftwerk parses the relocatable `ET_REL` object, recovers
struct fields and prototypes from `.BTF`, and names the 211 Linux kernel BPF
helpers automatically:

```sh
kraftwerk-server ebpf.o --tool=lift --tool-args='{"addr":"xdp_counter","view":"c","abi":"ebpf"}'
```

```c
int xdp_counter(struct xdp_md *ctx) {
    uint8_t stack[65536];
    uint32_t t2;
    uint64_t t1, ret, ret_2, ret_3;
    t1 = stack + 0xffbc;
    *(uint32_t *)t1 = ctx->ingress_ifindex;
    ret = bpf_map_lookup_elem(0x12000, t1);
    if (ret == 0) {
        t2 = 1;
    } else {
        ret_2 = mix_hash((uint64_t)(ctx->data_end - ctx->data), *(uint64_t *)ret);
        *(uint64_t *)ret = *(uint64_t *)ret + ret_2;
        bpf_trace_printk(0x13000, 0xa, ret_2);
        t2 = 2;
    }
    return t2;
}
```

### More from the command line

```sh
kraftwerk-lift app --list-functions                      # function starts
kraftwerk-lift app --func=0x401130 -O                    # the mach dialect, cleaned up
kraftwerk-lift app --func=main --resolve --abi=sysv --emit=llvm
kraftwerk-lift app --func=main --resolve --mba --abi=win64 --emit=llvm
kraftwerk-lift ebpf.o --func=xdp_counter --abi=ebpf --emit=llvm
kraftwerk-lift libfoo.so --func=foo --abi=lp64d -O       # RISC-V (RV64, RV32: ilp32d; RVV 1.0)
kraftwerk-lift --hex "48 8d 04 37 c3" --abi=sysv         # raw bytes
kraftwerk-lift dump.exe --func=0x140001000 --snapshot --resolve --abi=win64 --emit=llvm
                                                         # a dumped process: keys and jump bases from its memory
kraftwerk-lift app --survey --resolve                    # what does not lift yet
kraftwerk-dex --emit=smali|jir|jni|llvm app.apk          # other DEX views
kraftwerk-java --emit=bytecode|jir|jni|llvm app.jar      # other Java views
kraftwerk-js --deobfuscate --emit=jsir-ssa|vmir|libraries app.js
kraftwerk-js --deobfuscate --extract-wasm=out/ bundle.js # unpack embedded .wasm
kraftwerk-wasm --deobfuscate --run-start --emit=wat|ir|vmir|c|strings|libraries app.wasm
kraftwerk-clr --deobfuscate --emit=il|clr|cs app.dll     # .NET IL, clr IR or pseudo C#
kraftwerk-model --fail-on=dangerous checkpoint.pth       # ML model safety check
```

Does a binary contain the fix for a CVE?

```sh
kraftwerk-server libfoo.so --tool=cve_match --tool-args='{"id":"CVE-2024-12345"}'
```

`kraftwerk-server BINARY --tool=NAME --tool-args=JSON` runs any of the
agent's tools once and prints the result (`lift`, `disassemble`,
`xrefs_to`, `search_strings`, `function_signature`, …), which is handy in
scripts.

## Current results

VM devirtualization of commercially protected test programs (small C
functions: arithmetic, constants, a serial check), each function compared
with the original by `kraftwerk-difftest` on random inputs:

| Protector family | Functions | Devirtualized and equal | Not devirtualized |
|---|---:|---:|---:|
| Stack VM, two versions | 26 + 26 | 26 + 26 | 0 |
| Register VM with its context in a global, three variants | 78 | 65 | 13 |
| VM unpacked by its loader and entered for each instruction | 26 | 26 | 0 |

(2026-12-25. Most take seconds, the slowest but one about a minute and a half.
The serial check of the last family takes four and a half minutes. It and the
three functions it calls are lifted from a state in which the program ran them
before: `--stop-at`, `--emulate-call`, in Studio "Emulate loader…".)

None of these functions was devirtualized to a wrong result: where the
evaluation cannot be exact it stops and the function stays as it was, with the
reason. What is left are the serial check and what it calls in the second
family, and one crc32: jumps and stores whose address the evaluation loses
track of. `docs/HANDOVER.md` has the details.

All lit tests pass: 255 with every front end built (`build-full`; one more
needs a tool that is not installed), 238 without RISC-V and the other optional
parts (`build`).

## Kraftwerk Studio

`kraftwerk-server BINARY` starts a local server on `127.0.0.1:8765` and
serves the UI; nothing leaves your machine.

- Functions (with automatic feature tags: `aes`, `sha256`, `sha512`, `rc4`,
  `tea`, `crc32`, `crypto`, `VM`, `obf`, `MBA` (and `deobf` once a lift simplified it), `simd`, `syscall`, `anti-dbg`),
  strings (ASCII and Unicode with data xrefs), imports, exports, **Crypto**
  (tables, IVs, crypto functions) and **GUIDs** panes, plus **Types** and
  PDB/DWARF debug info (with file open/drop dialog); linear disassembly, graph
  and hex views with rename (`n`, also variables and parameters in the pseudo C),
  comment (`;`), xrefs (`x`), clickable callee navigation in pseudo C, and
  back/forward.
- Native binaries (ELF, PE, Mach-O, Windows COFF `.lib` archives and minidumps
  `.dmp`) with C++ RTTI/vtable resolution and demangled callee names.
- Memory snapshots: PE dumps in memory layout and Windows minidumps open as
  the process's state, or a **Memory dump…** is attached to the opened
  binary; with the snapshot switch on, loads the function does not write
  read the dumped bytes (protected code keeps keys and jump bases there);
  in a minidump, thread-local reads go through a dumped thread's TEB.
- Dynamic API resolution in the pseudo C: `GetProcAddress` / `dlsym`
  results are named `F_<Symbol>` and typed with the function's prototype,
  `LoadLibrary` / `dlopen` handles are named after their module
  (`hMod_xgameruntime`), and the
  resolved global slots are kept for the whole binary. Control Flow Guard
  dispatch thunks lift as plain indirect calls.
- PDB downloads from Microsoft's public symbol server, only when you ask
  (the debug info dialog says what is sent; cached in
  `~/.cache/kraftwerk/debug`, `--symbol-server=none` turns it off).
- Output tabs for pseudo C, `mach`, LLVM IR, optimized LLVM IR, recompiled
  assembly and diagnostics, synced to the listing.
- Lift options in the toolbar: ABI (including `ebpf`), resolve, MBA,
  devirtualize; relocatable eBPF ELF objects (`.o`) recover `.BTF` struct
  fields and kernel helper names automatically.
- Background lifts (Jobs), a project database per binary with names,
  comments and stored lifts (in `~/.local/share/kraftwerk/projects` on
  Linux, `~/Library/Application Support/kraftwerk/projects` on macOS,
  `%LOCALAPPDATA%\kraftwerk\projects` on Windows; `--project-dir=DIR` or
  `beside` for `BINARY.kraftwerk.db` next to the binary).
- A file and folder browser for opening binaries, memory dumps and models,
  and a **Settings** dialog for themes (including LCARS), fonts and sizes.
- .NET / CIL assemblies (`.dll`, `.exe`, single-file bundles, Portable PDBs)
  with types/methods, IL, `clr` IR, pseudo-C# views and deobfuscation.
- ML model files (`.pt`, `.pth`, `.ckpt`, `.gguf`, `.safetensors`, `.onnx`,
  `.keras`, `.h5`, `.pkl`, `.joblib`) with static safety findings and tensor
  inspection.
- Android APKs (also bundles of split APKs: `.apks`, `.xapk`, `.apkm`), DEX files and Java `.class` / `.jar` / `.war` archives with
  Java, smali / JVM bytecode, `jir`, JNI C and LLVM IR views and a
  deobfuscate switch.
- JavaScript and HTML files (`.js`, `.mjs`, `.cjs`, `.html`) with formatted
  and deobfuscated views, `js` IR, functions and decoded strings panes,
  scope-checked renaming (`n`), comments (`;`), sandboxed expression
  evaluation and bundle/library fingerprinting.
- WebAssembly modules (`.wasm`, including Fixed-Width/Relaxed SIMD,
  Threads/Atomics and Exception Handling) with functions, WAT disassembly,
  pseudo C / `wasm` IR / LLVM IR views, deobfuscation, MBA,
  `start`/constructor emulation, VM devirtualization, strings and
  toolchain/crypto fingerprints.
- **Local AI models & OSS/CVE Studio UI**: a toolbar **Models…** manager
  discovers local GPUs (`llama-server --list-devices`), downloads pre-trained
  GGUF models and the prebuilt `oss-index.db` from Hugging Face in one click,
  and manages local `llama-server` instances for both the naming/agent LLM
  and the Model B embedding encoder. The **Agent** pane and a one-click
  **Name (AI)** button in the pseudo-C view rename functions, parameters, and
  locals directly; the **CVE / OSS** pane scans stripped binaries for embedded
  open-source library versions and feeds matched function addresses into the
  Z3 CVE guard prover. Pre-trained weights and index on Hugging Face:
  - [`pgarba/kraftwerk-re-qwen3-8b-v1-gguf`](https://huggingface.co/pgarba/kraftwerk-re-qwen3-8b-v1-gguf)
    (primary `Qwen3-8B` `Q6_K` + `DFlash` drafter)
  - [`pgarba/kraftwerk-re-bolt-e4b-v1-gguf`](https://huggingface.co/pgarba/kraftwerk-re-bolt-e4b-v1-gguf)
    (fast batch-naming `Nemotron-3.5-Bolt-E4B` `Q6_K` companion)
  - [`pgarba/kraftwerk-re-oss-embed-0.6b-v1-gguf`](https://huggingface.co/pgarba/kraftwerk-re-oss-embed-0.6b-v1-gguf)
    (Model B `Qwen3-Embedding-0.6B` `Q8_0` encoder + 22-library `oss-index.db`)
  See [`scripts/re-model/README.md`](scripts/re-model/README.md) for manual
  `llama-server` commands and the full training pipeline.

## Building from source

The build scripts do everything: the Studio frontend, LLVM/MLIR 23.1.6
(built once into `deps/`), [SiMBA++](https://github.com/pgarba/SiMBA-) and the tools.

**Linux / macOS**

```sh
# Ubuntu: apt install cmake ninja-build git clang lld nodejs npm \
#                     zlib1g-dev libsqlite3-dev libz3-dev pkg-config
# macOS (Xcode Command Line Tools + Homebrew): brew install cmake ninja node
scripts/build.sh                 # binaries in build-release/bin
scripts/build.sh --package       # kraftwerk-VERSION-{linux-x64,macos-arm64}.tar.gz
```

**Windows** (Visual Studio 2022 with the C++ workload and "C++ Clang
tools", Git, Node.js; dependencies come from vcpkg)

```powershell
scripts\build.ps1                # binaries in build-release\bin
scripts\build.ps1 -Package       # and kraftwerk-VERSION-windows-x64.zip
```

Options: `--llvm DIR` / `-Llvm DIR` reuses an existing LLVM/MLIR install,
`--no-simba` builds without MBA simplification, and `--unicorn` /
`-Unicorn` adds the emulation features (Studio's emulate tool, PE loader
emulation, `--emulate-loader`). Release builds leave Unicorn out because
it is GPL-2.0-only.

**Development build and tests** (Linux, with Unicorn):

```sh
cmake -G Ninja -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DMLIR_DIR=deps/llvm-install/lib/cmake/mlir \
  -DKRAFTWERK_SIMBA_DIR=deps/simba
ninja -C build && ninja -C build check-kraftwerk   # tests whose tools are missing (.NET SDK, qemu, NDK, …) are unsupported

# Check a lift against Unicorn on random inputs
build/bin/kraftwerk-difftest app --abi=sysv --resolve --func=foo:ptr,small
```

## How it works

```
  binary · .lib · eBPF / .NET / APK · JAR · .class / JS · HTML / Wasm
       │  decode / parse (Zydis, LLVM MC, own eBPF / CIL / DEX / JVM / ES2024 / Wasm readers)
       ▼
  mach / clr / dex · jvm / js / wasm   SSA values, lazy flags, explicit memory / environments
       │  resolve indirect jumps (iterate lift + simplify), stack promotion,
       │  calling conventions, string decoding, unflattening, MBA (SiMBA++),
       │  devirtualization (vm)
       ▼
  arith / cf / clr / jir / js          plain MLIR, simplified by the standard passes
       │
       ▼
  LLVM IR / CLR / JS  ──►  pseudo C · pseudo C# · Java · deobfuscated JS · recompiled assembly
```

Each step stays exact: what cannot be proven is left explicit (an
unresolved `mach.jump_indirect`, an MBA that is not replaced, a function
that is not devirtualized, with the reason) instead of being guessed.

## Documentation

- [reversing.software](https://reversing.software/): the blog series on
  Kraftwerk (MLIR for lifting, the `mach` dialect, differential testing,
  deobfuscation, VM devirtualization, Studio)
- [`docs/design.md`](docs/design.md): the design
- [`docs/vm-dialect.md`](docs/vm-dialect.md): VM devirtualization
- [`docs/dotnet-design.md`](docs/dotnet-design.md): the .NET / CIL front end and deobfuscator
- [`docs/dex-design.md`](docs/dex-design.md): the Android DEX front end
- [`docs/js-design.md`](docs/js-design.md): the JavaScript front end and deobfuscator
- [`docs/wasm-design.md`](docs/wasm-design.md): the WebAssembly front end and deobfuscator
- [`docs/riscv-plan.md`](docs/riscv-plan.md): the RISC-V front end (RV64GC, RV32, RVV 1.0)
- [`docs/debuginfo-design.md`](docs/debuginfo-design.md): PDB and DWARF debug info
- [`docs/ml-models-design.md`](docs/ml-models-design.md): ML model file safety checks
- [`docs/re-model-plan.md`](docs/re-model-plan.md): the local RE models and the OSS index
- [`docs/lean-verification.md`](docs/lean-verification.md): Lean proofs of deobfuscation steps
- [`docs/android-app.md`](docs/android-app.md): Studio as an Android app, with the engine in it
- [`docs/webui.md`](docs/webui.md): Kraftwerk Studio
- [`docs/security.md`](docs/security.md): security review (hostile
  binaries, the local server, the agent)
- [`docs/HANDOVER.md`](docs/HANDOVER.md): current state and next steps

---

<sub>Kraftwerk™ © 2026 Peter Garba. MBA simplification uses
[SiMBA++](https://github.com/pgarba/SiMBA-). The optional emulation
features use [Unicorn](https://www.unicorn-engine.org/) (GPL-2.0).</sub>
