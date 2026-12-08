Kraftwerk™ 0.3.0 — an MLIR-based lifter and deobfuscator for obfuscated code.

## What's new in 0.3.0

**ML model files** (new)
- **`kraftwerk-model`** and Studio sessions for pickle and PyTorch checkpoints (`.pth`, `.pt`, `.bin`, `.ckpt`), TorchScript archives, NumPy/joblib, GGUF, safetensors, ONNX and Keras (`.keras`, legacy `.h5`). It answers "is it safe to load this?" without running anything.
  - **Pickles** are decoded (identical to `pickletools`) and evaluated statically. Every import and call gets an allowed, unknown or dangerous verdict, and the tool says whether `torch.load(weights_only=True)` would accept the file.
  - **TorchScript** pickles and their `code/` are judged as `torch.jit.load` reads them.
  - **GGUF** is checked against llama.cpp's layout rules, with structure and tokenizer views. Chat templates are parsed and linted.
  - **ONNX** graphs are checked for external-data path traversal, custom operator domains and broken graphs.
  - **Keras** Lambda layers are disassembled (Python 3.14 bytecode) and module references are judged.
- Tensor tables and per-tensor statistics (NaN/Inf, all-zero, min/max/mean/std) for every format, F16/BF16/FP8/Q8_0 included.
- Studio panes for each format, with findings that jump to the offset, code line, tensor or graph node. Six of the new agent tools cover model files, and `--fail-on` lets CI pipelines reject unsafe files.

**Debug info**
- PDB and DWARF, located by GUID/age, build id, debuglink or dSYM UUID, or downloaded. Names, function starts, types, prototypes, globals, stack variables, source lines and register variables of optimized code (split DWARF included) feed the lift and the pseudo C.

**Pseudo C and types**
- Platform type libraries (glibc, OpenSSL, zlib, libcurl, Windows SDK) and user C declarations. Variables, fields, array elements and call arguments get names and types from library calls, prototypes and debug info. A new Types pane.
- Self-contained pseudo C, typed PLT calls, variadic imports passing what their format strings ask for, Win64 argument positions, and stable variable names.

**Kraftwerk Studio**
- Windows minidumps (`.dmp`) open as memory state, or attach to the opened binary, with a Sections pane and KUSER_SHARED_DATA/TEB/PEB members.
- "Lift all" from Analyze all, with one progress bar, rate and time left. A "lifted" tag in the functions pane, Go to history, and arrow-key navigation.
- Uploads stream to disk (up to 64 GiB) and fail with readable errors.

**Fixes**
- Damaged PE import tables, as in memory dumps, no longer abort the server.

## About Kraftwerk

**Lifting**: x86-64, i386, AArch64, ARMv7 and eBPF machine code (ELF, PE, Mach-O) to the `mach` dialect, LLVM IR, pseudo C and recompiled assembly, differentially tested against Unicorn and real hardware; Android DEX/APK and Java class files/JARs to typed Java SSA (`jir`) and Java; WebAssembly to the `wasm` dialect; JavaScript and inline HTML `<script>` blocks to the `js` dialect and deobfuscated JavaScript.

**ML model files**: static safety checks for pickle/PyTorch, TorchScript, GGUF, safetensors, ONNX and Keras files.

**Deobfuscation**: exact resolution of jump tables and computed jumps, opaque predicates, MBA simplification (SiMBA++), DEX string decryption and control-flow un-flattening, JavaScript deobfuscation (string arrays/base64/RC4, proxy objects, control-flow unflattening, `eval`/`Function`/JSFuck unpacking, anti-debug guards, int32 MBA and Z3 opaque predicates), native and JavaScript VM devirtualization (`vm` dialect), and CVE fix matching with Z3.

**Kraftwerk Studio**: a local web UI (`kraftwerk-server BINARY`, then http://127.0.0.1:8765) with disassembly, graph, hex, xrefs, synced output views, DEX/APK and JavaScript sessions, background lifts, a project database and a local LLM agent.

Packages: `linux-x64` (glibc 2.35+, Ubuntu 22.04 or later), `windows-x64` (Windows 10+), and `macos-arm64` (Apple Silicon, macOS 14+). See README.txt inside. Checksums in SHA256SUMS.txt.

Release builds leave out the CPU emulator (Unicorn, GPL-2.0-only): the emulate tool and PE loader emulation are not available; build from source with `--unicorn` for them.

Build it yourself: `scripts/build.sh --package` (Linux / macOS) or `scripts\build.ps1 -Package` (Windows).

This is a pre-release: expect rough edges.
