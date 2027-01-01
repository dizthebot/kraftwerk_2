# Kraftwerk handover (2027-01-01)

Start here in a new session, then read `docs/design.md`.

## Status in one paragraph

Kraftwerk (formerly Heber) is an MLIR-based x86-64 lifter for obfuscated code. Milestone 1 is done: compiled x86-64 functions (487 mnemonics with their own semantics, incl. SSE up to 4.2, AVX/AVX2, FMA, F16C, BMI1/2 and scalar/packed FP, plus 194 VEX mnemonics lifted through their legacy SSE semantics) lift to the `mach` dialect, export to LLVM IR and match Unicorn or, for VEX code, the host CPU on random state; 99.99% of the functions in the locally built LLVM tools and 99.95% in unprotected Windows binaries lift without gaps, and all four protected samples lift without gaps. Cleanup passes make the output readable: stack promotion, calling-convention pruning (`--abi=sysv|win64`), read-only image constants and lane vectorization (`clz32` matches Saturn exactly after LLVM -O2; `guarded` is 228 instructions against Saturn's 282). Milestone 2 is well under way: `--resolve` iterates lift and simplify to resolve jump tables (bounded, unbounded, two-level), constant computed jumps, merges of constant targets and constant conditional branches, always exactly (unresolved edges stay `mach.jump_indirect`). Milestone 3 has started: SiMBA (the user's own project) is linked as a library; `--mba` simplifies linear MBAs exactly and nonlinear ones at 64 bits through a 16-bit candidate plus an exact proof. For PE files, `--emulate-loader` runs the loader stub in Unicorn with a minimal Windows environment and lifts from the state it hands over; the difftest runs Windows functions in that environment, with callees bridged to Unicorn. Since then: front ends for AArch64, i386, ARMv7 and Android DEX (sessions 7-9), Kraftwerk Studio, a first cut of VM devirtualization as a `vm` dialect (session 10, docs/vm-dialect.md), and in session 11 Mach-O, a security review, CVE matching against a binary (guards proven with Z3, struct layouts from DWARF, source or the code itself) and names for parameters and variables in the pseudo C; on 2026-12-14 a RISC-V front end (RV64GC and RV32 with the usual extensions, RVV 1.0; `docs/riscv-plan.md`). 318 lit tests at 2027-01-01, none failing in `build` and `build-full` (some unsupported without their tools) (SiMBA tests need `-DKRAFTWERK_SIMBA_DIR`, one needs a host with AVX2 and FMA, the DEX tests need the Android SDK tools).

## TA-audit plan status (2027-01-01)

A seven-item plan to make Kraftwerk disassemble and audit stripped AArch64 GlobalPlatform/QSEE trustlets drove the recent sessions (the plan itself lives in a private gaps doc, not here; nothing below names a sample). All seven are built, tested and committed:

- **1 — split Qualcomm MBN loader** (`43f4a03`; "Loader: Qualcomm split MBN" below).
- **2 — GP entry recogniser** (`c69a9ea`, gated in `1d4c7fb`; "GlobalPlatform TA entry recogniser").
- **3 — library signatures**: public-library naming+typing (`002e33d`) and user-supplied signatures for proprietary libraries (`0dfec3e`; "Library-match prototypes"). **Only remaining piece of the whole plan:** the BoringSSL corpus build (a `scripts/re-model` data/pipeline task producing a `~/.cache/kraftwerk/oss-index.db`, not a unit-testable code change) — see the end of "Library-match prototypes".
- **4 + 5 — double-fetch + capacity/overflow checker** (`84bc3dd`, `stp`-fill fix `98e079d`; "Shared-memory double-fetch + capacity checker").
- **6 — GP struct/type auto-apply** (`34e9807`, pseudo-C array/union fix `50f24e4`; under "GlobalPlatform TA entry recogniser").
- **7 — resolved indirect dispatch as xref edges** (`0c2e8cc`; end of "Function extents").

Validated synthetically throughout, plus one pass over a real stripped TA that tightened the recogniser (see its section). Open, by design: recogniser/heuristic thresholds are tuned mostly on synthetic inputs and may need adjusting on more real TAs; no automatic `{len,data[N]}` TA-command-struct inference yet (hand-define with `define_types`/`apply_type`).

## Agent-API hardening from RE feedback (2026-12-28)

From a 30-item feedback log of five security-RE sessions against 0.5.0 (`docs/KRAFTWERK-FEEDBACK.md`, kept in the target's repo, not here). Most items had already landed since 0.5.0 (jump-table discovery, VA-0 segments, address-range filters and pagination, the `modules`/`callgraph`/`notepad`/`fuzz`/`taint`/`snapshot`/`read_struct` tools, coverage-guided fuzzing with crash triage, bounded/UNBOUNDED taint, `decls:false`, region-scoped lift, the OpenAI-schema doc at `webui.md`). What this session added:

- **oss_identify out-of-distribution guard + reversible apply** (P0; `OssIndex::matchBinary`/`applyNames`, `OssBinaryReport::outOfDistribution`). A whole hypervisor "matching" curl + sqlite + libpng at a few functions each is the tell that the index never saw the image: when several projects match but none forms a cluster (>=8 functions at high confidence), the report is flagged and `formatReport` prints a `WARNING`. `apply_names` now goes through `applyNames`, which refuses on an out-of-distribution report unless `force:true`, and tags every name it applies with provenance "oss_identify".
- **reset_names tool + name provenance** (P1; `Session::tagAutoNames`/`autoNamed`/`resetAutoNames`, stored in the `extra` table as `autoname:<source>`). `reset_names provenance:oss_identify` undoes a whole auto-applied batch in one call; `reset_names addrs:[...]` clears specific ones. An empty `rename` already cleared a name (falls back to the symbol or sub_<addr>); its message now says "reset".
- **Partial-lift warning** (P2; the `lift` tool). When a whole-function lift from its start recovers fewer than half the instructions the discovered extent holds, the footer carries `; WARNING: lifted N of ~M instructions in the extent; body not fully recovered (unresolved dispatch at 0x…)`. A silent partial lift that still ends in `ret` is the one case the IR can mislead.
- **grep_ir tool** (P2). `grep_ir(root, pattern, depth, abi, view, max_functions)` lifts every function reachable from `root` by its callees (BFS, cached lifts) and reports the matching lines — "is field X / offset +N touched anywhere under this entry point?" without a hand-rolled walk over `callgraph` + `lift`.
- **cve_match OSV message** (P3; `fetchAdvisory`). A bare CVE id OSV does not have (Android/Qualcomm/kernel advisories are not in OSV) now returns "not found in OSV; pass a local advisory_file / patch_file / source_dir" instead of a raw `curl exit 22`.
- **disassemble `before` at a branch-table/BTI target** (item 1; `Session::listingBefore`). Anchors at the enclosing function start when there is one and decodes forward, so `before` is correctly aligned at a `bti j` landing pad where linear back-decode cannot resynchronize.
- Tests: `Service/tool-extras.test` (grep_ir, reset_names, empty rename), the apply/reset+provenance path added to `Service/oss-index-cve.test`; `Service/aarch64-disasm-before-bti.test` already covers item 1.
- **Still open: item 9** — an unresolved indirect call through a loaded function pointer (QTEE `Object_invoke`: `obj->f(ctx, op, args, counts)`) prints as `(*fp)()` with the arguments dropped, because the callee's arity is unknown. A best-effort "args at the indirect call were x0..xN" note needs argument-register liveness at the call site in the lifter (not the printer), and corpus-wide validation; deferred rather than rushed. The RTTI-vtable case is already typed by `resolveVirtualCalls`.

## Function extents (2026-12-29)

`Session::extentOf` gives the code of one function. After function discovery it uses discovery's own walk (`FunctionWalker`: jump tables, calls that never return, other functions' starts); without it, the plain `Disassembler::walk`, which then ends at a call target right behind a call. `function_info`, `callgraph`, `grep_ir`, `/api/function`, `/api/cfg` and the partial-lift warning use it. They used the plain walk before and ran on into the next function after a call that never returns, so the warning fired for complete lifts. Functions with code past their symbol's end, after discovery: sqlite clang 509 -> 0, sqlite gcc 353 -> 0, jimtcl 110 -> 0, zydis AArch64 13 -> 3.

The xref index uses the same walk (`Session::walkWith`). An instruction that several walks reach belongs to the function that starts closest before it (it was whichever thread came first). References only a walk past a function's end reaches are kept, with no function. References credited to the wrong function, after discovery: sqlite clang about 2600 -> 0, sqlite gcc about 3000 -> 0, zydis AArch64 49 -> 8.

Two sources of false function starts are gone: the `adr` a jump table's offsets are added to, and spills to `[rsp+8..0x20]` counted as a Win64 prologue in files that are not PE.

The jump of a jump table is now a reference (`XrefKind::Jump`, `Xref::table`) to each of its cases, so `xrefs_to` on a switch case names the dispatch that reaches it (KRAFTWERK-FEEDBACK item P2). The edges come from discovery's walk (`FunctionExtent::tableEdges`, filled by `FunctionWalker::walk`); without discovery there are none (the plain walk does not resolve the tables). `xrefs_to` marks them `(jump table)`, `/api/xrefs` sets `"table":true`. Checked against symbols on five libraries (sqlite with clang and gcc, jimtcl, zydis on x86-64 and AArch64): 204 switch jumps, 3061 case edges, none into another function. Tables discovery does not resolve (e.g. an address that depends on the way into a loop) give no edges.

The `writes_to` tool is the dual of `xrefs_to` (KRAFTWERK-FEEDBACK item P1): for a callback / ops-pointer slot it lists the instructions that store to it and, when the stored register holds a code address (an `adr`, or `adrp`+`add` of a function), names that function as the candidate target the `blr`/`blr`-through-pointer would reach. The slot a callback is read from is usually in BSS (zero in the file), so the slot itself and `xrefs_to` give nothing; the store does. Built in the xref pass (`Session::writesTo`, `stores`; `StoreXref`; `/api/writes`), AArch64 only. `size` makes it a range for a whole table. Test: `Service/aarch64-writes-to.test`.

`function_info` turns an indirect call/jump into its candidate targets (`Session::indirectTargets`): when the call's register is loaded from a constant slot, the code addresses stored to that slot, as `indirect call 0x... -> candidates: name(0x...)`.

Both use `ConstRegsA64` (lib/Service/ConstRegsA64.cpp), a forward data flow over the function: a register is known only when it is known on every path (one address, or one of up to four, as after a branch or `csel`), calls forget x0-x18 and x30, and `ldp`, `w` writes and write-back count as writes. Before, a scan in address order was used and was often wrong: of the 4 distinct stores of a code address it gave on the private image, 3 were false (two stored a string, one a call's result; an earlier version of this file called all of them right). The fourth is real and goes to an element of a table: it is now found, with both addresses it can write. No indirect call on that image gets a candidate (checked over all 3047 functions).

An index register, or `madd` for an array of structs, gives a table (`Access::indexed`, `StoreXref::indexed`, marked `[indexed]`; `/api/writes` has `indexed` and all `values`): base + field offset is known, the element is not. Such a store is listed at the table's first element only (its length is not known), and a call and a store go together when that address is the same; so a call through an index does not get what is stored at a constant slot further into the table. An address in a string kept with the code is no code address. Limits: pointers passed in as parameters and tables filled by stepping an address are not resolved; `stp`, `stur` and `stlr` are not recorded; a call that does not return is taken to fall through when the code behind it is the function's (known values are lost there: one store on that image); a `br` whose table is not resolved has no edges. The candidates are what the image's code stores: other writers (a pointer in initialised data, memcpy, another module) are not seen. `xrefs_to` keeps the scan in address order for data references: it finds more, and can give a wrong one. Tests: `Service/aarch64-indirect-paths.test`, `aarch64-indirect-indexed.test`.

A resolved indirect call or jump is now an edge in the xref index too (`Xref::indirect`, `Session::addIndirectEdges`, run at the end of the xref build once the store index exists): `xrefs_to` on a handler names each dispatch that reaches it through a table or callback slot, marked `(indirect)`, and `/api/xrefs` sets `"indirect":true`. `callgraph down` follows them as callees (its `up` already did, via `xrefsTo`), so the graph reaches dispatch targets. The edge pass re-runs `ConstRegsA64` per function with an indirect branch; on a 3000-function image it adds about 0.2s to the one-time index build. This completes item 7 of the TA-audit plan (switch/jump-table cases were already edges from the earlier P2 work). Where a dispatcher's targets are not statically known (a handler arrives as a parameter), there are still no edges — that needs the interprocedural step (plan items 2-3).

Still open: the function index's own closure, the call graph for summaries (`Analysis.cpp`) and the order of AI naming still use the plain walk.

## Loader: Qualcomm split MBN (2026-12-31)

A Qualcomm secure image ships split: a `.mdt` with the ELF header and program-header table, plus one `.bNN` file per program header holding that segment's `p_filesz` bytes (to place at its `p_offset`). The `.mdt` alone has no code, so loading it gave an all-zero image. `BinaryImage::loadFile` now detects such a set (`mergeSplitMbn`: the file is a 64-bit LE ELF and a `<stem>.b00` sibling exists) and stitches it back into one in-memory ELF before parsing. The hash and signature segments are `PT_NULL`, so they were never mapped as code. An already-merged `.mbn` and any ordinary file fall through unchanged. A load note (now shown by the `modules` tool, which lists `note:` lines first) records the merge. Test: `Service/aarch64-split-mbn.test` (a synthetic AArch64 ELF split the same way by `test/Inputs/aarch64/split_mbn.py`; no sample in the tree). The split layout was the "can't even start" blocker for auditing these images: without the merge the only input Kraftwerk could open had no code in it.

Discovery follows AArch64 tables whose address is set far before the `br` (before a loop): `FlowA64::valueBefore` goes back along every path and takes the address only when all agree. Such a jump is deferred until the rest of the function is decoded.

## GlobalPlatform TA entry recogniser (2026-12-31)

For a GlobalPlatform / QSEE trusted application, the interesting attack surface is the command handler reached through the framework's indirect dispatch (`cmnlib`/`GPAppLib` → the TA's `TA_InvokeCommandEntryPoint`), not the ELF entry point; `analyze_all`/`discover_functions` from the entry do not land on it. The new `gp_entries` tool finds it by the **shape of its body**, since these images are stripped and carry no GP names: the GP invoke signature is `TA_InvokeCommandEntryPoint(ctx, uint32 commandID, uint32 paramTypes, TEE_Param params[4])` and open-session is `TA_OpenSessionEntryPoint(uint32 paramTypes, TEE_Param params[4], void **ctx)`. Both split `paramTypes` into four 4-bit `TEE_PARAM_TYPE` fields and walk `params`, an array of four 16-byte `{ptr,size}`/`{a,b}` unions; the invoke handler also switches on `commandID`. The recogniser (`GPEntryA64`, lib/Service/GPEntryA64.cpp) is a light forward tag flow over one function: it seeds the argument registers (paramTypes, params, commandID) and scores the two idioms — nibble extraction (`ubfx`/`lsr`+`and 0xf`) from a paramTypes-tagged register, and plain `[base,#off]` loads/stores through a params-tagged register (tag propagates through `mov` and `add #imm`). It is confident only when **both** idioms appear, which keeps ordinary uint32-nibble code out; the invoke role additionally requires the `commandID` switch (the one discriminator every real invoke handler has). `Session::findGPEntries` then drops any candidate with more than eight distinct direct callers: a real GP entry is reached through the framework's indirect dispatch and has at most a handful, whereas a shared helper has many.

`Session::findGPEntries` (AArch64 only) scans every known function **and** the targets of resolved indirect dispatch (`indirectTargetsLocked`, from the item-7 work) — that second set is how it reaches a handler discovery never found. `gp_entries` reports each match with its role and confidence; by default (`apply:true`) it names the handler (`TA_InvokeCommandEntryPoint`/`TA_OpenSessionEntryPoint`, provenance `gp_entry`, reversible with `reset_names provenance:gp_entry`) and seeds it as a function (`functionContaining`), then lists the framework dispatcher that calls it and that dispatcher's other callees (the probable `TA_Create`/`TA_Close`/`TA_Destroy` siblings — reported, not named, since their bodies are not distinctive). This is plan item 2; the `CElfFile_invoke` dispatch resolution it asks for is the item-7 machinery. Test: `Service/aarch64-gp-entries.test` (a synthetic GP TA, `test/Inputs/aarch64/gp-ta.s`, whose handlers are reached only indirectly; no sample in the tree). Validated once against a real stripped TA: the body-shape score alone produced a false positive — an unrolled `memmove` helper (aligned strided loads + alignment mask) with 103 callers was scored as an open-session entry, while the real invoke entry was missed — which is why the `commandID`-switch requirement for invoke and the caller-count ceiling were added (the high-fan-in `blockmove` decoy in `gp-ta.s` regresses the ceiling). On that sample the recogniser now reports nothing rather than a wrong answer (the real entries are reached by unresolved indirect dispatch); the remaining thresholds in `GPEntryA64::classify` may still need tuning against a real cmnlib/GPAppLib handler. The recogniser is framework-agnostic by design (it keys on the GP ABI, not the QSEE framework layout). The quartet siblings and the dispatcher itself are reported but not renamed, which is the honest limit until the dispatcher pattern is confirmed on a sample.

With `apply`, `gp_entries` also **types** each handler (plan item 6, tied to item 2): it ships the GP `TEE_Param` layout once as a project type (`kGPParamTypes` in Tools.cpp: `TEE_MemRef{buffer,size}` / `TEE_Value{a,b}` / `TEE_Param` union, 16 bytes, via `define_types`, appended only when `TEE_Param` is not already declared) and applies the GP prototype to each handler (`gpPrototype`; `TEE_Param params[4]`, named so a suffixed duplicate keeps its name). After one `gp_entries` call a plain `lift view=c` shows the typed signature and named fields — `params->memref.size`, `paramTypes & 0xf`, `(paramTypes >> 4) & 0xf` — with no hand-typing. A record-pointer parameter is now indexed like an array (`pointerParamGEPs`, `markFirstFieldAccesses` and the `param_first_fields` computation in LiftPipeline.cpp): an offset past one element becomes `params[1].memref.buffer` (a `TEE_Param params[4]` decays to `TEE_Param *`, so the element count is not known here — the index is capped at 4096 against a stray offset), and the union member is chosen by the access width (`RecordType::fieldAt(offset, bytes)`, now preferring a non-pointer member of that size and falling back to a pointer one), so an 8-byte read at offset 0 prints as `params->memref.buffer`, not the 4-byte `value.a`. Test: the `TYPED` checks in `aarch64-gp-entries.test`. Remaining item-6 limit (left open): there is no automatic `{len,data[N]}` record inference for the deeper TA command struct; the user can still define such a struct with `define_types` and apply it with `apply_type` today. Applied types persist and are removed with an empty `apply_type` decl (not by `reset_names`, which clears only names).

## Shared-memory double-fetch + capacity checker (2026-12-31)

Plan items 4 and 5, built as extensions of the dynamic `taint` tool (the emulator, `FunctionEmulator.cpp`, AArch64), since static taint over the lifted IR is a dead end here (loads fold to poison) and the gaps doc itself says the taint tool "is close". Both run on one concrete path per `taint` invocation (pair with `fuzz` to reach more), and both cross function boundaries for free because the emulator runs through callees.

**Double-fetch (item 4).** The `input {addr,len}` region is the attacker's normal-world shared buffer. The emulator now records every read whose address lies in that region (`noteSharedRead`), with a running count of comparisons on tainted data (`taintedCmpCount`). When the same shared address is read again *after* a tainted comparison ran between the two reads, that is a time-of-check/time-of-use double fetch (`EmulateResult::DoubleFetch`), reported as `DOUBLE-FETCH addr=.. first read pc=.. re-read pc=..`. This is exactly the Bits-Please QSEE bug class (a length validated once at `shared+0x18`, then re-read and used).

**Capacity / overflow (item 5, the dynamic slice).** The emulator tracks contiguous same-value store runs; a run of ≥16 bytes that ends is taken to be a buffer clear/`memset`, and its base→size is remembered (`bufCap`). A later store of **tainted** (attacker-derived) data that extends past the end of the filled buffer the current run began in is an overflow (`EmulateResult::Overflow`), reported as `OVERFLOW at pc=.. buffer .. filled to N bytes, written to +M`. Test: `Service/aarch64-shared-mem.test` (`test/Inputs/aarch64/shared-mem.s`: `dfetch`/`nofetch` for the double fetch, `copyin`/`safecopy` for the overflow; no sample in the tree).

Both surface in the `taint` tool's output under the existing sink list; there is no server API route for `taint` (tool only). Limits, by design: dynamic, so one path per run and only what the seeded inputs reach; the capacity source is a *memset-style fill* seen during the run (a stack-slot size the compiler never clears, or a `malloc` size, is not yet a capacity — that and the "which arg is `out`/`len`" of a known writer are the signature-driven half, deferred to item 3); a paired store (`stp`) fires the write hook once per 8-byte half; `onTaintMem` now merges the halves of one instruction into a single contiguous access, and the same-value fill test reads back the bytes that landed in memory (`memBytesAllEqual`) rather than a single store-value register, so an `stp`-based memset (including `stp xzr, xzr`) and any narrow `strb` fill are seen whole (`copyin_stp` in `aarch64-shared-mem.test` regresses this); the overflow rule requires the overflowing store itself to carry tainted bytes, which keeps false positives down but misses an overflow by a constant length. The "mark a GP memref buffer as a shared taint source automatically" idea from the doc ties into item 2 and is not wired up yet — the user still names the shared region via `input`.

## Library-match prototypes (2026-12-31)

Plan item 3's highest-leverage slice, on top of the existing `oss_identify`/`OssIndex` system (which already recognises stripped OSS functions by canonical pseudo-C hash / constants / strings / Model-B embeddings and renames them). The gaps doc asks that naming also bring a stored prototype so a recognised routine shows typed arguments (`EVP_DecryptUpdate(ctx, out, *outl, in, inl)`), not raw words. `OssIndex::applyNames` now, for each high-confidence match it renames, looks the function name up in the binary's type library (`PrototypeDB::forLibrary(session.typeLibraryName())`) and, when found, applies that prototype with `session.applyType` so the pseudo C shows typed parameters; `OssApplyResult::typed` counts them and the `oss_identify` tool reports "N with library prototypes (typed args)". The type libraries already ship OpenSSL/zlib/libcurl/libc prototypes, so BoringSSL's `EVP_*` and the libc helpers get typed for free once named. Test: `Service/oss-prototype.test` (`test/Inputs/cve/proto-lib.c`: functions named like libc routines so the shipped prototypes resolve; `force:true` because a one-project synthetic index trips the out-of-distribution guard). Reversal: `reset_names provenance:oss_identify` clears the names; the applied prototypes are removed with an empty `apply_type` (the same nuance as the GP typing in item 6).

**User signatures (item 3, the proprietary-library half).** For code with no public source to build an OSS corpus from (a proprietary cmnlib/GPAppLib the user has already named in one binary), `UserSignatures.{h,cpp}` is an overlay beside the prebuilt index. A `UserSignature` stores the same canonical pseudo-C features the OSS index matches on — an exact body hash, a 64-bit SimHash, rare constants, string literals, op/line counts — via `extractSigFeatures`, which mirrors `OssIndex::extractFeatures` (same `runLift` request and the public `canonicalizePseudoC`/`shortSha256Hex`/`simhash64`/`extractRareConstants`/`extractStringLiterals`), so a user signature means the same thing as an index one; `scoreUserSig` is a compact copy of `OssIndex::scoreSignature` (exact-hash / const-string / simhash, no embeddings). The set is JSON (`user-signatures.json`, default `~/.cache/kraftwerk/` or `$KRAFTWERK_USER_SIGS`). Two tools: `save_signatures` captures the current binary's named functions (one via `addr`, or every non-`sub_*` function), pulling each function's applied prototype from `appliedTypes()` when present; `match_signatures` matches them against another (stripped) binary and, with `apply`, renames score ≥ 0.85 matches and applies their stored prototype, tagged provenance `user_signature` (revert with `reset_names provenance:user_signature`). Test: `Service/user-signatures.test` (captures from the symbolized `proto-lib`, matches the stripped build, applies the name + typed prototype). This is the sound route for the proprietary case without redistributing any sample: the user builds the signatures from their own labeled binary.

Not done for item 3: **BoringSSL corpus** — adding BoringSSL (incl. the FIPS module) to the `scripts/re-model` multi-version index is a data/build-pipeline task whose output is a `~/.cache/kraftwerk/oss-index.db`, not a unit-testable code change; the clang aarch64 cross-compiler is present (no aarch64 gcc), so it is feasible when wanted. With these slices the TA-audit plan's items 1, 2, 4, 5, 6, 7 are done, and item 3 is done for public-library naming+typing and for user-supplied signatures of proprietary libraries; only the BoringSSL corpus build remains.

## Todo

- **PDB and DWARF support: done** (`docs/debuginfo-design.md`, all six phases, "Phase N as built" there, 2026-12-07): locate + status, names and function starts, types and prototypes as a debug layer, globals and stack variables, the project cache and load job, and in phase 6 source lines, register-held variables (including in pseudo C and inlined code), split DWARF (.dwo/.dwp), and downloads on request (`--symbol-server`, default Microsoft's public symbol server, `none` to turn off; `--debuginfod`; compressed `.pd_` cabinets) into a cache (`~/.cache/kraftwerk/debug`) searched on every open. Open there: peak memory of a cold load.
- **Studio for Android** (`docs/android-app.md`; `android/`, `scripts/build-android.sh`): the engine as a library in the app. All steps built 2026-12-24: engine (output identical to the PC's in 1156 comparisons, `scripts/compare-servers.py`), phone UI (`docs/webui.md`, Phone layout; tests of the UI in a browser: `test/Service/phone-ui.test`, run `npm run build` first), opening files (share, open with, installed apps, bundles of split APKs), long jobs in the background, HTTPS through the system, release build and CI job. Open: the user's application id and signing key, a look at it on the phone's screen. For testing only: the CI job is off, releases have no APK (2026-12-27).
- Output no longer depends on addresses in two places found by that comparison (2026-12-24): `jir.str.N` labels (a seeded hash) and which of a phi and its incoming values gets the C variable's name in the optimized IR (`test/Service/stable-output.test`, `test/Dex/llvm.test`).
- Studio: `g` (Go to) now shows the target function's lift, like the function list (`goTo` in `web/src/store.ts`; it only moved the cursor before). Checked by type-check and build only (no browser here).
- ML model files: `docs/ml-models-design.md`. **M1 (pickle), M2 (GGUF) and M3 (Studio) done 2026-12-08** ("M1/M2/M3 as built" there): `lib/ML` (pickle decoder identical to pickletools, static evaluator, verdicts, weights_only; PyTorch zip/legacy, NumPy, joblib; GGUF parser and validator incl. llama.cpp layout rules, structure/tokenizer views; Jinja chat-template parser and lint, parse agreement with jinja2), tool `kraftwerk-model`, `ModelSession`/`ModelTools` with `/api/model/*` routes, 13 agent tools and the one-shot `--tool=`, Studio `ModelPanes.tsx` with findings navigation; 11 lit tests in `test/ML`. Tried on seven real GGUFs (`~/github/Strata-data/models`, up to 40 GB) and a real `.pth`, traced TorchScript `.pt` and `.safetensors` (`~/tests/pytorch_test`). **M4 done** ("M4 as built"): TorchScript pickles and code judged as torch.jit.load reads them (Code pane), safetensors check, tensor tables and per-tensor statistics for all formats, ONNX graph decoder and checks (Graph pane), Keras configs with Lambda bytecode (marshal decoder, 3.14 disassembler agreeing with `dis`) and module references (Keras pane); 14 lit tests in `test/ML`, 19 agent tools. Not yet tried on real joblib, ONNX or Keras files. Next: filling the known-template hash table (the sidecar location is done, see "Project directory" below).
- RISC-V: `docs/riscv-plan.md`. **V0-V7 done 2026-12-14** (RV64GC + Zb*/Zicond/Zfa/Zfh/Zacas/Zabha via LLVM MC, LP64D/LP64, ELF and Android incl. PLT, `_start` and the global pointer, listing, C view with typed FP parameters, jump tables, the obfuscated sample; RV32 with ILP32D/ILP32; RVV 1.0 with a static vtype dataflow, VLEN 128; difftest against Unicorn, qemu-riscv64 and qemu-riscv32, vector forms with QEMU's reserved-encoding rules, a host-run end-to-end test of vectorized loops; 16 lit tests). The NDK's libc++ lifts without gaps. Needs the LLVM in `~/llvm/23.1.6/install-full` (targets `X86;AArch64;ARM;RISCV`) and the `build-full` tree; `build` has no RISC-V; release builds now include RISCV. Open: the items at the end of the plan's Progress (directed FP rounding in arithmetic and why, millicode prologues, RVV FP arithmetic/fixed point/vsetvl).
- Third-party obfuscator corpus (2026-12-14): a public set of Windows x64 samples with clean builds, PDBs and builds from several protectors (commercial VMs and open-source mutators/flatteners) is unpacked under `corpus-private/obfuscator-release/` (no license, so private; results in `corpus-private/obfuscator-results/`, names there only). Fixes from it, each with a lit test: `call $+5` is a push, not a call, in 64-bit mode too (`call $+5; add [rsp], k; ret` resolves); pushfw/popfw semantics; an untaken branch side that other code jumps to is decoded instead of left a stub that revokes the decision (`untakenOnly`, Common/Lifter.cpp); `stackOffsets` ignores edges a constant condition never takes, so a `ret` after a decided branch whose dead side leaves the stack unbalanced is a return (`flag-push-ret.test`); about 70 more Windows API names in the emulated environment (local/global allocation, locale, version, directories, system info and metrics, BSTRs, string compare and case, full path names, events/mutexes/waits, unwind tables; registry, volume and computer/user name as not available; `winapi.test`). Open from it: nested or encoded flattening states ("Pushed-return calls, unflattening"), `game_reset` with `--abi` ("Virtual machines with their context in a global"), and symbol mapping for recompiled (LLVM-pass) builds, which have no PDB. Done since: flattening with a compare-chain dispatcher, `push ret; push target; ret` with a computed target, VM entries through `call` (sections of 2026-12-20).
- .NET: a first cut exists since 2026-12-13 (7960fd7; the status in `docs/dotnet-design.md` said "planned" until 2026-12-21). Built: ECMA-335 metadata reader (also single-file bundles and portable PDBs, `lib/Clr`), `clr` dialect with exceptions (catch/finally/fault/filter), CIL lifter and sandboxed interpreter (`lib/Target/Cil`), deobfuscation (string and constant decryption through the interpreter, proxy-call inlining, switch unflattening, renaming), pseudo-C# (`lib/Conversion/ClrToC`), the `kraftwerk-clr` CLI (`list`, `il`, `decompile [--deobfuscate]`, `eval`, `verify-all`) and a Studio pane. One lit test (`test/Clr/clr-basic.test`, needs the .NET SDK). Not checked against the milestones' "done when" criteria (N1-N4: agreement with the reference IL listing, every framework method lifting, an obfuscated build printing like the plain one); not started: N5 (method body decryption, IL devirtualization) and N6.
- Type libraries for linux-arm64 (needs an aarch64 sysroot, `--arm64-sysroot`) and macOS arm64/x64 (manually run CI job on a macOS runner; `docs/types-design.md` Phase 2).

## Starting a new session

1. The checkout is at `/home/adam/github/kraftwerk` (moved from `heber` in session 4). A fresh build:
   ```
   cd /home/adam/github/kraftwerk
   cmake -G Ninja -S . -B build -DMLIR_DIR=/home/adam/llvm/23.1.6/install/lib/cmake/mlir \
     -DLLVM_EXTERNAL_LIT=/home/adam/llvm/23.1.6/build/bin/llvm-lit \
     -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DLLVM_USE_LINKER=lld \
     -DCMAKE_BUILD_TYPE=Release \
     -DKRAFTWERK_SIMBA_DIR=/home/adam/github/simba-core -DZ3_DIR=/usr/lib/cmake/z3
   ninja -C build && ninja -C build check-kraftwerk
   ```
   Without `-DKRAFTWERK_SIMBA_DIR` everything builds; `--mba` and the 2 SiMBA tests are then unavailable/unsupported.
2. The Kraftwerk repo is at https://github.com/pgarba/kraftwerk (private for now, `main`). SiMBA: `core-library` is pushed to the repo's `main` directly (no pull requests).

## Where things are

| What | Where |
| --- | --- |
| Kraftwerk repo | `/home/adam/github/kraftwerk`; remote `origin` = github.com/pgarba/kraftwerk (private). everything is on `main` (the `android-dex` branch is merged and gone). Check `git log` for later commits |
| Design (condensed) | `docs/design.md` in this repo |
| Design (full doc with architecture diagram) | https://claude.ai/artifact/HaHNcdfXtfwWDU4ZGqcJif (private Claude Doc; still says Heber) |
| SiMBA core library | worktree `/home/adam/github/simba-core`, branch `core-library` (commits 31ac437 SiMBACore + tree API, 18ab60c algebraic prover + import, 33f7768 Silence/ScopedSimplifierChoice, fc0528e thread safety), pushed to `github.com/pgarba/SiMBA-`; no pull request opened |
| SiMBA main checkout (colleague's uncommitted work inside) | `/home/adam/saturn_21_1/saturn/build_SiMBA++/Simba-`, branch `main` |
| Predecessor: Saturn (remill + LLVM 21 + SiMBA) | `/home/adam/saturn_21_1/saturn`, branch `fix-cfg-recovery-pointer-memory` |
| Saturn's LLVM build | `/home/adam/saturn_21_1/saturn/build_llvm` (21.1.8, **built without MLIR**) |
| Kraftwerk's LLVM+MLIR 23.1.6 | `/home/adam/llvm/23.1.6/{src,build,install}` (see Toolchain) |
| Blog (the user's) | `/home/adam/github/website_reversing_software_blog`; the 9-part Kraftwerk series is in `js/posts.js`, screenshots in `images/`, `node tools/build.mjs` regenerates `feed.xml` and the `p/<slug>/` share pages. NDA rules apply there too (protected binaries appear only with names hidden) |
| Test corpora | LLVM tools in `/home/adam/llvm/23.1.6/install/bin` (ELF, symbols); Windows binaries under `/home/adam/Games` (e.g. `ea-app/drive_c/Program Files/Electronic Arts/EA Desktop/EA Desktop/Qt5Core.dll`); the four protected samples (NDA) in Saturn's `tests/` folder (see "PE corpus") |

## Rules carried over

- Branding: every tool, the Studio UI and generated output carry "Kraftwerk™ © 2026 Peter Garba" (`include/kraftwerk/Support/Copyright.h`, `web/src/components/Logo.tsx`); the logo is `docs/images/logo.svg` (= `web/public/logo.svg`).

- **NDA:** the VM samples are under NDA. Never put the protector's name or sample names in commits, code, docs or test names in any public repo, Kraftwerk included. Use neutral names such as `sample-low`/`sample-high`. Private samples go in `corpus-private/`, which is gitignored.
- Commit only when the user asks. End messages with the attribution lines the session provides.
- The protected program prints its own name in a usage line; never write that name anywhere either.
- Deobfuscating the protected samples' obfuscated function (the context-sensitive cloning item from session 3) was stopped and not resumed; talk to the user before picking that line of work up again.
- The shell is zsh: use `${=VAR}` to word-split.
- Kill processes by PID or by port (`ss -ltnpH "sport = :PORT"`), never with `pkill -f PATTERN` (it matches your own shell) or by program name (the user's own browser runs on this machine).
- Downloads from the internet (CDN files, browser bundles) are blocked by the auto-mode classifier; do not retry them, ask the user.
- Studio screenshots: headless Firefox (`firefox --headless --no-remote --profile DIR --window-size=1600,900 --screenshot OUT URL`), a fresh profile dir per shot, deep links (`?fn=&view=&graph=1&show=&abi=&resolve=&mba=&devirt=`; DEX: `?sym=&dexview=&deobf=`) and `&hold=MS` (the page loads `/api/hold`, which keeps the load event open while the lift runs). For protected binaries, copy the file under a neutral name and rename its functions via `/api/annotate` first.
- SiMBA line endings are mixed: the top-level legacy sources (LLVMParser.cpp, README.md, ...) are CRLF, newer files (MBA/, SimplifierRouter.cpp, CMakeLists.txt) LF. Keep each file's convention (edit byte-wise).
- Saturn and SiMBA working trees hold a colleague's uncommitted work. Never commit or revert it; stage only your own hunks.

## Saturn state at handover (for comparison baselines)

- Latest Saturn commits:
  - 8ac9360: lane-shuffle and `(X&N)+~(X|N)` folds.
  - 30de95d: MBA chain folds; opt-in state forwarding via `SATURN_STATE_FWD=1`.
  - 2215690: dead remill state-store elimination.
- Latest SiMBA commit: 3796ce5, a reduced Z3 budget for shapes that came back unknown (`SIMBA_NO_UNKNOWN_DISCOUNT=1` disables it).
- Forwarding stays opt-in. It fixes precision, but on the main VM target (0x140836640) it makes each next-PC SiMBA call ~10x costlier: >900 s, against ~340 s without.
- Known issues the new folds expose:
  - 0x14035E770 now resolves its handler dispatch and times out following the VM.
  - 0x1417B06E0 lifts to `unreachable`: `mustprogress` deletes the exitless VM loop after an opaque predicate is proven.
- Baselines:
  - 50 core stubs: 234 s without forwarding.
  - 48 extra stubs: 4,446 s total.
  - Saturn test suite: 17/24. The known failures are aes, args, binsec0, buffer, gotos, vm, vm_linux.
- Stub harness: `run_stubs.py` in the old session's scratchpad (`/tmp/claude-1000/...`). It may be gone after a reboot; if so, rebuild it from the Saturn notes.

These numbers are the bar Kraftwerk's milestones 2–4 have to beat (see docs/design.md, Milestones).

## Toolchain (settled 2026-11-27)

- **Pinned: LLVM/MLIR 23.1.6**, the newest release on that date. Neither Arch nor CachyOS packages `mlir`, and the release tarballs have no assertions, so it is built from source:
  - Source: `/home/adam/llvm/23.1.6/src`. Build: `.../build`. Install prefix: `.../install`.
  - Flags: Release, `LLVM_ENABLE_ASSERTIONS=ON`, projects `mlir`, targets `X86;AArch64`, clang + lld, RTTI on, `LLVM_INSTALL_UTILS=ON` (installs FileCheck, not and count).
  - The full configure line is recorded in `build/CMakeCache.txt`.
  - A full build and install took about 15 min on 32 cores.
- `~/llvm/23.1.6/install-full` (build tree `build-full`) is the same release with targets `X86;AArch64;ARM;RISCV`; Kraftwerk's `build-full` tree uses it and is the one with every front end (`-DMLIR_DIR=/home/adam/llvm/23.1.6/install-full/lib/cmake/mlir`, otherwise as below). `install-arm` (`X86;AArch64;ARM`) still backs the older `build-arm` tree.
- Kraftwerk's project database caches lift results per binary across runs (`Session::cachedLift`): after changing the lifter, check Service output on a fresh copy of the binary, or the old result is shown.
- Configure Kraftwerk with:
  `cmake -G Ninja -S . -B build -DMLIR_DIR=/home/adam/llvm/23.1.6/install/lib/cmake/mlir -DLLVM_EXTERNAL_LIT=/home/adam/llvm/23.1.6/build/bin/llvm-lit -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DLLVM_USE_LINKER=lld -DCMAKE_BUILD_TYPE=Release`
  Then run `ninja -C build check-kraftwerk`.
- System LLVM is 23.1.5; do not build Kraftwerk against it, since it has no MLIR.
- LLVM 23 lit no longer accepts `ShTest(execute_external=True)`; Kraftwerk uses the internal shell.
- Installed system-wide: **zydis 4.1.1**, capstone 5.0.9, unicorn 2.1.4 (C library and Python bindings), **z3 4.16** (`/usr/lib/cmake/z3`; SiMBACore is built against it).
- `cmake/Dependencies.cmake` uses the system Zydis and falls back to fetching v4.1.1 pinned by commit. Unicorn comes from pkg-config.
- Not available: bitwuzla (no Arch package).
- Saturn's own SiMBA build links the Z3 in `saturn/deps/tob_libraries/z3`; Kraftwerk's SiMBACore (ExternalProject, built against LLVM 23) uses the system Z3.

## What exists

### `mach` dialect (`include/kraftwerk/Dialect/Mach/MachOps.td`)

- Type `!mach.mem` (memory state token). Ops: `slice`, `insert`, `undef`, `flag`, `load`, `store` (all Pure, ordered only by the token), `call`, `opaque` (environment query, not pure), `concat` (bit fields, first in the low bits; the front end builds lane-wise results with it), `bitcast` (integer <-> vector of lanes, lane 0 low), and the terminators `jump_indirect` and `trap`.
- Plain computation uses `arith`, direct branches `cf`, functions `func`.
- Lazy flags, one SSA i1 per flag: `%zf = mach.flag zf, sub(%a, %b)`.
  - Operations: add, sub, adc, sbb, logic, inc, dec, neg, shl, shr, sar, rol, ror, umul, smul.
  - Flags an operation leaves undefined are verifier errors; the front end emits `mach.undef` instead.
  - `lib/Dialect/Mach/FlagSemantics.cpp` defines each flag twice: APInt evaluation (folder) and arith emission (export).
  - **`kraftwerk-flagcheck` checks both against Unicorn**: about 177k checks over every op, flag and width, including shift counts beyond the width. 0 failures. This found and fixed the 8/16-bit shift CF for counts beyond the width.
- Folders: slice/insert simplification, flags of constants, CF/OF of logic = 0.
- Canonicalization turns flag conditions into comparisons. Each rewrite is an identity of the checked flag definitions:
  - zf/cf of sub → `cmpi eq/ult`; zf of dec/inc → `a == 1` / `a == -1`; zf/sf of logic → `== 0` / `< 0`.
  - sf^of of sub → `slt`; `ult|eq` → `ule`, `slt|eq` → `sle`.
  - So `cmp; jl` becomes `cmpi slt`.

### Export (`lib/Conversion/MachToLLVM`)

- `-mach-vectorize` (`lib/Conversion/MachToLLVM/MachVectorize.cpp`): a `mach.concat` whose parts compute the same expression per lane becomes that expression on vectors (SLP over the lane trees). Leaves: lane-aligned slices of up to two values (a `mach.bitcast` view or a `vector.shuffle`), constants (dense vector), one shared value (`vector.broadcast`), `mach.undef`. Supported ops: arith and elementwise math. Runs in `kraftwerk-lift -O`/`--abi` (`--no-vectorize` keeps lanes scalar) and always in `kraftwerk-difftest` (forms and functions), so every SSE form is checked through it; a planted wrong shuffle mask failed 386 of 2150 encodings.
- `-mach-expand`: slice, insert, concat and flag become arith.
- `-convert-mach-to-llvm`:
  - `!mach.mem` becomes an unused i1; load/store become `inttoptr` + align-1 `llvm.load`/`llvm.store` in block order.
  - **The token-order check runs first.** It rejects IR where a use of a memory state can execute after a store replaced it (a load, a second store, or a call, branch or return passing it on), because export puts all states into one memory in block order. "Can execute after" is path-aware: the store comes first in the same block, or the use is reachable from the store's block without passing the block that defines the state. Uses in branches that exclude each other are fine (stack promotion and block-argument cleanup produce them).
  - undef → `freeze poison`; `trap` → `llvm.intr.trap`; `mach.bitcast` → `llvm.bitcast`; vector and ub ops through MLIR's VectorToLLVM/UBToLLVM patterns.
  - Calls go to `__kraftwerk_call.<results>.from.<args>`; `jump_indirect` goes to `__kraftwerk_jump_indirect(target, ...)`; `mach.opaque "k"` goes to `__kraftwerk_k(args)` (cpuid: `i128 (i32 leaf, i32 subleaf)`, eax in the low bits; xgetbv: `i64 (i32)`; rdtsc: `i64 ()`, edx:eax).
  - Never adds `mustprogress`.

### x86-64 front end

- **Semantics spec**:
  - `include/kraftwerk/Target/X86/SemanticsBase.td` holds the spec language, `lib/Target/X86/X86Semantics.td` the semantics.
  - 347 mnemonics:
  - Integer: ALU, shifts/rotates (incl. rcl/rcr), shld/shrd, mul/imul/div/idiv, bt*, bsf/bsr/tzcnt/lzcnt/popcnt, xadd/cmpxchg (`lock` ignored: single-threaded semantics), cmov/set/jcc, push/pop/leave/call/ret, movzx/movsx/lea/xchg/bswap, cbw..cqo, clc/stc/cmc/cld, rd/wr fs/gs base.
  - System: cpuid/xgetbv/rdtsc (`mach.opaque`), `int 0x29` (__fastfail, a trap; other vectors are refused), fences (no-ops), ldmxcsr (dropped, see MXCSR below), stmxcsr (stores 0x1F80), non-temporal stores (plain stores).
  - String instructions movs/stos/lods/cmps/scas, plain and rep/repe/repne (the lifter builds the rcx loop).
  - SSE/SSE2/SSSE3/SSE4.1 integer: moves, logic, add/sub (incl. saturating), compares, min/max, multiplies, pmaddwd, psadbw, pavg, pabs, shifts (incl. pslldq/psrldq), unpack/pack, pshufd/lw/hw/b, shufps/pd, palignr, blends, pinsr/pextr, pmovzx/sx, pmovmskb/movmskps/pd, ptest, partial moves (movss/sd/lps/hps/lhps/hlps).
  - SSE floating point (scalar and packed single/double): add/sub/mul/div/min/max/sqrt, cmpss-style predicates, ucomis/comis, cvtsi2s*, cvt(t)s*2si, cvtss2sd/cvtsd2ss, cvtdq2pd/ps, cvt(t)ps2dq, cvtps2pd/cvtpd2ps, cvt(t)pd2dq, movddup/movsldup/movshdup.
  - Added in session 4: SSE3/SSSE3 horizontal add/sub (haddps/pd, hsubps/pd, phadd/phsub w/d/sw), SSE4.1 round{ss,sd,ps,pd} and the variable blends pblendvb/blendvps/blendvpd (implicit xmm0), SSE4.2 crc32 (CRC-32C bit by bit), bt/bts/btr/btc with a register bit offset into memory (signed, addresses beyond the operand), rdrand/rdseed (`mach.opaque` returning value and CF), BMI1/BMI2 (andn, bextr, blsi, blsmsk, blsr, bzhi, pdep, pext, rorx, sarx, shlx, shrx, mulx), F16C (vcvtph2ps; vcvtps2ph with round-to-nearest only, other immediate modes are refused).
  - **AVX/AVX2/FMA** (session 4, see below): vzeroupper/vzeroall, broadcasts, vinsert/vextract{f,i}128, vperm2{f,i}128, vpermq/pd, vpermd/ps, vpermilps/pd (immediate and variable), vpblendd, vpblendvb/vblendvps/pd, vmaskmovps/pd and vpmaskmovd/q, vpsllv/vpsrlv/vpsrav, vtestps/pd, the 256-bit forms that cross halves (vpmovzx/sx, vcvtdq2pd, vcvtps2pd, vcvtpd2ps, vcvt(t)pd2dq, vshufpd), and all 48 FMA forms (vf{,n}m{add,sub}{132,213,231}{ps,pd,ss,sd}, one `math.fma` each; negation is exact).
- **VEX through legacy semantics** (`liftInstruction` in `SemBuilder.cpp`, used by the lifter instead of `liftSemantics`): a VEX mnemonic `vX` without a semantic of its own runs `X`'s semantic with
  - operands remapped when an operand is encoded in VEX.vvvv (NDS/NDD, decided from Zydis' operand encoding): what the legacy form reads from its destination is the vvvv operand, its other operands shift up by one, and narrow results merge into the vvvv source;
  - bits 128..255 of an XMM destination zeroed (VEX.128), while legacy SSE writes keep them;
  - 256-bit forms (a YMM or 256-bit memory operand) run once per 128-bit half (`setLegacyMode(remap, half)`: YMM operands read the half, 256-bit memory is two 128-bit accesses, XMM-class operands such as a shift count stay whole), except a short list run once on the full width (pmovmskb, movmskps/pd, ptest, blendps/pd: their semantics work at any width) and a list refused for 256 bits (cross-half operations with their own `v` semantics, and scalar-only forms). New 256-bit operations must be checked against that list (`wideMode`).
  - Explicit `v` semantics see YMM operands as 256-bit values; pattern letters `y` (YMM) and `w` (YMM or 256-bit memory). `fcmpMask` uses the 32 AVX predicates for VEX (imm & 31), legacy uses imm & 7.
  - `kraftwerk-lift --list-semantics` prints the fallback mnemonics after the own ones, marked `(legacy X)`.
- **`utils/kraftwerk-tblgen -gen-x86-semantics`** compiles the spec into C++ calls on `SemBuilder`. The grammar is in the file header. Besides `bind`/`set` it has `setif` (conditional register write that keeps the full old value, for cmpxchg/bsf) and `lanes` (a per-lane lambda with one to three inputs: `(lanes 16, $x, $y, (op 0), (op 1), (add $x, $y))`; lane results may change width, so packs and interleaves are lane maps too). Selector immediates may be computed in a semantic (`(lshr $imm, 2)`): `shuffle`/`blend`/`insertlane` evaluate constant arith trees (`evalConst`).
- **`SemBuilder`** (`include/kraftwerk/Target/X86/SemBuilder.h`) handles x86 operand rules:
  - 32-bit writes zero-extend; 8/16-bit writes and AH..BH become `mach.insert`.
  - Memory operands are base+index*scale+disp; RIP-relative is folded to a constant.
  - Shifts are safe for counts >= width, also for counts wider than the operand (psllq with an xmm count); division by zero uses a divisor of 1 (hardware raises #DE; LLVM would be UB).
  - Reads see instruction-start state. Writes commit at `finish()`. `call` emits `mach.call` after the push.
  - An XMM register operand always reads all 128 bits: Zydis' operand sizes do not say which part an instruction reads (`movhlps` reports 64 for the high half). Specs slice explicitly; writes narrower than 128 go to the low bits.
  - fs/gs-relative addresses add the segment base from the machine state.
  - Floating point goes through `arith` float ops on bitcast bit patterns (default MXCSR: round to nearest, no DAZ/FTZ, status bits not modelled). minss/maxss select on the original bits (x86 returns the second operand on NaN and ±0). cvtt*2si returns the integer indefinite value out of range, guarded so `fptosi` never sees an out-of-range input. Bit counts use the `math` dialect (lowered with MathToLLVM).
- **Machine state** (`MachineState.h`), as function args and block args: 16 GPRs (i64), 6 flags (i1), 16 XMM (i128), fs base and gs base (i64), the upper halves of the 16 YMM registers (i128, `ymmh`), mem: 57 values (`kXmmIdx0`, `kSegIdx0`, `kYmmhIdx0`, `kMemIdx` name the positions). The C struct layout for test wrappers is `StateLayout` (672 bytes). Memory moved from argument 40 to 56 in session 4; lit tests that name `%argN` were updated.
- **Lifter** (`lib/Target/X86/Lifter.cpp`):
  - Recursive descent over direct branches, then one block per leader, with the full state as block arguments; canonicalization removes the redundant ones.
  - Indirect jumps become `mach.jump_indirect`.
  - Noreturn analysis: a direct callee with no reachable `ret` (following branches and returning calls; indirect jumps count as returning) is noreturn, and a call to it ends the block with `mach.trap`. Without it, `call __stack_chk_fail` fell through into the next function.
  - rep string instructions get their own block (header tests rcx, body runs one iteration). DF is assumed clear; `std` has no semantics, so it cannot be lifted silently wrong. String instructions with 32-bit addresses or fs/gs overrides are errors.
  - Unsupported or undecodable code is a located error (`loc("0x...")`).
  - `LiftOptions::onUnsupported` turns those errors into callbacks (coverage surveys).
  - Optional `<name>.state(ptr)` wrapper for JIT tests.
- **Stack promotion** (`lib/Target/X86/PromoteStack.cpp`, pass `x86-promote-stack{convention=none|sysv|win64 stack-arg-bytes=64}`; `addPromoteStackPipeline` runs it twice with canonicalize/CSE):
  - Stack-pointer analysis classifies every i64 as entry rsp + constant, unrelated, or derived from rsp in an untracked way, meeting over block arguments (frame pointers, rsp after push/pop).
  - Accesses at known offsets form slots. A slot is promoted when it lies below the entry rsp, does not partially overlap another slot, and lies below every escaped address (an address rsp+c stored to memory or passed in an argument register makes the slots from c up stay in memory). An untracked rsp-derived address (`and rsp, -16`, alloca) makes the pass skip the function.
  - Promoted slots become SSA values carried in block arguments. A store stays only if code outside the function body can read it before it is overwritten: a callee (its return address and stack argument area), a return (slots above the returned rsp), an indirect jump (all slots without a convention; with one, the live stack, plus the SysV red zone unless the jump is a tail call through a fixed address).
  - A load of other memory that repeats an earlier load across stores to promoted slots reuses it (memory states are compared up to such stores, also through block arguments). Together with the removal of trivial block arguments (a register a loop passes along unchanged, which the canonicalizer keeps), this proves stack-protector checks: in `test/Inputs/more.c` every `__stack_chk_fail` call disappears except where an unknown store (atomics on `*p`) could hit the canary.
  - Without a convention, functions with calls are left alone. With one: a call returns with rsp + 8, slots below the call's rsp become `mach.undef` after it, the return address slot and the Win64 home space are reloaded, and other stack-argument slots are assumed unchanged (compiled callers never read their outgoing arguments back).
- **State pruning** (`lib/Target/X86/PruneState.cpp`, pass `x86-prune-state{convention=sysv|win64}`; `addAbiPipeline` = prune + the stack-promotion pipeline):
  - At `return`, only return registers (SysV rax, rdx, xmm0, xmm1 and the upper half of ymm0 for `__m256`; Win64 rax, xmm0), callee-saved registers (Win64 incl. rsi, rdi, xmm6-15; upper ymm halves are volatile in both conventions), rsp, fs/gs bases and memory stay; the rest becomes `mach.undef`.
  - At calls, operands other than argument registers (SysV also rax and the upper halves of ymm0-7) and callee-saved registers become `mach.undef`, and the callee-saved results are replaced by the operands. Tail calls through a fixed address get the call-operand treatment.
  - `ConventionInfo` (in `Passes.h`) holds the register sets. `kraftwerk-difftest` keeps its own copy of the conventions on purpose: with a shared table a planted mistake (rax missing from the SysV return registers) went unnoticed.
- **Image constants** (`lib/Target/X86/FoldImageLoads.cpp`, `createFoldImageLoadsPass(image)`): a load from a constant address in a segment that is not writable becomes the bytes there. Runs in `kraftwerk-lift -O`/`--abi`/`--promote-stack`/LLVM export and always in `kraftwerk-difftest`'s function mode.
- **Control-flow resolution** (`lib/Target/X86/Resolve.cpp`, `liftFunctionResolved`; `kraftwerk-lift/kraftwerk-difftest --resolve`):
  - Repeats: lift with what is known, simplify a copy (every canonicalization pattern except `cf`'s, so blocks keep their identity and the lifter's block addresses stay valid; CSE; read-only image loads; stack promotion; with a convention also state pruning), then inspect the reachable code. Stops when nothing new is learnt (FileCheck functions: 1-3 iterations).
  - A jcc whose condition became constant: the next lift decodes only the taken side; the untaken side becomes a stub block (`mach.jump_indirect` to its address), so the lift stays exact even if the proof were wrong. A decision whose stub becomes reachable again (more code was resolved, the condition no longer folds) is revoked.
  - A `mach.jump_indirect` with a constant target gets that target. A jump table (`target = K + ext(load(C + idx*s))` or `load(C + idx*s)`, entries in a read-only segment) gets every executable entry; the index range comes from `llvm::ConstantRange` over arith, refined by the conditions on the single-predecessor edges above the jump and on the edges into block arguments, also when the compare is on the low bits of the index (`cmp ebp, 6` bounding `rbp`) and the upper bits are known zero.
  - Since a case only says "if the target is X, continue at X", any target set is correct; so a table whose index has no bound in sight (checked by the caller, computed goto) is scanned from index 0 while entries point at code within 64 KB of the jump (`ResolveOptions::maxScannedEntries/scanDistance`). Values that are the same constant on every path through merges (an image base kept in a register across loops) count as constants (`uniqueConstant`); a load from a read-only table at a bounded index has the range of the values stored there (two-level MSVC tables); a value inserted into zero (`xor edx, edx; seta dl`) is zero-extended.
  - The lifter emits known targets as `cf.switch`. The default stays `mach.jump_indirect` for an incomplete or over-approximated set (never wrong), but a table whose index has a proven range and whose every in-range entry is a code address is **complete**: `targetsOf` sets its `complete` out-param, the jump joins `indirectComplete`, and the switch keeps no unresolved default (one resolved target becomes the default edge). Before this a fully-resolved bounded table still printed a dead `default: jump_indirect(...) /* unresolved */` over code it had in fact covered. Tables of 64-bit pointers in writable code can change at run time and are never complete; offset tables there are trusted, as in `ValueSets`. Known cosmetic cost: when the target that becomes the default is a shared loop exit, the pseudo C prints a `goto` for it (`interp` in `test/Inputs/switch.c`). In resolution mode untranslatable code becomes exact stand-ins (`LiftOptions::stubUntranslatable`): undecodable bytes trap (#UD), unmapped code or an instruction without semantics becomes a jump to its address.
- **Import names**: `BinaryImage::importAt(slot)` from PE import address tables ("dll!name") and ELF `JUMP_SLOT`/`GLOB_DAT` relocations. Calls and jumps through such a slot carry `kraftwerk.import = "name"`.
- **MBA simplification** (`lib/MBA/SimplifyMBA.cpp`, pass `mba-simplify`; `kraftwerk-lift/kraftwerk-difftest --mba`; built only with `-DKRAFTWERK_SIMBA_DIR=/home/adam/github/simba-core -DZ3_DIR=/usr/lib/cmake/z3`):
  - SiMBA's `SiMBACore` library is built as an ExternalProject against Kraftwerk's LLVM 23 (its flags differ: exceptions, Z3) and imported as `SiMBA::Core`. `KRAFTWERK_HAVE_SIMBA` guards the code; lit feature `simba`.
  - Every scalar integer op of add/sub/mul/and/or/xor and constant shifts is a candidate, in program order, so inner slices are simplified before the slices containing them. Abstraction: arithmetic under a bitwise operator is a leaf, so each slice is a linear MBA over its leaves; `x ^ -1` is bitwise not.
  - A result is used only if exact (`Construction` for linear MBAs; `Sampled` results are decided by `decideLinearEquivalence` or re-run with Z3 and must come back `Proven`) and if its rebuild needs fewer non-constant arith ops than the slice. Slices wider than 16 bits that SiMBA cannot simplify (its general route stops at 16 bits) are simplified at 16 bits (`ExprBuilder::import`) and the candidate is used only if `simba::proveEquivalent` proves it at the full width. Since 2026-12-21 these steps and the result cache are SiMBA's (`simba::Options::exact`, `narrowRoute`, `cache`; `Result::times` feeds `KRAFTWERK_MBA_SLOW`); the pass only converts slices, rebuilds and compares op counts. The proof: exact algebra over conjunctions of the variables (instant for identities like `(x&y)*(x|y) + (x&~y)*(~x&y) = x*y`), then Z3 on a direct bit-vector encoding (which times out on 16+-bit nonlinear identities, hence the algebra). Negated terms rebuild as `subi`. `lshr` only with a constant in-range amount; div/rem results are dropped.
  - sample-low: 77 candidates, 2 simplified (both `~x*1234 + 47282 -> 46048 - 1234*x` in the protected section); most candidates are ordinary compiled code that is already minimal.
- **SiMBA side (branch `core-library`, worktree above, commits 31ac437 and 18ab60c, pushed):** a `SiMBACore` static library target (core simplifiers without `LLVMParser`/`InvariantFold`/pass/CLI; links LLVMSupport/Core/IRReader and Z3), `-DSIMBA_CORE_ONLY=ON` to build only that, the tree API `include/simba/Core.h` (`ExprBuilder` incl. `import` to another width, `simplify`, `Result{status, guarantee, expr}`, `proveEquivalent` with exact algebra then Z3 on a direct bit-vector encoding; the simplifiers exchanged strings internally until 2026-12-21, see Next steps 3), `tests/core_api_test.cpp` (independent evaluator), a README section. The four `cl::opt`s the router needs moved from `LLVMParser.cpp` to `CoreOptions.cpp` (the only edit to a file the colleague has uncommitted changes in; their hunks do not touch those lines). Checked: full SiMBA build against LLVM 21 (SiMBA++, LSiMBA++, SiMBAPass, mba_cli) and the CLI; 6000 dataset MBAs (`data/e1_*`, `e2_3vars`, `e3_2vars`, `e4_2vars`) all valid; core-only build against LLVM 23. SiMBA's top-level legacy sources are CRLF, the newer ones LF; edits keep each file's convention.
- **Loader emulation** (`lib/Emu/LoaderEmulator.cpp`, `emulateLoader`/`applyLoaderRun`; `kraftwerk-lift --emulate-loader [--stop-at=ADDR] [--emulate-log] [--emulate-anyway]`):
  - Unicorn with the image's sections mapped RWX, a stack, a TEB/PEB through gs (BeingDebugged 0, ImageBaseAddress, no module list). Every import slot and every address `GetProcAddress` returns points at a one-byte `ret` thunk; a code hook implements the API before the `ret`: LoadLibrary*/GetModuleHandle*/GetProcAddress (fake module handles and per-name thunks), VirtualProtect (recorded per page), VirtualAlloc/VirtualFree, IsDebuggerPresent/CheckRemoteDebuggerPresent and trivial queries. Any other API, an unmapped access, the entry returning or the instruction limit stops it.
  - Stop (hand-over): `--stop-at`, or the first block in a section not executed before, after at least one API call. Without a hand-over the state is not used (unless `--emulate-anyway`).
  - Applied to the image: the memory snapshot, every 8-byte slot holding a thunk address as an import (`dll!name`), pages left writable by VirtualProtect marked writable.
  - Test: `test/Inputs/make-loader-pe.py` writes a small PE (stub resolving user32 functions into a read-only table after VirtualProtect, jump into a second section); `Lift/loader.test`.
- **Windows environment** (`lib/Emu/WinEnvironment.cpp`, shared by the loader emulator and the difftest): TEB/PEB through gs, API thunks with a code hook. Beyond the loader APIs it provides a heap (bump allocator), TLS/FLS, critical sections, file search that finds nothing, C runtime start-up (startup info, a configurable command line, empty environment, module file name, console handles, code page 1252 with Latin-1 conversions, GetStringTypeW/LCMapString), console/file output (logged) and a table of constant-result APIs. Loader runs also capture registers and all non-image memory (stack, heap, TEB/PEB) at the stop point (`LoaderRun::registers`, `otherMemory`).
- **Difftest call bridge and Windows mode**:
  - `convert-mach-to-llvm{call-bridge=true}` lowers `mach.call` to `__kraftwerk_call_state(target, buffer)` with the state in 16-byte slots. `--bridge-calls` implements it by running the callee in Unicorn until it returns; the harness now maps host memory into Unicorn (`uc_mem_map_ptr`), so both share memory, and memory is reset between the reference and the lifted run. `cpuid`/`xgetbv` are answered by running the instruction in the same Unicorn.
  - `--emulate-loader` (PE): runs the loader, then tests functions in the WinEnvironment (gs = TEB; callees and APIs bridged; writable image memory compared too; a reference run that crashes skips the trial). Both runs start from the same heap (`WinEnvironment::mark`/`rewind`), and must make the same API calls: arguments by the prototype database (count and widths), strings and const buffers by content. A reference run that ends in an API (unknown here, or the exit) is compared up to there: the calls, and memory outside the function's own frame ("N compared up to: ..."). Without `:kinds`, arguments a function can work with are searched for (random, small, pointers, pointers to pointers, text). `--emulate-stop-at=ADDR --emulate-args=...`: run the program to ADDR and start every trial from that state (registers, stack, heap); a function other than the one at ADDR gets arguments of its own on top. `--func=0x...` takes addresses. Reaching an unresolved jump ends a trial as *incomplete* (longjmp out of the JIT code), not as a crash; the PASS line reports compared/incomplete counts. `--show-skips=N` prints why trials were skipped.
- **Constant image data is now conservative**: `readOnlyBytes` never serves import slots, and a PE that imports VirtualProtect/VirtualProtectEx/NtProtectVirtualMemory/ZwProtectVirtualMemory has no constant sections at all until a loader run says what changed. (Before, slots in read-only sections were folded to their on-disk bytes.)
- **`BinaryImage`** (`lib/Support`): ELF/PE/Mach-O via `llvm::object`, plus `fromBytes` for raw code. Segment permissions come from `SHF_WRITE`/`SHF_EXECINSTR` (ELF) and `IMAGE_SCN_MEM_*` (PE); `readOnlyBytes` serves constant data. (Before, every ELF data section counted as writable, `.rodata` included.) An ELF file without section headers (firmware, `llvm-objcopy --strip-sections`) is mapped by its program headers (`mapProgramHeaders`, 2026-12-25): `.bss` as zeros, permissions from `p_flags`, relocations and import names from `PT_DYNAMIC` (RELA, REL, RELR; read by hand, LLVM refuses tables with bytes after the end mark). If a segment has `p_vaddr` 0 and a `p_paddr`, all segments go to their `p_paddr`, so that the distances between them stay (test: `Service/program-headers.test`). `functions()` lists ELF function symbols (static and dynamic), and for PE the exports, the non-chained `.pdata` entries and the entry point.
  - **Read-only code payloads** (2026-12-25, AArch64): firmware can map a payload read-only (an r-- PT_LOAD) that it remaps executable before running; discovery and the lifter skip non-executable segments, so it was invisible. At load (`loadBuffer`), an r-- segment >=4 KiB that is densely AArch64 prologues (bti c/paciasp/pacibsp) and returns (ret/retaa/retab) -- >=8 of each and >=3 per 4 KiB -- is marked executable, but only when the image already has real AArch64 code. Read-only data (no prologues) is left alone. Test: `Service/aarch64-ro-code.test`.
  - **References from code outside functions** (2026-12-25, AArch64; `addWordXrefs`, Session.cpp): `xrefs_to` saw only what known functions reference, not exception vectors, nor pointers in executable segments. All words of executable segments are read for adr, adrp + add, b and bl to a string or function start. Test: `Service/aarch64-xrefs-outside-functions.test`.
  - **ELF files packed in firmware** (2026-12-25, AArch64; `mapEmbeddedElfs`, BinaryImage.cpp): a read-only segment of code that packs whole ELF files is not lifted in place (`adrp` finds data by page, and the pages are not as linked there: strings and globals came out wrong). Each file is mapped by its own program headers at a free 1 MiB boundary after the image (a note says where), relocated; the container stays data. The addresses are ours, not those of the device. Test: `Service/aarch64-embedded-elf.test`.
  - **Strings kept with the code** (2026-12-25, AArch64): firmware has its strings in the executable segment; an `adr` of one printed as `&sub_X`. `nameCodeTargets` leaves strings and addresses that are not a multiple of 4 alone, and `argnotes::autoString` accepts strings in executable segments (not on x86, where code can look like a short string). Test: `Service/aarch64-strings-in-code.test`.
  - **Firmware with writable code** (2026-12-25, AArch64; `ImageMemory`): where code is mapped RWX, `readOnlyBytes` serves nothing. `literalPoolBytes` still reads what a real `LDR (literal)` loads (constant, unless the function stores there or the slot is zero). `codeTableBytes` reads jump table entries and pointer slots for jump targets only, and the jump keeps its unresolved default, since they may change. Neither applies to images that import a protection-changing API. Index bounds (`RangeAnalysis::edgeRegion`) are also seen through masks, a constant offset and two-flag conditions: a missed bound makes the scan run past the table, and the bogus targets can split another table's dispatch. AArch64 system registers without a model are `mach.opaque` calls (`a64_mrs_<reg>`, `a64_msr_<reg>`, `a64_sys_<op>`), with address translation assumed not to move the function's code and data; `SPSel`, `RNDR`, `smc`, `eret` and `svc #n` still end the lift in a stub, which the C view prints as `jump_indirect(&addr) /* unresolved */`. Test: `Lift/aarch64-rwx-code.test`.
  - **RE-session feedback fixes** (2026-12-25, AArch64 firmware): (a) `disassemble before` at a `br`-table case target / `bti j` landing pad backs up past the preceding case's terminator and the dispatch `br` to fill the requested context -- `listingBefore` already decodes every word up to the anchor without stopping at terminators, so this works; regression test `Service/aarch64-disasm-before-bti.test`. (b) `search_strings`/`search_bytes` now answer an empty or missing `pattern` (e.g. a mistyped arg key) with `pattern is required (got empty)` and the expected form, not a raw regex/tokenizer error (`Service/search-bytes.test`). (c) `kraftwerk-server --port=N --port-fallback` prints a warning naming the port it could not bind before it picks another, instead of silently reassigning. (d) `GET /api/agent/tools` and `POST /api/agent/tool` are now in the `docs/webui.md` API table, noting the tool list is OpenAI tool-call schema (`t.function.name`, not `t.name`). (e) An allocated ELF section at virtual address 0 is no longer dropped: a non-relocatable ELF (ET_EXEC/ET_DYN) may link code at VA 0 (PIE binaries, QSEE-style trustlets), so for such objects an `sh_addr == 0` section is mapped, not skipped (ET_REL sections and PE/Mach-O at 0 still skipped). Test `Service/aarch64-va-zero.test`. (f) `read_bytes` honours up to 4096 bytes (was clamped to 1024 with no signal), accepts `count` as an alias for `len`/`size`, and ends a cut-short dump with `; capped at ... continue at read_bytes addr=0x...` (or `; segment has more ...`) instead of silently truncating at 128. Test in `Service/tools.test`.
    - **`bti j` landing pads are not function starts** (2026-12-25, `FunctionDiscovery` `addStart` gate): an AArch64 `bti j` (jump-only) pad is, by the BTI contract, an indirect-branch target (a `br` jump-table case), never a call or function entry (`bti c`/`bti jc`). Discovery took the `adr` base of a code-relative jump table as a pointer and registered its target (the first case) as a function, fragmenting the enclosing function into one bogus "function" per switch case. Such starts are now rejected unless the source is authoritative (Call/Seed/EhFrame). On hyp_a.sec.elf this drops 66 bogus starts (2999 -> 2933; pointer 64 -> 21, jump 49 -> 44). Test `Service/aarch64-bti-landing-pad.test`.
    - **Large-function pseudo C: wrapped decl lists** (2026-12-25, `PseudoC::DeclList`): a function with thousands of temporaries emitted a single multi-kilobyte comma-separated declaration line (slow to transfer, unreadable). The list now wraps at ~12 names per line with indented continuations (`lineAddrs` stays in step, as it is rebuilt per output line).
    - **Still open from that feedback** (feature-sized, deferred): (1) **done** -- indirectly-dispatched handlers (the SMMU paravirt handler and ~90 others in hyp_a.sec.elf, ~630 in tz_a) are now discovered: a direct (conditional) jump to a `bti c` is a tail call (the target is a function of its own, `tailJump`); `bti c`/`bti jc` and `pacia/pacib x30, sp` (the Armv8.3 spelling of paciasp/pacibsp) count towards a prologue; and an AArch64 jump table whose base address is loaded well before the `br` is followed (the history window grew from 8 to 24 instructions). Tests `Service/aarch64-discover-handlers.test`. (2) **done** -- `lift decls=false` elides the temporary-declaration block (`LiftRequest::elideTempDecls`), and `lift end=ADDR` lifts only the slice `[addr, end)` (`LiftOptions::regionEnd`, checked in `FunctionLifter::discover()`; code leaving the slice becomes a `mach.jump_indirect` stub, so it flows through the resolver; forces the state ABI, so the `c` view shows LLVM IR). Tests `Service/aarch64-region-lift.test`. (3) `disassemble before` at a jump-table/BTI target already works (item (a) above).
    - **Second RE-session feedback round** (2026-12-25): (9) an indirect call (through a function pointer) no longer drops its arguments when a leading argument register reads as poison (an earlier call clobbered the object register a vtable-style call reuses); the "no gaps" truncation skips a leading unset run when a genuine argument follows, so `obj->f(ctx, op, args, counts)` shows its operands (`rewriteStateCalls` in `LiftPipeline.cpp`; test `Service/pseudoc-indirect-call-args.test`). (10) `search_strings` documents its dialect (LLVM/POSIX extended; no `(?i)`/look-around/non-greedy), takes `case_sensitive`, tolerates a redundant leading `(?i)`, and names the dialect on a bad pattern. (11) `argAddr` (so every addr tool, e.g. `function_info`) accepts a `name` key, not only `addr`. New tools: `callgraph(addr, direction up|down, depth, limit)` (transitive call tree for handler-to-entry tracing) and `read_struct(addr, fields, count, stride)` (array of fixed-layout records in one call; types `u8`..`u64`, `i8`..`i64`, `ptr`, `cstr`). The nice-to-have "lift a `br`-table as a switch" is already covered -- the jump-table resolver renders a plain dispatcher as a C `switch`. Tests in `Service/tools.test`.
    - **Third RE-session feedback round** (2026-12-25, QTEE/RM audit): (12) `list_functions` ignored the filter when passed as `pattern` (its arg was `filter`): it now takes `pattern` as an alias and matches a case-insensitive LLVM/POSIX regex against name/tags (an invalid regex falls back to substring), so an alternation like `smcinvoke|gunyah` works. (13) `list_functions` gained `min_addr`/`max_addr` to scope to an address range (e.g. one embedded ELF), and the description documents the existing `offset`/`limit` paging and the "N shown of M matching" trailer. (15) `argAddr` also accepts an `address` key (alias of `addr`/`name`), so `xrefs_to {"address":...}` no longer fails. (14, highest impact) already resolved: `discover_functions` now carves the ELFs embedded in `hyp_a.img` `.seg2` (the Resource Manager and a second VM) -- 77 functions in `.seg2.elf0`, 678 in `.seg2.elf1`, seeded from each embedded ELF's entry and lifting cleanly; `xrefs_to` is still empty for them because the RM is reached by IPC, not direct calls, which is inherent. Tests in `Service/tools.test`.
  - **The C view's own stack made readable** (2026-12-27; `lib/Service/StackFrame.cpp`): the 64 KB `stack` alloca stays while LLVM optimizes (anything smaller would make accesses near the frame out of bounds, which LLVM exploits); after the last optimization `compactStackFrame` cuts its unused low end, and `nameFrameSlots` gives buffers and locals the pseudo C's names in the IR (`%buf_50`). The size is what the optimized code still uses, not the prologue's `sub sp`. Frames with a variable index, a pointer that walks (a merge of different offsets) or an otherwise untraced address keep 64 KB. Slots stay parts of one frame on purpose: separate allocas would say that an overflow of one cannot reach the next. The `asm` view does not change. CVE matching lifts with `readableFrame = false`: it takes every number in the IR text for a constant of the code. Test: `Service/frame-slots.test`.
  - **Leftover registers are no arguments** (2026-12-27; `LiftPipeline.cpp`): every state call receives every register, so what an unknown callee leaves behind reaches the next call. An FP result counts as read only if code uses it or the receiving callee is known to take FP arguments (`fpResultRead`, `fpLeftover`); before, v0/xmm0 became a made-up FP argument, which switched off the no-gaps rule and printed x2-x7 as arguments. Merges count too (a call in a loop: a leftover on one path, the register as it came in on the other), both for the call's arguments and for the function's own parameters. Known limit: scratch values the code itself puts into `rax` still look like a set `al`. Test: `Service/leftover-args.test`.
  - `nameStructArgs` reused a getelementptr further down the entry block for an address used before it (IR that does not verify); it is moved up now. Test: `Service/record-address.test`.
  - **Results in two registers** (2026-12-27; `ReturnPair.cpp`): on System V x86-64 and AAPCS64 a function returning 9 to 16 bytes in `rax:rdx` / `x0:x1` (`StringRef`, `std::optional`, `error_code`, `__int128`) has the result type `i128` (`unsigned __int128`) in the C view, itself and at its calls; before, code computing only the second half vanished. Decided on the machine code: a write of `rdx` which nothing but a return can read is part of the result (compilers emit no dead writes; the lifted IR shows no register moves). Not evidence: `div`/`mul`/`pop`, arithmetic whose flags are used, scrubbing (`-fzero-call-used-regs`, GCC's stack protector). Calls of the image's own functions follow the callee's code or summary; an import (or a pointer) returns a pair if some call of it goes on to read the register. Checked against clang's IR for 40 LLVM sources (clang, GCC, -O0 to -O3, -Os): over 90% of the pairs found on both architectures. Wrong claims are rare and mostly functions that end by calling one returning a pair (`return g().first`, a void function): the code is the same. Known limit: a `bool` second half shows the register's upper bits (`(rdx & ~0xff) | 1`). Test: `Service/return-pair.test`.
  - The lifter follows no code after a call of the image's own `std::__throw_*` copies (before, it ran into the next function if the helper ends in an import it does not know).
  - **Arguments of tail calls** (2026-12-27; `argumentUnset`, shared by calls and tail calls): a tail jump to an import without a prototype got every register an earlier call left behind (`sink(p, n, 0, 0, ...)`), and made xmm0/v0 a parameter of the function itself. The register the target was loaded into (`br x2`, `call r9`) is no argument either when it is the last one. A scratch `rax` merged with `rax` as it came in is no `al`. Known limit: a scratch value in the next argument register (`d1 = 1.0`) looks like an argument. Test: `Service/tail-args.test`.
  - **Arguments passed on unchanged** (2026-12-27; `CallSites.cpp`): `return sink(p, n)` printed `sink()`. The other calls of the same callee tell how many arguments it takes, and the function's own callers which registers they set.
  - **Floating-point results** (2026-12-27; `ReturnPair.cpp`, `resultShape`): `double`, `float`, `{double, double}` and `{long, double}` results from the machine code, on x86-64 (SysV, Win64), AArch64 and RISC-V (also integer pairs there). Pseudo C returns `struct f64x2` / `struct u64_f64`. A register copy at the end (`movaps xmm0, xmm1`) has the width of what was written to its source. Win64 never gets two registers. Known oddities: a function that only does `*p *= 2` looks like one returning a double; a helper doing FP arithmetic just to raise flags too. Tests: `Service/return-fp*.test`.
  - **Virtual calls and object types** (2026-12-27; `ObjectTypes.cpp`, `Rtti.cpp`): the class of an object comes from `this`, a declared parameter type (its own, or of a function it is passed to), a constructor or the vftable stored into it. A virtual call then prints as `/* virtual File[2] */ this->read(b, n)`, or `File::read(obj, ...)` when RTTI leaves one function; fields without debug info are `obj->field_18`. RTTI works on stripped ELF files too (type infos by the runtime's vtable imports). If all functions a call can reach have a declared prototype with every parameter in a register, that gives its arguments; otherwise the union of what their code reads. Thunks (`_ZThn`, `_ZTv`) take their method's parameters; DWARF lists none for them, so the import skips those entries (`kDebugImportFormat` 9). Known limits: a class of another module may derive from one here and override a method, so "only one function" holds for the image; calls through a virtual base's pointer (`*(this->vftable - 0x18) + this`) are not resolved; a static Itanium member function that is not recognised as one gets a `this`; a thunk's own fields print as `this->field_8` on a `void *`. Tests: `Service/objects.test`, `object-fields.test`, `rtti.test`.
  - **Objects from fields and results** (2026-12-27; `ObjectFlow.cpp`): `this->in->read(b, n)`, `open_file()->read(...)`, also through getters, virtual getters and chains. A declared type (debug info, MSVC manglings, applied prototypes) is sure. Else a small dataflow over the machine code (x86-64, AArch64) tells: a function returns the class all its return paths give; a field holds the common base of everything the methods of its class, bases and derived classes, and code storing one of their vftables, put there. Other code may write the field too, so such a call is labelled `File[0], likely` and never names a single function. One store of something unknown means no class. On System V a by-value class result comes back like `this`: functions where that is unclear are no evidence. The code's facts are kept with the image, the classes are worked out per lift (declared types may change). Known limits: fields filled from a constructor's parameter of unknown type; the private-object pattern (`d_ptr` in a base class) gives the base's type only; a class that starts with a polymorphic member is taken for that member's class; methods without a name or vtable slot are not seen in stripped files. Test: `Service/object-flow.test`.
  - **Classes returned through memory, System V x86-64** (2026-12-27; `returnsClassByAddress` in `ObjectFlow.cpp`, `withResultAddress`): an Itanium name does not tell that `Text Reader::text() const` gets the result's address in rdi, so all parameters were off by one (lost stores and branches, `__builtin_unreachable()`, a missing last argument at calls). Now `__return` comes in front when the code returns its first argument on every way and either reads one argument register more than declared or passes the address on to such a function; for an import, when its callers set one register more. libQt5Core: 630 of 6,952 functions; the 27 non-const methods among them were checked by hand. Not decided (stays as declared): a method that does not use its last parameter, a possibly static one, one with a class by value among its parameters unless const. Test: `Service/return-class.test`.
  - **Open**: a class of 9 to 16 bytes passed by value (`Doc::both(Pair p)`) counts as one register when only the Itanium name is known: its second half is lost (`this->m = p.b` vanishes).
  - PE sections are mapped at their full virtual size, with permissions from `IMAGE_SCN_MEM_EXECUTE/WRITE` (protected binaries put code in sections without `IMAGE_SCN_CNT_CODE`).
  - When `llvm::object` rejects a PE because a data directory points outside the image (one protected game binary claims a 128 MB import table), the loader retries on a copy with those directories cleared.

### Tools

- `kraftwerk-opt`: mlir-opt with Kraftwerk's dialects and passes.
- `kraftwerk-lift BINARY --func=SYM|0xADDR [-O] [--emit=mach|llvm] [--state-wrapper]`, or `--hex="48 01 d8 c3" [--base=0x1000]` for raw bytes. `--abi=sysv|win64` applies a calling convention (state pruning plus stack promotion, implies -O); `--promote-stack=none|sysv|win64 [--stack-arg-bytes=N]` adds stack promotion alone. `--resolve [--resolve-stats]` resolves control flow (with the convention of `--abi`/`--promote-stack`). `--list-semantics` prints the supported mnemonics, `--list-functions` the known function starts. `--survey-promote=CONV` also runs the `--abi` pipeline (or stack promotion alone for `none`) on every gap-free function and reports total ops and memory ops before/after and why stack promotion skipped functions. `--survey --resolve` lifts with resolution and counts tables, constant targets, constant branches and what is left (`--survey-unresolved` prints each unresolved jump with the shape of its target). `--survey` lifts every known function (or each `--func`), follows direct calls to further functions (`--survey-follow`, on by default), and prints the number of lifted instructions per executable segment and the unsupported mnemonics ranked by the number of functions they affect, with examples.
- `kraftwerk-difftest`:
  - **Host reference** (session 4): Unicorn 2.1.4 (QEMU 5) does not execute VEX code (256-bit and FMA forms are #UD, and even `vpaddd xmm` gave a wrong result). `--reference=host` runs the original bytes on this CPU instead: `kraftwerk_host_enter` (inline asm in the difftest) loads GPRs, flags, MXCSR = 0x1F80 and ymm0-15 from a struct and jumps to the code with the state's rsp; the return address slot holds `kReturnAddr` as in the other runs, and a page mapped there jumps to `kraftwerk_host_exit`, which saves the state. SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP during the run are caught (sigaltstack + siglongjmp, handlers only installed around the run) and make the trial *skipped*. VEX forms, and forms flagged `hostOnly` (Unicorn gets them wrong), always use it. Not available with the Windows environment or the call bridge. The upper ymm halves are random inputs and compared; Unicorn runs assume legacy code keeps them.
  - `BINARY --func=NAME[:argkinds]` lifts, JIT-compiles (MLIR ExecutionEngine) and compares registers, XMM, segment bases, stack and scratch memory against Unicorn over random states. Arg kinds: `any`, `small`, `ptr`; `nan32`/`nan64` make XMM lanes that are NaN on both sides compare equal (NaN payloads are not modelled). Calls out of the function resolve to an aborting stub. `--promote-stack=CONV` runs stack promotion first and then ignores the stack below the final rsp, which is dead. `--abi=CONV` runs the ABI pipeline and compares only the registers the convention defines at return (arguments go to rcx/rdx/r8/r9 for win64).
  - `--forms` tests about 1000 instruction forms, each followed by `ret`, and also compares the flags the instruction defines. Zydis's undefined-flags mask is used; OF of shifts and rotates is compared exactly when the count is an immediate 1 (Zydis marks it undefined for every count, so count-1 OF of rol/ror was not tested before this round), and excluded otherwise. Unicorn starts with MXCSR = 0x1F80, as a process does.
    - Encoding: Zydis' encoder with random registers, immediates and memory operands. String instructions use raw bytes.
    - VEX forms are derived from the legacy SSE forms (`vexForms`): the `v` mnemonic with an extra vvvv source after the destination, or with the same operands, whichever encodes; then the 256-bit form (x -> y for all operands, all but the last, or all but the first; memory twice as wide or as wide). 634 derived forms plus about 230 hand-written AVX/AVX2/FMA/F16C/BMI forms (`avxForms`). `--forms` now tests about 2000 forms (3 variants: about 6000 encodings).
    - Per-form input setup (`Form::Init`): sparse sources for bit scans; rAX equal to the destination for cmpxchg; small shift counts; float lanes with conversion boundaries, ±0, ±inf and NaN; string pointers with equal runs.
  - Unicorn runs as a Haswell (so tzcnt/lzcnt are not bsf/bsr), with fs/gs bases pointing into the scratch buffer.
  - Image segments, stack and scratch are mapped at the same addresses in the host and in Unicorn, because lifted code touches real addresses.
- `kraftwerk-flagcheck`: the flag differential test.

### Tests (`test/`; 30 lit tests at milestone 1, 78 in session 10)

- Dialect roundtrip, invalid IR, canonicalization (incl. flag conditions, concat/bitcast folds), flag folding, expansion, LLVM export (incl. vectors), token order, `mach-vectorize` (`Conversion/MachToLLVM/vectorize.mlir`).
- Lifting from hex: cmov, sub-registers, loop + indirect jump, error messages, fs/gs, rep loops, noreturn calls, environment queries / `int 0x29` / MXCSR (`Lift/environment.test`).
- `Lift/homespace.test`: Win64 functions that spill their register arguments into their own home space (assembly input); promoted under `--abi=win64`, left in memory under SysV and without a convention; difftest-checked.
- `Lift/abi.test`: callee-saved forwarding across a call; `more.c` under `--abi=sysv` (17 functions; `clz32` has no memory access left); `test/Inputs/msabi.c` (`ms_abi` functions: stack arguments above the home space, callee-saved xmm6-15, a protected buffer) under `--abi=win64`.
- `Lift/promote-stack.test`: push/pop forwarding, dead stores at return, stores kept for an indirect jump, escaped slots, calls without and with a convention.
- `Lift/resolve.test`: `test/Inputs/switch.c` (a jump table in a loop; a computed `jmp rax` that folds to a constant and a stack-based constant branch skipping junk bytes) with `--resolve`, against Unicorn.
- `Lift/imports.test`: GOT-slot calls and tail jumps in a `-fno-plt` shared object are named.
- `MBA/simplify.mlir`, `Lift/mba.test` (REQUIRES simba): nested linear MBAs, `~y` as xor, plain code untouched; inline-assembly MBAs in `test/Inputs/mba.c` reduce to add/sub/xor and match Unicorn.
- `Lift/loader.test`: loader emulation on a generated PE (API log, resolved slots, hand-over, named call, no folding without emulation, explicit stop), and the difftest in the Windows environment (bridged API call) and from a snapshot.
- `Lift/bridge.test`: functions with calls (`test/Inputs/calls.c`) compared through the call bridge.
- `Lift/pe.test`: a PE image built with yaml2obj from `test/Inputs/pe-small.yaml` (code in an executable section without `CNT_CODE`, a chained `.pdata` entry, a function found only through a call).
- `Lift/forms.test`: all forms vs Unicorn (VEX and `hostOnly` forms vs this CPU).
- `Lift/avx.test` (REQUIRES host-avx2, a lit feature from /proc/cpuinfo): `test/Inputs/avx.c` (AVX2/FMA intrinsics and auto-vectorized loops: compares + vpmovmskb, permutes, blends, masked moves, variable shifts, widening, conversions, FMA reductions) against the host, plain and with `--abi=sysv`; IR checks for upper-half zeroing, legacy preservation, a 256-bit add split into halves, vzeroupper.
- `Lift/functions.test`: compiles `test/Inputs/basic.c` (16 functions: loops, cmov, mul/div, 8/16-bit, SSE `paddq`/`pshufd`, memory) and checks each against Unicorn.
- `Lift/functions-more.test`: compiles `test/Inputs/more.c` with `-fstack-protector-all` (17 functions: canary, scalar/packed FP, conversions, bit scans, atomics, vectorized `psadbw` loop, `rep movsb`, `repne scasb`) and checks each, also after stack promotion (SysV); the promoted `clz32` has no `__stack_chk_fail` call left; `--survey` reports no gaps. `Lift/functions.test` also runs promoted.

### Coverage survey (2026-11-27)

The system packages on this machine are built for znver4 (AVX-512 everywhere), so they are not a baseline corpus. The locally built LLVM 23 tools are plain x86-64 with symbols: `kraftwerk-lift --survey ~/llvm/23.1.6/install/bin/{llc,lli,llvm-objdump,FileCheck}`.

| | functions | lifted without gaps |
| --- | --- | --- |
| before this round | 162649 | 86482 (53%) |
| now | 162649 | 162631 (99.99%) |

The remaining gaps: cpuid/xgetbv (9 functions, runtime CPU dispatch; supported since) and AVX/AVX-512 (4 functions, hand-written SIMD).

Session 4 (llc, lli, llvm-objdump, FileCheck): 163518 functions (more are now found through calls), 163509 without gaps; the 9 left are AVX-512 (EVEX: zmm, mask registers, vprord/vpxord) in BLAKE3's hand-written paths.

#### PE corpus (2026-11-28)

- **The four protected samples** in Saturn's tests folder (`sample-low/normal/high/maximum`): 405 functions each, 287 from `.pdata` and 118 found through calls. 404 lift without gaps; the last one is a runtime-library math routine on its AVX/FMA path. The samples are layered: an entry stub touches the image pages and jumps to a second stub, which runs a loader that fixes up an encrypted data section through `VirtualProtect`/`GetProcAddress` before the runtime library starts. The protected code sits in an executable, writable section (about 2.7k lifted instructions in it per sample). More of it is reached only through indirect jumps (milestone 2) or exists only after the loader ran.
- **Unprotected Windows binaries from ~/Games** (Qt5Core, an MSVC application exe, the Epic Online Services SDK, Wine's MinGW-built d3d11, mfc140u, d3d12SDKLayers): 139242 functions, 139016 (99.84%) without gaps before session 4, 139176 (99.95%) after (Qt5Core, the EOS SDK and mfc140u have no gaps left). What is left (66 functions): x87 (56 in the MinGW d3d11, 1 in d3d12SDKLayers), pcmpistri (4, d3d12SDKLayers), AES-NI (4, the MSVC exe), one EVEX instruction (vpmullq).
- **The four protected samples** after session 4: 405 of 405 functions each without gaps (the runtime math routine's AVX/FMA path was the last gap).
- **Two game binaries are encrypted on disk**: their `.pdata` points into ciphertext (the survey sees `iretd`, `in`/`out` and 25k undecodable functions). They need a memory dump before static lifting means anything.

#### Saturn comparison (2026-11-28)

Same functions from `test/Inputs/more.c`, LLVM IR after `opt -O2`, instructions in the function body excluding the state-struct return (`kraftwerk-lift --abi=sysv --emit=llvm`; Saturn: `saturn -i BIN -f ADDR -o out.ll -saturn-unfold-function=__unfold_function_sysv -function-name=NAME -saturn-keep-ram=false`, its test-suite flags):

| function | Kraftwerk | Saturn |
| --- | --- | --- |
| clz32 | 8 | 8 |
| guarded | 228 (433 before `mach-vectorize`) | 282 |
| dot | 93 | 1 (`ret i64 0`: the double result in xmm0 is lost by Saturn's integer-only SysV wrapper) |

Before `mach-vectorize`, Kraftwerk's lane-wise SSE code was scalar slices and LLVM could not vectorize it back (433 instructions); now `guarded` is smaller than Saturn's output. Kraftwerk lifts a function in about 4 ms, Saturn in 85-200 ms.

ABI pipeline over whole binaries (`--survey-promote`): FileCheck (sysv) all ops 399303 → 300629 (−25%), Qt5Core (win64) 2056996 → 1477335 (−28%); no invalid IR.

#### Resolution survey (2026-11-28)

`kraftwerk-lift --survey --resolve --survey-promote=CONV`:

| binary | jump tables | constant branches (revoked) | left: imports / stubs / unresolved |
| --- | --- | --- | --- |
| FileCheck (sysv) | 112 | 119 (21) | 392 / 81 / 116 |
| Qt5Core.dll (win64) | (counted differently since) | 1126 (57) | 321 / 882 / 157 (was 196; MSVC-style tables 38 -> 8) |
| sample-low (win64) | 2 | 50 (30) | 0 / 15 / 28 |

Most constant branches in compiled code are stack-protector checks (they fold once the canary slot is promoted); a decision is revoked when newly resolved code (often a jump table's cases with calls) makes the check stop folding. The unresolved rest in Qt5Core is mostly calls through loaded pointers (vtables, function pointers) and 38 MSVC-style tables whose index travels through non-trivial block arguments. In sample-low the unresolved jumps go through pointer slots that the sample's own loader stub fills with `GetProcAddress` results at run time (not an import table), plus a few AVX stubs in a runtime-library routine.

#### Protected samples after loader emulation (2026-11-28)

- The samples' entry stub saves all registers, calls a loader that VirtualProtects a section writable, loads kernel32 by name and fills 67 pointer slots with GetProcAddress results, then jumps to the C runtime entry. The emulator stops there in all four samples (70 API calls, 67 resolved slots).
- sample-low with `--emulate-loader --resolve --survey-promote=win64`: unresolved indirect jumps 28 -> 2 (26 are now named imports; left: a call through a pointer a call returned, and a function jumping to its argument). Its protected section holds ordinary compiled code (73 functions; the biggest is the runtime's log10).
- sample-maximum has one large protected function (0x14001b9f0, 4.7 KB): junk arithmetic, values moved through the stack, `pushfq`/`popfq`, and chains of computed jumps (`lea rcx, [rip+X]; ...; jmp rcx`). With resolution it reaches a fixpoint after 40 iterations (5.8 s): 164 computed jumps and 162 constant branches resolved, 13k lines of `mach`, 3 unresolved jumps left after simplification; the rest of its gaps are AVX in the runtime math routine it reaches. This is the first real target for the MBA and devirtualization work.
- The protected program needs a command-line argument (it prints a usage line and exits otherwise); with `--emulate-args` the emulated run reaches 0x14001b9f0 after 241 API calls. The difftest from that snapshot reports the lift *incomplete*, not wrong: execution reaches an unresolved jump. Diagnosis: the function uses shared code chunks entered from several places at different stack depths, with the continuation address in a register or on the stack. Context-insensitive analysis sees merges of different stack offsets (stack promotion gives up: 54 untracked-address accesses) and merges of continuations, so the computed jumps out of the chunks stay unresolved. Resolution through merges of constant targets (block arguments, selects) was added but does not apply until those values are not memory loads.
- Fixed on the way: `pushfq`/`popfq` (status flags, bit 1 and IF; difftest with raw forms pushing chosen flag images); resolution decisions that were revoked are never taken again (they cycled: 256 iterations without a fixpoint before); the iteration cap is 256 (`--resolve-iterations`), since computed-jump chains reveal one hop per iteration.

#### Stack promotion survey (2026-11-28)

`kraftwerk-lift --survey --survey-promote=CONV` over gap-free functions; no invalid IR anywhere. Most memory ops are real (heap, objects, globals), so the overall reduction is modest; the point is the frame traffic around the computation.

| binary | convention | functions promoted | memory ops |
| --- | --- | --- | --- |
| llc | sysv | about half changed (44819 of 88876) | 5661041 → 5334506 (−5.8%) |
| Qt5Core.dll | win64 | 9095 of 11847 | 379240 → 336872 (−11.2%) |
| EADesktop.exe | win64 | 44903 of 64023 | 2818696 → 2717901 (−3.6%) |
| sample-low | win64 | 223 changed of 404 | 7012 → 6562 (−6.4%) |

Why functions are skipped (EADesktop): a stack address stored to memory (14336; C++ objects on the stack whose address is stored), no promotable slot (3626; leaf code without a frame), untracked rsp arithmetic (661; aligned frames, alloca), a stack address passed in an argument register with no slot below it (496).

Cost: the pass is cheap; canonicalization of the 41-value state IR dominates (about 1 ms per function per round, and the pipeline runs three rounds). EADesktop: 45 s for the first canonicalization, 95 s for the promotion pipeline.

### Findings checked on hardware

The host CPU (x86-64) was used to settle cases where Unicorn (an older QEMU) and the manuals disagree:

- `cmpxchg r32`: on success rAX is untouched and the destination is zero-extended; on failure rAX is zero-extended and the destination is untouched. Unicorn zero-extends both always.
- `bsf/bsr r32` with a zero source leave the whole 64-bit destination unchanged. Unicorn zero-extends it.
- `kraftwerk-difftest` compares only the low 32 bits of GPRs for those 32-bit forms (`Form::low32`). With `--reference=host` they match fully.
- Session 4: Unicorn does not execute AVX: `vpaddd ymm` and FMA are #UD, and `vpaddd xmm0, xmm1, xmm2` returned a wrong value. VEX code is checked on the host only.
- Session 4: Unicorn's SSSE3 phaddw/d/sw and phsubw/d/sw are wrong when both operands are the same register (3 of 80 encodings each); the host agrees with the lift, so those forms are `hostOnly`.
- Session 4: the whole legacy form table also passes against the host (`--forms --reference=host`), an independent check of the Unicorn-based results.

### Decisions made this session (check with the user)

Session 4:

- **The upper YMM halves are separate state values** (16 x i128 after the segment bases), not a widening of the XMM values to i256: legacy SSE code and its lifts stay unchanged, and canonicalization drops the pass-through values.
- **VEX forms reuse the legacy SSE semantics** through operand remapping and per-half lifting instead of being written out again; only operations without a legacy form, or whose 256-bit form is not the legacy operation per half, have `v` semantics.
- **The host CPU is the reference for VEX code**, since Unicorn cannot run it. The difftest needs a host with AVX2/FMA/F16C/BMI2 for those forms (without them, trials fault and count as skipped).

Earlier sessions:

- **The `x86` dialect is deferred.** The design asks for one op per instruction form, generated from the spec. For now the spec compiles straight to `mach`/`arith` through `SemBuilder`. The `x86` dialect can be generated from the same `Sem` records once something needs instruction-level IR (VM handler matching in milestone 4).
- **Zydis is the decoder** (system package), as planned.
- **Lanes are recovered on `mach`, not in the front end**: XMM state stays i128; the semantics build lane-wise results as `mach.concat` of per-lane trees and `mach-vectorize` turns isomorphic trees into vector ops (decided with the user over lifting XMM as vector types). Milestone 3's MBA work can use the same lane structure.
- **fs/gs bases are machine state** (two i64 values after the XMM registers), not `mach` ops: they behave like registers (rd/wrfsbase) and difftest compares them.
- **Atomics have single-threaded semantics** (`lock` is ignored).
- **DF is assumed clear** for string instructions; `std` is refused rather than modelled.
- **Environment reads are `mach.opaque`** calls that the embedder answers, not constants: a deobfuscator can still specialise them (e.g. fold cpuid to one CPU) as a separate, explicit pass.
- **MXCSR is the default**: ldmxcsr is dropped and stmxcsr stores 0x1F80.
- **The `cfg` dialect is deferred** like the `x86` dialect: resolved edges are `cf.switch`/`cf.cond_br` with a `mach.jump_indirect` default, and the proof is the simplified IR itself (exact folding, or a bounded index over a read-only table). `cfg.unresolved` with candidate sets can come when VM dispatch needs it (milestone 4).
- **Resolution never guesses**: every learnt fact either comes from exact simplification or only adds switch cases; a wrong or incomplete fact leaves an unresolved edge, never a wrong one.
- **The ABI pipeline is opt-in** and makes the lifted function implement only the convention's contract (registers outside it are undefined at return). It is the mode for reading and comparing output; plain lifting stays exact for every register.
- **Stack promotion is opt-in and assumes**: memory below the final rsp is dead after a return; pointer arithmetic does not go from one stack object to a lower one; and, with a calling convention, callees return with rsp + 8, take pointers only from argument registers, read at most `stack-arg-bytes` of stack arguments, and write only their home space (Win64) and below their rsp. Under Win64 a function's own home space (entry rsp + 8 to + 40) is promoted like its frame: it starts with whatever the caller left there (loaded at entry) and is dead after a normal return, since callers never read their outgoing home space back; `kraftwerk-difftest` skips those 32 bytes after a return for the same reason. Previously every slot above the entry rsp was refused (474 slots in sample-low, 428 of them home space); now memory ops after `--abi=win64` drop from 6517 to 6182 (sample-low) and 15877 to 15554 (sample-maximum), with the same difftest results (278 of 289 pass in the emulated environment, the 11 failures unchanged). `KRAFTWERK_PROMOTE_DEBUG=1` prints each function's outcome and every refused slot with the reason. Register save slots (8-byte slots whose every store writes the entry value of a callee-saved register: `push rbx`, `mov [rsp+8], rsi`) are exempt from the escape floor and are not counted as stack arguments a callee reads: compiled code keeps saves outside every object and never passes the caller's register values on. That takes memory ops after `--abi=win64` further to 5477 (sample-low), 14849 (sample-maximum) and 284040 (Qt5Core, from 301230), with unchanged difftest results; `Lift/savearea.test`. It is an assumption of convention mode like the others: a hand-written stub that pushes registers and lets a callee read them as a context block breaks it (use `--promote-stack=none`). Overlapping accesses form regions: when the widest access covers the others (an 8-byte half of a 16-byte `movups` slot, a dword or byte field of a qword) the region is promoted as one value of that width, narrower loads extract (`shrui` + `trunci`) and narrower stores insert (`andi` + `ori`), and only a full-width store ends liveness for store elimination; other overlaps (misaligned qwords) stay in memory (`Lift/overlap.test`). In Qt5Core this promotes 485 of the 1712 slot offsets that were refused for overlapping (875 of the rest sit above an escaped address, which the overlap check used to hide); memory ops 284040 -> 283502, difftest unchanged. The biggest remaining refusal is slots above an escaped address (11965 in Qt5Core: C++ objects on the stack whose address is passed on). Tried and reverted: promoting those slots anyway and syncing them with memory at every point an escaped address could be used (store kept before calls, indirect jumps and loads through unknown addresses; reload after calls and stores through unknown addresses). It is correct but does not pay: in 600 sampled Qt5Core functions it saved 13 memory ops and, with eager reloads duplicated across paths that merge before the read, added 746. Lazy reloads would remove the cost, but the gain stays near those 13, because escaped objects are accessed around the calls they are passed to and there is almost nothing to forward between two sync points.

### Known limitations

- Not modelled yet:
  - x87, AVX-512/EVEX, SSE4.2 string compares (pcmpistri etc.), AES-NI, gathers (vpgather*), syscall, DF=1, MXCSR (rounding mode and status bits; ldmxcsr is dropped, so code that changes the rounding mode is lifted with the default mode).
  - vcvtps2ph with an immediate rounding mode other than to nearest is refused.
  - Masked moves (vmaskmov, vpmaskmov): the load reads the whole range and the store writes the old contents back into masked-off lanes, so fault suppression for masked-off lanes is not modelled (values are exact).
  - mach-vectorize works on 128-bit halves: a 256-bit operation becomes two vector ops on the low and high state values, not one 256-bit vector op.
  - Indirect jumps that resolution cannot bound stay `mach.jump_indirect` (calls through loaded pointers, continuations shared between contexts).
- `ret` does not read the return address; `call` assumes the callee returns to the next instruction unless the noreturn analysis says otherwise (`mach.call` returns the full state).
- Arithmetic NaN payloads follow LLVM, not x86's propagation rules.
- The cvtt*2si range guard cannot be observed by the JIT difftest: without it LLVM's `fptosi` is poison, but on x86 it lowers to `cvttsd2si`, which returns the indefinite value anyway. It matters once LLVM folds or optimizes.
- The memory token lowers to an extra i1 argument in LLVM signatures.
- Block arguments carry the full 57-value state until canonicalization prunes them, which makes canonicalization the most expensive step (about 1 ms per function). Going from 41 to 57 values cost about 18% on the ABI pipeline (Qt5Core `--survey --survey-promote=win64`: 21.8 s -> 25.8 s, first canonicalization 9.2 s -> 11.1 s; same results).

## Session 5 (2026-11-29): Kraftwerk Studio, open regression

- **Kraftwerk Studio** (design and API in `docs/webui.md`): `kraftwerk-server [BINARY]` serves a local web UI on `http://127.0.0.1:8765`: functions, strings, disassembly, hex, xrefs, lift output (`mach`, LLVM IR, LLVM IR -O2, recompiled assembly, diagnostics) with every line mapped to its instruction address, themes, and an agent pane that drives a local OpenAI-compatible LLM (`llama-server --jinja`) with Kraftwerk tools (lift, disassemble, emulate, run_loader, simplify_mba, compile_llvm, search, xrefs, rename/comment, rename_variables (parameters and locals in the pseudo C, `lib/Service/VarNames.cpp`, applied at display time, `test/Service/var-names.test`), navigate).
  - Code: `lib/Service` (`Session`, `Disassembler`, `LiftPipeline`, `FunctionEmulator`, `Tools`), `tools/kraftwerk-server` (cpp-httplib vendored in `third_party/httplib`, MIT), `web/` (Vite + React + dockview + CodeMirror; `npm install && npm run build` produces `web/dist`, which the server finds by itself).
  - Addresses through LLVM: NameLocs become debug lines (`addr - base + 1`) before translation, survive -O2 and come back as `.loc` in the assembly; the text views strip the debug info.
  - `ResolveOptions::cancel` lets a lift job be cancelled between resolution iterations.
  - C-signature lifts (`returns: rax`), callee summaries and the parallel whole-binary analysis, SQLite project database: see `docs/webui.md`.
  - Not yet: lit tests for the service (a replayed agent conversation against a fake endpoint was tested by hand), a CFG graph view, MCP export, `kraftwerk-lift` built on `LiftPipeline`.
- **Jump tables bounded, range analysis memoized** (`Resolve.cpp`): table entries are read only up to the first one that is not code and never past the next known function start (MSVC puts tables in `.text` before the next function; reading on pulled neighbouring code into functions). That exposed an exponential blow-up in `RangeAnalysis::rangeAt` (merges of merges and table loads feeding tables were re-evaluated per path; Qt5Core `0x1802AB480` went from 1.3 s to >300 s); `rangeAt` is now memoized per (value, block), which is sound because every range is an over-approximation. Qt5Core `--survey --resolve --survey-promote=win64`: 71 s (was about 2 min), unresolved 157 -> 151, stubs 882 -> 877.

## Session 6 (2026-11-30): the large protected function lifts completely

- **sample-maximum 0x14001b9f0 lifts without unresolved jumps** with `--resolve --mba` (with or without `--abi=win64`): 75 iterations, 134 constant targets, 259 decided branches (61 proven opaque predicates); the exported LLVM IR has no `__kraftwerk_jump_indirect`. Without `--mba` one jump is left behind an opaque predicate.
- The cause was a cycle: obfuscated code parks constants in stack slots addressed through a merged rsp (chunks entered at different depths); stack promotion cannot track such an rsp and gives up on the whole function, so the stored constants never reached the branch conditions that would have removed the infeasible paths causing the merge. Fix: **store-to-load forwarding as a `mach.load` canonicalization** (addresses compared as SSA base + constant offset; disjoint stores skipped, covering store forwarded with shift/trunc; the memory token stays linear). Exact, independent of stack-pointer analysis (`test/Dialect/Mach/canonicalize.mlir`).
- `ResolveStats::unresolved` (`--resolve-stats`, the server's lift stats, the agent's lift summary) now counts the jump_indirect still reachable after simplification, not every one in the raw lift (those include the default of each switch and the stubs of decided branches: 281 raw vs 0 here).
- Debugging: `KRAFTWERK_RESOLVE_DEBUG=1` lists the reachable jumps left after the last iteration with the leaves their target flows from; `KRAFTWERK_RESOLVE_DUMP=FILE` writes the simplified IR of the last iteration with addresses; `KRAFTWERK_PROMOTE_DEBUG=1` also prints each promotion run's outcome and the blocks where different rsp offsets meet.
- Patcher: zeroed upper YMM halves (VEX code or vzeroupper in a reached library routine) no longer refuse a function; the halves stay unchanged, with a note (`docs/webui.md`). Graph view: layout in a worker with `@dagrejs/dagre`, culling and outlines (1000+ block graphs).
- **Correctness of that lift (was open, see 'Root cause' below):** the normal sample's check (0x14001a210) calls nothing (it parses the digits and returns a value), but the maximum lift still inlines `main` (0x14001cde0: usage, the call through 0x140001160, the result messages) through one undecided opaque predicate, `jp 0x14001a950` at 0x14001c865 (PF of `sar(ecx + [rsp], 15)`, saved by `pushfq` at 0x14001c835 and restored by `popfq` four blocks later). Its cone (about 1000 ops) depends on every register and the stack top at the merge 0x140024577, also per incoming edge; it needs a loop or context invariant. The other predicate on that path (`jnb` at 0x140025419) is decided now. Calls in the lift: 10 -> 3 (all in the inlined `main`).
- Added for that: store-to-load forwarding also **across blocks with a single predecessor** and **through narrower stores inside the loaded bytes** (`push r15; ...; and dword ptr [rsp], r15d; pop r15`), with a dry run so a failing pattern changes nothing; **edge proofs** of opaque predicates (`EdgeProver` in Resolve.cpp): a condition that is open at a merge is copied into each live predecessor of the nearest merges on its dominator chain, simplified and proven there; plus **induction**: if a branch side is entered only from the branch, edges from code only that side reaches are ignored when proving it is never taken (loops whose back edge goes through the dead side). `KRAFTWERK_EDGE_TRACE=ADDR` traces one branch.
- **Per-context proofs (user asked for "lift per context", 2026-11-30):** the `jp` condition is *not* constant over all inputs: its cone (about 200-250 ops) reads input bytes (`mach.load i8` at 0x140020b51, 0x14002451a) and the digit loop's multiply, so it can only be constant on the paths that reach it. Added path-sensitive proofs: `EdgeProver` now walks backwards over the CFG, always substituting the latest block (reverse postorder) whose arguments the condition depends on, per incoming edge, and carries **path facts** (the condition of each branch the path took, `flag == case` for switch cases) that `mba::proveConditionUnder` (Z3, `ResolveOptions::proveConditionUnder`) assumes; contradictory facts make a path infeasible. This decides 3 more opaque predicates (72), but not the `jp`: 0x140024577 is inside a loop (the `jnz` at 0x140024571 either falls into it or goes round through 0x14002312f, 0x14001ad40, 0x140023e24), and every path stays open up to 12 substitution steps. Duplicating the code per context would not help either (the copy's condition is still a function of the input bytes); what is missing is a loop invariant (k-induction at the loop header), or a check that the semantics on that path are right (an emulated run with a real serial would show the value of the predicate). Debug: `KRAFTWERK_EDGE_TRACE=ADDR`, `KRAFTWERK_EDGE_TRACE_ALL=1`, `KRAFTWERK_EDGE_DEPTH`, `KRAFTWERK_EDGE_BUDGET`, `KRAFTWERK_PROVE_DEBUG=1`, `KRAFTWERK_PROVE_LEAVES_AT=ADDR`, `KRAFTWERK_PROVE_OPS`/`_LEAVES` (limits of the plain prover).
- **Induction over the branch's own executions (option 1, tried 2026-11-30):** `EdgeProver::decide` also tries "always c": on a backward path, an edge from code the branch's block dominates passed an earlier execution, so the condition's SSA value is added as the fact `cond == c` (1-induction along paths; the base case is the paths without an earlier execution). Sound, but it does not decide the `jp`: with the hypothesis Z3 still finds both values possible (2-4 facts, 400-650 ops, 18-26 leaves), so the loop body does not preserve the condition in a 1-inductive way. Next: an emulated run with a valid serial, to see whether the predicate is really constant and whether the lift's semantics on that path are right (a semantics bug there would explain everything).
- **Root cause found by an emulated run (2026-11-30): unsound proofs, now fixed.** `kraftwerk-difftest --emulate-loader --emulate-args=SERIAL --emulate-stop-at=0x14001b9f0 --func=0x14001b9f0 --resolve --mba` failed (lift returned 0, the original 0xceab79f7c7e72cb2). With the new `KRAFTWERK_DIFFTEST_TRACE=FILE` (every instruction address of the reference run) every decided branch was compared with the real path: two *proven* opaque predicates were wrong (0x140022a1c, 0x140022a2f). The `jns` had been proven in iteration 49, when the only edge into 0x140020be3 was a fall-through; a second entry (`jmp 0x140020be3` at 0x140024c8e, behind computed jumps resolved later) did not exist yet. Proven decisions were permanent (no stub, never checked again), so proofs made on an incomplete CFG survived. Fix: during iterations proven branches are lifted like folded ones (`LiftOptions::keepProvenStubs`: cond_br plus a stub; liveness follows the decision), every proof is checked again in every iteration and revoked if it no longer holds; only the final lift drops the other side. Sound by a first-deviation argument (a proof may assume the other proven decisions: before the first deviation they all held). Result: 4 proofs revoked, the lift **PASSes** the emulated difftest for the valid serial, a wrong one, `123`, leading zeros, `abc` and an overlong number; all 227 executed decisions agree with the real path; the win64 lift has no calls and no unresolved jumps and reads like the normal sample's check (the leftover is i65 arithmetic from rcl/rcr that SiMBA does not simplify yet). Lift time 8.7 s -> 17 s (re-proving). Also fixed: store-to-load forwarding across a block now requires exactly one incoming edge (`getSinglePredecessor` accepts `cond_br %c, ^b(%x), ^b(%y)`).
- **Readable result (2026-12-01):** rotates through CF by a constant are narrowed (dialect canonicalization `NarrowCarryRotate`/`NarrowCarryRotateSlice` in MachOps.cpp: `rcl a, n` = `(a << n) | (CF << n-1) | (a >> w+1-n)`, carry out = bit w-n of a; `rcr` by n is `rcl` by w+1-n; `kraftwerk-difftest --forms --filter=rcl|rcr`: 64 encodings each, 0 failed), and the LLVM-level MBA proof retries over `y = a*x` when every affine subterm a non-linear op uses has the same slope (`affineFrontier` in LLVMMBA.cpp; Z3 times out on `~x*1234` next to `x*-1234+46048`, over y the 65-bit average identity is proven in milliseconds). The maximum sample's check now prints like the normal one: the digit loop, `bswap64(t ^ 0xfffe7d72edcba48e) * -1234 + 46048`. Tests: `test/Lift/stale-proof.test` (a proof revoked once a computed jump reveals a second path; difftest), `carry_affine` in `test/Service/carry-mba.test`, `@rcl_const` in `test/Dialect/Mach/canonicalize.mlir`.
- **Import thunks** (`BinaryImage::addImportThunks`): code that is only `jmp [slot]` for an import, at a function start or a direct call/jmp target, becomes a function named after the import (a second thunk gets `_1`), at load and after a loader run. Names, the listing comment with the prototype, and typed calls in the lift follow from the symbol (`test/Service/imports.test`; Wine's MinGW d3d11: 75 thunks).
- Not done yet: a difftest of the complete lift (emulated, from the `--emulate-args` snapshot); patching the complete lift into the sample.

## Session 7 (2026-12-01): Android/DEX front end (D1-D4)

Plan and status: `docs/dex-design.md`. Committed on branch `android-dex` (no remote yet): `2ab787c` (D1-D4, Studio for DEX, parallel SiMBA), `24b6f93` (the follow-ups below). `main` does not have the DEX work yet; merging is the user's call.

- **Reader** (`lib/Dex`): `DexFile` (bounds-checked; malformed input gives errors), `Instruction` (decoder; table generated from `DexOps.td`), `Apk` (own zip reader + zlib inflate, multidex), `ClassPath` (class files from `android.jar`), `DexDump` (exact `dexdump -d` listing, including its quirks: octal escapes printed as decimal digits, positions cut at the end of the method for R8's shared debug streams, empty local ranges dropped only when replaced where they start).
- **Dialects**: `dex` (`include/kraftwerk/Dialect/Dex/DexOps.td`: the instruction set spec; registers as attributes printed `v3`, refs resolved to text, successors for branches, `dex.next` for fall-through) and `jir` (`include/kraftwerk/Dialect/JIR/JIROps.td`: `func`/`arith`/`cf` plus objects, calls, exceptions; `!jir.ref` is unparameterized so values of different classes can meet in block arguments, `jir::staticDescriptor` derives static types).
- **Lifting** (`lib/Target/Dalvik/LiftJIR.cpp`), cleanup `simplifyJIR` (canonicalize/CSE, single-predecessor and redundant block-argument forwarding, float-typed block arguments). Terminators are edited only through `rebuildBranch` (in-place edits of `cf.switch` nested operand segments corrupted it).
- **Outputs**: `lib/Conversion/JIRToC/{JNIC,PseudoJava}.cpp`. **Program model** for interpreter/deobfuscation/Studio: `lib/Target/Dalvik/Program.cpp`. **Deobfuscation**: `lib/Target/Dalvik/Deobfuscate.cpp`.
- **Tools**: `kraftwerk-dex` (`--dexdump`, `--emit=list|dex|smali|jir|jir-raw|java|jni|llvm`, `--class`, `--method`, `--deobfuscate`, `--difftest-dispatch`, `--threads`), `utils/kraftwerk-jvm-difftest`. Studio opens DEX/APK (`DexSession`, `/api/dex/{classes,view,xrefs,strings,annotations,annotate}`, `web/src/components/DexPanes.tsx`; see `docs/webui.md`). `kraftwerk-opt` knows `dex` and `jir`.
- **Tests**: `test/Dex/{dexdump,apk,smali,jir,jvm-difftest,deobfuscate,deobfuscate-crypto,names,indy,llvm,agent-tools}.test`, `test/Dialect/{Dex,JIR}/ops.mlir`; lit features `dex-tools` (javac, d8, dexdump from the SDK build tools), `jvm` (java, javac, clang) and `android-jar` (newest SDK platform). Inputs: `test/Inputs/dex/{Ops,Plain,Obf,Obf2,ObfAndroid,Indy}.java` (the Obf* files are our own protector-style samples, no NDA material; Obf2's ciphertexts were made with openssl). 57/57 lit tests pass at `24b6f93`.
- **Corpus results**: dexdump-identical on 201/201 DEX-bearing files; 1,080,653 methods imported, 1,038,324 lifted, 0 failures.
- **SiMBA stdout (fixed in SiMBA `33f7768`, pushed to `core-library`)**: `Silence` in `SiMBACore.cpp` saved and restored fd 1 per call; with simplify() running on several threads (MLIR runs the MBA pass on functions in parallel) a second call saved the already redirected fd and left stdout on /dev/null. It is now one process-wide silence with a reference count under a mutex. `RouteScope` no longer writes the global `SimplifierChoice` option either: the router reads a per-thread selection (`LSiMBA::ScopedSimplifierChoice` in `SimplifierRouter.h`) before the option, so library calls on several threads cannot race and the CLI is unchanged.
- **SiMBA runs in parallel** (SiMBA `fc0528e`, pushed to `core-library`): the remaining shared state on the simplify path was made per thread or atomic (found with `nm` on `libSiMBACore.a`'s writable data, then reading each): the prover's Z3 context and cached solver (`Z3Prover.cpp`, freed at thread exit), `LastProveVerdict`/`ProverRlimitDivisor` (also `extern thread_local` in `LLVMParser.cpp`), Z3 global parameters set once (`std::call_once`), the `TrySelectedSimplifier` memo, `trySimplifyXor`'s static result, the `__pow_unmodelled_` counter, the Python probe cache, two debug flags. New test `tests/core_parallel_test.cpp` (8 threads x 3 rounds, results must equal the single-threaded ones): the old library crashed in it every time, the new one passes, also under ThreadSanitizer (0 reports; Z3/LLVM not instrumented). Kraftwerk dropped `service::simbaMutex()` (mach pipeline, LLVM-level route, `simplify_mba` tool); `SimplifyMBA` merges its stats under its own mutex; the DEX deobfuscation runs the MBA pass on functions in parallel. Four concurrent `--resolve --mba` lifts of sample-maximum 0x14001b9f0: 25.5 s (one alone: 19.9 s), all identical to the solo result. Not thread-safe yet (debug only): the `MBASIMBA_PERF=1` counters in `MBA/Node.cpp`.
- **Strings with unpaired surrogates** (legal in Java, common in encrypted string blobs): kept losslessly as WTF-8 (`dex::wtf8ToUtf16`/`utf16ToWtf8` for JNI C and the interpreter); the server passes every DEX string through `json::fixUTF8` (llvm::json asserts on invalid UTF-8, which crashed Studio on an AppsFlyer DEX).
- Later in session 7: SiMBA thread-safety fixes committed and pushed (`33f7768` on `core-library`); Studio: DEX xrefs layout, permanent scrollbars, ABI chosen from the binary, Pseudo C explains missing options, clicking a function lifts it, number operands that point into a section follow to the disassembly view (code) or the hex view (data), MBA counts in Diagnostics (`LiftResult::mba`); ELF `_start` analysis names `main`/`__libc_csu_init`/`__libc_csu_fini` (`BinaryImage::addEntryStubFunctions`, `test/Lift/entry-stub.test`).
- Fixed: `if (mbaSimplify)` / `if (req.mba)` without braces in `liftAndSimplify` (LiftPipeline.cpp), `kraftwerk-lift` (twice) and `kraftwerk-difftest` let the Z3 path proofs (`proveConditionUnder`) run in resolved lifts even without `--mba`. Now both provers need `--mba`. sample-maximum 0x14001b9f0 still resolves completely: with `--mba` 76 proven predicates, 0 unresolved, 19 s; without, 0 proven, 0 unresolved, 5 s.
- Studio's DEX panes (also the rename/comment dialog and the DEX agent pane) were type-checked and built, the API tested with curl; the UI was not looked at in a browser in this session, and the DEX agent was not tried with a model (its tools were run directly).
- **DEX front end finished (session 7, after `2ab787c`)**: debug-info local names in pseudo-Java and jir (`NameLoc`); a `throw` of null inside a try range dispatches a new `NullPointerException`; `invoke-custom`, `invoke-polymorphic`, `const-method-handle/type` in jir, pseudo-Java and JNI C (difftest `test/Dex/indy.test`); `dexdump` parity for the method-handle and call-site sections; parallel method lifting (`liftParallel`, `--threads`); decryptor library models (Base64, AES via `Cipher`, `MessageDigest`, charsets; `test/Dex/deobfuscate-crypto.test`); LLVM IR from jir (`--emit=llvm`, Studio tabs LLVM IR and LLVM IR -O2, `test/Dex/llvm.test`); agent tools for DEX sessions (`lib/Service/DexTools.cpp`, `test/Dex/agent-tools.test`); a project database for DEX sessions (`PATH.kraftwerk.db`, tables `dex_names`/`dex_comments`/`extra`: user names for classes, methods and fields, printed by the pseudo-Java printer through a name map, comments above the method; agent tools `rename`/`comment`; Studio: right-click or `n`/`;`; the agent conversation is saved). Details in `docs/dex-design.md` and `docs/webui.md`.
- **Corpus robustness run** (`--deobfuscate --emit=java` over all 203 DEX/APK files on the machine, 1,147,514 methods, 92 s): it found a crash in jump threading (`SuccessorOperands[i]` is a null `Value` for operands the terminator produces itself, `jir.dispatch`'s exception; fixed) and an unsound fold (static fields written outside their `<clinit>` were read as their initial value; they are now unknown to the interpreter). After the fixes 0 failures; the decrypted strings in the uploaded AppsFlyer/Facebook-SDK DEX were checked by hand (SDK versions, a URL, an R8-reduced `toString()`).

## Session 8 (2026-12-01): AArch64 started

- `android-dex` was merged into `main` (fast-forward) and deleted; AArch64 work is on branch `aarch64` (uncommitted at the time of writing unless `git log` says otherwise).
- Decisions settled, A0 core and A1 done: see "Progress" in `docs/aarch64-plan.md`. x86 output stayed byte-identical (checked against a baseline build of `fe7b035` in the worktree `/home/adam/github/kraftwerk-base`, comparison script in the session scratchpad; remove the worktree with `git worktree remove ../kraftwerk-base` when it is no longer needed).
- 59/59 lit tests pass (new: `test/Lift/aarch64-functions.test`, `test/Lift/aarch64-forms.test`).

## Session 9 (2026-12-02): i386, ARMv7, Studio jobs

- AArch64 A2-A7 and the dispatcher work are done (`docs/aarch64-plan.md`);
  i386 with x87 and ARMv7 followed (`docs/x86-armv7-plan.md`, "Progress").
- ARMv7 needs an LLVM with the ARM target: `build-arm` is configured
  against `/home/adam/llvm/23.1.6/install-arm` (lit:
  `/home/adam/llvm/23.1.6/build-arm/bin/llvm-lit build-arm/test`); the
  regular `build` has no ARM front end and skips `test/Lift/arm.test`.
- ARM is validated by `kraftwerk-difftest` against Unicorn (functions and
  `--forms --arch=a32|thumb`): the integer ISA, VFP and all of NEON pass
  every sampled encoding; the armeabi-v7a libraries of the test APKs lift
  without gaps.
- Cross-architecture changes this session: noreturn imports end blocks;
  table tail calls become call + return (`x86-tail-calls`, after stack
  promotion); calls through import thunks use the import's prototype for
  their arity; FP helpers live in SemCore.
- Studio: stored lifts (renames update them), `p` creates a function,
  demangled names, background lift jobs with a Jobs pane, ARM listing.
- 76/76 lit tests in `build-arm`, 75 + 1 unsupported in `build`
  (`test/Lift/arm.test` covers soft float, hard float, NEON, forms and
  the ABI typing).

## Session 10 (2026-12-02): VM devirtualization, first cut

- `vm` dialect (`include/kraftwerk/Dialect/VM`): `vm.enter`, `vm.insn`, `vm.exit` records; `vm-strip` before export.
- `lib/VM/Devirtualize.cpp`: partial evaluation of a lifted function through the interpreter it calls with constant bytecode (symbolic inputs, exact stack bytes, read-only folds, callees evaluated inline, constant-decided control flow); refuses with a reason otherwise. Wired as `LiftRequest::devirtualize`, `"devirtualize"` in the lift tool and `/api/lift`, the Studio "devirt" checkbox (`?devirt=1`), `kraftwerk-difftest --devirtualize`.
- `test/Lift/vm.test` (interpreters lift exactly) and `test/Lift/vm-devirt.test` (vm_mix becomes `(rdi * 3 + rsi) ^ 0x55`, trace checked, difftest PASS; vm_keyed refused). Design and next steps: docs/vm-dialect.md.
- Proof cache (`lib/MBA/ProveCondition.cpp`, "Proof cache"): opaque-predicate and path-condition proofs are keyed on the condition's canonical form. Exact entries (same formula, any verdict) and generalized entries for proven opaque predicates (template plus the known bits of each constant the proof needs, computed by Z3 in training, after Kennedy et al., "A Fistful of Abstract Values", POPL 2027, `papers/`). Files: the shipped `share/kraftwerk/proofs-v1.tsv` (source: `data/proofs-v1.tsv`, made by `scripts/train-proof-cache.sh`), and the user cache `~/.cache/kraftwerk/proofs-v1.tsv` (`KRAFTWERK_PROOF_CACHE=PATH|off`; `KRAFTWERK_PROOF_TRAIN=1` adds generalized entries). Tests run with the cache off; `test/Lift/proof-cache.test` covers it. Measured (`KRAFTWERK_PROVE_LOG=FILE` logs every request) on 1,170 functions of the four protected samples and two protected Android libraries, cold (in-process cache only) / held-out (cache trained on the other binaries) / warm (same binary again): requests answered from the cache 80% / 96% / 99.6%; prover time 49.6 s / 9.3 s / 0.6 s; wall time per sample 17 s / 4-5 s / 4 s (sample-maximum 60 / 48 / 45 s); identical LLVM IR to cold in 1170/1170. The samples are one program at four protection levels, so held-out between them is near warm. The libraries' heavy functions spend under 1% of their time in the prover (lib wall time unchanged by the cache): their time goes elsewhere, not yet profiled. Fixed by the benchmark: parallel training lifts sharing one cache file aborted in `MemoryBuffer::getFile` (mapped file grown by another process: "Buffer is not null terminated"); the cache is now read volatile without terminator and appended one unbuffered write per line.
- Releases: `scripts/build.sh` (Linux) and `scripts/build.ps1` (Windows) build everything (frontend, LLVM/MLIR 23.1.6 into `deps/` once, SiMBA++, the tools) and `--package`/`-Package` the release archive; `.github/workflows/release.yml` runs them on Ubuntu 22.04 and Windows 2022 (LLVM cached), and a `v*` tag publishes a GitHub pre-release. Release builds use `-DKRAFTWERK_WITH_UNICORN=OFF`: Unicorn is GPL-2.0-only, so emulation reports "not available" (`lib/Emu/NoUnicorn.cpp`) and the lit suite is unsupported in such builds. SiMBA++ is linked statically; the user owns it and licenses it to Kraftwerk. The server finds the frontend in `../share/kraftwerk/web` next to its executable; `--version` prints the CMake project version.
- Studio deep links (`?fn=&view=&graph=1&show=&abi=&resolve=&mba=&devirt=`), `?hold=MS` / `/api/hold` for headless screenshots; difftest `0xADDR` argument kind.

## Session 11 (2026-12-03): Mach-O, security review

- **Mach-O (macOS, iOS)** in `BinaryImage` (`addMachO`): universal (fat)
  files (`--slice=ARCH` on kraftwerk-lift/-server/-difftest; default arm64,
  arm64e, x86_64; a load note says which), section permissions,
  `LC_FUNCTION_STARTS` (stripped binaries), `LC_MAIN`, imports through the
  indirect symbol table (`__stubs`/`__auth_stubs` named after their import,
  `__got`/`__la_symbol_ptr` slots, "libSystem.B.dylib!printf"), chained
  fixups decoded by Kraftwerk itself (LLVM's reader only knows two formats):
  DYLD_CHAINED_PTR_64, 64_OFFSET, ARM64E, ARM64E_USERLAND, USERLAND24 with
  authenticated rebases and binds (rebased pointers written back into the
  image, so pointer tables fold), bind opcodes (LC_DYLD_INFO), the export
  trie (own walker), `__DATA_CONST`/`__AUTH_CONST` as RELRO, encrypted
  (FairPlay) text reported as a load note. Symbols drop the leading
  underscore (`_main` -> `main`). arm64e PAC instructions (pacibsp, retab)
  lift. Studio shows "Mach-O" and the load notes.
  `test/Lift/macho.test` builds macOS arm64/x86-64, iOS arm64, arm64e,
  stripped and fat files with clang + ld64.lld against
  `test/Inputs/macho/libSystem.tbd` (no Apple SDK), re-encodes the chains in
  the other formats with `utils/macho-rechain.py`, and difftests the lifts.
  **Gap:** Apple's arm64 convention passes variadic arguments on the stack;
  calls to variadic imports (printf) still show the AAPCS64 register
  arguments. Objective-C (selectors for objc_msgSend) is not modelled.
- **Security review** (`docs/security.md`): Mach-O loader fuzzed (3,610
  cases; fixed a crash in LLVM's export-trie parser by walking it ourselves,
  an abort on bad symbol indices, an OOB read in the A64 PLT scan, unbounded
  counts in the fixup decoder); the Studio server now rejects foreign Host
  headers (DNS rebinding) and cross-origin state-changing requests. Open:
  a per-run API token (other local users), fuzzing ELF/PE/DEX, difftest
  runs lifted code natively (trusted inputs only).

## Session 11, continued: CVE matching

- `lib/Service/CVE.cpp` (`include/kraftwerk/Service/CVE.h`): OSV advisory
  (fetched with curl from api.osv.dev, hosts allow-listed) -> fix commit
  patch (GitHub/GitLab/kernel.org) -> hunks with their function names and
  fingerprints (constants |v| >= 3, strings, calls only one side has) ->
  candidates in the binary (symbol; else xrefs to the hunk's strings, a
  literal found inside a longer scanned run; callers of small helpers) ->
  lifted (resolved, LLVM -O2 text) and searched (constants +-1) ->
  verdict per hunk and overall; version strings compared with the fixed
  versions as extra evidence. Tools `cve_lookup`, `cve_match`, endpoint
  `POST /api/cve`, Studio CVE pane. `test/Service/cve.test` (minilib
  vulnerable/fixed, x86-64 and AArch64, with and without symbols; offline
  advisory and patch in `test/Inputs/cve`). The live fetch is not covered
  by tests (no network in CI).
- Matching without compiling (2026-12-03): guards the fix adds become
  predicates on a parameter's argument register and are proven present or
  missing on the lifted CFG with Z3 (`fixGuards`, `findGuard`,
  `mba::conditionUnderInputPredicate`, `LiftRequest::inspectMach`); the
  binary's package (dpkg/rpm/pacman, os-release, or given) against OSV's
  distribution entries with dpkg/rpm version order (backports). Tests:
  `test/Service/cve.test` incl. an off-by-one CVE (advisory2/fix2) and a
  dpkg fixture. Struct fields (stage 1 of the plan): guard operands are
  constants, parameters or field paths (`b->len`, `ctx->out->len`) on both
  sides; layouts from DWARF (`lib/Service/DebugTypes.cpp`, also a local
  .build-id debug file); `mba::conditionUnderRelation` with leaves made of
  input parts (wide loads of adjacent fields, gaps unconstrained); a guard
  is "missing" only if one of its operands is recognized in the function.
  Tests: CVE-2099-0003/0004 (two fields, nested), push-wide.c (one 8-byte
  load), no debug info. Stage 2 done: layouts computed from source
  (`lib/Service/SourceLayout.cpp`, tool `source_field`, `source_dir`,
  raw files at the fix commit; data models LP64/LLP64/ILP32/AAPCS; #if
  variants as candidate layouts; `test/Service/source-layout.test` checks
  against clang's DWARF on x86-64, i386, AArch64; fuzzed).
  `KRAFTWERK_OFFLINE=1` (set by lit) stops all fetching. Stage 3 done:
  without DWARF and source, every assignment of distinct loads through the
  parameter (`fieldLoads`) to the guard's fields (at most 64, unsigned and
  signed) is tried; verdicts "likely patched" / "likely vulnerable"; a
  bare flag (`if (c->closed)`) is not checked then (may be a bitfield).
  Guard shapes done: arithmetic sides (`GuardExpr`: constant + sum of
  k * operand, computed at the side's C type, so unsigned wrap is
  modelled; `mba::GuardSide`), bitfields (DWARF data_bit_offset or
  computed; a leaf part at a bit offset; extui seen through), bare values
  (`!= 0`), `sizeof(p->member)` and `sizeof(type)`. Tests:
  CVE-2099-0005/6/7. Next: source-feature location for stripped binaries
  without strings (call-graph refinement), the removed guard as evidence
  for "vulnerable" (also for inferred layouts), C++ members, fetching the
  full fixed file when the signature is cut off in the hunk header.
- Found on the way: data xrefs now include absolute immediates and
  base-less memory operands on x86 (non-PIE code) and adrp+add/ldr/str
  pairs on AArch64 (`Session::buildXrefs`); the function list is closed
  over direct calls (stripped binaries listed only their entry point);
  fixed a use-after-free (StringRef to a temporary) in the i386 import
  convention lookup.

## Session 11, continued: Studio and the agent

- **Variable names** (`lib/Service/VarNames.cpp`, table `var_names`):
  parameters and locals of the pseudo C get names, keyed by the lift
  address and the printer's name (`rdi`, `local_18`, `t3`), applied when
  the pseudo C is shown (the `lift` tool's view c, `/api/jobs/N`; stored
  lifts keep the printer's names, so no relift). Agent tool
  `rename_variables` (checks: a variable of the function, a C identifier,
  no clash; `planVarRenames`); Studio: `n` on a variable in the C tab (the
  server sends the shown variables with the pseudo C; other words, e.g.
  `return`, only get a status message); the "Name functions…" job names
  variables too (option, on by default; the model gets the pseudo C;
  functions that keep their name are visited for their variables; "nothing
  to name" ends the job at once; native one-shot `--name-all`). Tests:
  `test/Service/var-names.test`, `name-variables.test` (fake LLM in
  `test/Inputs/fake-llm.py`). **Known limit:** a temporary's printer name
  depends on the lift options (MBA, optimisation, callee summaries), so a
  name given under one set of options can land on another temporary under
  others; parameters and stack slots are stable.
- **Stored lifts survive rebuilds**: derived data is tied to the binary,
  the Kraftwerk version and `kLiftFormat` (`Session::openDatabase`), no
  longer to the executable's mtime (every rebuild used to drop all stored
  lifts). Bump `kLiftFormat` when stored output must not survive.
- The naming job lifts with the binary's ABI (it was win64/sysv also on
  AArch64). AArch64 in the toolbar: returns `x0 (C)`, ABI menu aapcs64
  only, a remembered ABI of the other architecture is reset on open.
- Code views take keyboard focus (read-only CodeMirror content did not, so
  keys reached the page shortcuts). Version printed at server start and
  shown in the toolbar (`/api/state` `version`). Starfield is the default
  theme.
- PE imports are read by hand (`BinaryImage::load`), every access bounds
  checked: LLVM's `lookup_table_symbols()` aborts (cantFail) on a lookup
  entry that is no RVA, as in memory dumps (llvm-readobj --coff-imports
  crashes on them too). A bad lookup table falls back to the IAT; a table
  stops at its first entry that is neither a name reference nor a clean
  ordinal. Test `pe-damaged-imports.test`.
- Analyze all opens a menu: Signatures (as before), Signatures redo all
  (Shift-click still does it directly), Lift all functions. Lift all
  (`/api/liftall` POST with the /api/lift options, GET status, DELETE
  cancel; `LiftAllJob`): the whole signature analysis (reused where
  stored), then every function without a stored lift, in parallel (up to
  16 threads), each stored under the key /api/lift uses (`makeLiftSetup`,
  shared with /api/lift; `storeJobLift`). Opening another file cancels it.
  Progress: one percentage over both phases (signatures and lifts against
  their sum: `liftAllPercent`), the phase as "1/2 signatures"/"2/2
  lifting", functions per second and the time left in the current phase
  (`phaseSeconds` from the server; stored lifts not counted in the rate),
  in the toolbar button ("Lift all 42% (2/2 lifting)…", click cancels)
  and a bar on top of the Jobs pane; the client refreshes functions (lifted tags)
  and summaries every 3 s while it runs. Not tested in lit (no HTTP in the
  tool mode); tried by hand on a 168-function PE (2 s, all tagged).
- Functions pane keys: arrow keys, PageUp/PageDown, Home/End walk the
  (filtered) list; the move is immediate, the lift shows once the keys
  rest 300 ms (`walkToFunction`, one history entry per walk); Enter opens;
  down/up in the filter box go into the list. Clicking a row focuses the
  list. Not driven in a browser: this machine's Firefox 161 has no remote
  agent (neither --marionette nor --remote-debugging-port is recognized),
  so the scratch Marionette/BiDi drivers do not work; `--screenshot` does.
- PE dumps in memory layout (every section at its virtual address in the
  file with all its bytes, file size >= SizeOfImage: what dumpers write)
  open as memory snapshots (`BinaryImage::isMemoryLayoutDump`, a load
  note; the toolbar's snapshot switch is on and can be turned off): loads
  from writable sections fold to the dumped bytes. A protected game dump
  stopped at `jump_indirect(*(uint64_t *)0x14a1129be - 0x50bd82f)` because
  that key sits in a writable, executable section. Test
  `pe-memory-dump.test` (`test/Inputs/pe-to-memory-layout.py`).
- Go to (g) keeps the targets that worked in the project database (extra
  `gotoHistory`, newest first, 50): Up/Down in the input walk them like a
  shell history (Down past the newest gives back what was typed), the
  latest 8 are listed while the input is empty. Not driven in a browser.
- KUSER_SHARED_DATA: in PE lifts, constant addresses in 0x7FFE0000 +
  size print as `SharedUserData->Field` (the WDK's pointer;
  `kraftwerk.pointer_object` makes the printer use `->`). The record and
  KSYSTEM_TIME / NT_PRODUCT_TYPE / ALTERNATIVE_ARCHITECTURE_TYPE are not in
  the user-mode SDK: `lib/Service/WindowsBuiltinTypes.inc` declares them in
  C, parsed with CDecl into every windows-* library when it loads. Layout
  of ntddk.h, WDK 10.0.26100, x64 (size 0xA80, all 122 field offsets
  checked with clang against the header; the online docs list the tail in
  the wrong order). Union member by access width (`fieldAt(off, bytes)`:
  8 bytes at 0x320 is TickCountQuad), bytes inside a field
  (`containingField`) as `((uint8_t *)&SharedUserData->NtMajorVersion)[1]`
  or `(*(uint64_t *)((uint8_t *)&... + 1))`. Field addresses of all record
  globals are now made once each at the top of the entry block (no more
  `Field498`, `Field500` duplicates). Self-contained C defines the record
  and `#define SharedUserData ((KUSER_SHARED_DATA *const)0x7FFE0000)`;
  enum typedefs now follow their definitions there. A user type applied at
  0x7FFE0000 wins. Lift format 13. Test `kuser-shared-data.test`.
  Not done: the whole WDK (km headers of 26100 exist in the installed SDK)
  as type library entries.
- Windows minidumps (.dmp) as the memory state (`include/kraftwerk/Support/
  MiniDump.h`, our own reader, nothing vendored: the file mapped, ranges as
  views into it, sorted, adjacent ones merged, binary search; the memory
  info list for protections; modules; threads with TEB, rip, rsp). Two
  ways in: open the .dmp itself (BinaryImage::load builds its main module
  in memory layout at the run-time base, `moduleImageFromDump`;
  `setPreferredDumpModule` picks another, no option wired yet), or attach
  it to the opened binary (toolbar "Memory dump…", `/api/memorydump`, tool
  `attach_memory_dump`, kept in extra `memoryDump`, re-attached on open;
  the binary must be at its image base in the dump). The image's sections
  take the dumped bytes; outside them `bytesAt` / `mappedBytes` /
  `isExecutable` read the dump, `readOnlyBytes` only read-only MEM_IMAGE
  pages (system DLL code and constants). Snapshot on; lifts stored apart
  (`stateOfImage` +4). A 900 MB full dump of a game (module 565 MB)
  opens in 0.5 s, lifts 0x140119350 as the dumped .exe does. Saturn's
  reference (`udmp-parser`) does a map lookup and a copy per read and
  retries once across a range boundary. Not done: gsbase = the dump's TEB
  (saturn uses the lowest TEB) and thread contexts as entry state; the
  module choice in the UI. Test `minidump.test`
  (`test/Inputs/make-minidump.py` writes a dump of our own test PE).
- Compared with the reference lifter (saturn, with the same full dump) on
  a protected game function: it gave one call, a store of the call's
  xmm0, the return; we gave an integrity loop and a store of 0. Two fixes:
  - Loops computed at lift time (`lib/Service/LoopEvaluation.cpp`,
    `evaluateConstantLoops`, in the C view after the call rewrite and in
    the MBA rounds): an interpreter over the loop's IR (constants,
    pointers as object + offset, outside values passed through); loads
    from constant addresses read `mappedBytes` (snapshot) or
    `readOnlyBytes`; stores kept per slot. Aborts on an unknown branch,
    address or exit value, calls, overlaps, 4M steps. The preheader then
    branches to the exit with the last stores and the live values; uses
    behind other exits are left (unreachable). `KRAFTWERK_DEBUG_LOOPS=1`
    prints why a loop stays. The game's checksum (0x554 bytes of its code
    summed and compared) is only computed with MBA on: a branch in it is
    an opaque predicate over the stack address (`(c - x) & (x - c - 1)`,
    the MBA prover decides it). With MBA the lift equals the reference's
    (one call, the xmm0 store, the return; four parameters).
  - `eliminateDeadStackStores` also accepts the stack's own address
    stored (unscrambled) into a stack slot nobody reads back (the
    obfuscator saves rsp-derived flags there), and runs again after each
    evaluated loop: the saved-register stores before the call went.
  - A caller-saved register read after a call that does not set it
    (xmm0 after a function returning in rax) was poison and printed as
    0: now an opaque `xmm0_after_<callee>()` when the value reaches a
    store or the return (`clobberedAfterCall`; junk stays poison).
  Lift format 14. Test `loop-eval.test`. Option "Evaluate constant loops"
  in the Deobfuscation menu (on; off keeps anti-tamper checks visible as
  loops): `LiftRequest::evalLoops`, API `evalLoops`, tool `eval_loops`,
  in the stored-lift keys (`:noloops`).
- TEB/PEB: on Windows x64 a gs-based access prints as
  `NtCurrentTeb()->Field` (type `TEB64` in WindowsBuiltinTypes.inc, its
  offsets checked against ksamd64.inc of WDK 10.0.26100), also through
  NtTib.Self and into `->ProcessEnvironmentBlock->`. Self-contained C
  declares TEB64 and `NtCurrentTeb`. Test `teb.test`.
- Listing marks in code: `u` on an instruction makes its bytes db items
  (junk after a jmp), `c` makes code (also in a data section, to the end
  of its flow), `p` on bytes makes code then a function. User items are
  sweep boundaries (an instruction across one shows as bytes), so
  scrolling up lines up after junk. `Session::kCodeType`, `makeCode`,
  `undefineCode`; tool `define_data` types `code`/`undefine`. Display
  only: the lifter follows flow. Test `listing-marks.test`.
- Big dumps: `stringAt` copied the whole string table per listing line
  (`strings()` returns by value): 0.83 s per 600 lines, now ~1 ms. The
  string index is built at open in the background (a 900 MB dump: ~4 s).
- Sparse extents: a function's end is its highest instruction, so a far
  tail jump spans megabytes (thousands in a protected dump).
  `functionContaining` and the web app's "still inside" check go by the
  instructions reached; navigate forgets the old function at once, so F5
  never lifts it meanwhile. Test `sparse-extent.test`.
- Sections pane (Windows > Sections, next to Functions in a new layout):
  name, range, size, permissions (W+X red), file offset and bytes in the
  file; click goes to the start, the cursor's section is marked. The
  session JSON's segments carry `read`, `fileOffset`, `fileSize`.
- Uploads (`/api/upload`, the Open dialog's file picker) stream to the
  upload cache (`.part`, renamed when complete) instead of holding the file
  in memory; the HTTP limit is 64 GiB for them, every other request body
  stays under 512 MiB (pre-routing handler, before the body is read). A
  563 MB game dump failed before with a bare 413 that the client showed as
  a JSON parse error; the client now reads non-JSON errors.
- Functions pane: a "lifted" tag on functions with a stored lift
  (`Session::liftedFunctions`, added to the `/api/functions` tags; the
  client tags a function when its lift job ends ok). Not counted as
  "tagged"; the footer counts it apart; a click filters on it.
- CVE pane: Open per function, "where it matches" lists every evidence
  instruction as a link; with local files a click on a field opens a file
  dialog and the text is sent (`advisory_text`, `patch_text`).
- Not looked at in a browser this session (no automation available here):
  `n` on variables, the CVE file dialog and locations, the naming panel's
  new counters. Checked through the API, the tools and the TypeScript build.

## Session 11, continued: JavaScript (J1 core)

`docs/js-design.md` (plan and implementation status): `lib/JS` parser
(checked against Babel on 3,047 files, fuzzed), scope analysis with safe
renaming, printer (round trip exact on the corpus, V8 accepts the output),
`kraftwerk-js`, `test/JS` (the Babel comparison needs node and
`web/node_modules`: lit feature `babel`). Studio: JavaScript sessions
(`JsSession`, `JsTools`, `JsPanes.tsx`; `n` renames variables, saved in
the project database; agent tools view_code, list_functions, variables,
rename; "Name functions…" names functions and variables and adds comments,
`runJsNaming`). Not looked at in a browser yet. Samples: the public
javascript-obfuscator checkout at `/home/adam/javascript-obfuscator`
needs `yarn install && yarn build` (network) before it can produce
obfuscated files. J2 step 1: `lib/JS/Semantics.cpp` (exact primitive
semantics), the `js` dialect (expression trees, folders), `kraftwerk-js
--deobfuscate` (folding, plain literals and property names); obfuscator
samples in `test/Inputs/js/obfuscated` (javascript-obfuscator is built at
`/home/adam/github/javascript-obfuscator`), node equivalence tests
(`utils/js-run.js`, `utils/js-fold-check.py`, lit feature `node`). J3
step 1: the sandboxed interpreter (`lib/JS/Interpreter.cpp`) and
string-array decoding with machinery removal (all 18 non-self-defending
samples decoded, behaviour unchanged in node; `test/JS/strings.test`).
J3 step 2: proxy objects, unflattening, dead branches
(`test/JS/proxies.test`, `unflatten.test`); clean code is barely touched
(checked on the node_modules corpus). Next: self-defending, eval
unpacking, Studio view.

## Virtual machines with their context in a global (2026-12-20)

- A third VM family keeps registers, the virtual stack pointer and flags in a writable global, and lets junk decide which slot or handler copy is used. 56 of its 78 functions in the samples devirtualize (0 before), each checked with `kraftwerk-difftest`. All in `lib/VM/Devirtualize.cpp` (rules in docs/vm-dialect.md): stack addresses followed through the context, stores on both sides of a branch and to one of several slots merged, selects kept as ordered decision diagrams ("Decisions"), values numbered (`sameValue`), addresses and jump targets proved constant (`provenConstant`, with Z3; `proveConstantValue` is therefore set without `--mba`, too), overwritten context stores dropped (`eraseOverwrittenStores`).
- Lifter: `LiftOptions::stringsDown` (`std; rep movs`; `std`/`cld`/`popf` end a piece), and pieces are cut where all paths join (`discoverPiece`). Both only used by the devirtualizer. Lift format 32.
- What is left, 22 functions: loads or jumps through context slots forgotten after a store through an unknown address, store addresses neither rule nor prover recognizes, and time (crc32 and the xorshift: minutes; the cost is in junk kept as decisions). `KRAFTWERK_VM_TRACE=1` shows where each stops.
- Since: proofs of stack addresses take the stack pointer at entry with the low bits the convention fixes (`ForProof::alignedSp`; junk like `vsp ^ 8` is `vsp - 8` only because of them), and a store to one of a few addresses of the image (a junk choice between two slots of the protector's data) no longer forgets every global: each candidate is read back from memory after it (lift format 34). Tests: `ctx_align`, `ctx_far`. Still 22, but three functions of one variant get much further (331 -> 1851, 346 -> 581, 351 -> 588 virtual instructions).
- Tried, not kept (no new function, 3-4x slower elsewhere): proving each side of a junk choice under its condition, up to 64 prover inputs instead of 12, and a retry with the conditions computed instead of free. One variant's four serial-check functions stop at a store whose address is such a choice with 45 inputs; with the above they reach a load whose address Z3 does not prove in 2 s (about 1100 ops of a key schedule in rounds; neither SiMBA nor folding the rounds one by one shrinks it). Another variant's `mix`: see the next point.
- Since, second round (the encrypted virtual stack pointer of one variant's `mix`): it looked like a key from the stack pointer's own bits, but a run of the code (Unicorn, random arguments, flags and stack pointers) puts it at entry - 0x28 - 0x30 k every time; it is spilled encrypted to a global and decrypted again. What stood in the way, each fixed in general: (1) select conditions of junk computed from the flags at entry were free inputs of the proof: now copied apart and decided when the prover says they are constant (`ForProof::condition`); (2) branches on junk that the convention's alignment decides (a bit of the stack pointer) were forked and the impossible side evaluated: forks, and selects between kinds that do not merge, first ask `decidedOnPath` (the alignment, then the conditions of the last four branches taken, `pathFacts`, through `underFacts` on copies); (3) the same test as an earlier branch computed another way (the protector repeats `rounds == 0` in its own form): stack addresses that only the branches taken make constant are proven under them (`mba::proveConstantValueUnder`; such proofs are cached per path, and the facts are dropped at loop headers and virtual calls, where other ways come in; only stack addresses, other values made constant on one way only make a loop's ways in disagree); (4) the prover takes `divui`/`remui` by a constant (rotations by a variable count). Lift format 35. Tests: `ctx_twice`, `ctx_again`, `ctx_bit`, `ctx_turn`, `ctx_pick`, `ctx_pick2`. `mix` goes from 960 to 1111 virtual instructions; the next address (under the path, 9 inputs, a decryption with rotations) Z3 proves only in 20 to 60 s (with a 60 s limit `mix` goes on to 1139, then a load), so at 2 s it stops there. Cost: the first cut made some functions of the newer family 50-100x slower (proofs under facts per condition inside each copy, Z3 at its limit every time). Now: decisions are cached per value number (and per facts), conditions inside copies are decided only for all inputs, a proof under the facts is tried only if a fact shares an input with what is proven, samples rule out first, Z3 gets 100 ms at forks and 250 ms for stack addresses, and after 8 failed stack-address proofs in a row a run tries no more; 1.0-1.3x the time of before where the path is the same (the six functions of the older family: 1.0-1.15x; two of them take 98 fewer virtual instructions, a fork now decided, and pass the difftest). Three functions of the same variant (0x140001040, 0x140001250, 0x1400011d0) now get past the jump at 0x14011625b and all stop at the one at 0x140104a9f; 0x140001040 goes from 585 to 59156 virtual instructions (404 s; the same ops per second, much more code). The way the decisions go agrees with a run of the code (the fork at 0x140114c8f: taken once, then not, for every input). The cost of what reaches the solver's limit depends on the machine's load, so where a run stops can too. - Since, third round: the stop at 0x140104a9f was a store to a virtual register (0x14000e000 + 8 i, the index decrypted with junk of 31 inputs: 28 conditions it cannot decide, which cancel) that forgot every global, the virtual instruction pointer (0x14000e240) among them. A store address no rule recognizes is now proven again with up to 40 inputs (`provenWide`, `mba::proveConstantValueWide`) before all globals are forgotten (lift format 36); only there, since the wider proofs everywhere cost 3x. Test: `ctx_spread` (14 conditions; note Z3 does not prove the same junk with sums or xors of adders in 30 s, so the test's arms are `x` and `x ^ k`). Two more functions of that variant devirtualize and pass the difftest (58 of the family instead of 56). 0x1400011d0 goes from 1890 to 2583 virtual instructions (9 -> 14 s) and stops at 0x14015a6ad: the next unknown store (0x1401567cc) is through the argument pointer (rdx + 2, the output buffer), and such a store forgets all globals, as it may write them. Not assuming that arguments do not point into the protector's data is a decision for the user (it would be one more stated assumption). Tried and dropped: deciding a junk swap `select(c2, select(c1, x, y), select(c1, y, x))` by `c1 ^ c2` against the branches, and folding selects between equal values; neither was needed. - Since, fourth round (2026-12-21): that assumption, `DevirtualizeOptions::assumeArgumentsOutsideImage`, in the retry with assumptions only (`assumeInitialGlobals` must be on too): a store whose address is computed from the registers at entry (the stack pointer too; the stack is not the image) by side-effect-free operations and loads through such addresses, with no constant that is an image address, leaves the globals known (`fromEntryRegisters`; select conditions and single bits may be anything, a bit carries no base). A choice (selects, plus a constant) between such an address and image addresses reads those globals back from memory instead. Stated as "stores through pointers passed in registers do not write the image (N stores, first at ADDR)" in `envAssumptions`. Tests: `ctx_out`, `ctx_outsel` (exact devirtualization and difftest with a `ptr` argument; `ctx_out` fails without the assumption). Corpus: no function newly devirtualizes, none changes (none of the 110 devirtualized states it; the difftest gives 99 of 110 passing both argument sets, the 11 others read through string arguments the script passes as integers, as before). What it moves: in one variant 0x1400011d0 goes from 1062 to 2025 virtual instructions, 0x140001250 from 1257 to 1482, and 0x140001040 from 7429 (27 s) to 44371 in 90 runs, where the 16M-op budget runs out (118 s; it forks on a loop over the caller's string). In the other variant 0x1400011d0 still stops at 0x14015a6ad, after the store at 0x1401567cc: its address holds `x & 0x14000e000`, an image constant inside the arithmetic (junk, or the virtual-register file indexed by user data; not decided, so refused). Let through as an experiment, it reaches 4719 virtual instructions and stops at a branch on a byte of the caller's buffer (`!= 0`): what comes next there is branches on user data.
- A proof can be ahead of the folding: if a jump target is proved constant, a later branch on the same fact must be decided too, or the impossible side is evaluated and runs into garbage. Equal operands therefore fold by value number everywhere (evaluation, `CondSubst`, `simplerStep`).
- Tests: `Lift/vm-context.test` with `Inputs/vm/context.S`, one program per rule.
- Unicorn sign-extends the operand of `ret imm16`, CPUs zero-extend it (rsp 0x10000 apart for operands of 0x8000 and more, which some protectors use). `WideReturns` (`lib/Emu`) corrects it in the checker, the loader emulator and the function emulator; attach it to every new x86 emulator. Test: `Lift/wide-return.test`.
- `--abi` trusted every call to keep the callee-saved registers. One protector moves instructions of the function (`mov rbx, rcx`) into helpers reached by calls. Now each local function a call goes to is lifted once per image and convention (`markSavedChanges`, lib/Target/X86/SavedChanges.cpp, cached in `BinaryImage::calleeFacts`, nested calls followed up to depth 4); a callee-saved register some return of it changes is listed on the call (`kraftwerk.changes`) and is not carried across it (PruneState, FoldPureCalls, the C view: `rbx_after_f()`). x86 only. Callees that do not lift, or do not return, are still trusted. Lift format 33. Test: `Lift/saved-changes.test`. Of that protector's builds, `factorial`, `make_inputs` and `print_day_name` pass with `--abi` now.
- The opposite direction (2026-12-23): that protector's helpers also read registers no argument passes in. `game_reset` (24-snake) differed with `--abi` because a helper stores `r10b` (the loop counter), which pruning had made undefined at the call. The same per-callee analysis (`conventionBreaksOf`, cached as `CalleeFacts::Breaks`) now also finds what a callee reads against its convention (`kraftwerk.reads` on calls and constant tail jumps) and which volatile results come from which entry registers (`kraftwerk.carries`, pairs after/before; e.g. flags computed from `r10`); PruneState keeps those alive. It passes now (100 trials). In the C view such registers follow the normal arguments (`put_r10(rdi, rsi + 5)`; `CallSummary::alsoReads`, used only if these reads are all that keeps a summary from being complete; a complete summary wins, since `push rax` to make room looks like a read). Lift format 42.
- A callee that saves a register, passes an address of its frame to a call and restores the register was taken to change it (the promotion of the stack cannot rule out that the call wrote the slot), which is common in ordinary programs. `Restored` (SavedChanges.cpp) recognizes a load from the slot the register was saved to, if the function itself writes nothing else there; that the call does not is an assumption, the same as trusting the convention.
- The C view lost code after calls whose results a convention does not know (`clobberedAfterCall` in LiftPipeline.cpp): only values reaching a store or a return were named (`rbx_after_f()`), the others became frozen poison, and LLVM picked a side of a branch on them; a call through one was undefined behavior and ended the function. Branches, addresses, divisors and call targets count now, too. Ordinary programs were affected (a compiler that allocates registers across functions): in 307 functions of 9 programs the C view has 110754 lines instead of 82598, one function of a clean sample was just a call and `__builtin_unreachable()`. The difftest does not see such bugs: it checks the code before this step.
- With assertions, the C view crashed on a sum in 128 bits with a constant beyond 64 (the overflow check of a product) in functions with a stack buffer (`IntOff` in PseudoC.cpp). Test: `Service/pseudoc-mul-overflow.test`.
- Tests for the points above: `Lift/saved-changes.test`. Open: arguments a helper only needs for such a result are not shown (`set_rbx()`, `get_rcx()` instead of `get_rcx(rdi)`).
- The C view crashed on functions that call an incompletely lifted one (`calleeSummary` in LiftPipeline.cpp read a summary after dropping it). Test: `Lift/incomplete-callee.test`.

## A VM that unpacks through its loader and enters per instruction (2026-12-21)

One protector of the third-party corpus (26 functions, all stopping at "a call to 0x1401896c0 that cannot be lifted") packs the program and builds its VM at run time. What it took, each in general and with a lit test:
- **Loader**: it reads its own image file. The emulated environment (`WinEnvironment`) now serves files read-only: CreateFileA/W, ReadFile, SetFilePointer(Ex), GetFileSize(Ex), the Nt/Zw file calls (create/open/read/query/set information/close) and RtlDosPathNameToNtPathName_U; the program's own path (`modulePath`, default `C:\prog.exe`) opens the binary the image came from (`BinaryImage::sourcePath`); other names fail with ERROR_FILE_NOT_FOUND. Also: Get/SetLastError keep a value, Sleep/QueryPerformanceCounter/GetTickCount move a clock (1 µs per query), CreateThread records the thread and does not run it, timers never fire, toolhelp snapshots are empty, IsBad*Ptr check the mapping, Read/WriteProcessMemory on the own process, Ldr* lookups, Rtl*String. `winapi.test` checks 22-31. Its loader runs to the function (14174 API calls, 9 s, `--emulate-limit=2000000000`). The difftest has `--emulate-limit` too.
- **Executable heap**: the VM lives in VirtualAlloc'ed memory. Pages the run allocated or protected executable (`LoaderRun::executable`) become executable `.loader_heap` segments, other heap pages stay data (`loader-heap-code.test`).
- **fxsave/fxrstor** (`SemBuilder::fxState`, X87.cpp): the 512-byte area; the header's fields that are not modelled (64-bit: the x87 state, saved as empty; MXCSR_MASK) come from the environment (`mach.opaque "fxsave_header"`, two halves, which the difftest answers from Unicorn or this CPU); MXCSR is the default; on i386 st(i), the control word and C0-C3 go in and out. `fwait`, `fninit`, `fnclex` do nothing in 64-bit code. Tests: the forms (`forms.test`), `fxsv` in `i386.test`.
- **Calls that keep memory known** (`importSummary`): Windows APIs that write none of the program's memory (GetLastError, SetLastError, TLS/FLS values, the clock, Sleep, current process/thread...) are pure; the critical section APIs write only the 40 (24) bytes at their argument (`CallSummary::objectBytes`): with that at a constant address, every other global stays known. The VM keeps its bump allocator in the fields right after a CRITICAL_SECTION.
- **Code it writes**: it builds trampolines (`mov rax, imm; push rax; ...`) in a data section and jumps there. A jump to bytes the evaluation stored (constant globals) lifts them from a copy of the image with those bytes in place (`liftWrittenFragment`, cached by address and bytes). Note the lifter follows a constant jump target inside a handler into the image's bytes at lift time; in the sample the target comes through memory.
- **Entered per virtual instruction**: every virtual instruction is a VM run of its own (entry helper with fxsave, GetLastError, the allocator, then exit with fxrstor and SetLastError). After the first run, direct calls of known functions were emitted as calls; now functions called on the way to the first interpreter run are evaluated again (`interpreterCallees`), and small leaf functions (no calls or indirect jumps, at most 400 lifted ops: `isSmallLeaf`) are evaluated, not called.
Test for the evaluator parts: `vm-windows.test` (`test/Inputs/vm/winvm.S`, a PE: `win_err`, `win_lock`, `win_tramp`, `vm_twice`, each checked to fail without its change, plus a difftest in the emulated environment).

Result: 7 of the 26 devirtualize (op_sub, op_mul, op_xor, op_and, op_not, op_neg, is_magic; op_sub passes the difftest with the loader, `--emulate-args='3 4' --emulate-stop-at=0x140001010 --func=0x140001010:int,int --devirtualize --abi=win64`). The output is long: each virtual instruction keeps its entry and exit (the API calls). The sweep script does not run the loader, so these are not in its 110. Continued in the next section.

## Junk branches on the flags of stack pointer arithmetic (2026-12-21)

The same protector's entry code branches on flags of stack pointer arithmetic (`add rsp, 0x20; jns`, ZF of `rsp - 2072` against 24, ZF of `~(r9 | rsp) + 0x14a6d628`) and on flags of a shift of one of two constants. Each run of the entry helper forked on them, and the flat attempt's loop plan took the helper, run once per virtual instruction, for loops (one more header every three rounds, out of rounds at 64 with an empty reason). In `lib/VM/Devirtualize.cpp`:
- **Where a user stack is**: `ForProof::alignedSp()` models the entry stack pointer of 64-bit user-mode code (not `BinaryImage::isKernelMode()`, a PE with the native subsystem) as `(sp & (2^47 - 1) & ~15) + 0x100000 | 8`: in the lower half above the first megabyte, so a small offset from it neither wraps nor reaches the sign bit.
- **Flags as arithmetic in proofs**: `ForProof::copy` expands CF, ZF, SF and OF (`mach::buildFlag`) when their operands reach the stack pointer or are made of constants alone, select conditions not counted (`ofConstantsAndStack`); before, a flag was one input and the prover never saw the stack pointer in it. Flags of register values alone stay inputs: expanded, one sample's junk cone (9 leaves, 292 ops) reached Z3's 2 s limit 16 times in one function (2 s became 34 s).
- **Round limit**: the planner says "the loop plan does not settle in 64 rounds (N headers)".
Test: `ctx_spflags` in `vm-context.test` (`Inputs/vm/context.S`): SF/OF/ZF of `rsp + 32`, ZF of `~(rsi | rsp) + 0x1000`, ZF of a shift of one of two constants, the other way an unresolvable jump; each checked to fork without its change.

Result: 15 of the 26 devirtualize, each passing `kraftwerk-difftest` with the loader (10 trials): op_sub, op_mul, op_xor, op_and, op_or, op_not, op_neg, op_shl, op_shr, op_mixed, is_in_range, is_magic, mix64 (210 s), check_key, table_lookup (the crackme functions stopping at check_license, 0x140001250). The sweep stays at 110, its difftest at 99; five functions of another protector decide forks they kept before (crc32 10425 → 5837 virtual instructions), all still passing. Open for this protector: op_xorshift past 300 s; parse_serial runs out of loop-plan rounds (23 headers); the other crackme functions (check_license, checksum, expected_serial, hex_digit, mix, name_hash) and two constants functions (classify, scramble) stop at a jump to the written code (0x720000809004, 0x720000909da5); crc32 gives no result line; the fork on `~(r9 | rsp)`-style junk at 0x1402d29fe is decided, the one at 0x1403c45ae is still taken in op_or (harmless there).

Another variant's four functions that stop at the `pushf` at 0x1400ddf22 (not done): the host rsp is saved scrambled in the global 0x140012060 and restored by `mov rsp, [r11]`; a run of the code always gives entry - 0x28. The evaluator's address has 47 inputs (bits of every register as conditions); with 64 leaves it proves and gets to 161 instructions, then the next proof (46-51 inputs) differs on samples even with conditions tied, which points at a modelling difference, not yet found.


## The runtime's heap, TLS and helpers (2026-12-21)

What stopped two constants functions and moved the crackme functions on, each general, in `lib/VM/Devirtualize.cpp` unless said:
- **Helpers in other sections are evaluated**: a known function called after a VM run, with no VM frame entered, was emitted as a call. That is right for the program's own functions, not for the protector's runtime (the per-instruction entry calls its allocator's slow path only in some runs, so `interpreterCallees` does not have it). Now only functions in the root function's section are emitted (`besideRoot`), in both the call and the jump/return path.
- **Allocators**: HeapAlloc/HeapReAlloc/HeapFree, the Rtl*Heap, Local*, Global* and Virtual* calls write only the heap, so they are pure in `importSummary`. The blocks they return are apart from the image and the stack (`CallSummary::allocates`, `freshBlocks`): a store to a block plus offsets (`inFreshBlock`) forgets no global. Before, such a store forgot every global, among them the trampolines the VM had just written.
- **TLS slots from the loader**: the runtime keeps its per-thread data (its allocator's state) in a TLS slot set during the loader run. `LoaderRun::tls` carries the emulated slots into the image (`BinaryImage::tlsValue`); with assumptions, TlsGetValue/FlsGetValue of a constant index the run has not set returns that value (stated: "TLS slot N holds what the loader left"). The difftest's environment adopts the same slots (`WinEnvironment::adoptTls`); without that the reference run took another path and ran out of heap.
- **One address either way**: a load whose address has two values by a condition that are the same (two branch targets that decode to the same handler) reads the constant. Compares of the same operands with inverse predicates count as opposite conditions (`areOpposite`).
- Trace: `vm-extern` lists every emitted call with its location, loads in `vm-stop` show their location, and memory operands show what made them (a call, a store).
Tests: `win_heap`, `win_tls`, `vm_rt` in `vm-windows.test` (winvm.S, which now sets a TLS slot before the stop at `ready`, 0x140028000; difftests for all three), `ctx_onejump` in `vm-context.test`; each checked to fail without its change.

Result: 17 of the 26 devirtualize, each passing `kraftwerk-difftest` with the loader (10 trials): classify and scramble join the 15 of the section above. The sweep stays at 110, its difftest at 99. Open for this protector: check_license, checksum, hex_digit and mix stop at the jump at 0x720000809004 (the next thing to trace, with the trace additions above); expected_serial, name_hash, op_xorshift and parse_serial run past 300 s (expected_serial and name_hash stopped early before, at a return after HeapAlloc); crc32 gives no result line.

What stops at 0x720000809004 (traced, not fixed):
- check_license, checksum: after one virtual instruction a store goes to `rsp - 2048 + ((a + k) ^ k)` with `a` a loop header's block argument: the flat attempt's loop plan merges the VM's virtual stack offset at a header. A loop-planner matter (these loop over the serial).
- hex_digit (mix likely the same): virtual branches on the character whose two next addresses are coded once as a bit of a flag expression and once as `(zf | (sf - of) & 1) * k` (a `jle`): neither `matchTwoValued` nor `valuesOf` sees two values. A prover for "always one of two constants" (samples, then Z3 `v == a || v == b`, on a `ForProof` copy with every flag expanded and conditions whole) made those forks happen, but hex_digit still ended at the same jump, and none of the four moved; it was not kept (no gain, many solver calls).

## A machine entered for each instruction: loops, branches, depth (2026-12-22)

In `lib/VM/Devirtualize.cpp` unless named:
- **Fork after the call**: an exit through an import (`jmp [iat]`) whose return address on the stack is one of two (a virtual branch) emits the call once, then forks with each way starting at its continuation (`JumpOutcome::Fork`, `ForkAfterCall`; only the task loop's own `mach.jump_indirect` asks for it). Forking before the exit instead clashes with stores a merged diamond still holds pending (each way flushed them again onto the older memory).
- **Shared control values**: between virtual instructions (`lastData` set, not entered) the entry code's points are the same for every instruction; what tells one from the next (blamed control slots), learnt at one of them, now goes into the key at all of them (`pointKey`). Before, the plan learnt them per point at three rounds each and ran out of rounds (22 headers at 64).
- **Depth**: "ever deeper in the stack" counts depths of the stack pointer only (other registers that point into the stack come and go), up to 32 once the machine has been left (`Frame::exited`): its operand stack may be the native stack. Recursion through a handler's call never leaves it and keeps the limit of 8.
- **Calls of itself**: the function's first virtual point reached again counts as a virtual call only with a return address deeper in the stack (`isCallOf` / `callDepth`); in this machine the same handler at the same point again is the next instruction.
- **Bug**: `addSteps` (`simplerStep`) checked its limit only on the way in, so `evaluate` wrote past its 28-entry array on long sums (stack smashing). Limit checked after each step now; `evaluate` sized by the steps.
- **Lifter**: string instructions with 32-bit addresses (0x67) in 64-bit code go through esi/edi, written back zero-extended (`Lifter.cpp`; rep forms still refused). Junk after a VM entry call decoded as one and failed the whole lift (crc32).
- Tried and dropped: blaming a merged offset in a store into the frame (`rsp + f(header arg)`) into the key: no gain once control values are shared, and the other protector's check_license (3_7_2) then never settled.
Tests: `pi_sum`, `pi_deep` in `vm-windows.test` (winvm.S: entry per instruction through `jmp [pi_entry]`, the operand stack on the native stack, left through GetLastError; difftests), `A32`/`REP32` in `strings.test`; each change checked to fail without it.

Result: still 17 of the 26 of the protector entered per instruction (all passing the difftest); the sweep stays at 110, its difftest at 99, same total time. Moved: checksum gets 7 virtual instructions in (1 before) and stops at the jump at 0x720000809004 like hex_digit (the two-valued next address coded in flag arithmetic, see above); crc32 lifts now and runs into the 300 s limit with check_license, mix, expected_serial, name_hash, op_xorshift and parse_serial. check_license's plan now grows by real headers (the loop over the serial: every point of every body instruction), 45 at round 50 at seven seconds a round: rounds that start from what changed, or several discoveries per round, are the next step for all seven.

## The loop plan learns in one round (2026-12-22)

Seven functions of the protector entered per instruction ran past 300 s. Measured first: only three of them (and checksum) were in loop-plan rounds at all; the others spent the whole time unrolling. In `lib/VM/Devirtualize.cpp`:
- **Unrolling ends early** in a machine that has been left (`kMaxExitedSplits`, 16 branches instead of 64): each way runs the entry code again, about 5 s a branch. The functions that unroll need 11 at most.
- **Going on after a change of the plan**: a path used to end where it changed the plan, so each header and each control value cost a round from the function's entry. Now the header is opened again as the plan has it (`explore`), and a value a jump needs (`blame`) sends the recorded ways into its header (`Arrival`) on again, told apart by it (`resume`). The evaluation does not count any more, but learns what is behind; the next round checks it.
- **What is outdated**: `cameFrom` links each arrival to the one before it on its path. When a header changes, everything behind its earlier arrivals is dropped (`forgetBehind`): without that the same points were opened thousands of times and all states stayed alive.
- **Limits**: a header is opened again twice a round (`kMaxExplored`; nested loops otherwise evaluate the inner ones each time), and a round ends when it learnt nothing for as long as it took so far (`learntEnough`).
- **`lib/VM/ByteMap.h`**: the evaluator's memory was two `std::map`s copied at every store, 80% of the live heap (12 GB in two minutes). Now chunks of 64 keys shared until written; same output, about twice as fast on the third protector.
- Tried and dropped: sharing control values among all instructions once the machine was left. The two sides of junk branches hold different constants there and no longer merge.
- Trace: `vm-unroll` (why unrolling ended), `vm-explore`, `vm-blame`.
- Memory: do not run more than three or four of these functions at once without a limit (`ulimit -v`, `systemd-run --user --scope -p MemoryMax=`); eight at once ran this machine out of memory.
Tests: `pi_deep`'s rounds (15 before, 2 now) and `pi_many` (twenty virtual branches; did not settle in 64 rounds) in `vm-windows.test`, `byte-map.test`; each change checked to fail without it.

Result: no new function yet, still 17 of the 26 (all passing the difftest), but five of the eight that timed out now end with a reason, after 2-4 rounds. The sweep: the same 110, 318 s for them instead of 344, its difftest at 99 as before. (The sweep script's limit is 300 s now; with the 60 s of the earlier counts two more functions time out that devirtualize in 110 and 150 s, with the old code too: 112.)

What stops them now (all with the flat attempt that assumes initial memory):
- check_license (13 instructions in, 170 s) and checksum (7, 60 s): the jump at 0x720000809004, see above.
- expected_serial: was a false recursion, fixed: its virtual code enters name_hash's by the same entry code, and only the function's address on the stack tells which one runs. That was taken for a call of itself, and all that differed became untracked (`EntryLoss`). Now another constant where the state at the entry has the function's own address means another function (`ofAnother`; test `fa_loop` in `vm-windows.test`). It evaluates name_hash inline from there and runs past 420 s, so name_hash comes first.
- name_hash (14 in, 100-150 s): stopped at a jump at 0x140195f3c, fixed as far as that goes; now it runs into the operation limit, see "Thread ids and written code" below.
- mix (14 in, 230 s): "cannot lift continuation at 0x72000080b780".
- op_xorshift, parse_serial: past 300 s in the second and third round. crc32: still in the unrolling after 290 s, with fewer than 16 branches: a long loop of a known count, probably.

## Thread ids and written code (2026-12-22)

name_hash's jump at 0x140195f3c was in the runtime's crash path. The freed block's unknown size (section above) was a consequence: at 0x1401a5230 the runtime walks a table of thread ids, comparing each with GetCurrentThreadId, and both answers were followed. Two states that have nothing to do with each other then met at 0x1401a5258 and were merged. Two changes in `lib/VM/Devirtualize.cpp`:
- **One thread**: all results of GetCurrentThreadId in a function count as the same value (`threadIds`, in `numberOf`). With assumptions, a compare of it with a constant uses the id the loader ran with (`BinaryImage::threadId`, from `WinEnvironment::kThreadId`; stated: "runs on the thread the loader ran on"). The value itself stays the call's, so a function that returns it does not show the number.
- **Written code** is lifted from the bytes the evaluation stored in all places now, not only at plain indirect jumps: behind a jump on a side of a fork, where an import or a flat call goes on, and in the check for unsupported instructions. Before, those lifted what the image had there.
Tests: `win_same`, `win_owner`, `win_back`, `win_side` in `vm-windows.test`; each fails without its change (no test of its own: flat calls into written code, a fork of an import's return address into it).
Trace: `vm-stop argument` names the header slot and the constants that come in; `vm-arm` says which terminator ended a side.

Tried and dropped: counting a global that was rewritten with the image's byte as unchanged. Right, but it removed 1,400 of 9,600 differing slots and helped no function.

Known gaps: code is taken as written only if its first byte was (`liftFragment`); an instruction patched behind its first byte is lifted from the image. Overlaying all written bytes would lift a fragment again whenever data near it changes. And the lift before the evaluation (`Resolve.cpp`) follows a constant return address into code that is only written at run time.

## What a rollback forgets, and choices looked at once (2026-12-23)

Three functions of the private samples ran out of the five minutes with few operations (0.3 to 1.2 million; one took 195 µs per operation, others 1). Two of them devirtualize now, in 55 and 109 s, and the slowest one of the others takes 64 s instead of 163. The sweep: 117 instead of 115 of 156, no function lost, 633 s instead of 791 for those that worked before.

- **A speculation taken back (every 200 operations there) dropped all that was known of decisions**, also what is older than it. Now what is found during one is noted (`Found`, `note`), and `takeBack` drops only that. `decisions` still goes entirely: with the older ones kept, that slowest one (a crc32) takes 200 s instead of 64. Why is not understood.
- **`fromEntryRegisters` went through every way to a choice** instead of every choice: exponential in nested decisions, which share their parts. Test: `ctx_outmany` (2^48 ways; 0.15 s).
- Tables of decisions by `DenseMap`, `numberOf` and `valuesOf` without work or copies for what is known.
- `kLiftFormat` is 41.

**A drawback**: an answer of an older search in `iteDone` costs nothing of a search's budget, so searches get further and decisions grow. 83 of 114 results are the same text as before, and three differ by more than 3% in size, one a lot: an op_xorshift (2,655 virtual instructions) has 108,000 selects instead of 41,000. It is lifted faster (22 s instead of 34), but LLVM takes minutes to compile it, so its difftest needs 131 s for one set of arguments instead of about 50.

Tried for that, and dropped:

- Forgetting `iteDone` as well: small again, but the two new functions take 126 s and more than 220.
- Paying for an older answer what its search took: too much where searches share parts, the budget ends early, sides do not join (that op_xorshift: 3,474 virtual instructions instead of 2,655).
- The same, and doing the search again if the budget ended by that: that op_xorshift has 38,000 selects, in 17 s, but one of the two new functions stops at "more than 64 virtual branches". The best start for another try: only the searches between few values (budget 4,096) matter, not those of data (64) or of conditions (512).
- Remembering searches whose budget ended: the crc32 above takes more than 230 s.
- One limit for a search and all those in it: searches are rarely long, no gain.

**Still over five minutes**: one crc32, whose unrolling stops after 641,035 operations. It is not only slow (55 to 90 s a round): its third round stops at an unresolved indirect jump at 0x1401b534d, and a further attempt starts.

## Flags of the stack pointer, and what is evaluated again (2026-12-23)

Counted for crc32: its code is 6,334 different x86 instructions; the last round goes through 8.2 million (22.5 million operations), all rounds together through 130 million (353 million operations, 94% of the program points not for the first time). A third of the operations were in branches of which both sides are evaluated, almost all on flags of `sub rsp, N` and `add rsp, N`.

- `ofAnyStack`: a flag of, or a comparison with, a stack address and a small constant is decided if it is the same at both ends of the addresses of programs and of kernels (64-bit only): carry, overflow, zero, and the half carry by the alignment at entry. Sign and parity stay unknown (the sign as well: 5% more, not worth another assumption). Test: `win_rsp`.
- `learnFromOthers`: a new header starts with the bits that differed for the same code with other data. Also taking over which registers and bytes differed breaks functions, also without those that hold an address (pi_sel, check_license, parse_serial).
- `kLiftFormat` is 40.
- **Looking for the function that virtual code enters again** (`entryPointOf`) tries every function near by. For a program with a C runtime these are 340, and they took 196 s, all in proofs of which way a branch goes. A probe proves nothing on its path now (`underFacts`) and stops after 64 branches: 4 s. Functions that enter a virtual machine show it after under 1,000 operations. `KRAFTWERK_VM_TRACE=stops` prints `vm-probe`. Test: `vm_outer`, `native_scan`.
- `maxAllRounds` is 200 million now (crc32 needs 186), and counts the functions entered again. `KRAFTWERK_VM_ALL_ROUNDS` changes it. Test: `TOGETHER`.

Without assertions (`build-fast`), in seconds:

| function | before | now | |
|---|---|---|---|
| crc32 | 348 | 136 | devirtualizes |
| name_hash | 37 | 25 | devirtualizes |
| op_xorshift | 19 | 14 | devirtualizes |
| hex_digit | 15 | 12 | devirtualizes |
| expected_serial | 41 min | 262 | budget |
| check_license | not measured | 237 | budget |
| parse_serial | 787 | 211 | budget |

Tried and dropped, all with the same output but no gain in time:

- Ways that come to a point in a state another one had there go on in its code: such ways are few (44 in a round of 88 million operations).
- Doing a step (from one jump to the next) again from notes instead of evaluating it: 36% of crc32's operations are skipped, in the same time. Those skipped are arithmetic on constants, which costs next to nothing. **Count time, not operations.**
- Remembering proofs by formula, and samples made of the constants in it: the many proofs were those of the probes.

**Still over five minutes**: see the section above.

**What is left for the time**: the profile is flat (evaluating symbolic operations 45%, both sides of branches 16%, `enterPoint` 12%, `handleIndirectJump` 5%). Less time needs fewer evaluations: check_license evaluates again above all at 0x720000808CA3 (187 of 498 times). In 42 cases the registers differed only by where their values are defined, and 23 million operations went into those.

## The warm start in Studio and the server (2026-12-25)

What needed `--emulate-call` on the command line works in Studio now: "Emulate loader…" has the functions to call (one per line, `FUNCTION[:ARG,...]`) and the instruction limit, and the project keeps the settings (extra `loader`); `POST /api/loader` takes `calls` and `maxInsns`, the agent's tool `run_loader` takes `calls`. A name may be one the user gave or one from debug info (`Session::loaderOptions`). Measured through the server on the machine entered once per instruction, with 19 calls: the emulation 15 s, then mix 7 s and check_license 252 s, with the same 23,246 virtual instructions as `kraftwerk-lift` (189 lines of pseudo C). The protected programs need a higher limit than the default 50 million (2 billion was used).

Two bugs fixed on the way:

- **Stored lifts and summaries of another loader run were used.** They were kept apart by "as loaded" or "after the loader emulation", whichever run that was: with another stop address the lift of the run before came back. `Session::stateOfImage` is a number for what the run left now (`fingerprint(LoaderRun)`), so the same run finds its lifts again, also in a later session. Memory dumps had the same bug (the path and the file's stamp count now). Studio's own cache of lifts goes by that number, too, also for lifts still running when the state changes.
- **A devirtualization did not end when its lift was cancelled**, only at the next callee it lifted. The evaluator looks at the flag for each operation.

Also: a stop address that is not known is an error (it was ignored, and the automatic one taken), and a run that does not hand over says that the functions were not called.

Tests: `test/Service/loader-calls.test`, `loader-dialog.test` (in a browser), `minidump.test` (`LATER`). An emulation cannot be cancelled yet, only limited.

## Learning the plan in fewer operations (2026-12-25)

**check_license takes 268 s in one run, without a plan file and with the default limits** (before: about 870 s, in three pieces with settings of its own). Only `--emulate-call` and `--stop-at` are still needed. parse_serial 101 -> 63 s, crc32 136 -> 60 s, expected_serial 95 -> 80 s; the fast functions are as they were. About 15 s of each is the emulation of the loader.

**What was measured first.** The guess at the end of the next section (half of the time is the machine's own decryption, on constants) was wrong: operations on constants are a quarter of the time, and the evaluator's profile is flat. The waste was in learning: the last round of check_license, which makes the code, has 18 million operations, all rounds together had 860 million. The ways out of a loop were evaluated to the end of the function before the loop had settled, and thrown away each time. Now 346 million. In `lib/VM/Devirtualize.cpp`:

- **The shortest way goes on** (`Task::length`, `kAhead`): at a dispatch, a way that is more than 2000 operations ahead of another waits. Not sensitive to the number (300 to 50,000 tried). Test: `MANY` (45,875 operations before, 4020 now).
- **Apart until it is needed** (`staysApart`, `carryOn`, `Control::until`): a value that told ways apart at a point, merged behind it, and needed much later was found out point by point, one failure for each. Now the first failure notes the place that needed it, and the ways stay apart until there. Test: `vm_late` (9 rounds without it, 3 with it). The plan file keeps it (`KEPT`); **plan files of earlier builds do not load**.
- **`resumeBefore`**: if what was needed was merged in a header opened again since, the round goes on from the last point before that opening instead of ending. Without it parse_serial does not finish in 285 s. Only if something was learnt: else it fails in the same way until the operations run out (`vm_rec`, test `SOON`). Test: `vm_behind`.
- **An address in memory that is one of two in the frame by a condition** goes into a header like one in a register (`passable(Byte)`); it was marked as lost. This is what "a store through an untracked address at 0x1403cb5aa" was, which came and went with the limits. Test: `vm_picked`, which did not devirtualize before.
- Known bits of an argument that differ twice are given up (four times before), and a header may be opened again 8 times in a round (2 before). Thresholds: no test of their own.
- **Limits**: the first round may take `maxRound` (128 million) right away. A round ends by itself when it has learnt nothing for long (`learntEnough`); 16 million only interrupted those that still did, and the plans learnt from such pieces had up to three times as many control values. `maxAllRounds` is 400 million (200 before), so what cannot be devirtualized may take five minutes instead of three. `KRAFTWERK_VM_EVALUATED` and `KRAFTWERK_VM_ALL_ROUNDS` are no longer needed for any function known.

Tried and dropped: not opening a header again for a state that is the same but for where values are defined (learning got lost); all headers a value came through as control points (far too many); carrying every value (out of memory); a dirty round going on with the other ways after a failure (no effect); forgetting what headers had lost when a round fails (hid the bug with `passable`).

**Checked**: all 26 functions of that family pass the difftest with the final code, every trial compared (check_license: the 23 pairs, with `--max-insns=300000000`; with the default one long name runs out of its budget). The sweep stays at 117 of 155 functions, the same ones, its difftest at 100. 540 random programs for the machine in `loop.S` (loops, jumps chosen far ahead, stores through pointers) devirtualize and pass; on 60 of them the operations went from 8.3 to 3.0 million. Lift format 45.

**Open**:
- **One function of the sweep ends or does not end by chance**: parse_serial of the smallest register VM variant (not devirtualized either way) is refused after 40 s or not within 285 s. 90% of the time is in Z3: each proof may take 2 s, nothing limits their sum, and which ones make it in time decides which way is gone. The build before this work does both, too. A limit in Z3's own steps (`rlimit`) instead of time would make it repeatable.
- `c ? &a : &b` by a `cmov` of two frame addresses is not tracked, only `&a + (c ? 8 : 0)`.
- Time: a round is what is left to make cheaper; the last four of check_license (79 million operations) learn next to nothing.

## Where the machine reads its code, and what a call leaves alone (2026-12-24)

**All 26 functions of the machine entered per instruction devirtualize** (22 before): mix, parse_serial, expected_serial and check_license are new, all passing the difftest. They need a warm start (below); check_license also needed its plan learnt in pieces, 14 minutes from nothing (no longer, see the section above). In `lib/VM/Devirtualize.cpp`:

- **`Position`** instead of one address "last data read": `data` (loads narrower than a pointer, as before) and `code` (loads of any width, of numbers that are not addresses in the image). The machine reads its entries of 12 bytes with loads of 8, so all its instructions looked like one place: the last entry of the list it searches each time it is entered. `TableReads` keeps such lists apart: a load that reads the same few places again and again, after ever other ones. Dispatches after wide reads count as virtual instructions if there are no others.
- **Control values**: among the instructions of such a machine only slots that held an *address* are shared; a loop's counter tells ways apart where it was learnt. **Stack addresses** in memory are control values, too (`stackBytes`): the machine's registers hold operands' addresses, and two of them merged made a store through an unknown address. One that takes more than 8 places at one point is a pointer walking through the frame, and is given up (`walks`; without that, `vm_walk` took 93 s to be refused instead of 0.2).
- **Which function a virtual call is of** (`ofAnother`): also by the return address into its code. The recursion of a function called was taken for one of the caller. A function that calls itself is seen at the third entry, evenly spaced (`entersItself`). A callee's summary is made as soon as it is found.
- **What a call leaves alone** (`CallSummary::confined`): a function that uses only its own frame and globals at constant addresses. The caller keeps what it knows of its stack, and reads the globals in `writes` again. Not if it may store a stack address it is given (`leaks`; without that check `wide_leak` returned a wrong result). After the critical section APIs the object is read again, too: a later read could take its initial value.
- Assumptions of a callee on initial memory are checked at its calls and stated for the caller.
- A round that runs out of operations goes on with twice as many even if it learnt nothing. While no ways have met at any point, 512 branches are enough to give up (4096 before).
- `KRAFTWERK_VM_TRACE=rounds`: one line for each round. `stops` prints much more, and cost half of the time in measurements.
- Lift format 44. Tests: `vm-entries.test` (`test/Inputs/vm/entries.S`), `vm_merged` (refused before) and `vm_walk` in `vm-loop.test`; each rule was taken out once and fails one of them.

**Warm start.** The machine makes its handlers when it first needs them and counts the memory they take. In a program that has just been unpacked each way through a function leaves another count, and nothing merges. `--stop-at` after a call of the function, and **`--emulate-call=FUNCTION[:ARG,...]`** (new, `kraftwerk-lift` and `kraftwerk-difftest`; numbers and texts; more than once) for the ways that call did not take: the functions run in the emulated program before its state is taken. check_license had 60 to 110 headers instead of 250 to 400 at the same stage. The handlers made that way are part of the result's assumptions. Studio and the server have the option since 2026-12-25, see "The warm start in Studio and the server". Test: `loader-calls.test`.

The difftest has a kind for given texts, `:=ONE|TWO,=THREE|FOUR` (one trial after the other, the same place in each list): random texts never get past a parser. check_license passes with 13 valid serials (all four modes of its checksum) and 10 nearly valid ones.

The sweep stays at 117 of 155 functions (655 s in total, 829 before), its difftest at 100.

How check_license was run then (function, arguments and stop address as in the private notes; the three settings are no longer needed):
```
KRAFTWERK_VM_PLAN=FILE KRAFTWERK_VM_EVALUATED=128000000 KRAFTWERK_VM_ALL_ROUNDS=1900000000 \
  kraftwerk-lift EXE --emulate-loader --emulate-args=... --stop-at=AFTER_THE_CALL \
  --emulate-call=... --func=... --resolve --devirtualize --abi=win64
```
again until it is done (the first piece without `KRAFTWERK_VM_EVALUATED`). Without a plan file the default limit of all rounds (200 million) ends it.

**Next**: the time. (The guess here was that the machine's own decryption, all constants, costs most of it. It does not, see the section above.)

## The whole address, and limits that grow (2026-12-23)

crc32 devirtualizes (22 of 26; 11 virtual instructions, about 6 minutes, difftest passes with `:str,8`). It was no table loop, as guessed below: the bytecode is entries of 12 bytes, thousands of them, read through a pointer in the frame.

- **What tells ways apart is the whole address** (`addressAround`, used by `blame`): only the bytes in which the first ways met differ were taken, for a bytecode pointer the lowest one or two. Entries 64 KB apart then were one point, wrongly merged, and all behind it was evaluated again. Test: `pi_walks`.
- **Limits**: `maxUnrolled` (8 million) for the attempt that unrolls, after which the loop plan always gets its turn if there is a virtual machine (before: only after 8 branches). The rounds start with `maxEvaluated` (16 million); one that runs out doubles it for the next, up to `maxRound` (128 million; parse_serial ran out of 14 GB with 256) and `maxAllRounds` (600 million, about what 34 rounds took before) in total. `KRAFTWERK_VM_EVALUATED` sets the first two, for tests.
- **Without assertions**: `~/llvm/23.1.6/install-noassert` (build tree `build-noassert`, otherwise as `install-full`), used by Kraftwerk's tree `build-fast`: 8 to 10% faster, same output, same sweep and difftests. Kraftwerk's own assertions follow LLVM's setting. Use `build-fast` for real work and measurements, `build` and `build-full` (with assertions) for the tests.

check_license no longer runs out with that: its plan settles with 334 headers and it stops at an unresolved jump at 0x1403c5f1a (solved since, see the next section). expected_serial (41 minutes): its plan settles too; it stops at a recursive function that does not devirtualize ("no interpreter run" with the callee). parse_serial had 226 headers after 11 rounds.

## Arrays on the stack, indexed by a counter (2026-12-24)

check_license's jump at 0x1403c5f1a was a load from the frame (rsp at entry - 48, where the machine had pushed it). The program's own loop `for (i...) serial[i] = ...` stores through `rsp at entry + 24 + 2 * i`, with `i` merged at the loop's header: a store anywhere, so everything known of the stack was dropped. In `lib/VM/Devirtualize.cpp`:

- **`lowestStackOffset`**: the stack pointer at entry plus numbers that are not negative. A header's argument counts as one if it only counts up (`countsUp`: from a number below 2^46, by less than 2^16 each time round, so below 2^57 for as long as any program runs). Such a store drops only what is at the array and above. What is not known yet, the ways back into the header, is assumed; `joinHeader` checks them, and an argument that does something else is noted in the plan (`Slots::wild`). **No test fails without that check**: in `pi_drain`, whose counter goes down, the header is opened again with the way back known, and the counter is refused there already.
- Such an address does not hit the image either, under the assumption stated for pointers from the entry registers.
- **`blame`, second try**: if what was needed is read from memory and there is no constant to tell ways apart, the addresses of the unknown stores before it are looked at. A loop that fills an array from its end is unrolled by that.
- **`KRAFTWERK_VM_PLAN=FILE`** keeps what the rounds learnt, and a later run goes on from there: the last rounds of a function that takes long can be looked at (or a long run cut in pieces) without the ones before.
- Lift format 43. Tests: `pi_fill`, `pi_drain` in `vm-windows.test`.

The sweep stays at 117 of 155 functions (829 s in total, 811 before), 100 of them passing the difftest on random numbers and on small ones. The other 17 pass with arguments that fit, checked again now, so none is known to be wrong: name_hash `:str`; parse_serial and expected_serial `:str,ptr`; check_license `:str,str`; crc32 `:str,8`; op_xorshift `:int,int` (100 trials on two specs take longer than the script's two minutes); mix `:small,small,small,small` (its recursion depth is an argument). expected_serial and mix ran with `--bridge-calls --max-insns=20000000`. Of the machine entered per instruction, 22 of 26 devirtualize, all passing.

**check_license still does not devirtualize** (solved since, see "Where the machine reads its code"): it gets past that jump, but its plan had not settled after about 25 minutes in pieces (610 headers, a round takes more than 128,000,000 operations; the default limit of 200,000,000 for all rounds ends it after 223 s). Measured on the way:
- A round costs about 225,000 operations for each time the machine is entered; half of it is the decryption of the bytecode (0x720000808aaa to 0x720000808f44, all constants, about 250 instructions for each virtual one), 20% the two routines at 0x1402ba0b9 and 0x1402ba493.
- Going on with a round that reached its limit, instead of starting the next, learns as much for the same operations (252 headers after 128 million, 237 after 132 million).
- Telling the ways apart as soon as a store depends on the machine's allocation counter (0x1402b6e80) made 60% fewer unknown stores, but not fewer operations. Not kept.
- **Next**: the 610 headers are 168 points (code, last data read). 108 of them are one: code 0x720000808ca3, data 0x720000434240, the last entry of a list of 32 the machine searches at each entry. After the search the last data read is the same for every instruction, so only control values tell them apart: the bytecode's own address should be what counts there.

## Less to evaluate, less to keep (2026-12-23)

Counted first: 99.5% of what the evaluator emitted was dead at the end of a round (name_hash: 2.1 million operations, 11,000 used), 27% of the operations evaluated were constants, 22% of the stores were overwritten before a read.

- Constants are not evaluated: `valueIn` gives them, `constant` keeps one of each at the start of the function (`isShared`; a rollback stops at them).
- `computed`: an operation on numbers only gives the number, without cloning, folding and forgetting an operation.
- `eraseOverwrittenStores(f, based)` also on the lifted code, once for each fragment and for the function: stores by an offset from any value. A load by another base keeps everything before it.
- `eraseUnused`: at a jump to other code, before the point is entered, what was emitted since the last one and is in nothing that `env` holds goes. `ByteMap::forChanged` skips the memory that is as it was. Values held elsewhere: `kept`, `pathFacts`, conditions in `atomOrder`. Only from 1,000,000 operations on (`KRAFTWERK_VM_ERASE_AFTER`): decisions are made again after it, and small functions got slower.

| function | before | now |
|---|---|---|
| name_hash | 57 s, 2.4 GB | 41 s, 1.0 GB |
| op_xorshift | 28 s | 19 s |
| hex_digit | 16 s | 14 s |
| crc32 (refused) | 25 s, 2.2 GB | 24 s, 0.9 GB |

About 10 s of each is the emulation of the loader. The profile is flat now. The evaluator without assertions is 7% faster (tried on its own file; LLVM is built with assertions too, not tried without). Test: `win_alias`, and the difftests of `vm-windows.test` with `KRAFTWERK_VM_ERASE_AFTER=0`.
parse_serial and check_license still stop at the limit of operations, later (206 and 231 headers). With 200,000,000 operations parse_serial has 257 headers after round 5 (not run to its end), check_license needs more than 14 GB in round 3, and crc32 uses all of them in round 1 with 36 headers. (Solved since, see above.)

## Loops that go on at one of two merged addresses (2026-12-23)

check_license, parse_serial and expected_serial stopped at the jump at 0x720000809004: the bytecode address in a header's argument came in as `c ? A : zext(!c) * B`, so `blame`, which looked for constants, found nothing to put into the keys.

- `choosesAddress`: a value that is one of a few addresses in the image (0 for a part not taken). `blame` takes it like a constant, and `splitsControl`, at the start of `enterPoint`, forks on its condition when it is in a control slot: each way then has its own key. `valuesOf` looks through products, `mach.concat` and `mach.insert`.
- `controlAt`: a slot that is control at three data positions of the same code and stack layout is control at all of them. A native search in a list of 32 entries cost a round for each entry before.
- `KRAFTWERK_VM_TRACE=stops`: without the addresses evaluated. Traces no longer print values with MLIR's printer (it numbers the whole function for each); what comes into a header's argument is traced too.
- Lift format 38. Tests: `pi_sel`, `pi_finds` in `vm-windows.test`; each rule was taken out once and fails one of them.

Still 21 of 26, with the sweep at 115 and its difftest at 100. **parse_serial, check_license and expected_serial now all stop at the limit of 16,000,000 operations**, with 143, 186 and 219 headers, after 23, 22 and 57 rounds (8, 8 and 22 minutes), as does crc32, still while it unrolls.
A higher limit alone does not help: with 200,000,000, parse_serial and crc32 need more than 14 GB within three minutes (about 130 bytes for each operation evaluated; half of what is held are constants, but sharing them saved only 14%, and was not kept).
Next: what the 16,000,000 operations of parse_serial's last round are spent on (which headers are evaluated how often, forks by address and data), and dead operations removed as the evaluation goes, for the memory. Most rounds reach the limit too and learn one or two headers each: a round could stop earlier.

## Speculations without copies (2026-12-22)

80% of the time went into `Speculation`: each try of a branch copied `stats.assumptions` (an entry per byte assumed, tens of thousands with decrypted code) to be able to take back what it added. Now `assumedInOrder` lists the addresses as they come, and a rollback removes the last ones. Same operations, same output:

| function | before | now |
|---|---|---|
| hex_digit | 91 s | 16 s |
| name_hash | 1164 s | 68 s |
| check_license (refused) | 1645 s | 88 s |
| op_xorshift | 116 s | 27 s |

Test: `pi_took` in `vm-windows.test` (an assumption of a side that was given up must not stay). The sweep takes as long as before (its functions assume little).
With that, no function is stopped by time any more. The five left: check_license, parse_serial and expected_serial at the jump at 0x720000809004 (solved since, see above), crc32 at the limit of 16,000,000 operations (26 s), mix (42 s; see "Branches that overlap").
Known gap: a branch on `x >= y` does not decide a value that was made of `x < y` (`CondSubst` knows `!c`, not the opposite comparison).
Profiling without perf (not permitted here): `LD_PRELOAD=/usr/lib/libprofiler.so CPUPROFILE=file`, gperftools' format is easy to read with `nm`.

## Values by two conditions (2026-12-22)

hex_digit and check_license stopped at the jump at 0x720000809004: its target had two values, but by `a < k | a == k`, two conditions. In `lib/VM/Devirtualize.cpp`:
- **`byBoth`**: what two conditions decide together, if it has two values only, is by one condition made of both. The arms of a select are looked at under its condition first (`impliedBy`: `a | b` where `a` is).
- **A branch taken decides more** (`CondSubst`): where `a | b` is not, neither `a` nor `b` is (`a & b`: both are); where it is, `a ? k : b ? k : l` is `k`, and flags or'ed as numbers are 1. Before, a stack address on such a way stayed one of two ("a store through an untracked address").
- **`a | b` is `b | a`** for value numbers (`numberOf` sorts the operands of commutative operations).
- **`x << 32 >> 32`** is the low half of x, and `partOf` looks through shifts by constants. `~a & a` written that way (the protector's `xor eax, eax`) was not seen to be 0: check_license forked on comparisons of a counter that was a constant.
- **Fixed: a wrong result.** The fold of a slice read the known bits of the whole value at the offset within the part `partOf` had found; a flag could become 0. Older than this work (insertions and concatenations could do it, too), but only the shifts made a test fail (`vm_less` returned y always).
Tests: `vm_zero`, `vm_le` in `vm-frame.test`; `pi_le` in `vm-windows.test` (the slots are written outside the machine: inside, the evaluation splits again, which hides that a condition is not known). Each rule has a test failing without it, the two about shifts only together.
`kLiftFormat` is 43: stored lifts of earlier versions are dropped. **When bisecting with `kraftwerk-server --tool=lift`, results come from the project database of the binary, whatever build made them; use `kraftwerk-lift` or `kraftwerk-difftest`.**

Result: 21 of the 26 functions of the machine entered per instruction: hex_digit (41 virtual instructions, 150 s) and name_hash (16, 19 minutes) are new. All 21 pass the difftest with the final code (name_hash with `:str`). The sweep stays at 115, its difftest at 100, with nothing changed.

**check_license** gets through the loop plan's rounds (28 minutes) and stops in the fifth at the jump at 0x720000809004 again, for another reason: the bytecode address is an argument of the header at data 0x720000796edb (frame bytes -1544 on), merged from several ways, and the round learnt nothing new to tell them apart (`blame` found no constants to put into the keys). Rounds 0 and 1 ended at the limit of 16,000,000 operations, so what they saw of the function is incomplete. Next: which ways reach that header and with what (the trace with `vm-blame`), and whether a round that hits the limit should be counted.

## Branches that overlap (2026-12-22)

name_hash and mix forked about 100 times a round at each of two places of the machine's entry code: junk branches on leftover registers that jump into the middle of each other before all ways meet. `evalDiamond` joins two sides, and inner branches only if they close by themselves (four deep). In `lib/VM/Devirtualize.cpp`:
- **`evalWeb`**, tried where `evalDiamond` fails: follows all ways from the branch (at most 32, 1024 blocks), each knowing the branches it took (`decidedOnPath` drops the impossible ones), up to the first point that is on all of them: a block of the lifted piece, or an address jumped to. The states are merged there in the order of the branches (`mergeStates`). A branch where it failed three times in a row is not tried again. What both share is out of `evalDiamond` now: `SideState`, `stepSide`, `followJump`, `Speculation` (what to take back).
- **`lastData` belongs to a side** (as `lastFetch` did): the last bytecode address read tells program points apart, and it stayed as an abandoned side had left it. One loop was then seen as two and unrolled once: `pi_sum` takes 5 virtual instructions now instead of 8, `pi_deep` 23 instead of 44, both with shorter output.
Tests: `win_web`, `win_webj` (six branches, each way with another result; meeting at a block and through jumps), and the numbers of `pi_sum` and `pi_deep`, in `vm-windows.test`.
Trace: `vm-web` (how many ways met where), `vm-call ... at ..., returns to` and `vm-call changes` (memory that stops a recursion).

Result: 19 of the 26 functions of the machine entered per instruction, checksum and op_xorshift new, all passing the difftest (10 trials; checksum with `:int,int,int,small` and stopped at 0x140001250). The sweep: 115 instead of 112 (op_mixed, op_xorshift, name_hash of another family), its difftest 100 (op_mixed new); op_xorshift there needs more than the script's 120 s, and name_hash takes a string: both pass when run with a longer limit and with `:str` (all six name_hash builds do, so the sweep's failures for them are its integer arguments). crc32 of that family is at the 300 s limit: sometimes a timeout, sometimes an unresolved jump.
Still open, at 600 s: check_license (now after 31 s) and hex_digit (not run again) at the jump at 0x720000809004; mix (below); name_hash, expected_serial, parse_serial and crc32 out of time.

**mix is recursive** (its source calls itself with `rounds - 1`), and the evaluation gets to the end and makes a call of it. It is refused by the check of `storedAtCalls`, rightly: the machine decrypts each handler at its first use and keeps the address in a table (12 entries, 0 before, 0x1403cxxxx after); the allocator's lists and a seed at 0x1402b6e80 have changed, too. So the inner call does not enter with the memory the evaluation assumed. Next for it: evaluate again from the memory as it was at the call (the table filled), stated as "the machine ran before", until what the call enters with is what was assumed; the seed and the allocator's counters may not settle and need another answer (what reads them?).

## Virtual flags in memory, the newer VM version (2026-12-20)

- All 26 functions of the newer version's samples devirtualize too (0 before), each checked with `kraftwerk-difftest`; numbers in `docs/evaluation/README.md`. What it took, all in `lib/VM/Devirtualize.cpp` (rules in docs/vm-dialect.md): stack alignment on the low byte (`and spl, -16`), bits followed through deep chains of partial register writes (`partOf`, `extractBit` with a memo, `kMaxBitDepth`), masks of a bit a fork has decided (`CondSubst::known`), known bits of loop arguments (`argKnown`, `Slots::open`), never-written stack bytes as `mach.undef` (`neverWritten`), handlers listed as functions, `push handler; ret` as dispatch. Budget 16M operations.
- `containsUntracked` said "no" for anything more than 16 operations deep; it is exact now. Functions that devirtualized only because of that failed again until the cause was fixed, so do not cap such searches at an optimistic answer.
- `LiftOptions::maxBlocks` caps a fragment at about 8 blocks (functions that took a minute take five seconds). Remaining cost: `LoopPlan` repeats the evaluation, 24 rounds of up to 6M operations for the largest function (two minutes). Starting a round from what did not change would help most.
- Lifter bug found on the way: `pop m` with an rsp-based address uses the incremented rsp (`SemBuilder::popped`; test `Lift/pop-rsp.test`).
- Tests: `Lift/vm-frame.test` with `Inputs/vm/frame.S`, a VM with registers and flags in a stack frame, one program per rule. Not covered by it: the masks of a decided bit (the hand-written chains are simple enough for `matchTwoValued`; only the private samples need it).

## Virtual loops and recursion (2026-12-20)

- `lib/VM/Devirtualize.cpp`: `LoopPlan` keeps virtual loops over input data as loops, `EntryPoint`/`virtualCall` turn recursive virtual code into `mach.call` (docs/vm-dialect.md). Both only after unrolling failed, on the code lifted without resolved tables (program points are where jumps go to). What a recursive function's calls of itself do (`CallSummary`) is assumed and read off the result: from "nothing known" up, or, if that fails, from "changes nothing" down until it holds.
- All 26 functions of the older version's samples devirtualize.
- `kraftwerk-difftest`: bridged calls return to an address of their own (a recursive callee passes its real one in inner calls, which ended the run early); `--max-insns=N` is the budget of a reference run. Devirtualized recursion needs `--bridge-calls`. Lift format 30. Test: `Lift/vm-loop.test`.

## Virtual branches on merged flags, bits of stack addresses (2026-12-20)

- `lib/VM/Devirtualize.cpp`: `knownBits` follows zeros and ones (was: possible ones only), so a flag merge `(fa & m) + ~(~fb | m)` is seen as disjoint and a bytecode pointer picked by one flag bit forks. `stackBits`: parts of a stack address are expressions over their own symbol, and cancel in opaque values; `usesStackBits` refuses them as an address, in a store outside the stack and as a call argument.
- `KRAFTWERK_VM_TRACE=1` also prints every attempt's reason, the expression that stopped it (`vm-stop`) and where a value became untracked (`vm-lost`). Lift format 29. Test: `Lift/vm-flag-branch.test`.
- No unresolved handler jump or untracked address is left in the older version's samples; what was left there, virtual loops and recursion, is the section above.

## VM entries through calls that never return (2026-12-20)

- `lib/VM/Devirtualize.cpp`: callee returns are checked against the pushed address, and a second, "flat" evaluation treats calls as push and jump (docs/vm-dialect.md, "Calls"). Before, the evaluator ran whole virtual programs correctly and then went on behind the entry `call`, into padding. Unused `rdtsc` is dropped from the result. Lift format 28. Test: `Lift/vm-call-entry.test`.
- First functions of a commercial VM devirtualized, each checked with `kraftwerk-difftest --devirtualize`; numbers and what stops the rest in `docs/evaluation/README.md`.
- `corpus-private/obfuscator-results/scripts/eval.py` uses the `build-full` tools whatever `$KW` says.

## Pushed-return calls, unflattening (2026-12-20)

- `push next; push target; ret` (also `jmp target`) with an unknown target lifts as `mach.call` continuing at `next`: `LiftOptions::callJumps` (address -> return addresses), learnt by `pushedReturns` in Resolve.cpp once nothing else resolves, or at once for a known function. Not proven (`callJumpsProven`): a check `[sp] == next` with the old `mach.jump_indirect` on the other side. A target entered with two or more different pushed return addresses is a subroutine. `--resolve-stats` prints the count.
- Edge copies (`LiftOptions::edgePaths`, `Info::copies`): a chain of blocks lifted again for one incoming edge. Used for `ret` gadgets that several call sites share (`separateCallSites`) and for flattening dispatchers (`Unflatten.cpp`, `findDispatcherPaths`; `ResolveOptions::unflatten`, on by default). A cmov that chooses between two constant states is lifted as a branch (`splitSelects`). Limits: 1024 blocks per path, 30000 copies.
- `[[gs:0x60]+0x10]` (x86: `[[fs:0x30]+8]`) folds to the image base in FoldImageLoads, for user-mode programs only (`BinaryImage::isMainProgram`; a DLL would read another image's base).
- `popsCallerSlot`: where the stack pointer is not known after a call, a `ret` is a return only if the popped slot is the one at the stack pointer. A pushed target loaded from an address that depends on a call used to count as one, and the code after the call was lost.
- Tests: `Lift/push-call.test`, `unflatten.test`, `peb-base.test` (`make-pe-from-elf.py --dll`). Results: `docs/evaluation/README.md`. The survey of FileCheck and of two unprotected C++ programs is unchanged, as is its time. Lift format 27.
- Checking protected Windows functions with `kraftwerk-difftest` needs `--emulate-loader --emulate-stop-at=ENTRY`: without a TEB/PEB both sides run on garbage. Until 2026-12-20 such runs gave every trial the snapshot's registers (argument kinds were ignored) and compared nothing once an API was missing: older results of that kind say little. Read the counts in the PASS line.
- A `ret` that jumps on one path and calls on another: each copy learns its own targets (`LiftOptions::copyJumps`, by address and edge). With the targets of all copies merged per address, the impossible ones made a loop with a different stack pointer, and stack promotion gave up.
- `x86-prune-state` keeps a volatile register at a call if the code needs its value afterwards (`NeededValues`): compilers that see the whole program keep values in registers their callees do not touch. It used to become undefined (wrong results with `--abi`). Tests: `Lift/abi.test` (`kept-regs.s`), `Lift/difftest-windows.test`.
- Corpus check (three open-source protectors and the clean builds, 596 functions): no mismatch and no incomplete run; 451 compared to the return, 5 in some trials only, 70 up to the API they end in, and 70 not at all (no arguments found that do not crash). One function with a shared `ret` still keeps the fallback of one jump statically; no run reaches it. Lift format 31.
- Open: nested or encoded states (state computed from the previous one with unknown input) are not followed.

## Release 0.5.0 (2026-12-17)

- Version 0.5.0 (CMakeLists.txt, web/package.json, web/package-lock.json, which had stayed at 0.3.0); `packaging/release-notes.md` rewritten (RISC-V, local RE models and the OSS index, snapshots and Windows API naming, pseudo C, Studio). Tag `v0.5.0` after a green manual release run on main.

## Snapshot null folds, suite back to green (2026-12-17)

- A snapshot lift collapsed to `__builtin_unreachable()` when a writable global that is zero in the file is dereferenced (fixed in 73909de); stored lifts from before kept serving the bad C because the format was not bumped. Lift format 25. Bump `kLiftFormat` with every fix that changes lift output.
- Strings at a data address print as literals also when the global is named after a symbol (a function's `static const char path[]` printed as `&string_end_ptr_path`); `StringLiteral` in PseudoC.cpp no longer requires the `g_` prefix (lift format 26).
- Test suite: `%clang`, `%kraftwerk_server`, `%kraftwerk_clr` substitutions and `kraftwerk-clr` as a tool in lit.cfg.py (six tests could not run); `crypto-tables.test` removes its project database (passed only on a clean build dir); `clr-basic.test` builds its assembly with the .NET SDK (`REQUIRES: dotnet-sdk`, unsupported here); expectations updated for pointer-typed parameters, `table[i]` and string literals in calls (each output checked against the source). `check-kraftwerk`: 212 passed, 18 unsupported.

## Project directory and the Lean ring route (2026-12-08, after the Lean commit)

- Project databases (`*.kraftwerk.db`, all session kinds) and APK native-library extractions no longer go next to the opened file: `Service/ProjectPaths.h` puts them in a per-user directory (`$XDG_DATA_HOME/kraftwerk/projects`, macOS `~/Library/Application Support/kraftwerk/projects`, Windows `%LOCALAPPDATA%\kraftwerk\projects`) as `NAME-HASH.kraftwerk.db` (hash of the absolute path). An existing `FILE.kraftwerk.db` next to the file is still used. `kraftwerk-server --project-dir=DIR|beside`, `$KRAFTWERK_PROJECT_DIR`; lit sets it to `beside` so tests keep writing `%t.kraftwerk.db`. Test `test/Service/project-dir.test`.
- Lean: MBA statements get a ring route (`docs/lean-verification.md`): linear-basis lemmas for each bitwise subterm proven by bv_decide, then `grind`; bv_decide as fallback. The 64-bit product MBA and the 5-input linear MBA (80 s before) now prove in under a second; corpus fully proven. Runner fix: stale `.out` removed, launch failures are errors. Self-test has a third (false, ring-route) theorem; `lean-run.test` covers `mba_mul`.

## VM handler summaries, TLS through the dump's TEB (2026-12-08)

- VM operations (2026-12-09): the key slot (a ctx slot most handlers store and read in their dispatch; ctx[0xa8] on the game dump) is separated from each behaviour: equal effects without the key update = one operation, the key updates counted per operation; each operation is named after its smallest handler, summarized with MBA in the VM's terms (`vip`, `ctx[K]`, `key`, `ins[c]`, decoded operands `op(c)`). Game dump: 4274 operations, e.g. `vip = op(0x8) + 0x4` (jump, 134 handlers), `if ctx[0xb0] != 0: vip = op(0x8) + 0x4 | else vip += 0x14` (79 handlers, 38 key updates). Test: `Inputs/keyed-vm.s` in `vm-handlers.test`.
- Studio: "Name functions…" can name only the current function (default when one is open; `functions` in POST /api/agent/name-all, no whole-binary signature analysis). Agent: the prompt and the `lift` tool point to the pseudo C (view c) for understanding code, `disassemble` only for exact instructions or code that does not lift; the context says which output view is open and with which lift options (a newer model followed the old "disassemble for a quick look" literally).
- Handler behaviours (2026-12-09): an IR interpreter (`Service/IREvaluator`) runs each summarized handler on random states; equal effects = one behaviour, grouped in the tool output; VM-state registers by majority (rsi, r10 on the game dump; 4405 behaviours among 4778 handlers run). See docs/vm-dialect.md.
- Handler summaries for VMs without a fixed program: tool `vm_handlers`, `Service/VMHandlers.{h,cpp}`, design and results in docs/vm-dialect.md "Handler summaries". `LiftRequest::stopTargets` / `ResolveOptions::stopTargets`: jumps to these stay exits. Test `test/Service/vm-handlers.test`.
- Snapshot of a minidump: while resolving, gs is the TEB of the dump's thread with the lowest TEB (0x275000 on the game dump, the reference lifter's choice too; `KRAFTWERK_TEB=ADDR` picks another, `0` turns it off). Thread-local reads (TEB, TLS slots) then read the dump; targets found that way are known targets and the final lift keeps the unresolved default, so other threads stay exact and the C still prints `NtCurrentTeb()->...`. 0x1402C30A0 with MBA+snapshot: 3266 instead of 2081 instructions; its path now ends at a jump through an unknown pointer. The reference lifter's result for the function differs (it takes an unresolved ret as the function's return and inlines callees), so no direct comparison.
- Bug found by the bulk run: `FoldCancellingSum` built an APInt without truncation (assertion at narrow widths with large coefficients).
- Graph view: rets resolved as jumps have edges (`cfg.test`); `read_bytes` takes `size` as an alias of `len`.

## Two-way call targets, the dispatcher loop, the VM in the minidump (2026-12-08)

- `nameCodeTargets`: a call whose target is `select c, A, B` of two code addresses becomes `if (c) A(...) else B(...)`, two direct calls (the choice passed on as an argument becomes each branch's constant). Lift format 19. `pseudoc-fnptr.test` checks it.
- Pseudo C: a variable named after a struct field (`SharedUserData->ProcessorFeatures[16]`) printed as `uint64_t ProcessorFeatures[16] = ...`; names from hints are now identifiers (`ProcessorFeatures_16`).
- The 0x1498418e0 "endless loop" is gone since lift format 18: the unoptimized IR has the loop (block reading SharedUserData twice, `jle` to go on, otherwise back through 0x14ce96a40/0x1497ea8a0) and its exit; LLVM merges the two non-volatile reads of the same field, the condition folds and the C runs straight to the handler dispatch. This is the intent of the retry loop (read KSYSTEM_TIME until both halves agree). Snapshot never folds the shared-data page (checked with `KRAFTWERK_DEBUG_SNAPSHOT=1`, new: prints each writable-memory read a snapshot lift relies on). Checked against Saturn (`saturn -i DUMPED.exe -mini-dump DMP -saturn-skip-imports -saturn-skip-import-parsing -saturn-print-debug=false -constant-pool=... -f ADDR`, the user's flags): its 32 blocks are all on our path and it stops at the same handler dispatch (0x14a77e6a0, "ret target unresolved").
- VM in the minidump: 0x1498418e0 is not a VM entry but code inside the VM: `rsi` = context, `r10` = vip (operands read at r10, r10+8, ...), rolling key at ctx+0xa8, opcode at ctx+0x40 xor key indexes the table at 0x14e609052 (int32 offsets from the table; 5176 entries point into the protected section, all distinct; 0x1498418e0 is not one of them). The devirtualizer rightly refuses ("this function is the interpreter itself"): a fixed program needs the protected function that sets up rsi/r10 and jumps here (the user's snippet guarded by `*(uint32_t *)0x14e60b79a == 0xfb0937ae`, a word that holds that value in the dump; the guard's function is not found yet: the constant is not an immediate in the code). Next for the VM: find that entry, or start from a dump thread context; then handler summaries over the 5176 handlers. Note: the one-shot `read_bytes` returns at most 128 bytes.

## Faster p, cancelling sums (2026-12-08)

- A lift whose only exits are switch defaults (the other paths loop; seen on the minidump's 0x1498418e0 with snapshot, a VM dispatcher whose timing loop the lift made endless) collapsed to `__builtin_unreachable()`: `computeCSignature` ignored the defaults, found no inputs, the wrapper passed poison and LLVM deleted the body. Now the defaults count as exits when nothing else exits (lift format 18). (The loop question is settled, see the next-newer section.) 0x1498418e0 dispatches through the handler table at 0x14e609052 (int32 offsets from the table, index from the VM's bytecode at ctx+0x40 xor a key): VM devirtualization territory.

- `Session::createFunction` (Studio `p`) is incremental once the indexes exist: it walks the new function and the unknown functions it calls, merges them into `funcs` and adds only their xrefs (`addXrefsOf`, `sortXrefs`). Before, every `p` rebuilt the whole function index and dropped the xrefs (2-5 s plus 3-5 s on a 900 MB minidump, with every index request waiting on `indexMu`); now about 10 ms.
- Sums whose non-constant terms cancel ((c1 - rsp) + (rsp + c2): protected code computes its table addresses through the stack pointer) fold: `FoldCancellingSum` in the resolver's canonicalizer and `cancellingSum` in `evalConstAddr` (FoldImageLoads). On the minidump's 0x1402C30A0 with snapshot the jump through `*(0x14a421c9c) - 0xa0f12d12` becomes the constant target 0x14e186460 (2081 instead of 725 instructions lifted). The next jump there reads through thread-local storage and stays unresolved (per-thread data). Lift format 17. Test `test/Lift/cancel-sum.test`.

## Call targets as functions (2026-12-08)

- `nameCodeTargets` (LiftPipeline.cpp, before the pseudo C): an indirect call through a constant code address becomes a direct call; a returning block that calls through its own phi of constant code addresses is copied per predecessor first (each copy calls its target directly, the target register passed on prints as `&fn`); constants still chosen at run time become the functions' addresses (`target = c ? &sub_A : &sub_B`). Checked on a Win64 minidump's configuration dispatcher (three direct calls instead of `(*(void (*)())t2)(...)`). Lift format 16. Test `test/Service/pseudoc-fnptr.test`.

## MBA tags, Lean fixes (2026-12-08, after the project-directory commit)

- Function tags `mba` (static dense-MBA scan, formerly part of `obf`, or a stored lift whose SiMBA saw MBA slices) and `deobf` (a stored lift simplified MBA or proved opaque predicates at the LLVM level). Stored lifts get a column `lifts.mba` (`Session::mbaFlagsOf`, filled from the JSON for older databases), `Session::liftMbaFlags`; shown by `/api/functions`, `list_functions` and Studio (updated as soon as a lift job ends). Test `test/Service/mba-tags.test`.
- Lean: ring-route coefficients as repeated additions (bv_decide timed out on the XOR lemma's constant multiplier), and built without an APInt assertion at narrow widths (server crash in `ringLemmas` from `proveConstantCondition`). Speed table in `docs/lean-verification.md`.
- Studio: "Verify with Lean" is no longer saved with the lift options (only for the current page); the Proofs tab has "Download .lean" (the lift result carries the whole file as `lean.file`) and says when the files were removed because everything was proven.

## Lean verification (2026-12-08, after 0.3.0)

- `docs/lean-verification.md`: every deobfuscation step (opaque predicates, constant values, stack offsets, path conditions, input guards, MBA rewrites, also at the LLVM level) as a Lean 4 theorem proven with bv_decide, on request: `kraftwerk-lift --lean`, lift option `lean`, Studio "Verify with Lean" + Proofs tab, agent tool `verify_lean`. `Support/Lean.h` (recording, runner), `MBA/LeanExport.h` (Z3 -> Lean). Tests `test/Lift/lean.test` (statements), `lean-run.test` (REQUIRES: lean; proofs and `--lean-selftest`). Checked with Lean 4.36.0: 61/63 corpus theorems proven, 2 time out (64-bit product MBA).

## Release 0.3.0 (2026-12-08)

- `v0.3.0` tagged after a green manual release run on main. New in the packages: `kraftwerk-model` (install rule, `scripts/build.sh`/`build.ps1` targets, README-release). Release notes rewritten in `packaging/release-notes.md` (ML model files, debug info, types and pseudo C, minidumps, Lift all).

## Release 0.2.0 (2026-12-07)

- `v0.2.0` tagged; `packaging/release-notes.md` carries a "What's new" section per release (rewrite it before the next tag).
- The service always generates x86-64 code: `initializeLiftPipeline()` sets up the X86 backend explicitly (not the host's), and CMake now refuses an LLVM without X86 or AArch64. The 0.1.0 macOS arm64 package could not lift for that reason. `scripts/smoke.sh SERVER` (the server lifts its own entry point) runs in `release.yml` on every package, because release builds have no Unicorn and so skip the lit suite.
- Studio "demangle" is global (`store.demangle`, deep link `demangle=1`): the server adds `targetDemangled`/`refDemangled`/`labelDemangled` to instructions and a `demangled` map (mangled tokens in the views) to lift results; `web/src/demangle.ts` collects them, `shownName()` displays them, and CodeView replaces tokens with widgets, so the document text, search, links and renames keep the mangled names.
- Pseudo C: `uadd/usub/sadd/ssub.sat`, `ctlz`, `cttz` (helpers that return the width for 0) and `bitreverse` (test/Service/pseudoc.test).
- `kraftwerk-java` ships in the packages.

## Pseudo C fixes (2026-12-07, after debug info phase 4)

- Calls through a PLT entry to a function the library defines now use
  that function's summary: `runAnalysis` and `computeCSignature` resolve
  `pltAliasMap` like `rewriteStateCalls` already did (before, the summary
  was stored under the PLT address and never found, so the call passed
  every argument register and the caller's own signature grew to all of
  them plus ymmh).
- A store the next memory operation overwrites in full (`push rax` as an
  8-byte allocation, then `mov qword [rsp], 0`) no longer counts as
  reading the register on entry ("incomplete: reads rax on entry").
- Later the same day (a Linux game binary: `push rax` to align, `pop rcx`
  into a dead register; callers passed every register, ymmh0-7 and rax):
  stores into the own frame (below the return address) are inputs only
  if a live read sees them: a load the walk reaches, a call's stack
  arguments (by its summary; an unknown callee reads everything above
  its rsp), or an unknown load while the frame address escapes
  (`frameEscapes`). The entry value of a scratch register (rax, r10,
  r11) in a frame slot counts for loads only, never as a call's stack
  argument. `offsetFrom` follows `arith.subi` (it missed `rsp - 8`).
  Test `summary-pushrax.test`. Also: `dlopen_mode` lists only the mode
  bits (it mixed in dlinfo's RTLD_DI_*: `RTLD_DI_LMID | RTLD_GLOBAL` for
  0x101), and an empty "string" in writable memory prints as its address
  (a `.bss` buffer was `""`).
- Variadic functions (SysV x86-64): `computeCSignature` recognises the
  `va_start` register save area: frame stores of the incoming GPRs after
  the named ones at base + 8*i and of xmm k..7 at base + 48 + 16*k, behind
  a compare of the incoming al. Those saves are no reads; the signature is
  the named parameters plus `...` (`CSignature::variadic`, `vaRegs`;
  `CallSummary::variadic`, stored as bit 2 of the summaries table's
  `complete`; lift format 8). The C wrapper passes the saved registers as
  external invariant globals `va_rcx`, `va_xmm0`, ... (not poison: LLVM
  would drop the saves), and the printer prints invariant loads in place.
  A call to a variadic callee passes the named arguments, the extra GPRs
  up to the last one the caller sets (a register as it came in counts as
  not set, unless the caller's own prototype declares it), and as many vector
  registers as al says (`mov al, N`: a constant or `mach.insert` at 0; on
  the LLVM side `or (and rax, ~0xff), N`); the LLVM call is variadic
  after the named arguments. A tail jump into a variadic function folds
  the al test: then the saves of registers as they came in are no reads,
  but xmm0 (al >= 1; the real count is unknown). Also new: a frame store
  less than 256 bytes above a frame address that is stored or passed to
  a call (a va_list's reg_save_area, a local buffer) counts as read.
  Also recognised (2026-12-08): -mno-sse code (the GPR save run plus
  va_start's overflow area, entry rsp + 8, stored; a tail jump into it
  writes the named registers' slots: not its own, the saves no reads),
  Win64 (homes after the named registers at entry rsp + 8 + 8*i up to
  r9, and the home's address stored as the va_list; named floats are not
  told apart), Apple arm64 (va_start = the entry sp stored or passed to a
  call, or loaded through a stepping pointer that starts there; callers'
  extra arguments are the 8-byte slots stored from the call's sp up:
  `appleVaSlots` in the signature walk, `appleStackVarArgs` in the call
  rewrite, also for variadic imports, whose summaries then keep only the
  named registers; `tlAppleVariadic`); test `summary-variadic-abis.test`.
  Calls to variadic imports (2026-12-08, SysV and Win64): the summary
  keeps the named registers (`variadic`) and `formatArg` marks a printf
  or scanf format parameter (the last named one, a character pointer
  named like a format or of a *printf/*scanf function); a constant format
  gives the extra arguments exactly (`formatArguments`: integers and
  doubles in convention order, Win64 by position, then stack slots), else
  the registers the caller sets (its own declared parameters count:
  `tlOwnArgRegs`), SysV vector registers as a constant al says. Win64
  arguments by position: the signature drops the other register of a
  used position (`f(int, double)`: rcx, xmm1), `winFloatPositions` in the
  summary (stored in the flags column, bits 8-11) makes callers pass each
  position's own register. A call's stack read now starts at the pushed
  return address (`callPushBytes` + home space + slots; the last stack
  argument was missed before). `push rax` overwritten after stores to
  other slots is no read. Lift format 12; test `variadic-imports.test`.
  Test `summary-variadic.test`
  (`Inputs/variadic.c`). Studio: Esc / Alt+Left / Alt+Right into another
  function now show its lift, as Go to does.
- Calls through function pointers: an unknown callee takes the argument
  registers the caller sets as a C prefix (convention order, no gaps),
  ending before a register that is undefined or that an earlier call
  left (a call result in a register it does not return in); a register
  as it came in past the last one set is not passed, unless the caller's
  own prototype (applied, debug info, mangling) declares that register
  (`ownArgRegs`; test `passthrough-args.test`). On the LLVM side
  the same with `freeze(poison)` (through phis and selects) and without
  the target's own base (`call [rcx+0x18]`). A jump through a pointer
  loaded from a non-indexed address with the frame gone is a tail call
  (signature: `tailTarget`; C view: `rewriteImportTailJumps` makes it a
  call and a return). Test `indirect-calls.test` (`Inputs/apitable.c`).
- Writable data by name in the C view (`nameDataGlobals`): constant load
  and store addresses and call arguments in writable, non-RELRO memory
  become external globals typed by their first access (`g_tm_api = x`,
  `&g_scratch`): the user's name, else the symbol, else `g_<address>`.
  Typed globals (user, debug info) keep their own naming.
- Debug info: register variables name pseudo C temporaries
  (`nameRegisterVars`, `LiftRequest::registerVarsFrom`): a line `tN = ...`
  whose instruction ends where exactly one variable's register range
  starts. Inlined code's register variables are imported too (DWARF
  `DW_TAG_inlined_subroutine` children, PDB S_LOCAL inside
  S_INLINESITE; debug-import format 4). Symbol servers: `name.pd_`
  (a cabinet) is tried after `name.pdb` and unpacked (`extractCab`:
  MSZIP and stored here, LZX/Quantum through cabextract, 7z or bsdtar).
  Tests `debuginfo-inlined.test`, `debuginfo-optimized.test`,
  `debuginfo-download.test` (`Inputs/makecab.py`).
- Variable names survive other lift options: a temporary's user name is
  stored under `@<address>.<k>` (`stableVarKeys`: the line that first
  sets it from an expression, else its first copy), parameters and stack
  slots under their printer names as before; `resolveVarNames` maps them
  to the printer names of the text shown. The lift tool's C text carries
  the keys in a `; var keys:` line it removes before showing; Studio
  sends the shown text's line addresses (`addrs`) with a rename.
  Variables declared where they are set (`T x = ...`) can be renamed.
  Limit: a loop variable made only of copies (a phi) keys by its first
  copy, which other options can move. Test `var-names-stable.test`.
- The printer types other integer widths (i33/i65 trip counts: was a
  `()` cast) and 256/512-bit vectors as C23 `unsigned _BitInt(N)`
  (was `UNSUPPORTED` for `bitcast <32 x i8> to <2 x i128>` and its
  `extractelement`s), and prints lane-wise vector compares and their
  sext/zext/trunc (`pcmpeqb`: `x == 0 ? 0xff : 0` per lane); constant
  lanes print as constants.
- Test: `test/Service/pseudoc-wide.test` (`test/Inputs/wide.c`).
  `user-types.test` now applies `init`'s prototype: its body is a bare
  `ret`, and only the missing summary had passed it `&cfg`.
- `kLiftFormat` 7.

## Next items (in priority order)

0. **Type libraries and the Types window** (`docs/types-design.md`): phases 1-2 done and phase 3 mostly: `data/types/{linux-x64,linux-x86,windows-x64,windows-x86,windows-arm64}.types` are generated by `scripts/types/generate.py` (libclang over the system headers; Windows from SDK 10.0.26100.0 + MSVC 14.44 on the user's `/mnt/t705` mount, annotated from win32metadata, whose `.winmd` the user downloaded into the gitignored `third_party/win32metadata/`), embedded gzipped, loaded by `TypeLibrary`, and `PrototypeDB` is a view of the binary's library (old `data/protos` removed). Layouts were checked against the headers with static assertions (0 mismatches). Next: linux-arm64 (needs `aarch64-linux-gnu-glibc`, user said later), macOS via a CI job, the Types pane (phase 4) and typed call arguments in the disassembly (phase 5) are done; phase 6 (pseudo C) is partly done: includes, named constants for calls, results and struct fields, and type propagation (typed, named variables from library calls, through phis, selects and stack locals; common-code sinking is off in the lift pipeline; struct field loads typed and named, offset 0 included; nested records flattened, `p->arr[i]` for constant and variable indexes); fields inside record array elements and pointer types with `*` done; calls through PLT entries of the object's own exported functions resolve to those functions (all ELF targets), mangling prototypes use platform sizes; pseudo C highlights calls, typedef names and constants. The self-contained option (definitions instead of #includes; lift tool, API, Studio switch) is done. Own functions' prototypes (C++ manglings) are evidence in the pseudo C; tail jumps through PLT entries resolve. Array elements at variable indexes of stack and global record objects print as `o.arr[i]` (lift-format 4). Phase 6 is done. Phase 7 (editing) is done: the project's C declarations (`CDecl.cpp`) as an overlay library, types applied to functions, globals and stack variables (`Session::applyType`), agent tools `define_types` / `apply_type`, Studio `y` and the User types editor (lift-format 5). Next: see Todo (PDB and DWARF support first).

1. **Look at this session's Studio changes in a browser** (no browser
   automation on this machine: Firefox here has no Marionette/BiDi, no
   Chrome): `n` on a variable (and on a keyword: status message only), the
   CVE pane's file dialog and "where it matches", the naming panel with
   "(kept)" and variable counts, the AArch64 toolbar labels; Go to, Esc
   back/forward, the Debug info dialog and downloads, the source gutter;
   the import hover box (`TypeHover.tsx`: hovering a call in the C view, a
   disassembly link or an Imports row shows the library entry like the
   Types pane, 350 ms delay); `y` on a pseudo C variable.
2. **Variable names and types**: robust keys done (2026-12-07, above).
   Types of temporaries done: `apply_type` target `var:FUNC:NAME` stores
   `var:FUNC:@ADDR.K` (the stable key) as an applied entry;
   `PrototypeDB::appliedTemps`; the pipeline (`retypeTemps`) finds the
   printer's value by `PseudoC::values`, tags it `kraftwerk.ctype` (the
   printer's VarType honours it) and, for a record pointer, rewrites
   `inttoptr(v + C)` to `v->field` GEPs, then prints again. Studio: `y` on
   a variable opens Set type with the "variable" target. Test
   `var-types.test`. Parameters without a prototype type take the type of
   the library parameters they are passed as, if only one
   (`SetEvent(rcx)` -> `HANDLE rcx`; InferTypes' `arg_types`), and a
   function whose every return gives one typed value returns that type
   (`BOOL`, `void *`; `inferred_ret`, the return prints without the
   widening); lift-format 9; test `param-types-from-calls.test`. Studio's
   `y` on a parameter opens the prototype. The optimized IR names the
   pseudo C's variables like the C (`%t1`, `%ret`; values of `PseudoC::values`
   renamed before printLLVM, a clashing name gets `.ir`), and renames
   apply to it (`applyVarNamesIR`: the lift tool's llvm_o2 view, the
   server's lift results); lift-format 10. The mach view keeps register
   names on purpose: its values are machine state before optimization and
   do not correspond one to one to the C variables. DEX pseudo-Java
   locals (2026-12-08): `DexSession::rename` takes `METHOD#VAR` (as
   shown; stored in `dex_names` under the printer's name, checked against
   the view's variables, clashes refused), the java view is the cached
   "java-raw" text with `applyVarNames` (plain and deobfuscated), the
   `rename` tool resolves `Cls;->m#VAR`, Studio's `n` on a word in the
   DEX Java view; test in `Dex/agent-tools.test`. Variables set only by
   copies (`t1 = 0; t1 = ret;`) are keyed
   after what they copy (`@KEY~N`, `@rcx~N`; test in
   `var-names-stable.test`).
3. **CVE matching**: use the removed (vulnerable) guard as evidence for
   "vulnerable", also under inferred layouts; locate changed functions in
   stripped binaries without strings (call-graph and constant
   fingerprints); C++ members (`this->len`); fetch the full fixed file
   when the hunk header cuts off the signature; a test of the live fetch
   path (needs network, so outside lit).
4. **Security open items** (`docs/security.md`): TLS for Studio over a LAN
   (the per-run token exists: `--require-token`); fuzz the ELF, PE and DEX loaders
   like Mach-O; a warning from `kraftwerk-difftest` on untrusted inputs.
5. **Git history**: rewritten and force-pushed (2026-12-07, approved by
   the user); no names remain in any commit. GitHub may keep the old SHAs
   reachable until its own GC (support can purge them).
6. **Mach-O gaps**: Objective-C selectors for objc_msgSend (Apple's
   variadic convention done 2026-12-08).
7. **VM devirtualization, instruction gaps, MBA, signatures**: as in the
   numbered list below.

## Next steps (by area)

**ARMv7** is complete for compiled code (soft and hard float, see
`docs/x86-armv7-plan.md`); obfuscation work on ARM waits for samples.

0. **Android/DEX front end**: D1-D4 and the follow-ups done, including the project database (session 7, above; status
   table and known gaps in `docs/dex-design.md`). Open: a real protected APK as corpus (none on this machine); look at
   the DEX UI in a browser (done in session 10: the blog's Obf.classify screenshots) and try the DEX agent with a model
   (a llama-server now runs on 127.0.0.1:8080); D5 (APK rewriting) only if wanted.

00. **VM devirtualization** (session 10, first cut; docs/vm-dialect.md "Status"): `vm_mix` devirtualizes exactly;
   `vm_keyed` (run-once-decrypted bytecode, rolling-key interpreter) devirtualizes under one stated assumption
   (writable globals read before written hold their initial value: `DevirtualizeOptions::assumeInitialGlobals`,
   tried only after the exact evaluation fails; listed in the note, `kraftwerk.vm.assumes` and the difftest; with it,
   `assumeArgumentsOutsideImage`: stores through pointers passed in registers do not write the image). The VM that
   enters per virtual instruction (sections of 2026-12-21 to 24; 22 of 26): open are mix (a recursion that enters with the
   handler table filled, "Branches that overlap"), check_license, parse_serial and expected_serial (the limit of
   operations; next step in "Arrays on the stack, indexed by a counter"). Also open: one crc32 of the machines with their
   context in a global, at an unresolved indirect jump at 0x1401b534d.
   Next, in order: handler summaries evaluated once and reused (long programs); dispatches compiled as compares instead of
   table jumps (vm_keyed's SHL has no `vm.insn` of its own); branches on user data inside the program (fork the trace into
   `vm` regions instead of refusing); the protected AArch64 dispatcher (docs/aarch64-plan.md), which needs an AArch64
   FunctionEmulator to supply the table the function builds on its stack.

1. **Instruction gaps left**: x87 on x86-64 (57 functions, mostly one MinGW DLL, one in d3d12SDKLayers): i386 has an x87 model now (session 9), but it borrows r8-r12/xmm8-15, which x86-64 uses; x86-64 would need ~13 more state values in every function. AES-NI and the SSE4.2 string compares are lifted as `mach.opaque "x86.KIND"` (`intrin` in the semantics DSL) that MachToLLVM lowers to the exact LLVM intrinsics (`llvm.x86.aesni.*`, `llvm.x86.sse42.pcmp[ie]stri*`), difftested (a rare pcmpestrm mismatch against Unicorn is a QEMU emulation edge case: the host CPU agrees with the lift over 12000 trials). EVEX: unmasked forms on xmm/ymm 0-15 are lifted like VEX (the k0 operand is dropped; masking, broadcast, rounding, zmm and xmm16+ are refused); vpmullq has a semantic and is difftested on the host (AVX-512DQ). EADesktop.exe and d3d12SDKLayers now lift without gaps except one x87 function in the latter. The protected samples have no gaps left.
2. **Resolution leftovers on ordinary code**: (session 9: the "MSVC-style tables" were tail calls through runtime-filled handler tables, now calls) the remaining unresolved jumps in Qt5Core (`kraftwerk-lift --survey --resolve --survey-promote=win64 --survey-unresolved Qt5Core.dll`); jump tables in functions with unknown callee effects when no convention is given.
3. **MBA (milestone 3)**: an `mba` dialect if slices need to live in the IR. 2026-12-21, measured first: SiMBA's own time was ~80% in reading text again (`eval` in ShuttingYard.cpp tokenized the expression with the values written in for each truth-table point and sample). `eval` now compiles each expression once per thread (postfix steps, numbers parsed, variables as slots) and falls back to the text reading wherever that could differ (tokenizer errors, unknown operators, a variable next to a digit); SiMBA test `tests/eval_test.cpp` checks the two against each other. Same results on every SiMBA data set, 6-16x faster (`e1_6vars`: 39 s -> 2.4 s for 60 expressions). In Kraftwerk it hardly shows: on sample-maximum 0x14001b9f0 (`--resolve --mba`) SiMBA takes 95 -> 55 ms of 8.6 s over 594 slices (`KRAFTWERK_MBA_SLOW=0` prints each). Of the 91 slices it leaves, most are constants hidden behind `x ^ x` (folded later by canonicalization); `~(x & K) + C` stays (one op more than `(C - 1) - (x & K)`). Since 2026-12-21 the core route runs on trees and tokens end to end, with no print/parse round trip between or inside the components (simba-core working tree, uncommitted at the time of writing): the router, the classifier (`MBAChecker::check_tree`), the legacy linear simplifier (truth table from the tree, Z3 check on its result as tokens), GAMBA's linear simplifier (candidates as `MBA::Token` lists, `MBA/TreeText.h`), MSiMBA and the general simplifier (tree entries, token candidates and memo keys), the fast check and the provers (`getZ3ExprFromTree`/`getZ3ExprFromTokens` read the same tokens the text reader would, so the Z3 terms are the same AST; `proveEquivalent`, `proveSemiLinear` and `proveReplacement` on trees). `SIMBA_TEXT_CHECK=1` makes every tree/token step compare itself with the text way and abort on a difference. Checked against the old library: identical results on the core suite, on all 88 data sets at 64/16/8 bits for the linear and MSiMBA simplifiers, for the general simplifier on everything that finishes before its 5 s deadline, identical prover verdicts and Z3 terms; Kraftwerk lit passes and sample-maximum 0x14001b9f0 lifts byte-identically. New SiMBA tests: `route_tree_test`, `treetext_test` (extended), `linear_tokens_test`, `general_tokens_test`, `prove_tree_test`. Still printed (never parsed back): the general simplifier's change fingerprints, and names the text reader splits (`sext[`/`zext[`) go through text. SiMBA bugs found on the way, fixed on 2026-12-21 (`tests/fixes_test.cpp`): the general simplifier moved the linear operands of `>>`, `/`, `%` to the front (`((x+5)^12)>>4` -> `4>>(...)`; the swapped shift also aborted `oses_slow` at 16 bits); `eval` aborted on decimal numbers wider than the width (`APInt(w, text, 10)` asserts; now read wide and truncated); names one of which is a prefix of another were misread by the text reader (first listed match: `x1` was `x` then `1`, so Z3 "proved" `x1 == 1`) and by the legacy simplifier's renaming (`x1+x` -> `1+11*x`); Z3 verdicts near the rlimit depended on the proofs before them (a fresh context per proof now, ~0.2 ms); powers were evaluated by repeated multiplication (a variable exponent hung the fast check). Also new: a shift by a constant >= the width folds to 0. No slice needs to live in the IR yet, so no `mba` dialect. (MBA over SSE lanes and opaque predicates are done; `KRAFTWERK_MBA_DEBUG=1` shows what is left: on the samples only compiler idioms.) Session 9: `simba::simplify` abstracts shifts right, division and remainder as opaque variables itself (simba-core working tree; Kraftwerk still passes right shifts as inputs, which is equivalent).
4. **Signatures and types** (see docs/webui.md, "Prototypes from the platform headers"): re-measured 2026-12-27, 6 of 11,982 Qt5Core.dll functions look like they take all argument registers (447 in session 9; already 6 before the object types). On a Linux libQt5Core it is 64 of 6,952. Virtual calls on objects of a known class are resolved (`ObjectTypes.cpp`); objects loaded from fields and returned by calls follow declared types or the code (`ObjectFlow.cpp`). Next: fields filled from constructor parameters, by the arguments of the constructor's callers. Struct types: stack objects passed to known struct pointers and pointer parameters of a function's own prototype get field names; globals passed as struct pointers become named objects; C++ class layouts are in no header (they would have to come from analysis).
5. **Housekeeping**: update the private design doc (still named Heber). Done: the remote (github.com/pgarba/kraftwerk, private); SiMBA `core-library` goes to the repo's `main` directly, no pull requests. `papers/` (a PDF the user put there) is untracked: ask before committing it.

## Function discovery (2026-12-09)

`lib/Service/FunctionDiscovery.cpp` (`Session::discoverFunctions`, tool `discover_functions`, `POST/GET/DELETE
/api/discover`, Studio dialog on first open and under Analyze all ▾ → Find functions; the answer is kept in extra
`discovery`, the result in table `discovered_functions`, which `buildFunctions` joins with its extents).
Algorithm:
- seeds: symbols, exports, .pdata, debug info, user functions and names, plus `.eh_frame` FDEs (their ranges bound
  jumps and jump tables exactly);
- the call graph is closed in parallel rounds. Each round walks against a snapshot of the known starts, with no locks.
  Its call targets, tail-jump targets and padding-separated prologues are the next round. Walks whose span holds a
  newer start are walked again;
- the walk follows x86 jump tables (absolute, relative, MSVC image-relative) and AArch64 tables (absolute, and
  ldrb/ldrh + adr base). Bounds come from cmp/ja (cmp/b.hi), deferred until the bounds check is decoded. A jump
  across a trusted start, outside the FDE, or over padding to a prologue (thunks) is a tail call. A call of a
  noreturn function ends the path: by name (`isNoReturnName`, imports and PLT), or by the fixpoint over walks with
  no ret, which re-walks their callers;
- candidates, in rounds until nothing is new:
  - gap starts by linear sweep, after each flow end and its padding; validated by prologue score, alignment
    (x86) or a preceding ret (AArch64), and references; candidate walks stop at known code;
  - then code addresses in data and lea operands. A lea-taken address right after a ret/jmp may sit inside a
    neighbour's walk (shared tails);
- a prune pass drops weak starts (gap prologues, jump targets, table-like data pointers) that a trusted function's
  walk takes in when it does not stop at them (shrink-wrapped prologues).
Scores (stripped sqlite3, `test/Service/function-discovery.test` checks a small case of each):
- clang and gcc with .eh_frame: recall 100%, about 5 extra starts, mostly crt code missing from the symbol truth;
- no unwind tables: 99.1% recall, 7 extra;
- libLLVM (120k functions): 3.6 s with unwind info; without it, 97.9% recall of the .eh_frame run in 9.7 s.
Open: tiny leaf functions referenced from nowhere (`xor eax,eax; ret` that only a relocation-less table names)
stay unfound; Mach-O `__unwind_info` and PE32 have no seeds of their own beyond symbols/.pdata.

## Open questions to settle with the user

- Translate the Sail models automatically into TableGen specs, or use them only as a reference?
- ~~Reuse SiMBA or reimplement?~~ Settled: SiMBA is the user's project; it is reused as a library (`SiMBACore`), with the MLIR-specific slicing in Kraftwerk.
- ~~Public or private repo?~~ Private for now; the blog calls it "opening soon". Ask the user when to open it.
- Is equality saturation fast enough on 300+-node trees?

## C++ RTTI, responsive dumps (2026-12-09)

- `lib/Service/Rtti.cpp` (`parseRtti`, `buildRttiInfo`): MSVC RTTI without
  symbols (complete object locators found by their self RVA on x64, by a
  decorated type descriptor on x86; class hierarchy descriptors give bases
  with offsets; secondary vftables matched to their base by offset; type
  descriptors without vftables from the ".?A" names) and Itanium from
  `_ZTI`/`_ZTV` symbols (`__si`/`__vmi_class_type_info` bases, vtable groups).
  `Session::rtti()` caches it per image; `nameAt` labels vftables,
  locators and type descriptors (`Foo::vftable`, `Foo::vftable_for_Base`).
  Agent tool `cpp_classes` (filter, slots, `function` = which vtable slots
  hold it), `/api/rtti`, Studio "Classes" pane (in the pane menu; saved
  layouts don't get it automatically). Test: `test/Service/rtti.test`
  (PE x64, PE x86, ELF). A 120 MB game dump: 3,590 classes in 0.15 s.
- Opening a large dump no longer blocks the listing: the string, xref and
  RTTI indexes build in background threads without holding `indexMu`
  while they scan (xrefs in parallel); the listing only try-locks them.
  `listingBefore` falls back to the best decode and `db` bytes when no
  decode ends exactly at the address (filler before a function decoding
  across its start made scrolling up return nothing after seconds).

## Lifts that varied (2026-12-28)

Two caches answered with whatever had been computed first:

- Callee summaries: a lift's two-level analysis left summaries behind that
  later lifts took as final. Now each lift has its own (`LiftSummaries`,
  Analysis.h) and the session's are `provisional` unless they come from the
  whole-binary analysis. Test: `test/Service/order-stable.test`.
- `BinaryImage::CalleeFacts` (SavedChanges.cpp): a function being analyzed was
  entered as "keeps to the convention" for other threads to see, and results
  cut off at the depth limit were kept. One lift in a fresh project gave two
  results (4 of 18 runs on a stripped libcurl). Now by address and levels
  followed. No lit test (a race; found by repeating a lift and comparing the
  `summaries` tables).

To reproduce such things turn debug info off (`DEBUGINFOD_URLS=` and an empty
`DEBUGINFOD_CACHE_PATH`): with prototypes nothing is inferred.

Cost: separate `--tool=lift` processes no longer build on each other's
summaries (four libcurl lifts: 20 s before, 50 s now).

Arguments handed on untouched beyond the two levels: see "Arguments handed on
through many calls".

What did drop arguments in real libraries: calls through GOT slots
(-fno-plt; x86-64 `call [rip + slot]`, AArch64 `adrp; ldr; blr`). Tests:
`no-plt.test`, `no-plt-a64.test`, `import-noreturn.test` (test/Service).
- Those of the library's own exported functions were missing in the call graph
  and among the call sites, so callees were summarized after their callers or
  not at all, also by `analyze_all`. `Disassembler::walk` and CallSites.cpp
  follow the slots now (`BinaryImage::pltSlotTarget`).
- Those of imports that do not return (`__stack_chk_fail`, `abort`) were lifted
  as if they did: the code behind them, often another function, became part of
  the caller, which then seemed to change callee-saved registers. See
  `FunctionLifter::callReturns`. Also for the import slots of PE files. The
  lifter and function discovery share one list of names now
  (`isNoReturnImport`), without TerminateProcess, which can return. Discovery
  never looked at calls through slots before.
- AArch64: `a64::callSlot` (CallSlot.cpp) goes back from the blr to the ldr and
  the adrp, and gives up where a branch comes in between. The decoder puts the
  slot in `Insn::memRef`, as for x86.

192 functions of eight libraries, calls printed unlike in a lift after
`analyze_all`: 733 of 2842 before, 49 now (the rest: calls beyond the two
levels). Lifts take the same time or less (libcurl: 15 s before, 3 s now).

AArch64, sqlite built with -fno-plt and stack protection: `analyze_all` leaves
99 of 1105 functions incomplete (360 before) in 26 s (37 s before). The
Android libraries at hand have no such calls. Windows is covered by small
test files only; 64-bit compilers put a trap behind such calls anyway, 32-bit
clang does not.

### Arguments handed on through many calls (2026-12-28)

A lift looks two calls down. Where a function hands a register on as it came
in to a callee without a summary, only that callee tells whether it is an
argument: `CallSummary::passedOnTo` (callee, register). `runAnalysis` then looks
at these callees too (at most 32 rounds, 100 functions) and computes anew only
the functions whose callee takes more or fewer arguments than assumed, and the
callers of what changed. Functions that call each other are computed anew
together. What stays open is said: "C signature uncertain: ..." in a lift,
"(uncertain: ...)" in `function_signature`. Summaries still say `complete`.
Test: `test/Service/handed-on.test`.

- A followed function is at the edge itself. Where its arguments are only a
  guess (`CallSummary::guessed`: registers handed on because other calls set as
  many), its callers do not take them over and say so.
- Tried and dropped: following every such guess. It put a few calls right, but
  sqlite went from 47 to 58 wrong calls and took 70% longer.
- Against `analyze_all`, 190 functions each: libarchive 49 -> 19 wrong calls;
  curl, sqlite (AArch64), libpcap, libmagic, libssh2 unchanged. Lifts take
  about a tenth longer (libarchive a fifth), single ones more: sqlite 0xbffd4
  12 s -> 18 s (not looked into).
- When measuring, take functions that were not used while changing the rules:
  one that got worse was not in the first sample.

## Arguments handed on through function pointers (2026-12-28)

`return o->table->invoke(o, op, args, n)` printed `(...)(rdi)`: `op`, `args`,
`n` are as they came in, and an unknown callee does not tell that they are
arguments. Now the direct calls of the function itself do
(`callSiteArguments` in `computeCSignature`; System V and AAPCS64). A function
nobody calls directly still shows only what it uses. AArch64 seemed to work
where the compiler had loaded the target into a later argument register (x4).
Test: `test/Service/pointer-handed-on.test`.

## Lift footer names the image base (2026-12-29)

The `--tool=lift` footer prints `; image base = 0x...` (and `image_base` in
`kraftwerk-stats`): the base addresses are relative to (`BinaryImage::programBase`,
set on `LiftResult`). A one-shot `--tool` run and a persistent server can load
the same ELF at different bases; the footer makes a mismatch visible so an
address is not read against the wrong one (KRAFTWERK-FEEDBACK item P0, the one
issue that produced a retracted finding). Test: `test/Service/image-base.test`.

P0(a) does not reproduce (the cause of the reported mismatch was not found, and
no older build was tried): a one-shot `--tool` run and a persistent `--port` server now
load the private image at the same base, and `function_info` on the exact
address from the report (`0x800813a0`) gives the same function and extent both
ways. The outer image's base is its `PT_LOAD` `p_vaddr` (section-less ELF ->
`mapProgramHeaders` with no bias), deterministic. The only biased addresses are
embedded ELFs (relocatable, `ET_DYN` `p_vaddr` 0): each is stacked above the
last at a 1 MiB boundary, deterministic for a given file. `function_info` now
prints `image base:` first, so an address is anchored in the main address tool
too, not only in `lift`. Both name the base of the program the function is in
(`BinaryImage::programBase`): the embedded ELF for a function inside one, the
image itself otherwise (all its sections share one base).

## Too many arguments (2026-12-29)

`analyze_all` is no ground truth: a call through a pointer was given every
register that held something, and the function (then its callers) took the
registers in between for parameters. No argument, and none after it (`junk` in
`computeCSignature`), is a register that on some way to the call holds

- what an earlier call left there,
- its value at entry, where no caller of the function sets it (two calls at
  least must tell, and the function does not read it itself),
- one of these with only a part written (`setbe %dl`).

`CSignature::given` hands the count per call to the C view: LLVM folds a merge
with junk to the other value.

Right number of integer arguments after `analyze_all`, against the prototypes
of builds with -g (stripped for the lift):

    sqlite, clang x86-64    386 -> 500 of 575
    sqlite, gcc x86-64      686 -> 779 of 869
    zydis, clang x86-64      89 ->  92 of 93
    zydis, clang AArch64     92 ->  94 of 94
    jimtcl, gcc x86-64      197 -> 199 of 203

Vector registers: xmm0 that cleared or copied a structure was an argument of
the next unknown call (`scratch`, before only for AArch64). A zero counts as
scratch only where it is stored too: xorps also makes the argument 0.0. sqlite,
functions with too many: clang 192 -> 71, gcc 103 -> 76. No float argument was
lost in nanosvg and the stb libraries (179 functions that take some; sqlite has
two and does not show it).

A merged stack address (the stack pointer at a tail jump reached by two push
sequences, both at the entry value but as different SSA values) is named
`rsp + off` in `PromoteStack` (`nameMergedAddresses`), so `offsetFrom` sees
through it and the jump reads as a tail call, not an unresolved one that is
given every argument register. sqlite right after `analyze_all`: clang
519/575 (int) and 545 (float of 575), gcc 793/869 and 835. No change to zydis,
jimtcl or the nanosvg/stb float set.

Open: 22 remaining (`sqlite3_malloc`) are `unresolved jump` with every
argument register: they end in a tail call through a global pointer
(`jmp [rip + p]`) that is not in a merge block, so `offsetFrom` already fails
on the constant-folded path differently. Not looked into.
Tests: `call-junk.test`, `call-scratch-vector.test`, `merged-tail-sp.test` (test/Service).

## AArch64: made-up arguments (2026-12-28)

Up to 16 arguments at calls, and `v0`... as parameters. Four causes:

- Variadic functions were recognised on x86 and Apple arm64 only.
  `computeCSignature` now reads the va_list {stack, gr_top, vr_top, gr_offs,
  vr_offs}: the sizes tell the number of named arguments. A slot holding
  something else than its register means a jump into a variadic function.
- `formatAtCall`: a constant format gives a call's arguments, on AArch64 too
  (doubles were dropped there), and for functions of the image, if the string
  in the last named argument has conversions. Without a format: a vector
  register counts if it holds a double (`holdsDouble`).
- `__stack_chk_fail` had no prototype and took what was left in the registers.
- `scratchVector`: vector registers that cleared or copied a structure are no
  arguments of an unknown callee.

Also: the va_list points at the ends of the save areas. PromoteStack and the
C printer (`FindLocals`) took what lies below an escaped address for private
and dropped the stores of q4-q7. Import thunks of Windows on Arm have names.

sqlite (AArch64), 120 functions: 26 of 1485 calls unlike after `analyze_all`.
Functions of it with vector parameters: about 500 of 1105 before, about 25 now.

Known limits: an argument passed on unchanged to a variadic function without a
constant format is not printed (as on x86-64); 0.0 is not told from a cleared
register without a format; `%Lf`; variadic functions of Windows on Arm are not
recognised. No GCC for AArch64 was at hand: checked with clang only.
