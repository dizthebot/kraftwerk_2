# Evaluation

Results of Kraftwerk on public obfuscator corpora. The samples are not
redistributed here; each section says where to get them.

## obfuscator-samples (2026-12-14)

Corpus: [SamuelTulach/obfuscator-samples](https://github.com/SamuelTulach/obfuscator-samples),
release `0fbbf31` (the Git LFS objects are no longer served; use the release
archive). The same set of small Windows x64 test programs, built once clean
and once per protector.

### Method

- For each protector's "selected functions" build, the function address is
  taken from the clean build's PDB. Selected builds keep the original
  layout, so the same address is lifted in the protected build.
- Per function:
  - `kraftwerk-lift --survey --resolve`: gaps (bytes that could not be
    decoded on a reachable path) and unresolved indirect jumps.
  - `kraftwerk-lift --resolve --mba --abi=win64 --emit=llvm`, then LLVM
    `opt -O2`: instruction count (without `insertvalue`/`extractvalue`),
    compared with the same function lifted from the clean build.
- "Size ~clean" counts functions within 1.2x of the clean function.

### Code-mutation protectors

| Protector (selected build) | Functions | Gap-free | No unresolved jump | Size ~clean (≤1.2x) | Median size vs clean |
|---|---|---|---|---|---|
| Alcatraz | 153 | 153 | 137 | 106 | 1.00x |
| Perses | 145 | 145 | 130 | 95 | 1.07x |
| es3n1n obfuscator | 137 | 82 | 127 | 112 | 1.00x |
| binprotect | 119 | 108 | 99 | 35 | 7.65x |

- **Alcatraz**: the mov obfuscation (`pushfw`, constant chain, `popfw`,
  opaque `cmp`/`jne` with an unbalanced dead side) is removed completely.
  Its control-flow flattening (state value, compare-chain dispatcher, cases
  jump back) is undone by `--resolve` since 2026-12-20; before that, 42
  functions were at the clean size and the median was 3.97x.
- **Perses**: the computed jump into each function (`call $+5;
  add [rsp], k; ret`) resolves, and since 2026-12-20 so do the calls
  rewritten as `push next; push target; ret`. Their targets are import table
  entries at a constant offset from the image base, which the code reads
  from the PEB. The sizes measured before (117 functions at the clean size,
  median 1.00x) were too small: those lifts ended at the first such call.
- **es3n1n obfuscator**: removed; output matches the clean size. The
  reported gaps are junk `enter` instructions behind opaque predicates
  that Kraftwerk proves false; none reach the final output.
- **binprotect**: its own virtual machine; not devirtualized.

### Virtualizing protectors

`--devirtualize` on the virtualized builds of the arithmetic, constants and
crackme programs. Since 2026-12-20, all 26 functions of the VMProtect 3.7.2
build and all 26 of the 3.12.0 build devirtualize, with loops as loops and
recursion as calls; each matches the protected code in Unicorn on 50 to 200
random inputs, and `parse_serial` and `check_license` also on 21 valid, nearly
valid and malformed serials. The two that call the recursive `mix`, and `mix`
itself, rest on one stated assumption: that the virtual machine behaves the
same deeper in the stack. Most take a few seconds; the slowest (3.12.0) are
`expected_serial` with about 50 s and `check_license` with about two minutes.
Of the Code Virtualizer builds, 56 of 78 functions devirtualize (Tiger 20,
Dolphin 20, Fish 16 of 26 each), with the same check on random inputs and no
mismatch. Where the rest stops:

| Protector | Where it stops |
|---|---|
| Code Virtualizer (Tiger, Fish, Dolphin) | loads, stores and jumps through slots of the VM context that are no longer known after a store through an unknown address (mostly the crackme); crc32 and the xorshift run out of time |
| Enigma Protector | VM is in packed sections. `--emulate-loader` runs the unpacker through 5910 Windows API calls, then stops where it opens its own executable (needs emulated file APIs serving the image) |

### Not evaluated

- OLLVM and xVMP builds: recompiled, and the protected builds ship no
  symbols, so the clean build's addresses do not apply.
- The "full" builds (layout differs from the clean build).

### Open work

1. The remaining VM context accesses and the time junk costs (the first row of
   the table above).
2. Emulated file APIs that serve the image's own bytes.
3. Function mapping for recompiled builds.
