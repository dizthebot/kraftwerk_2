"""Compares discover_functions' list with the unstripped build's symbols:
prints how many functions were missed or are extra, and whether
classify's extent covers its jump table cases (the next symbol's start
is at or after classify's end). Import stubs are left out."""
import re
import sys

syms = {}
for line in open(sys.argv[1]):
    p = line.split()
    if len(p) == 3 and p[1] in "tT":
        syms[int(p[0], 16)] = p[2]
found = {}
for line in open(sys.argv[2]):
    m = re.match(r"(0x[0-9a-f]+)-(0x[0-9a-f]+) .* (\S+)$", line)
    # import stubs (PLT entries, named after the import) are not in the
    # symbol table of the unstripped build
    if m and (m.group(3).startswith("sub_") or int(m.group(1), 16) in syms):
        found[int(m.group(1), 16)] = int(m.group(2), 16)
missed = sorted(set(syms) - set(found))
extra = sorted(set(found) - set(syms))
print(f"missed {len(missed)} extra {len(extra)}")
for a in missed:
    print(f"  missed {syms[a]} {a:#x}")
for a in extra:
    print(f"  extra {a:#x}")
starts = sorted(syms)
for a, n in syms.items():
    if n == "classify" and a in found:
        later = [s for s in starts if s > a]
        ok = not later or found[a] <= later[0]
        print(f"classify {a:#x}-{found[a]:#x} cases {'inside' if ok else 'overlap'}")
