#!/usr/bin/env python3
"""Cross-checks kraftwerk-model --pycode against dis: marshals the code of
standard library modules (and some edge cases), disassembles each with
Kraftwerk and compares (offset, opname, arg) of every instruction, nested
code objects included. Needs the Python whose opcode table Kraftwerk has
built in (3.14). Usage: pycode-crosscheck.py KRAFTWERK_MODEL TMPDIR"""

import dis
import importlib
import marshal
import os
import re
import subprocess
import sys

tool, tmp = sys.argv[1], sys.argv[2]
os.makedirs(tmp, exist_ok=True)

MODULES = ["json.decoder", "json.encoder", "textwrap", "string", "fractions",
           "statistics", "difflib", "ipaddress", "shlex", "csv", "heapq",
           "bisect", "graphlib", "dataclasses", "enum", "functools",
           "argparse", "pprint", "calendar", "base64", "colorsys", "glob"]
EDGE = '''
def gen(n):
    for i in range(n):
        yield i * 2.5
    return -0.0
async def co(x):
    async with x as y:
        async for z in y:
            await z
def big():
    return [1e16, 1e-05, 0.1, 123456789.0, 1j, 2+3j, b"\\x00'\\"", "\\u20ac"] + list(range(300))
def closure():
    a = 1
    def inner():
        nonlocal a
        a += 1
        return a
    return inner
def handler(f):
    try:
        f()
    except (ValueError, KeyError) as e:
        raise RuntimeError from e
    finally:
        pass
def manyargs(a, b=2, *c, d, e=5, **f):
    return {k: v for k, v in f.items() if k not in c}
class K:
    def m(self):
        return super().m()
match_it = lambda v: [x for x in v if x]
def matcher(v):
    match v:
        case [1, *rest]: return rest
        case {"k": k}: return k
        case str() | bytes(): return 0
        case _: return None
def jumps(n):
    t = 0
    for i in range(n):
        if i % 3 == 0:
            continue
        while t < i * 100000:
            t += i
    return t
'''


def codes():
    yield "edge", compile(EDGE, "<edge>", "exec")
    for name in MODULES:
        mod = importlib.import_module(name)
        src = getattr(mod, "__file__", None)
        if src and src.endswith(".py"):
            with open(src) as f:
                yield name, compile(f.read(), src, "exec")


def expected(co):
    out = []
    for ins in dis.get_instructions(co):
        out.append((ins.offset, ins.opname, ins.arg))
    for c in co.co_consts:
        if hasattr(c, "co_code"):
            out += expected(c)
    return out


LINE = re.compile(r"^\s+(\d+)\s+([A-Z_0-9]+)(?:\s+(\d+))?")


def ours(path):
    r = subprocess.run([tool, path, "--pycode"], capture_output=True, text=True)
    if r.returncode:
        return None, r.stderr
    got = []
    for line in r.stdout.splitlines():
        m = LINE.match(line)
        if m:
            got.append((int(m.group(1)), m.group(2),
                        int(m.group(3)) if m.group(3) else None))
    return got, r.stdout


total = bad = 0
for name, co in codes():
    path = os.path.join(tmp, name + ".marshal")
    with open(path, "wb") as f:
        f.write(marshal.dumps(co))
    got, text = ours(path)
    want = expected(co)
    total += len(want)
    if got is None:
        print(f"{name}: kraftwerk failed: {text.strip()}")
        bad += 1
        continue
    if got != want:
        bad += 1
        for k, (g, w) in enumerate(zip(got, want)):
            if g != w:
                print(f"{name}: instruction {k}: kraftwerk {g}, dis {w}")
                break
        else:
            print(f"{name}: {len(got)} instructions from kraftwerk, {len(want)} from dis")
# Float and string repr of constants as Python prints them.
consts = [1e16, 1e-05, 0.1, 123456789.0, -0.0, 2.0, 1.5e300, float("inf")]
path = os.path.join(tmp, "floats.marshal")
with open(path, "wb") as f:
    f.write(marshal.dumps(tuple(consts)))
r = subprocess.run([tool, path, "--pycode"], capture_output=True, text=True)
if r.stdout.strip() != repr(tuple(consts)):
    bad += 1
    print(f"floats: kraftwerk {r.stdout.strip()}, python {tuple(consts)!r}")
print(f"instructions: {total}, mismatching units: {bad}")
sys.exit(1 if bad else 0)
