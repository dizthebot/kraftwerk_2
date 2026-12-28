#!/usr/bin/env python3
"""order-stable.py SERVER BIN FUNCTION...: lifts the functions in every order,
each order in a project directory of its own, and compares each function's text
with the one it gets as the first lift of a project. Prints that text and
`FUNCTION: N orders, M outputs`. The elapsed time at the end of a lift's
summary line ("; 0.05s") does not count."""

import itertools
import json
import re
import subprocess
import sys
import tempfile

server, binary, *functions = sys.argv[1:]


def lift(function, project):
    args = json.dumps({"addr": function, "abi": "sysv", "view": "c"})
    out = subprocess.run([server, binary, "--tool=lift", "--tool-args=" + args, "--project-dir=" + project],
                         stdout=subprocess.PIPE, check=True).stdout.decode()
    return re.sub(r"; \d+\.\d+s$", "", out, flags=re.M)


texts = {f: [] for f in functions}
for order in itertools.permutations(functions):
    with tempfile.TemporaryDirectory() as project:
        for i, f in enumerate(order):
            text = lift(f, project)
            texts[f].insert(0 if i == 0 else len(texts[f]), text)
for f in functions:
    n = len(set(texts[f]))
    print(f"{f}: {len(texts[f])} orders, {n} output{'s' if n > 1 else ''}")
    sys.stdout.write(texts[f][0])
sys.exit(any(len(set(t)) != 1 for t in texts.values()))
