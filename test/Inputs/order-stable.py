#!/usr/bin/env python3
"""order-stable.py SERVER BIN TARGET WARM...: lifts TARGET twice, each time
in a shared project directory that was first warmed by lifting the WARM
functions -- once in the given order, once reversed. A summary a warm-up
lift stored must not change TARGET's output, so both runs must match. Prints
how many different TARGET outputs there were, then the first. The elapsed
time at the end of a lift's summary line ("; 0.05s") does not count."""

import re
import subprocess
import sys
import tempfile

server, binary, target = sys.argv[1], sys.argv[2], sys.argv[3]
warm = sys.argv[4:]


def lift(addr, project):
    args = '{"addr":"%s","abi":"sysv","view":"c"}' % addr
    return subprocess.run(
        [server, binary, "--tool=lift", "--tool-args=" + args,
         "--project-dir=" + project],
        stdout=subprocess.PIPE, check=True).stdout.decode()


outputs = []
for order in (warm, list(reversed(warm))):
    with tempfile.TemporaryDirectory() as d:
        for a in order:
            lift(a, d)
        outputs.append(lift(target, d))

n = len({re.sub(r"; \d+\.\d+s$", "", o, flags=re.M) for o in outputs})
print(f"{len(outputs)} orders, {n} output{'s' if n > 1 else ''}")
sys.stdout.write(outputs[0])
sys.exit(n != 1)
