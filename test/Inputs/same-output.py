#!/usr/bin/env python3
"""same-output.py N COMMAND...: runs the command N times with a project
directory of its own each time (so nothing stored answers) and prints how
many different outputs there were, then the first. The elapsed time at the
end of a lift's summary line ("; 0.05s") does not count."""

import os
import re
import subprocess
import sys
import tempfile

outputs = []
for _ in range(int(sys.argv[1])):
    with tempfile.TemporaryDirectory() as d:
        outputs.append(subprocess.run(sys.argv[2:], env={**os.environ, "KRAFTWERK_PROJECT_DIR": d},
                                      stdout=subprocess.PIPE, check=True).stdout.decode())
n = len({re.sub(r"; \d+\.\d+s$", "", o, flags=re.M) for o in outputs})
print(f"{len(outputs)} runs, {n} output{'s' if n > 1 else ''}")
sys.stdout.write(outputs[0])
sys.exit(n != 1)
