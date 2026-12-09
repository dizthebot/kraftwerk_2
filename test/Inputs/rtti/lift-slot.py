"""Lifts the function in slot N of a class's first vtable (cpp_classes
gives the address): lift-slot.py SERVER BINARY PROJECT_DIR CLASS SLOT"""
import json
import re
import subprocess
import sys

server, binary, project, cls, slot = sys.argv[1:6]
common = [server, binary, "--project-dir=" + project]
out = subprocess.run(common + ["--tool=cpp_classes", "--tool-args=" + json.dumps({"filter": cls, "slots": True})],
                     check=True, capture_output=True, text=True).stdout
m = re.search(r"^ +\[%s\] (0x[0-9a-f]+)" % slot, out, re.M)
if not m:
    sys.exit("no slot %s in:\n%s" % (slot, out))
sys.stdout.write(subprocess.run(common + ["--tool=lift", "--tool-args=" + json.dumps({"addr": m.group(1), "view": "c"})],
                                check=True, capture_output=True, text=True).stdout)
