#!/usr/bin/env python3
"""Prints a pickle's opcodes as Python's pickletools reads them, in the
canonical form of `kraftwerk-model --emit=ops`: OFFSET NAME ARG, ints in
decimal, floats as f:<IEEE hex>, str JSON-escaped, bytes as b:<hex>.

Usage: pickletools-ops.py FILE [START]"""

import json
import pickletools
import struct
import sys


def canon(arg):
    if arg is None:
        return None
    if isinstance(arg, bool):
        return "True" if arg else "False"
    if isinstance(arg, int):
        return str(arg)
    if isinstance(arg, float):
        return "f:" + struct.pack(">d", arg).hex()
    if isinstance(arg, str):
        return json.dumps(arg)
    if isinstance(arg, (bytes, bytearray)):
        return "b:" + bytes(arg).hex()
    raise TypeError(type(arg))


data = open(sys.argv[1], "rb").read()
start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
for op, arg, pos in pickletools.genops(data[start:]):
    a = canon(arg)
    print(f"{pos + start} {op.name}" + (f" {a}" if a is not None else ""))
