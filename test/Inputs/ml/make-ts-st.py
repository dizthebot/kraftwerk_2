#!/usr/bin/env python3
"""TorchScript archives and safetensors files for the ML tests, written by
our own code (no torch) into the directory argv[1]."""

import json
import os
import pickle
import struct
import sys
import zipfile

out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def g(module, name):
    return b"c" + module.encode() + b"\n" + name.encode() + b"\n"


def obj(module, name):
    # GLOBAL, EMPTY_TUPLE, NEWOBJ, EMPTY_DICT, BUILD
    return g(module, name) + b")\x81}b"


def torchscript(path, data_pkl, code_files, extra=(), constants=True):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("m/data.pkl", data_pkl)
        if constants:
            z.writestr("m/constants.pkl", b"\x80\x02).")
        z.writestr("m/traced_inputs.pkl",
                   b"\x80\x02" + g("torch.jit._pickle", "restore_type_tag") +
                   b"]X\x09\x00\x00\x00List[Any]\x86R.")
        for name in code_files:
            z.writestr("m/code/" + name, "class X(Module):\n  pass\n")
        for name, data in extra:
            z.writestr("m/" + name, data)
        z.writestr("m/version", "5\n")
        z.writestr("m/byteorder", "little")


torchscript(os.path.join(out, "script.pt"),
            b"\x80\x02" + obj("__torch__.net", "Net") + b".",
            ["__torch__/net.py", "__torch__.py"])
torchscript(os.path.join(out, "script-missing.pt"),
            b"\x80\x02" + obj("__torch__.gone", "Net") + b".",
            ["__torch__.py"])
torchscript(os.path.join(out, "script-evil.pt"),
            b"\x80\x02" + obj("__torch__.net", "Net") + b"0" +
            g("posix", "system") + b"X\x02\x00\x00\x00id\x85R.",
            ["__torch__/net.py"])
# code/ but no constants.pkl: torch.load unpickles data.pkl in Python.
torchscript(os.path.join(out, "script-noconst.pt"),
            b"\x80\x02" + g("posix", "system") + b"X\x02\x00\x00\x00id\x85R.",
            ["__torch__/net.py"], constants=False)


def safetensors(path, tensors, metadata=None, data=None, header=None,
                trailer=b""):
    hdr = {}
    if metadata is not None:
        hdr["__metadata__"] = metadata
    blob = b""
    for name, dtype, shape, size, offs in tensors:
        hdr[name] = {"dtype": dtype, "shape": shape, "data_offsets": offs}
        blob = blob.ljust(max(len(blob), offs[1]), b"\0")
    h = header if header is not None else json.dumps(hdr).encode()
    h += b" " * (-len(h) % 8)
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(h)) + h + (data if data is not None else blob) + trailer)


GOOD = [("a.weight", "F32", [4, 8], 128, [0, 128]),
        ("a.bias", "BF16", [8], 16, [128, 144]),
        ("b", "U8", [3], 3, [144, 147])]
safetensors(os.path.join(out, "good.safetensors"), GOOD,
            metadata={"format": "pt"})
safetensors(os.path.join(out, "st-size.safetensors"),
            [("a", "F32", [4, 8], 0, [0, 100])])
safetensors(os.path.join(out, "st-gap.safetensors"),
            [("a", "U8", [4], 0, [0, 4]), ("b", "U8", [4], 0, [8, 12])])
safetensors(os.path.join(out, "st-overlap.safetensors"),
            [("a", "U8", [8], 0, [0, 8]), ("b", "U8", [4], 0, [4, 8])])
safetensors(os.path.join(out, "st-past-end.safetensors"),
            [("a", "U8", [64], 0, [0, 64])], data=b"\0" * 16)
safetensors(os.path.join(out, "st-trailer.safetensors"), GOOD,
            trailer=b"\x80\x04hidden pickle?")
safetensors(os.path.join(out, "st-json.safetensors"), [],
            header=b'{"a": {"dtype": "F32", ')
safetensors(os.path.join(out, "st-metadata.safetensors"),
            [("a", "U8", [1], 0, [0, 1])], metadata={"n": 3})
safetensors(os.path.join(out, "st-dtype.safetensors"),
            [("a", "Q9", [1], 0, [0, 1])])
