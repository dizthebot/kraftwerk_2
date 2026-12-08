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
            text = code_files[name] if isinstance(code_files, dict) else \
                "class X(Module):\n  pass\n"
            z.writestr("m/code/" + name, text, zipfile.ZIP_DEFLATED)
        for name, data in extra:
            z.writestr("m/" + name, data)
        z.writestr("m/version", "5\n")
        z.writestr("m/byteorder", "little")


NET = """class Net(Module):
  __parameters__ = ["weight", ]
  weight : Tensor
  def forward(self: __torch__.net.Net,
    x: Tensor) -> Tensor:
    # torch.save(x, "in a comment")
    s = "torch.save in a string"
    y = ops.prim.NumToTensor(torch.size(x, 0))
    return torch.relu(torch.linear(x, self.weight, None))
"""
torchscript(os.path.join(out, "script.pt"),
            b"\x80\x02" + obj("__torch__.net", "Net") + b".",
            {"__torch__/net.py": NET, "__torch__.py": ""})
# Code that touches files, needs native libraries or is no TorchScript.
BAD = """class Net(Module):
  weight : Tensor
  helper : __torch__.missing.Helper
  def __setstate__(self: __torch__.net.Net,
    state: Tuple[Tensor, bool]) -> NoneType:
    self.weight = (state)[0]
    torch.save(self.weight, "/tmp/out.pt")
    return None
  def forward(self: __torch__.net.Net,
    x: Tensor) -> Tensor:
    y = ops.my_ext.secret_op(x)
    z = torch.from_file("/etc/passwd", False, 16)
    q = torch.classes.evil.Thing()
    os.system("id")
    exec("print(1)")
    return __torch__.net.helper(y)
def helper(x: Tensor) -> Tensor:
  return torch.ops.aten.relu(x)
"""
torchscript(os.path.join(out, "script-code.pt"),
            b"\x80\x02" + obj("__torch__.net", "Net") + b".",
            {"__torch__/net.py": BAD})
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

# Values for the statistics: every dtype, NaN, Inf, zeros.
nan, inf = float("nan"), float("inf")
parts = [("f32", "F32", [2, 3], struct.pack("<6f", 1, 2, 3, 0, nan, inf)),
         ("f16", "F16", [3], struct.pack("<3e", 1.5, -2.0, 0.0)),
         ("bf16", "BF16", [2], bytes.fromhex("803f") + bytes.fromhex("00c0")),
         ("f64", "F64", [2], struct.pack("<2d", -1e10, 1e10)),
         ("i8", "I8", [3], struct.pack("<3b", -128, 0, 127)),
         ("i64", "I64", [2], struct.pack("<2q", -5, 7)),
         ("u16", "U16", [2], struct.pack("<2H", 65535, 1)),
         ("e4m3", "F8_E4M3", [3], bytes([0x38, 0xb8, 0x7f])),
         ("bool", "BOOL", [2], bytes([0, 1])),
         ("c64", "C64", [1], b"\0" * 8)]
blob, tensors = b"", []
for name, dtype, shape, data in parts:
    tensors.append((name, dtype, shape, len(data), [len(blob), len(blob) + len(data)]))
    blob += data
safetensors(os.path.join(out, "stats.safetensors"), tensors, data=blob)

# A torch zip state dict: names through nested dicts, a strided view and
# a tensor at an offset into its storage.
def rebuild(key, storage, numel, offset, size, stride):
    p = b"(X\x07\x00\x00\x00storage" + g("torch", storage) + \
        b"X" + struct.pack("<I", len(key)) + key.encode() + \
        b"X\x03\x00\x00\x00cpuK" + bytes([numel]) + b"tQ"
    tup = lambda xs: b"(" + b"".join(b"K" + bytes([x]) for x in xs) + b"t"
    return g("torch._utils", "_rebuild_tensor_v2") + b"(" + p + \
        b"K" + bytes([offset]) + tup(size) + tup(stride) + \
        b"\x89" + g("collections", "OrderedDict") + b")RtR"

sd = b"\x80\x02}(X\x05\x00\x00\x00model}(" + \
    b"X\x01\x00\x00\x00w" + rebuild("0", "FloatStorage", 6, 0, [2, 3], [3, 1]) + \
    b"X\x01\x00\x00\x00t" + rebuild("0", "FloatStorage", 6, 0, [3, 2], [1, 3]) + \
    b"X\x01\x00\x00\x00b" + rebuild("1", "HalfStorage", 4, 2, [2], [1]) + \
    b"uX\x05\x00\x00\x00stepsK\x07u."
with zipfile.ZipFile(os.path.join(out, "state.pth"), "w") as z:
    z.writestr("archive/data.pkl", sd)
    z.writestr("archive/byteorder", "little")
    z.writestr("archive/data/0", struct.pack("<6f", -1, 0, 1, 2, 3, 4))
    z.writestr("archive/data/1", struct.pack("<4e", 9, 9, 0.5, -0.5))
    z.writestr("archive/version", "3\n")
