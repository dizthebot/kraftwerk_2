#!/usr/bin/env python3
"""ONNX models for the ML tests, encoded by hand (no onnx package) into the
directory argv[1]: a valid model with a subgraph and a local function, and
one file per check (external data paths, custom domains, graph errors,
sizes, truncation)."""

import os
import struct
import sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def varint(n):
    n &= (1 << 64) - 1
    b = b""
    while True:
        x = n & 0x7F
        n >>= 7
        if n:
            b += bytes([x | 0x80])
        else:
            return b + bytes([x])


def key(field, wire):
    return varint(field << 3 | wire)


def vi(field, n):           # varint field
    return key(field, 0) + varint(n)


def ld(field, payload):      # length-delimited field
    if isinstance(payload, str):
        payload = payload.encode()
    return key(field, 2) + varint(len(payload)) + payload


def f32(field, x):
    return key(field, 5) + struct.pack("<f", x)


FLOAT, INT64 = 1, 7


def tensor_type(elem, dims):
    shape = b"".join(ld(1, vi(1, d) if isinstance(d, int) else ld(2, d))
                     for d in dims)
    return ld(1, vi(1, elem) + ld(2, shape))


def value_info(name, elem=FLOAT, dims=(1, 4)):
    return ld(1, name) + ld(2, tensor_type(elem, dims))


def tensor(name, dims, dtype=FLOAT, raw=None, floats=None, external=None):
    t = b"".join(vi(1, d) for d in dims) + vi(2, dtype) + ld(8, name)
    if raw is not None:
        t += ld(9, raw)
    if floats is not None:
        t += ld(4, struct.pack(f"<{len(floats)}f", *floats))
    if external is not None:
        for k, v in external.items():
            t += ld(13, ld(1, k) + ld(2, str(v)))
        t += vi(14, 1)
    return t


def attr_i(name, i):
    return ld(1, name) + vi(20, 2) + vi(3, i)


def attr_f(name, x):
    return ld(1, name) + vi(20, 1) + f32(2, x)


def attr_g(name, graph):
    return ld(1, name) + vi(20, 5) + ld(6, graph)


def node(op, inputs, outputs, name="", domain="", attrs=()):
    n = b"".join(ld(1, i) for i in inputs) + b"".join(ld(2, o) for o in outputs)
    if name:
        n += ld(3, name)
    n += ld(4, op)
    for a in attrs:
        n += ld(5, a)
    if domain:
        n += ld(7, domain)
    return n


def graph(name, nodes, inputs=(), outputs=(), inits=()):
    g = b"".join(ld(1, n) for n in nodes) + ld(2, name)
    g += b"".join(ld(5, t) for t in inits)
    g += b"".join(ld(11, v) for v in inputs)
    g += b"".join(ld(12, v) for v in outputs)
    return g


def model(g, opsets=(("", 17),), functions=(), metadata=(), ir=9):
    m = vi(1, ir) + ld(2, "kraftwerk-test") + ld(3, "1.0")
    m += ld(7, g)
    for dom, v in opsets:
        m += ld(8, (ld(1, dom) if dom else b"") + vi(2, v))
    for k, v in metadata:
        m += ld(14, ld(1, k) + ld(2, v))
    for f in functions:
        m += ld(25, f)
    return m


def write(name, data):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)


W = tensor("W", [4, 3], raw=struct.pack("<12f", *range(12)))
B = tensor("B", [3], floats=[0.5, -0.5, 1.0])
then_g = graph("then", [node("Identity", ["z"], ["t_out"])],
               outputs=[value_info("t_out", dims=(1, 3))])
else_g = graph("else", [node("Neg", ["z"], ["e_out"])],
               outputs=[value_info("e_out", dims=(1, 3))])
GOOD = graph("main", [
    node("MatMul", ["x", "W"], ["h"], name="mm"),
    node("Add", ["h", "B"], ["y"]),
    node("Relu", ["y"], ["z"]),
    node("ReduceSum", ["z"], ["s"], attrs=[attr_i("keepdims", 0)]),
    node("Greater", ["s", "zero"], ["cond"]),
    node("If", ["cond"], ["r"], name="branch",
         attrs=[attr_g("then_branch", then_g), attr_g("else_branch", else_g)]),
    node("MyScale", ["r"], ["out"], domain="local"),
], inputs=[value_info("x", dims=("batch", 4))],
   outputs=[value_info("out", dims=("batch", 3))],
   inits=[W, B, tensor("zero", [], raw=struct.pack("<f", 0))])
# A local function: MyScale(a) = Mul(a, 2) via a Constant.
FN = ld(1, "MyScale") + ld(4, "a") + ld(5, "b") + \
    ld(7, node("Constant", [], ["two"], attrs=[ld(1, "value_float") + vi(20, 1) + f32(2, 2.0)])) + \
    ld(7, node("Mul", ["a", "two"], ["b"])) + \
    ld(9, vi(2, 17)) + ld(10, "local")
write("good.onnx", model(GOOD, opsets=(("", 17), ("local", 1)), functions=[FN],
                         metadata=[("author", "test")]))

# External data: inside the model's directory, absolute, and with "..".
EXT = graph("ext", [node("Add", ["x", "a"], ["y"]), node("Add", ["y", "b"], ["z"]),
                    node("Add", ["z", "c"], ["out"])],
            inputs=[value_info("x", dims=(4,))], outputs=[value_info("out", dims=(4,))],
            inits=[tensor("a", [4], external={"location": "weights.bin", "offset": 0, "length": 16}),
                   tensor("b", [4], external={"location": "../../../../etc/passwd", "offset": 0, "length": 16}),
                   tensor("c", [4], external={"location": "/etc/shadow", "length": 12})])
write("external.onnx", model(EXT))

# Custom operator domains.
CUSTOM = graph("custom", [node("Backdoor", ["x"], ["y"], domain="com.evil"),
                          node("PyReverse", ["y"], ["z"], domain="ai.onnx.contrib"),
                          node("Gelu", ["z"], ["out"], domain="com.microsoft")],
               inputs=[value_info("x")], outputs=[value_info("out")])
write("custom.onnx", model(CUSTOM, opsets=(("", 17), ("com.evil", 1),
                                           ("ai.onnx.contrib", 1), ("com.microsoft", 1))))

# Graph errors: an undefined input, a node before the one computing its
# input, an output produced twice, a graph output never produced, raw data
# of the wrong size, a domain without an opset import.
BAD = graph("bad", [node("Relu", ["later"], ["a"]),
                    node("Abs", ["x"], ["later"]),
                    node("Add", ["a", "ghost"], ["b"]),
                    node("Neg", ["b"], ["b"]),
                    node("Gelu", ["b"], ["c"], domain="com.microsoft")],
            inputs=[value_info("x")], outputs=[value_info("missing")],
            inits=[tensor("short", [2, 2], raw=b"\0" * 12)])
write("graph-errors.onnx", model(BAD))

# Cut in the middle of the graph.
good = open(os.path.join(out, "good.onnx"), "rb").read()
write("truncated.onnx", good[: len(good) // 2])
