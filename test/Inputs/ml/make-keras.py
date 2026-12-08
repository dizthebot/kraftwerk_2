#!/usr/bin/env python3
"""Keras models for the ML tests, written without Keras into the directory
argv[1]: .keras zips (Keras 3 config.json) and a legacy .h5 file (an HDF5
signature and the tf.keras model_config JSON, not a full HDF5 tree).

The Lambda functions are marshal.dumps(fn.__code__) made once with Python
3.14 and kept here, so the inputs do not depend on the Python running the
tests; one code object in the 3.8-3.10 layout is built by hand."""

import base64
import json
import os
import struct
import sys
import zipfile

out = sys.argv[1]
os.makedirs(out, exist_ok=True)

# lambda x: x * 2.0 + 1
BENIGN = '4wEAAAAAAAAAAAAAAAIAAAADAAAA8yIAAACAAFYAUgAsBQAAAAAAAAAAAABeASwAAAAAAAAAAAAAACMAKQHnAAAAAAAAAECpAKkB2gF4cwEAAAAm2gc8c3RkaW4+2gg8bGFtYmRhPnIHAAAAAwAAAHMMAAAAgACQUZgTlVeYcZZb8wAAAAA='
# lambda x: __import__('os').system('id')
EVIL = '4wEAAAAAAAAAAAAAAAMAAAADAAAA8zYAAACAAFwBAAAAAAAAAABSADQBAAAAAAAAUAMAAAAAAAAAAAAAAAAAAAAAAABSATQBAAAAAAAAIwApAtoCb3PaAmlkKQLaCl9faW1wb3J0X1/aBnN5c3RlbakB2gF4cwEAAAAm2gc8c3RkaW4+2gg8bGFtYmRhPnIJAAAABAAAAHMUAAAAgACUOphk0xMj1xMq0RMqqDTUEzDzAAAAAA=='
# lambda x: (lambda y: getattr(y, 'numpy')())(x)
NESTED = '4wEAAAAAAAAAAAAAAAMAAAADAAAA8xQAAACAAFIAFwAhAFYANAEAAAAAAAAjACkBYwEAAAAAAAAAAAAAAAQAAAATAAAA8yQAAACAAFwBAAAAAAAAAABWAFIANAIAAAAAAAAhADQAAAAAAAAAIwApAdoFbnVtcHkpAdoHZ2V0YXR0cikB2gF5cwEAAAAm2gc8c3RkaW4+2gg8bGFtYmRhPtoaPGxhbWJkYT4uPGxvY2Fscz4uPGxhbWJkYT4FAAAAcw4AAACAAKQHqAGoN9QgM9QgNfMAAAAAqQCpAdoBeHMBAAAAJnIGAAAAcgcAAAByBwAAAAUAAABzCgAAAIAA0hY1sHHUFTlyCQAAAA=='


def m_str(s):
    b = s.encode()
    return b"z" + bytes([len(b)]) + b if len(b) < 256 else b"u" + struct.pack("<I", len(b)) + b


def m_tuple(items):
    return b")" + bytes([len(items)]) + b"".join(items)


def code38(names, consts, bytecode=b"t\x00d\x01\x83\x01S\x00"):
    """A code object in the 3.8-3.10 marshal layout."""
    c = b"c" + struct.pack("<6i", 1, 0, 0, 1, 3, 67)
    c += b"s" + struct.pack("<I", len(bytecode)) + bytecode
    c += m_tuple(consts) + m_tuple([m_str(n) for n in names])
    c += m_tuple([m_str("x")]) + m_tuple([]) + m_tuple([])
    c += m_str("<stdin>") + m_str("<lambda>") + struct.pack("<i", 1)
    c += b"s" + struct.pack("<I", 2) + b"\x00\x01"
    return c


OLD = base64.b64encode(code38(["subprocess", "check_output"],
                              [b"N", m_str("whoami")])).decode()


def layer(cls, name, config=None, module="keras.layers"):
    cfg = {"name": name, "trainable": True, "dtype": "float32"}
    cfg.update(config or {})
    return {"module": module, "class_name": cls, "config": cfg,
            "registered_name": None}


def lam(name, code):
    return layer("Lambda", name, {"function": {
        "class_name": "__lambda__", "config": {"code": code, "defaults": None,
                                               "closure": None}}})


def keras_zip(path, layers, extra=None):
    config = {"module": "keras", "class_name": "Sequential",
              "config": {"name": "sequential", "layers": layers},
              "registered_name": None}
    if extra:
        config["config"].update(extra)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("metadata.json", json.dumps(
            {"keras_version": "3.8.0", "date_saved": "2026-12-08@12:00:00"}))
        z.writestr("config.json", json.dumps(config))
        z.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\0" * 64)


DENSE = layer("Dense", "dense", {"units": 4, "activation": "relu"})
keras_zip(os.path.join(out, "plain.keras"),
          [layer("InputLayer", "input", {"batch_shape": [None, 8]}), DENSE])
keras_zip(os.path.join(out, "lambda.keras"),
          [DENSE, lam("double", BENIGN), lam("unwrap", NESTED)])
keras_zip(os.path.join(out, "evil.keras"), [
    DENSE,
    lam("pwn", EVIL),
    # A function by module and name: Keras imports os and takes system.
    layer("Dense", "dense_2", {"units": 2, "activation": {
        "module": "os", "class_name": "function", "config": "system",
        "registered_name": "function"}}),
    # A class from a module outside Keras, and a custom object.
    {"module": "builtins", "class_name": "eval", "config": {"name": "x"},
     "registered_name": None},
    layer("MyLayer", "mine", module="mypkg.layers"),
    {"module": None, "class_name": "Thing", "config": {"name": "thing"},
     "registered_name": "MyPkg>Thing"},
    lam("broken", "@@not base64@@"),
])

# Legacy tf.keras HDF5: the model_config attribute's JSON in the file.
h5cfg = {"class_name": "Sequential", "config": {"name": "seq", "layers": [
    {"class_name": "Dense", "config": {"name": "d", "units": 3}},
    {"class_name": "Lambda", "config": {
        "name": "old_lambda", "function": [OLD, None, None],
        "function_type": "lambda", "output_shape": None}},
    {"class_name": "Lambda", "config": {
        "name": "by_name", "function": "check_output",
        "function_type": "function", "module": "subprocess"}},
]}, "keras_version": "2.15.0", "backend": "tensorflow"}
training = {"loss": "mse", "optimizer_config": {"class_name": "Adam"}}
blob = b"\x89HDF\r\n\x1a\n" + b"\0" * 120 + json.dumps(training).encode() + \
    b"\0" * 32 + json.dumps(h5cfg).encode() + b"\0" * 64
with open(os.path.join(out, "legacy.h5"), "wb") as f:
    f.write(blob)
with open(os.path.join(out, "weights-only.h5"), "wb") as f:
    f.write(b"\x89HDF\r\n\x1a\n" + b"\0" * 256)
