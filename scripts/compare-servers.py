#!/usr/bin/env python3
"""Do two kraftwerk-servers give the same results? Opens each file on both,
lifts functions with the same options and compares every view byte for byte.
For ports to another platform: this machine's server against the phone's.

  compare-servers.py [--functions N] [--mba] URL_A URL_B FILE...

A URL is http://127.0.0.1:PORT, or .../?token=TOKEN for a server that asks
for one. The phone's port through `adb forward tcp:PORT tcp:PORT` (the same
number on both sides: the server checks the Host header). Uses a fresh name
per run for each file, so no stored lift answers. Exit code 1 if anything
differs."""

import argparse
import difflib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# What may differ: times, and paths of the uploaded copies.
SKIP = {"seconds", "elapsed", "phaseSeconds", "path", "job", "cached", "leanDir"}


class Server:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.base = f"{u.scheme}://{u.netloc}"
        token = urllib.parse.parse_qs(u.query).get("token")
        self.headers = {"Authorization": "Bearer " + token[0]} if token else {}

    def call(self, path, body=None, raw=None, ctype="application/json"):
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data,
                                   headers={**self.headers, **({"Content-Type": ctype} if data else {})})
        try:
            with urllib.request.urlopen(r, timeout=250) as f:
                return json.loads(f.read())
        except urllib.error.HTTPError as e:
            return {"httpError": e.code, "body": e.read().decode(errors="replace")[:300]}

    def upload(self, name, data):
        b = "----kraftwerk-compare"
        head = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        return self.call("/api/upload", raw=head + data + f"\r\n--{b}--\r\n".encode(),
                         ctype=f"multipart/form-data; boundary={b}")

    def lift(self, body):
        j = self.call("/api/lift", body)
        if "job" not in j:
            return j
        while True:
            r = self.call("/api/jobs/" + j["job"])
            if r.get("done") is not False:
                return r
            time.sleep(0.05)


def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items() if k not in SKIP}
    if isinstance(v, list):
        return [clean(x) for x in v]
    return v


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--functions", type=int, default=20, help="per file, spread over it")
    ap.add_argument("--mba", action="store_true")
    o = ap.parse_args()
    servers = [Server(o.a), Server(o.b)]
    total = different = failed = 0
    spent = [0.0, 0.0]

    def compare(what, fn):
        nonlocal total, different, failed
        got = []
        for i, s in enumerate(servers):
            t = time.time()
            got.append(clean(fn(s)))
            spent[i] += time.time() - t
        total += 1
        failed += "httpError" in got[0] or got[0].get("ok") is False or bool(got[0].get("error"))
        if got[0] != got[1]:
            different += 1
            x, y = (json.dumps(g, indent=1, sort_keys=True).replace("\\n", "\n").splitlines() for g in got)
            print(f"DIFFERENT {what}")
            print("\n".join(list(difflib.unified_diff(x, y, "A", "B", lineterm="", n=1))[:14]))
        return got[0]

    for path in o.files:
        data = open(path, "rb").read()
        name = f"{int(time.time())}-{os.path.basename(path)}"
        opened = [s.upload(name, data) for s in servers]
        kinds = [(r.get("session") or r).get("kind") for r in opened]
        if any("httpError" in r for r in opened) or kinds[0] != kinds[1]:
            print(f"OPEN {path}: {opened[0] if 'httpError' in opened[0] else opened[1]}")
            different += 1
            continue
        before = total, different
        if kinds[0] == "dex":
            for c in servers[0].call("/api/dex/classes"):
                for m in c["m"]:
                    if not m[3]:
                        continue
                    sym = urllib.parse.quote(f"{c['d']}->{m[0]}{m[1]}")
                    for view in ("java", "smali", "jir", "jni", "llvm", "llvm-opt"):
                        for deobf in (0, 1):
                            compare(f"{path} {sym} {view} {deobf}", lambda s: s.call(
                                f"/api/dex/view?sym={sym}&view={view}&deobf={deobf}"))
        else:
            fns = servers[0].call("/api/functions")
            compare(f"{path} functions", lambda s: {"v": s.call("/api/functions")})
            step = max(1, len(fns) // o.functions)
            for f in fns[::step][: o.functions]:
                addr = f["addr"] if isinstance(f, dict) else f[0]
                abi = (opened[0].get("session") or opened[0]).get("abi") or "sysv"
                body = {"addr": addr, "abi": abi, "resolve": True, "mba": o.mba, "optimize": True,
                        "optLevel": 2, "returns": "rax", "calleeArity": True}
                compare(f"{path} {addr}", lambda s: s.lift(body))
                compare(f"{path} {addr} cfg", lambda s: s.call("/api/cfg?addr=" + addr))
                compare(f"{path} {addr} disasm", lambda s: {"v": s.call(f"/api/disasm?addr={addr}&count=60")})
        print(f"{os.path.basename(path)} ({kinds[0] or 'native'}): {total - before[0]} compared, "
              f"{different - before[1]} different")
    print(f"{total} compared, {different} different, {failed} are errors on both or on A; "
          f"A {spent[0]:.1f} s, B {spent[1]:.1f} s")
    return different != 0


if __name__ == "__main__":
    sys.exit(main())
