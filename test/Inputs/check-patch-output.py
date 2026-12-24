#!/usr/bin/env python3
"""Helper for test/Service/patch-output.test."""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

server_bin, tmp = sys.argv[1:3]
env = dict(os.environ, HOME=tmp, KRAFTWERK_PROJECT_DIR=tmp + "/projects")
p = subprocess.Popen([server_bin, "--port=0", tmp + "/prog.exe"], env=env, stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, text=True)
url = next(m.group(0) for m in (re.search(r"http://127\.0\.0\.1:\d+", l) for l in p.stdout) if m)


def get(path, body=None):
    r = urllib.request.Request(url + path, headers={"Content-Type": "application/json"},
                               data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r, timeout=60) as a:
            return a.status, a.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def ok(name, cond, what=""):
    print(name, "OK" if cond else f"FAILED: {what}")


try:
    s, b = get("/api/patch/output")
    ok("NOTHING BUILT", s == 404, (s, b))
    idle = {"what": "", "percent": -1}
    ok("IDLE", json.loads(get("/api/activity")[1]) == idle)
    functions = [f[0] for f in json.loads(get("/api/functions")[1])]
    get("/api/patch", {"functions": functions, "verify": False})
    a = json.loads(get("/api/activity")[1])
    ok("ACTIVITY", a["what"] == "Building the patched binary", a)
    for _ in range(300):
        r = json.loads(get("/api/patch")[1])
        if not r["running"]:
            break
        time.sleep(0.1)
    s, b = get("/api/patch/output")
    ok("PATCHED BINARY", r["result"]["ok"] and s == 200 and b == open(r["result"]["output"], "rb").read(), (s, r))
    ok("IDLE AGAIN", json.loads(get("/api/activity")[1]) == idle)
finally:
    p.kill()
