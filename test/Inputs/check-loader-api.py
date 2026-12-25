#!/usr/bin/env python3
"""Helper for test/Service/loader-calls.test."""

import http.client
import json
import os
import re
import subprocess
import sys
import time

server_bin, tmp = sys.argv[1:3]
exe = tmp + "/lazy.exe"
READY = "0x140021000"


class Server:
    def __init__(self, path):
        env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, KRAFTWERK_OFFLINE="1",
                   # long_loop: half a minute at least before an attempt ends by itself.
                   KRAFTWERK_VM_EVALUATED="100000000")
        self.proc = subprocess.Popen([server_bin, "--port=0", path], env=env, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for line in self.proc.stdout:
            if m := re.search(r"http://127\.0\.0\.1:(\d+)", line):
                self.port = int(m.group(1))
                break

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.kill()
        self.proc.wait()

    def __call__(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        c.request(method, path, json.dumps(body) if body is not None else None,
                  {"Content-Type": "application/json"})
        return json.loads(c.getresponse().read())

    def run(self, *calls, **more):
        return self("POST", "/api/loader", {"stopAt": READY, "calls": list(calls), **more})

    def start(self, function, **options):
        return self("POST", "/api/lift", {"addr": function, "abi": "win64", "resolve": True,
                                          "returns": "rax", **options})

    def lift(self, function, **options):
        """The pseudo C, and whether it was a stored one."""
        job = self.start(function, **options)
        while not (r := self("GET", "/api/jobs/" + job["job"])).get("done"):
            time.sleep(0.05)
        assert r["ok"], r
        return r["pseudoC"]["text"], job.get("cached", False)


def ok(name, cond, what=None):
    if not cond:
        sys.exit(f"{name}: {what}")
    print(name, "OK")


with Server(exe) as s:
    at = {f[1]: f[0] for f in s("GET", "/api/functions")}
    use, hang = at["use"], at["hang"]
    knows = lambda text: bool(re.search(r"\^ (0x)?9\b", text) and re.search(r"\+ 5\b", text))

    # Neither piece is made yet; then both are. Each state has its own lifts.
    r = s.run()
    cold_state = r["session"]["state"]
    ok("COLD RUN", r["applied"] and r["calls"] == 0, r)
    cold, stored = s.lift(use, snapshot=True)
    ok("COLD LIFT", not stored and not knows(cold), cold)
    r = s.run(use + ":7", " use:200 ", "")
    warm_state = r["session"]["state"]
    ok("WARM RUN", r["applied"] and r["calls"] == 2 and r["session"]["loader"]["calls"] == 2 and
       warm_state != cold_state, r)
    warm, stored = s.lift(use, snapshot=True)
    ok("WARM LIFT", not stored and knows(warm), warm)

    # The same run again leaves the same state, whose lifts are stored.
    ok("SAME STATE", s.run()["session"]["state"] == cold_state)
    again = s.lift(use, snapshot=True)
    ok("STORED LIFT", again == (cold, True), (again, cold))

    # Names the user gave, also with colons in them.
    s("POST", "/api/annotate", {"addr": use, "name": "made::use"})
    r = s.run("made::use:7", "made::use:0xc8")
    ok("USER NAME", r.get("calls") == 2 and r["session"]["state"] == warm_state, r)

    # What goes wrong is said, and leaves the state as it was.
    r = s.run("nothing:1")
    ok("UNKNOWN FUNCTION", "no function 'nothing'" in r.get("error", ""), r)
    r = s("POST", "/api/loader", {"stopAt": "nowhere"})
    ok("UNKNOWN STOP", "nowhere" in r.get("error", ""), r)
    r = s.run(hang, maxInsns=100000)
    ok("NO RETURN", "did not return: instruction limit" in r.get("error", ""), r)
    ok("STATE KEPT", s("GET", "/api/state")["session"]["state"] == warm_state)
    r = s.run(use + ":7", maxInsns=5, anyway=True)
    ok("NOT REACHED", r["applied"] and not r["handedOver"] and r["calls"] == 0 and
       "were not called" in r["stopReason"], r)

    # A devirtualization that takes long ends when it is cancelled.
    job = s.start(at["long_loop"], devirtualize=True, evalLoops=False)["job"]
    time.sleep(1)
    ok("RUNS", not s("GET", "/api/jobs/" + job).get("done"), "ended")
    s("DELETE", "/api/jobs/" + job)
    began = time.time()
    while not (r := s("GET", "/api/jobs/" + job)).get("done") and time.time() < began + 60:
        time.sleep(0.05)
    ok("CANCELLED", r.get("done") and r.get("error") == "cancelled" and time.time() < began + 5,
       (time.time() - began, r))
