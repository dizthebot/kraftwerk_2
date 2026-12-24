#!/usr/bin/env python3
"""Helper for test/Service/api-token.test."""

import http.client
import os
import re
import subprocess
import sys

server_bin, tmp = sys.argv[1:3]
TOKEN = "0123456789abcdef0123456789abcdef"
os.makedirs(tmp + "/web", exist_ok=True)
with open(tmp + "/web/index.html", "w") as f:
    f.write("<p>studio</p>")


class Server:
    """A server on `port` (0: any); reads the port it prints."""

    def __init__(self, *args, port=0, token=None):
        env = {k: v for k, v in os.environ.items() if k != "KRAFTWERK_TOKEN"}
        env.update(HOME=tmp, KRAFTWERK_OFFLINE="1")
        if token:
            env["KRAFTWERK_TOKEN"] = token
        self.proc = subprocess.Popen(
            [server_bin, f"--port={port}", f"--web={tmp}/web", *args],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.url = None
        self.output = ""
        for line in self.proc.stdout:
            self.output += line
            m = re.search(r"http://127\.0\.0\.1:(\d+)(\S*)", line)
            if m:
                self.port, self.url = int(m.group(1)), m.group(2)
                break

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.kill()
        self.proc.wait()

    def request(self, path, method="GET", host=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.putrequest(method, path, skip_host=True)
        c.putheader("Host", host or f"127.0.0.1:{self.port}")
        for k, v in headers.items():
            c.putheader(k, v)
        if method == "POST":
            c.putheader("Content-Length", "0")
        c.endheaders()
        r = c.getresponse()
        r.text = r.read().decode()
        return r


with Server() as s:
    assert s.url == "", s.url
    assert s.request("/api/state").status == 200
    assert s.request("/").text == "<p>studio</p>"
    print("NO TOKEN BY DEFAULT OK")

    with Server(port=s.port) as t:
        assert t.url is None and t.proc.wait(20) == 1, t.output
        assert "cannot listen on" in t.output, t.output
    print("PORT IN USE OK")

    with Server("--port-fallback", port=s.port) as t:
        assert t.port != s.port, t.port
        # The Host check goes by the port it has, not by the one it wanted.
        assert t.request("/api/state").status == 200
        assert t.request("/api/state", host=f"127.0.0.1:{s.port}").status == 403
    print("PORT FALLBACK OK")

with Server(token=TOKEN) as s:
    assert TOKEN not in s.output, s.output  # given by the caller: not printed
    for path in ("/api/state", "/", "/index.html", "/api/fs/list"):
        r = s.request(path)
        assert r.status == 401 and "studio" not in r.text, (path, r.status)
    assert s.request("/api/open", "POST").status == 401
    print("MISSING TOKEN OK")

    cookie = f"kraftwerk_token_{s.port}"
    for wrong in ("", "x", TOKEN[:-1], TOKEN + "0", TOKEN[:-1] + "0"):
        assert s.request("/api/state", Authorization="Bearer " + wrong).status == 401
        assert s.request("/api/state", Cookie=f"{cookie}={wrong}").status == 401
        assert s.request("/?token=" + wrong).status == 401
    # The token of the server on another port of this host.
    assert s.request("/api/state", Cookie=f"kraftwerk_token_1={TOKEN}").status == 401
    print("WRONG TOKEN OK")

    assert s.request("/api/state", Authorization="Bearer " + TOKEN).status == 200
    print("BEARER OK")

    r = s.request(f"/?token={TOKEN}&theme=nord")
    assert r.status == 303 and r.getheader("Location") == "/?theme=nord", r.getheaders()
    setc = r.getheader("Set-Cookie")
    assert "HttpOnly" in setc and "SameSite=Strict" in setc, setc
    # Only the page itself takes it from the address.
    assert s.request(f"/api/state?token={TOKEN}").status == 401
    print("LOGIN OK")

    got = setc.split(";")[0]
    assert s.request("/", Cookie=got).text == "<p>studio</p>"
    assert s.request("/api/state", Cookie="a=b; " + got + "; c=d").status == 200
    print("COOKIE OK")

    # The token does not replace the other checks.
    assert s.request("/api/state", host="evil.example", Cookie=got).status == 403
    print("FOREIGN HOST OK")
    r = s.request("/api/open", "POST", Cookie=got, Origin="http://evil.example")
    assert r.status == 403, r.status
    print("FOREIGN ORIGIN OK")

with Server("--require-token") as s:
    m = re.fullmatch(r"/\?token=([0-9a-f]{64})", s.url)
    assert m, s.url
    assert s.request("/api/state").status == 401
    assert s.request("/api/state", Authorization="Bearer " + m.group(1)).status == 200
    with Server("--require-token") as t:
        assert t.url != s.url
    print("PRINTED TOKEN OK")

with Server(token="short") as s:
    assert s.url is None and s.proc.wait(20) == 1, s.output
    print("BAD TOKEN SETTING OK")
