#!/usr/bin/env python3
"""Helper for test/Service/apk-bundle.test."""

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile

server_bin, tmp = sys.argv[1:3]
SO = open(tmp + "/libnative.so", "rb").read()


def apk(name, *entries):
    with zipfile.ZipFile(f"{tmp}/{name}", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"")
        for entry, data in entries:
            z.writestr(entry, data)
    return open(f"{tmp}/{name}", "rb").read()


base = apk("base.apk", ("classes.dex", open(tmp + "/classes.dex", "rb").read()))
feature = apk("feature.apk", ("classes.dex", open(tmp + "/feat/classes.dex", "rb").read()))
libs = apk("libs.apk", ("lib/arm64-v8a/libnative.so", SO))


def bundle(name, method, *entries):
    with zipfile.ZipFile(f"{tmp}/{name}", "w", method) as z:
        for entry, data in entries:
            z.writestr(entry, data)
    return f"{tmp}/{name}"


# base.apk is not first in the file, the splits are stored or deflated.
app = bundle("app.apks", zipfile.ZIP_STORED, ("split_feature.apk", feature), ("base.apk", base),
             ("split_config.arm64_v8a.apk", libs))
native = bundle("native.xapk", zipfile.ZIP_DEFLATED, ("manifest.json", b"{}"), ("com.x.apk", libs))
broken = bundle("broken.apks", zipfile.ZIP_STORED, ("base.apk", base), ("split_x.apk", b"nothing"))


class Server:
    def __enter__(self):
        env = dict(os.environ, HOME=tmp, KRAFTWERK_PROJECT_DIR=tmp + "/projects")
        self.p = subprocess.Popen([server_bin, "--port=0"], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
        for line in self.p.stdout:
            if m := re.search(r"http://127\.0\.0\.1:\d+", line):
                self.url = m.group(0)
                return self
        raise SystemExit("no server")

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()

    def get(self, path, body=None):
        r = urllib.request.Request(self.url + path, headers={"Content-Type": "application/json"},
                                   data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(r, timeout=60) as a:
                return json.load(a)
        except urllib.error.HTTPError as e:
            return json.load(e)


def ok(name, cond, what):
    print(name, "OK" if cond else f"FAILED: {what}")


def exported_type(s):
    out = s.get("/api/agent/tool", {"name": "lift", "arguments": {"addr": "Java_kw_jni_Native_checksum", "view": "c"}})
    return "jclass clazz, jbyteArray" in json.dumps(out), out


with Server() as s:
    r = s.get("/api/open", {"path": app})
    classes = [c.get("descriptor", c.get("d")) for c in s.get("/api/dex/classes")]
    ok("CLASSES OF ALL SPLITS", {"Lkw/jni/Native;", "LPhoneUi;"} <= set(classes) and r.get("dexFiles") == 2, (r, classes))
    entries = [x["entry"] for x in s.get("/api/dex/native-libs")]
    ok("LIBRARIES OF ALL SPLITS", entries == ["split_config.arm64_v8a.apk!/lib/arm64-v8a/libnative.so"], entries)
    lib = s.get("/api/dex/open-native", {"entry": entries[0]})
    typed, out = exported_type(s)
    ok("OPEN LIBRARY", typed and open(lib["path"], "rb").read() == SO, (lib, out))
with Server() as s:  # nothing registered yet in this process
    s.get("/api/open", {"path": lib["path"]})
    typed, out = exported_type(s)
    ok("OPEN AGAIN BY PATH", typed, out)
    r = s.get("/api/open", {"path": native})
    entries = [x["entry"] for x in s.get("/api/dex/native-libs")]
    ok("NATIVE ONLY", r.get("kind") == "dex" and entries == ["com.x.apk!/lib/arm64-v8a/libnative.so"], (r, entries))
    r = s.get("/api/open", {"path": broken})
    ok("BROKEN SPLIT", "split_x.apk" in r.get("error", ""), r)
