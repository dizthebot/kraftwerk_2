# -*- Python -*-
import os
import sys

import lit.formats
from lit.llvm import llvm_config

config.name = "KRAFTWERK"
config.test_format = lit.formats.ShTest()
config.suffixes = [".mlir", ".test"]
config.test_source_root = os.path.dirname(__file__)
config.test_exec_root = os.path.join(config.kraftwerk_obj_root, "test")
config.excludes = ["Inputs", "CMakeLists.txt", "lit.cfg.py", "lit.site.cfg.py"]

llvm_config.with_system_environment(["HOME", "TMP", "TEMP"])
llvm_config.use_default_substitutions()

tool_dirs = [os.path.join(config.kraftwerk_obj_root, "bin"), config.llvm_tools_dir]
llvm_config.with_environment("PATH", config.llvm_tools_dir, append_path=True)
llvm_config.add_tool_substitutions(["kraftwerk-opt", "kraftwerk-flagcheck", "kraftwerk-lift", "kraftwerk-difftest", "kraftwerk-server", "kraftwerk-dex", "kraftwerk-java", "kraftwerk-js", "kraftwerk-wasm", "kraftwerk-model", "kraftwerk-ir2c", "kraftwerk-extract", "kraftwerk-clr"], tool_dirs)

# Android/JVM tools for the DEX tests: javac, d8 and dexdump from the SDK
# build tools ($ANDROID_HOME or ~/Android/Sdk), java and the JNI headers.
import glob, shutil
def find_build_tool(name):
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
             os.path.join(os.environ.get("HOME", ""), "Android", "Sdk")]
    for r in roots:
        if not r:
            continue
        hits = sorted(glob.glob(os.path.join(r, "build-tools", "*", name)))
        if hits:
            return hits[-1]
    return shutil.which(name)
d8 = find_build_tool("d8")
dexdump = find_build_tool("dexdump")
if d8 and dexdump and shutil.which("javac"):
    config.available_features.add("dex-tools")
    config.substitutions.append(("%d8", d8))
    config.substitutions.append(("%dexdump", dexdump))
config.substitutions.append(("%python", sys.executable))
# ML model tests: NumPy writes the .npy/.npz inputs.
import subprocess as _sp
if _sp.run([sys.executable, "-c", "import numpy"], capture_output=True).returncode == 0:
    config.available_features.add("numpy")
# Chat templates are cross-checked against jinja2's parser.
if _sp.run([sys.executable, "-c", "import jinja2"], capture_output=True).returncode == 0:
    config.available_features.add("jinja2")
# Project databases next to the test files (%t.kraftwerk.db), never in the
# user's per-user project directory.
config.environment["KRAFTWERK_PROJECT_DIR"] = "beside"
# Lean verification (--lean) runs Lean 4 when a toolchain works.
import shutil as _sh
_lean = _sh.which("lean")
if _lean and _sp.run([_lean, "--version"], capture_output=True).returncode == 0:
    config.available_features.add("lean")
# Python bytecode disassembly is checked against dis of the Python whose
# opcode table is built in (lib/ML/PyOpcodes314.inc).
if sys.version_info[:2] == (3, 14):
    config.available_features.add("python314")
# The JavaScript parser is checked against Babel (node and the Studio's
# web/node_modules/@babel/parser).
repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Studio's pages run in a Chromium without a display (any of these) with the
# built web UI (npm run build).
studio_browser = next(filter(None, map(shutil.which, ["chromium", "google-chrome-stable", "google-chrome"])),
                      next(iter(sorted(glob.glob("/usr/bin/electron[0-9]*"))), None))
if studio_browser and shutil.which("node") and os.path.exists(os.path.join(repo_root, "web", "dist", "index.html")):
    config.available_features.add("studio-browser")
    config.substitutions.append(("%studio-browser", studio_browser))
    config.substitutions.append(("%studio-web", os.path.join(repo_root, "web", "dist")))
babel_parser = os.path.join(repo_root, "web", "node_modules", "@babel", "parser")
if shutil.which("node"):
    config.available_features.add("node")
if shutil.which("node") and os.path.isdir(babel_parser):
    config.available_features.add("babel")
    config.substitutions.append(("%js-oracle", "node " + os.path.join(repo_root, "utils", "js-oracle.mjs")))
# Mach-O tests build their inputs with clang and ld64.lld (no Apple SDK).
if shutil.which("clang") and shutil.which("ld64.lld"):
    config.available_features.add("macho-tools")
# dSYM bundles for the debug info tests.
if shutil.which("dsymutil"):
    config.available_features.add("dsymutil")
# WebAssembly tests compile C inputs with clang --target=wasm32 + wasm-ld.
if shutil.which("clang") and shutil.which("wasm-ld"):
    config.available_features.add("wasm-tools")
    config.substitutions.append(
        ("%clang-wasm", "clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-all"))
config.substitutions.append(("%wasm-difftest", os.path.join(repo_root, "utils", "kraftwerk-wasm-difftest")))
# .NET tests build their assemblies with the SDK (`dotnet --list-sdks` lists one).
def have_dotnet_sdk():
    import subprocess
    if not shutil.which("dotnet"):
        return False
    r = subprocess.run(["dotnet", "--list-sdks"], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() != ""

if have_dotnet_sdk():
    config.available_features.add("dotnet-sdk")
if shutil.which("java") and shutil.which("javac") and shutil.which("clang"):
    config.available_features.add("jvm")
android_jars = sorted(glob.glob(os.path.join(os.environ.get("HOME", ""), "Android", "Sdk", "platforms", "android-*", "android.jar")))
if android_jars:
    config.available_features.add("android-jar")
    config.substitutions.append(("%android_jar", android_jars[-1]))
config.substitutions.append(("%jvm-difftest", os.path.join(os.path.dirname(__file__), "..", "utils", "kraftwerk-jvm-difftest")))
llvm_config.with_system_environment(["ANDROID_HOME", "ANDROID_SDK_ROOT"])
# Tests do not read or write the user's proof cache (~/.cache/kraftwerk);
# test/Lift/proof-cache.test sets its own file.
config.environment["KRAFTWERK_PROOF_CACHE"] = "off"
# No network from tests (CVE matching fetches advisories, patches, headers).
config.environment["KRAFTWERK_OFFLINE"] = "1"

# Most tests check lifts against Unicorn (kraftwerk-difftest,
# kraftwerk-flagcheck); a build without it (-DKRAFTWERK_WITH_UNICORN=OFF, the
# release configuration) does not run the suite.
if not getattr(config, "kraftwerk_have_unicorn", True):
    lit_config.note("built without Unicorn: the regression tests need it")
    config.unsupported = True

if getattr(config, "kraftwerk_have_simba", False):
    config.available_features.add("simba")
# ARMv7 front end (an LLVM with the ARM target).
if getattr(config, "kraftwerk_have_arm", False):
    config.available_features.add("arm")
# RISC-V front end (an LLVM with the RISCV target).
if getattr(config, "kraftwerk_have_riscv", False):
    config.available_features.add("riscv")

# The difftest runs VEX code on this CPU (Unicorn cannot execute it).
def host_cpu_flags():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("flags"):
                    return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()

if {"avx2", "fma"} <= host_cpu_flags():
    config.available_features.add("host-avx2")

# AArch64 test programs: clang cross-compiles them without a sysroot
# (-nostdlib -static, linked with lld).
def can_cross_aarch64():
    import subprocess, tempfile
    if not shutil.which("clang") or not shutil.which("ld.lld"):
        return False
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "t.c")
        with open(src, "w") as f:
            f.write("long f(long x){return x+1;}\n")
        r = subprocess.run(["clang", "--target=aarch64-linux-gnu", "-O2",
                            "-nostdlib", "-static", "-fuse-ld=lld",
                            "-Wl,-e,0", src, "-o", os.path.join(d, "t")],
                           capture_output=True)
        return r.returncode == 0

if can_cross_aarch64():
    config.available_features.add("aarch64-cross")
    config.substitutions.append(
        ("%clang-a64", "clang --target=aarch64-linux-gnu -O2 -fno-vectorize "
         "-fno-slp-vectorize -fno-stack-protector -nostdlib -static "
         "-fuse-ld=lld -Wl,-e,0 -fno-asynchronous-unwind-tables"))
    config.substitutions.append(
        ("%clang-neon", "clang --target=aarch64-linux-gnu -O3 -ffreestanding "
         "-fno-stack-protector -nostdlib -static -fuse-ld=lld -Wl,-e,0 "
         "-fno-asynchronous-unwind-tables"))

# RISC-V test programs: clang cross-compiles them for rv64gc without a
# sysroot, as for AArch64.
def can_cross_riscv():
    import subprocess, tempfile
    if not shutil.which("clang") or not shutil.which("ld.lld"):
        return False
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "t.c")
        with open(src, "w") as f:
            f.write("long f(long x){return x+1;}\n")
        r = subprocess.run(["clang", "--target=riscv64-linux-gnu",
                            "-march=rv64gc", "-O2", "-nostdlib", "-static",
                            "-fuse-ld=lld", "-Wl,-e,0", src, "-o",
                            os.path.join(d, "t")], capture_output=True)
        return r.returncode == 0

if can_cross_riscv():
    config.available_features.add("riscv-cross")
    config.substitutions.append(
        ("%clang-rv64", "clang --target=riscv64-linux-gnu -march=rv64gc -O2 "
         "-fno-vectorize -fno-slp-vectorize -fno-stack-protector -nostdlib "
         "-static -fuse-ld=lld -Wl,-e,0 -fno-asynchronous-unwind-tables"))
    # RVV 1.0: clang's loop vectorizer on (scalable vectors).
    config.substitutions.append(
        ("%clang-rvv", "clang --target=riscv64-linux-gnu -march=rv64gcv -O2 "
         "-fno-stack-protector -nostdlib -static -fuse-ld=lld -Wl,-e,0 "
         "-fno-asynchronous-unwind-tables"))
    # RV32 (ILP32D); -march is left to the test (rv32gc, + Zb*).
    config.substitutions.append(
        ("%clang-rv32", "clang --target=riscv32-linux-gnu -O2 -fno-math-errno "
         "-fno-vectorize -fno-slp-vectorize -fno-stack-protector -nostdlib "
         "-static -fuse-ld=lld -Wl,-e,0 -fno-asynchronous-unwind-tables"))

# eBPF test programs: clang compiles them directly to ET_REL ELF objects.
def can_cross_bpf():
    import subprocess, tempfile
    if not shutil.which("clang"):
        return False
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "t.c")
        with open(src, "w") as f:
            f.write("unsigned long f(unsigned long x){return x+1;}\n")
        r = subprocess.run(["clang", "--target=bpf", "-O2", "-c",
                            src, "-o", os.path.join(d, "t.o")],
                           capture_output=True)
        return r.returncode == 0

if can_cross_bpf():
    config.available_features.add("bpf-cross")
    config.substitutions.append(("%clang-bpf-v4", "clang --target=bpf -mcpu=v4 -O2 -g -c"))
    config.substitutions.append(("%clang-bpfeb", "clang --target=bpfeb -mcpu=v4 -O2 -g -c"))
    config.substitutions.append(("%clang-bpf", "clang --target=bpf -mcpu=v3 -O2 -g -c"))

# Android NDK (Bionic, dynamic executables with PLT stubs).
ndk_clangs = sorted(glob.glob(os.path.join(os.environ.get("HOME", ""), "Android", "Sdk", "ndk", "*", "toolchains", "llvm", "prebuilt", "linux-x86_64", "bin", "aarch64-linux-android3[0-9]-clang")))
if ndk_clangs:
    config.available_features.add("ndk")
    config.substitutions.append(("%ndk-clang", ndk_clangs[-1]))
    config.substitutions.append(("%ndk-strip", os.path.join(os.path.dirname(ndk_clangs[-1]), "llvm-strip")))
ndk_rv_clangs = sorted(glob.glob(os.path.join(os.environ.get("HOME", ""), "Android", "Sdk", "ndk", "*", "toolchains", "llvm", "prebuilt", "linux-x86_64", "bin", "riscv64-linux-android3[5-9]-clang")))
if ndk_rv_clangs:
    config.available_features.add("ndk-riscv")
    config.substitutions.append(("%ndk-rv-clang", ndk_rv_clangs[-1]))

# qemu-aarch64 (user mode): a second reference where Unicorn's QEMU 5 is
# wrong.
if shutil.which("qemu-aarch64"):
    config.available_features.add("qemu-aarch64")
if shutil.which("qemu-riscv64"):
    config.available_features.add("qemu-riscv64")
if shutil.which("qemu-riscv32"):
    config.available_features.add("qemu-riscv32")

# Plain clang for tests that spell it %clang. Appended last: lit applies
# substitutions in order, so the longer %clang-a64, %clang-neon, ... above
# are replaced first.
config.substitutions.append(("%clang", "clang"))
# Some tests spell the tools %kraftwerk_server, %kraftwerk_clr.
bin_dir = os.path.join(config.kraftwerk_obj_root, "bin")
config.substitutions.append(("%kraftwerk_server", os.path.join(bin_dir, "kraftwerk-server")))
config.substitutions.append(("%kraftwerk_clr", os.path.join(bin_dir, "kraftwerk-clr")))
