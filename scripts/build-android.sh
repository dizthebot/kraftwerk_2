#!/usr/bin/env bash
# Builds Kraftwerk Studio for Android (arm64): the engine as
# libkraftwerk.so with everything it needs linked in, and the app (android/).
#
#   scripts/build-android.sh [options]
#
#   --native DIR    a Kraftwerk build for this machine; its kraftwerk-tblgen
#                   is used (default: build)
#   --llvm-native DIR  bin/ of an LLVM/MLIR 23.1.6 build for this machine, for
#                   its tblgen tools (default: next to the native build's LLVM)
#   --llvm-src DIR  LLVM 23.1.6 sources (default: deps/llvm-project, cloned
#                   if missing)
#   --simba DIR     SiMBA++ checkout; default: deps/simba, cloned if missing
#   --ndk DIR       default: $ANDROID_NDK_HOME, else the newest in
#                   $ANDROID_HOME/ndk (~/Android/Sdk)
#   --step NAME     only this step: llvm, z3, sqlite, engine, tools, web,
#                   app (tools: kraftwerk-lift and kraftwerk-server as
#                   executables, for comparing with this machine's)
#   --release       the release app instead of the debug one; signed if
#                   KRAFTWERK_KEYSTORE names a keystore (with
#                   KRAFTWERK_KEYSTORE_PASSWORD, KRAFTWERK_KEY_ALIAS and, if it
#                   differs, KRAFTWERK_KEY_PASSWORD)
#   --jobs N        parallel jobs (default: all cores)
#
# Everything is kept in deps/android/ and build-android/; an interrupted
# build goes on where it stopped. The APK:
# android/app/build/outputs/apk/debug/app-debug.apk
set -euo pipefail

LLVM_TAG=llvmorg-23.1.6
Z3_TAG=z3-4.16.0
SQLITE_URL=https://sqlite.org/2026/sqlite-amalgamation-3550000.zip
SQLITE_SHA3=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
SIMBA_REPO=https://github.com/pgarba/SiMBA-.git
ABI=arm64-v8a
API=31

root=$(cd "$(dirname "$0")/.." && pwd)
deps=$root/deps/android
build=$root/build-android
native=$root/build
llvm_native=""
llvm_src=""
simba=""
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
ndk=${ANDROID_NDK_HOME:-}
only=""
variant=debug
jobs=$(nproc)

while [ $# -gt 0 ]; do
  case $1 in
  --native) native=$(realpath -m "$2"); shift ;;
  --llvm-native) llvm_native=$(realpath -m "$2"); shift ;;
  --llvm-src) llvm_src=$(realpath -m "$2"); shift ;;
  --simba) simba=$(realpath -m "$2"); shift ;;
  --ndk) ndk=$(realpath -m "$2"); shift ;;
  --step) only=$2; shift ;;
  --release) variant=release ;;
  --jobs) jobs=$2; shift ;;
  -h | --help) sed -n '2,31p' "$0"; exit 0 ;;
  *) echo "unknown option $1 (--help)" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$ndk" ]; then ndk=$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1); fi
[ -f "$ndk/build/cmake/android.toolchain.cmake" ] || { echo "no NDK (--ndk)" >&2; exit 1; }
[ -x "$native/bin/kraftwerk-tblgen" ] || { echo "no $native/bin/kraftwerk-tblgen: build Kraftwerk for this machine first (--native)" >&2; exit 1; }
if [ -z "$llvm_native" ]; then
  mlir_dir=$(sed -n 's/^MLIR_DIR:[A-Z]*=//p' "$native/CMakeCache.txt")
  llvm_native=$(realpath -m "$mlir_dir/../../../bin")
fi

step() { printf '\n==> %s\n' "$*"; }
want() { [ -z "$only" ] || [ "$only" = "$1" ]; }
mkdir -p "$deps"

# Assertions keep the names of their source files: without this machine's
# directories.
if [ -z "$simba" ] && { want engine || want tools; }; then simba=$root/deps/simba; fi
map="-ffile-prefix-map=$root/=/kraftwerk/"
[ -z "$simba" ] || map+=" -ffile-prefix-map=$simba/=/simba/"
[ -z "$llvm_src" ] || map+=" -ffile-prefix-map=$llvm_src/=/llvm/"

cross=(-G Ninja
  -DCMAKE_C_FLAGS="$map" -DCMAKE_CXX_FLAGS="$map"
  -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake"
  -DANDROID_ABI=$ABI -DANDROID_PLATFORM=android-$API -DANDROID_STL=c++_static
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  # The dependencies are outside the NDK's sysroot.
  -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=BOTH)

if want llvm && [ ! -f "$deps/llvm-install/lib/cmake/mlir/MLIRConfig.cmake" ]; then
  step "LLVM/MLIR $LLVM_TAG (once; this takes a while)"
  if [ -z "$llvm_src" ]; then
    llvm_src=$root/deps/llvm-project
    [ -d "$llvm_src" ] || git clone --depth 1 --branch $LLVM_TAG https://github.com/llvm/llvm-project.git "$llvm_src"
  fi
  [ -f "$deps/llvm-build/build.ninja" ] || cmake "${cross[@]}" -S "$llvm_src/llvm" -B "$deps/llvm-build" \
    -DCMAKE_INSTALL_PREFIX="$deps/llvm-install" \
    -DLLVM_ENABLE_PROJECTS=mlir -DLLVM_TARGETS_TO_BUILD="X86;AArch64;ARM;RISCV" \
    -DLLVM_NATIVE_TOOL_DIR="$llvm_native" -DLLVM_HOST_TRIPLE=aarch64-unknown-linux-android$API \
    -DLLVM_ENABLE_ASSERTIONS=ON -DLLVM_ENABLE_RTTI=ON \
    -DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_ZSTD=OFF -DLLVM_ENABLE_LIBXML2=OFF \
    -DLLVM_BUILD_TOOLS=OFF -DLLVM_BUILD_UTILS=OFF \
    -DLLVM_INCLUDE_TESTS=OFF -DMLIR_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF \
    -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_INCLUDE_DOCS=OFF
  cmake --build "$deps/llvm-build" -j "$jobs"
  cmake --install "$deps/llvm-build" > "$deps/llvm-install.log"
fi

if want z3 && [ ! -f "$deps/z3-install/lib/cmake/z3/Z3Config.cmake" ]; then
  step "Z3 $Z3_TAG (once)"
  [ -d "$deps/z3" ] || git clone --depth 1 --branch $Z3_TAG https://github.com/Z3Prover/z3.git "$deps/z3"
  [ -f "$deps/z3-build/build.ninja" ] || cmake "${cross[@]}" -S "$deps/z3" -B "$deps/z3-build" \
    -DCMAKE_INSTALL_PREFIX="$deps/z3-install" -DCMAKE_INSTALL_LIBDIR=lib \
    -DZ3_BUILD_LIBZ3_SHARED=OFF -DZ3_BUILD_EXECUTABLE=OFF -DZ3_BUILD_TEST_EXECUTABLES=OFF \
    -DZ3_ENABLE_EXAMPLE_TARGETS=OFF -DZ3_BUILD_DOCUMENTATION=OFF \
    -DZ3_INCLUDE_GIT_HASH=OFF -DZ3_INCLUDE_GIT_DESCRIBE=OFF
  cmake --build "$deps/z3-build" -j "$jobs"
  cmake --install "$deps/z3-build" > /dev/null
fi

if want sqlite && [ ! -f "$deps/sqlite/libsqlite3.a" ]; then
  step "SQLite"
  if [ ! -f "$deps/sqlite/sqlite3.c" ]; then
    curl -fL -o "$deps/sqlite.zip" $SQLITE_URL
    python3 -I -c 'import hashlib, sys
sys.exit(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest() != sys.argv[2])' \
      "$deps/sqlite.zip" $SQLITE_SHA3 || { echo "sqlite: wrong checksum" >&2; exit 1; }
    mkdir -p "$deps/sqlite"
    unzip -qoj "$deps/sqlite.zip" -d "$deps/sqlite"
  fi
  bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
  "$bin/aarch64-linux-android$API-clang" -O2 -fPIC -DNDEBUG -DSQLITE_THREADSAFE=1 \
    -c "$deps/sqlite/sqlite3.c" -o "$deps/sqlite/sqlite3.o"
  "$bin/llvm-ar" rcs "$deps/sqlite/libsqlite3.a" "$deps/sqlite/sqlite3.o"
fi

if want engine || want tools; then
  [ "$simba" != "$root/deps/simba" ] || [ -d "$simba" ] || git clone --depth 1 --branch main $SIMBA_REPO "$simba"
  step "Engine"
  # Zydis: cmake/Dependencies.cmake fetches it (not this machine's package).
  cmake "${cross[@]}" -S "$root" -B "$build" \
    -DMLIR_DIR="$deps/llvm-install/lib/cmake/mlir" -DLLVM_DIR="$deps/llvm-install/lib/cmake/llvm" \
    -DKRAFTWERK_NATIVE_TBLGEN="$native/bin/kraftwerk-tblgen" \
    -DKRAFTWERK_NATIVE_LLVM_BIN="$llvm_native" \
    -DKRAFTWERK_WITH_UNICORN=OFF -DKRAFTWERK_SIMBA_DIR="$simba" \
    -DZ3_DIR="$deps/z3-install/lib/cmake/z3" \
    -DCMAKE_DISABLE_FIND_PACKAGE_zydis=ON -DCMAKE_DISABLE_FIND_PACKAGE_PkgConfig=ON -DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=ON \
    -DSQLITE3_INCLUDE="$deps/sqlite" -DSQLITE3_LIBRARY="$deps/sqlite/libsqlite3.a"
  if want tools && [ -n "$only" ]; then
    cmake --build "$build" -j "$jobs" --target kraftwerk-lift kraftwerk-server kraftwerk-dex
  else
    cmake --build "$build" -j "$jobs" --target kraftwerk-android
    mkdir -p "$build/apk/jniLibs/$ABI"
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-unneeded \
      -o "$build/apk/jniLibs/$ABI/libkraftwerk.so" "$(find "$build" -name libkraftwerk.so -not -path '*/apk/*' | head -1)"
  fi
fi

if want web; then
  step "Studio frontend"
  (cd "$root/web" && { [ -d node_modules ] || npm ci; } && npm run build)
fi

if want app; then
  step "App"
  (cd "$root/android" && ANDROID_HOME="$sdk" ./gradlew --console=plain "assemble${variant^}")
  ls -l "$root/android/app/build/outputs/apk/$variant/"*.apk
fi
