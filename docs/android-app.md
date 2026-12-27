# Kraftwerk Studio for Android

The whole of Studio in an app: the engine runs on the phone, nothing is
uploaded and no PC is needed.

```
MainActivity (WebView)  ──HTTP 127.0.0.1──▶  EngineService (process ":engine")
  the web UI from web/                         libkraftwerk.so: kraftwerk-server
                                               with LLVM, Z3, SiMBA, SQLite, Zydis
```

- **The engine is a library, not an executable** (Android restricts running
  files an app brings along): `kraftwerkServerMain`
  (`tools/kraftwerk-server/ServerMain.h`), called through JNI
  (`AndroidEngine.cpp`) on a thread of a process of its own. A crash on a
  hostile file ends that process; the app binds again and loads the page. (Left
  to Android, the second crash means a wait of 30 minutes.) After the fourth
  crash in a minute it stops and says so.
- **Token**: any app may connect to 127.0.0.1, so the server asks for one
  (`docs/security.md`, 2). New at every start, given to the activity over the
  service binding.
- **Port**: 8765 if free, then the same one every time: the web UI keeps its
  layout per origin.
- **Files**: `HOME`, `XDG_*` and `TMPDIR` point into the app's private storage.
  Android backup and device transfer are off. `assets/share` (web UI, proof
  cache) is unpacked once per installation (`KRAFTWERK_SHARE_DIR`).
- **Stacks**: Android gives threads 1 MB, Linux 8 MB; `AndroidEngine.cpp` wraps
  `pthread_create` to give them 8 MB.
- No AndroidX or other libraries in the app. Android 12 (API 31) and later,
  arm64 only.

## Building

`scripts/build-android.sh` (`--help`). It needs the NDK, a native Kraftwerk
build (for `kraftwerk-tblgen`) and a native LLVM 23.1.6 build with
`mlir-tblgen`. On this machine:

```
scripts/build-android.sh --llvm-native ~/llvm/23.1.6/build-full/bin \
  --llvm-src ~/llvm/23.1.6/src --simba ~/github/simba-core
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

The dependencies are in `deps/android/` (built once), the engine in
`build-android/`. The debug app is `com.kraftwerk.studio.dev`; its log:
`adb logcat -s kraftwerk`.

**Same results as the PC:** `scripts/compare-servers.py` opens files on two
servers and compares functions, lifts (every view), graphs, listings and DEX
views byte for byte. The phone's port through `adb forward tcp:8765 tcp:8765`,
its token from the WebView's cookie (debug builds can be inspected through
devtools). Compare against `build-full` (the same architectures).

Release: `--release` builds `com.kraftwerk.studio`, signed with the keystore in
`$KRAFTWERK_KEYSTORE` (`--help` has the other variables), else unsigned (no
phone installs that). Source paths of the build machine are mapped away
(`-ffile-prefix-map`; dependencies built before 2026-12-24 have to be built
again). `.github/workflows/release.yml` has the job `android`; it signs with the
secrets named there. **The job is off** (`if: false`, 2026-12-27): the app is for
testing only and no part of a release.

## Opening files

- **Open dialog**: a file (the system's picker, uploaded by the page) or an
  installed app (`AppsDialog.kt`: apps with a launcher icon, through `<queries>`;
  no `QUERY_ALL_PACKAGES`). The page asks for it with a `kraftwerk-app://` link,
  which `MainActivity` answers and never loads.
- **Share / Open with**: `content:` URIs only (a `file:` URI could name this
  app's own files); the name is reduced to a plain file name.
- All of them are streamed to `/api/upload` (`Upload.kt`), which stores a file
  under a hash of its content: the same file finds its project again. The copies
  are in the cache directory, which Android empties when space is short; the
  projects are not.
- **Split apps** become a bundle (`.apks`: a zip of the APKs, stored). The engine
  opens bundles of any origin (`.apks`, `.xapk`, `.apkm`): DEX code of every
  split, native libraries as `split_config.arm64_v8a.apk!/lib/arm64-v8a/x.so`
  (`dex::forEachApk`; `test/Service/apk-bundle.test`).
- **After the engine ended** (a crash, or Android needed the memory) the page
  opens the last file again; if that stops the engine within 20 s, not a third
  time (`reopenLast` in `web/src/App.tsx`; `test/Service/phone-ui.test`).
- **Saving** (patched binary, exported IR): Android's "Save to" (`web/src/save.ts`).

## Long jobs

The system freezes an app in the background, and the engine with it.
`kraftwerkServerActivity` (`GET /api/activity`) says what runs; `EngineService`
sends changes to its clients once a second. A job of more than 3 s, or one that
runs when the app leaves the screen, starts `JobsService`: a foreground service
(type `specialUse`) with a notification showing the progress and a wake lock (12
hours at most). It ends with the job or the engine. The permission for
notifications is asked for once, at the first long job; without it the job runs
all the same.

## Network

The engine has no TLS of its own and a phone has no curl: HTTPS requests (agent,
CVE lookup, debug info downloads) go through `service::hostHttps` to
`Engine.https`, which uses the system's TLS and certificates. Nothing is sent
unless the user sets an agent endpoint or asks for a lookup or download.

## Status (2026-12-24)

All three steps are built. Checked:

- **Engine on a Galaxy Z Fold7** (Android 16): 1156 comparisons with the PC, 0
  different (x86-64, i386, AArch64, ARMv7, RISC-V 64/32; ELF, PE, Mach-O; DEX,
  APK; also with MBA), in about 1.5 times the PC's time. APK 57 MB (release 53
  MB). Memory of the engine: about 0.2 GB for small files, 0.95 GB with a 119 MB
  library open.
- **On an emulator** (Android 16, x86-64 translating arm64): installed apps, a
  split app and a library in it, share and "Open with" with the app closed and
  open, a broken bundle, a refused `file:` URI, crash and reopening, saving, a
  60 s "Lift all" with the screen off, an engine crash during a job, HTTPS (an
  untrusted certificate, streaming, stop), airplane mode, folded and unfolded
  size, typing with the keyboard, the release build with a test key.
- **Tests on the PC**: `phone-ui`, `apk-bundle`, `patch-output`, `api-token`,
  `stable-output` in `test/Service`.

Not checked: real fingers and folding on the Z Fold7; JavaScript, WebAssembly,
.NET and model files in the phone layout; long jobs under Samsung's battery
management (it is stricter than stock Android).

Before publishing: the final application id (it cannot change afterwards), a
signing key kept safe (updates need the same one), the licence texts of the
libraries in the app (the desktop packages have none either), and for Google
Play a declaration for the `specialUse` service.

Not in the app: emulation and the PE loader (Unicorn is GPL, as in the
releases), so patches are not verified there; Lean; starting a local
`llama-server`; memory dumps by path. Studio hides them (`features` in
`/api/state`; the engine sets `KRAFTWERK_APP`, which also gives the app's Studio
on a PC).
