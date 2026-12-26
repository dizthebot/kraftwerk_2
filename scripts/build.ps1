<#
.SYNOPSIS
Builds Kraftwerk on Windows (x64): the Studio frontend, LLVM/MLIR (once),
SiMBA++ and the tools; optionally a release package.

.DESCRIPTION
Run from any PowerShell; the Visual Studio build environment is loaded
automatically. Needs: Visual Studio 2022 (or Build Tools) with the C++
workload and its "C++ Clang tools" component (clang-cl), CMake, Ninja
(both ship with Visual Studio), Git and Node.js. Dependencies (z3, sqlite3,
zlib; the Unicorn headers for emulation) come from vcpkg: $env:VCPKG_ROOT,
or a vcpkg cloned into deps\vcpkg.

The emulate/fuzz/snapshot/taint tools are built by default and load a
user-installed unicorn.dll at runtime (so no GPL code is shipped). Pass
-LinkUnicorn to link libunicorn instead (GPL-2.0; development only), or
-NoUnicorn to build without emulation.

.EXAMPLE
scripts\build.ps1 -Package
#>
param(
  [string]$Llvm = "",        # existing LLVM/MLIR install; default deps\llvm-install (built if missing)
  [string]$Simba = "",       # SiMBA++ checkout; default deps\simba (cloned if missing)
  [switch]$NoSimba,          # build without SiMBA++ (no MBA simplification)
  [switch]$LinkUnicorn,      # link libunicorn instead of loading it at runtime (GPL-2.0; development only)
  [switch]$Unicorn,          # deprecated alias of -LinkUnicorn
  [switch]$NoUnicorn,        # build without emulation at all
  [string]$Build = "",       # build directory (default build-release)
  [switch]$Package,          # install and package into kraftwerk-VERSION-windows-x64.zip
  [string]$Version = ""      # version in the package name (default: the CMake version)
)
$ErrorActionPreference = "Stop"
$LlvmTag = "llvmorg-23.1.6"
$SimbaRepo = "https://github.com/pgarba/SiMBA-.git"
$SimbaRef = "main"
$UnicornTag = "2.1.1"

$Root = (Resolve-Path "$PSScriptRoot\..").Path
if (-not $Llvm) { $Llvm = "$Root\deps\llvm-install" }
if (-not $Simba) { $Simba = "$Root\deps\simba" }
if (-not $Build) { $Build = "$Root\build-release" }
function Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Run { & $args[0] $args[1..($args.Count - 1)]; if ($LASTEXITCODE) { throw "failed ($LASTEXITCODE): $args" } }
function Fwd($p) { $p -replace '\\', '/' }

# vcpkg: chosen before the Visual Studio environment is loaded, since that
# points VCPKG_ROOT at VS's bundled vcpkg, which only has manifest mode (no
# `vcpkg install <ports>`). Order: $env:VCPKG_ROOT, $env:VCPKG_INSTALLATION_ROOT
# (GitHub runners: C:\vcpkg), else a clone in deps\vcpkg.
$Vcpkg = ""
foreach ($c in $env:VCPKG_ROOT, $env:VCPKG_INSTALLATION_ROOT) {
  if ($c -and ($c -notmatch '\\VC\\vcpkg\\?$') -and (Test-Path "$c\vcpkg.exe")) { $Vcpkg = $c; break }
}

# Visual Studio environment (cl/link/lib, the Windows SDK, VS's cmake/ninja).
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (-not $vs) { throw "Visual Studio 2022 with the C++ workload not found" }
  & "$vs\Common7\Tools\Launch-VsDevShell.ps1" -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
}
foreach ($t in "clang-cl", "lld-link", "cmake", "ninja", "git", "npm") {
  if (-not (Get-Command $t -ErrorAction SilentlyContinue)) { throw "missing: $t" }
}
$Compilers = @("-DCMAKE_C_COMPILER=clang-cl", "-DCMAKE_CXX_COMPILER=clang-cl", "-DCMAKE_LINKER=lld-link")

Step "Studio frontend"
Push-Location "$Root\web"
$NpmCli = Join-Path (Split-Path (Get-Command node).Source) "node_modules\npm\bin\npm-cli.js"
if (-not (Test-Path node_modules)) { Run node $NpmCli ci }
Run node $NpmCli run build
Pop-Location

Step "Dependencies (vcpkg)"
if (-not $Vcpkg) {
  $Vcpkg = "$Root\deps\vcpkg"
  if (-not (Test-Path "$Vcpkg\vcpkg.exe")) {
    if (-not (Test-Path $Vcpkg)) { Run git clone https://github.com/microsoft/vcpkg.git $Vcpkg }
    Run "$Vcpkg\bootstrap-vcpkg.bat" -disableMetrics
  }
}
$env:VCPKG_ROOT = $Vcpkg   # vcpkg.exe takes its root from here; drop VS's value
# Emulation is on by default and runtime-loaded (dlopen), so no GPL DLL ships;
# -LinkUnicorn links it (GPL; dev only); -NoUnicorn drops it entirely.
$WithUnicorn = if ($NoUnicorn) { "OFF" } else { "ON" }
$RuntimeUnicorn = if ($Unicorn -or $LinkUnicorn) { "OFF" } else { "ON" }
$Ports = @("z3", "sqlite3", "zlib")
# Only link mode needs vcpkg to build Unicorn (import lib + DLL). Runtime mode
# needs headers only, fetched from source below -- never compiling Unicorn.
if ($WithUnicorn -eq "ON" -and $RuntimeUnicorn -eq "OFF") { $Ports += "unicorn" }
Run "$Vcpkg\vcpkg.exe" install --triplet x64-windows @Ports
$Prefix = "$Vcpkg\installed\x64-windows"

if (-not (Test-Path "$Llvm\lib\cmake\mlir\MLIRConfig.cmake")) {
  Step "LLVM/MLIR $LlvmTag -> $Llvm (once; this takes a few hours)"
  $Src = "$Root\deps\llvm-project"
  if (-not (Test-Path $Src)) { Run git clone --depth 1 --branch $LlvmTag https://github.com/llvm/llvm-project.git $Src }
  Run cmake -G Ninja -S "$Src\llvm" -B "$Root\deps\llvm-build" -DCMAKE_BUILD_TYPE=Release @Compilers `
    "-DCMAKE_INSTALL_PREFIX=$(Fwd $Llvm)" -DLLVM_ENABLE_PROJECTS=mlir "-DLLVM_TARGETS_TO_BUILD=X86;AArch64;ARM;RISCV" `
    -DLLVM_ENABLE_ASSERTIONS=ON -DLLVM_ENABLE_RTTI=ON `
    -DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_ZSTD=OFF -DLLVM_ENABLE_LIBXML2=OFF `
    -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_INCLUDE_DOCS=OFF `
    -DMLIR_INCLUDE_TESTS=OFF -DLLVM_INSTALL_UTILS=ON -DLLVM_PARALLEL_LINK_JOBS=2
  Run cmake --build "$Root\deps\llvm-build"
  Run cmake --install "$Root\deps\llvm-build"
  Remove-Item -Recurse -Force "$Root\deps\llvm-build"
}

$SimbaArgs = @()
if (-not $NoSimba) {
  if (-not (Test-Path $Simba)) {
    Step "SiMBA++ -> $Simba"
    Run git clone --depth 1 --branch $SimbaRef $SimbaRepo $Simba
  }
  $SimbaArgs = @("-DKRAFTWERK_SIMBA_DIR=$(Fwd $Simba)", "-DZ3_DIR=$(Fwd "$Prefix\share\z3")")
}

# Runtime-loaded emulation needs only the Unicorn 2 headers (loaded at runtime,
# never linked or shipped). Fetch them; never build Unicorn via vcpkg.
$UnicornArgs = @()
if ($WithUnicorn -eq "ON" -and $RuntimeUnicorn -eq "ON") {
  $UH = "$Root\deps\unicorn-headers"
  if (-not (Test-Path "$UH\include\unicorn\unicorn.h")) {
    Step "Unicorn $UnicornTag headers -> $UH"
    if (Test-Path $UH) { Remove-Item -Recurse -Force $UH }
    Run git clone --depth 1 --branch $UnicornTag https://github.com/unicorn-engine/unicorn.git $UH
  }
  $UnicornArgs += "-DUNICORN_INCLUDE=$(Fwd "$UH\include")"
}

Step "Kraftwerk -> $Build"
Run cmake -G Ninja -S $Root -B $Build -DCMAKE_BUILD_TYPE=Release @Compilers `
  "-DMLIR_DIR=$(Fwd "$Llvm\lib\cmake\mlir")" "-DCMAKE_PREFIX_PATH=$(Fwd $Prefix)" `
  "-DKRAFTWERK_WITH_UNICORN=$WithUnicorn" "-DKRAFTWERK_UNICORN_RUNTIME=$RuntimeUnicorn" @UnicornArgs @SimbaArgs
Run cmake --build $Build --target kraftwerk-server kraftwerk-lift kraftwerk-dex kraftwerk-java kraftwerk-js kraftwerk-wasm kraftwerk-clr kraftwerk-model
# Copy vcpkg runtime DLLs next to the built tools so they run from $Build\bin.
# In a runtime-loaded build, unicorn.dll is supplied by the user (GPL), not us.
function Copy-RuntimeDlls($dest) {
  Get-ChildItem "$Prefix\bin\*.dll" |
    Where-Object { $RuntimeUnicorn -eq "OFF" -or $_.Name -notlike "unicorn*" } |
    Copy-Item -Destination $dest
}
Copy-RuntimeDlls "$Build\bin\"
Run "$Build\bin\kraftwerk-lift.exe" --version
Run "$Build\bin\kraftwerk-js.exe" --version
Run "$Build\bin\kraftwerk-wasm.exe" --version

if ($Package) {
  if (-not $Version) {
    $Version = (Select-String -Path "$Root\CMakeLists.txt" -Pattern 'project\(kraftwerk VERSION ([0-9.]+)').Matches[0].Groups[1].Value
  }
  $Name = "kraftwerk-$Version-windows-x64"
  Step "Package $Name"
  $Stage = "$Build\stage\$Name"
  if (Test-Path "$Build\stage") { Remove-Item -Recurse -Force "$Build\stage" }
  Run cmake --install $Build --prefix $Stage --component kraftwerk
  Copy-Item "$Root\packaging\README-release.txt" "$Stage\README.txt"
  # The DLLs the tools load (z3, sqlite3, zlib, ...) from vcpkg; never
  # unicorn.dll in a runtime-loaded build (the user installs it themselves).
  Copy-RuntimeDlls "$Stage\bin\"
  Run "$Stage\bin\kraftwerk-lift.exe" --version
  $Zip = "$Root\$Name.zip"
  if (Test-Path $Zip) { Remove-Item $Zip }
  Compress-Archive -Path $Stage -DestinationPath $Zip
  Write-Host $Zip
}
