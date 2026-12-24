# ida-hive v3.0.0 — Zero-Cargo, Zero-CMake native Windows build script.
# Builds:
#   1. build\ida-hive.exe          (pure std Rust via rustc)
#   2. build\ida-hive-tests.exe    (Rust unit tests via rustc --test)
#   3. build\test_c11_asm.exe      (pure C11 + x64 SSE2 ASM unit tests & benchmarks)
#   4. build\ida_mcp_worker.exe    (pure C11 + x64 SSE2 ASM + minimal IDA 9.5 ABI bridge)

param(
    [string]$IdaSdk = $env:IDASDK,
    [switch]$SkipWorker,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Build = Join-Path $Root "build"
New-Item -ItemType Directory -Force -Path $Build | Out-Null

# Locate MSVC vcvars64.bat if cl/ml64 are not already on PATH.
function Ensure-MsvcEnv {
    if ((Get-Command cl.exe -ErrorAction SilentlyContinue) -and (Get-Command ml64.exe -ErrorAction SilentlyContinue)) {
        return
    }
    $candidates = @(
        "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
    )
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($found) {
            $candidates = @((Join-Path $found "VC\Auxiliary\Build\vcvars64.bat")) + $candidates
        }
    }
    $vcvars = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $vcvars) {
        throw "Could not find MSVC vcvars64.bat"
    }
    Write-Host "Loading MSVC environment from $vcvars"
    cmd /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') {
            Set-Item -Path "Env:$($matches[1])" -Value $matches[2]
        }
    }
}

Write-Host "== [1/4] Rust coordinator (rustc, ZERO Cargo) =="
$sw = [Diagnostics.Stopwatch]::StartNew()
& rustc --edition 2021 --crate-name ida_hive --crate-type bin `
    -C opt-level=3 -C lto=fat -C codegen-units=1 -C strip=symbols -D warnings `
    src\main.rs -o (Join-Path $Build "ida-hive.exe")
if ($LASTEXITCODE -ne 0) { throw "rustc release build failed" }
$exeSize = (Get-Item (Join-Path $Build "ida-hive.exe")).Length
Write-Host ("  OK ida-hive.exe ({0:N1} KB, {1:N2}s)" -f ($exeSize / 1024), $sw.Elapsed.TotalSeconds)

if (-not $SkipTests) {
    Write-Host "== [2/4] Rust unit tests (rustc --test) =="
    & rustc --edition 2021 --test -D warnings src\main.rs -o (Join-Path $Build "ida-hive-tests.exe")
    if ($LASTEXITCODE -ne 0) { throw "rustc test build failed" }
    & (Join-Path $Build "ida-hive-tests.exe")
    if ($LASTEXITCODE -ne 0) { throw "Rust unit tests failed" }
}

if ($SkipWorker) {
    Write-Host "SKIP worker (--SkipWorker)"
    exit 0
}

Ensure-MsvcEnv

if (-not $IdaSdk) {
    throw "IDASDK must point to IDA 9.5 SDK root (or src/)."
}
if (Test-Path (Join-Path $IdaSdk "src\include\pro.h")) {
    $IdaSdk = Join-Path $IdaSdk "src"
}
$SdkInc = Join-Path $IdaSdk "include"
if (-not (Test-Path (Join-Path $SdkInc "pro.h"))) {
    throw "Invalid IDASDK: $SdkInc\pro.h not found"
}
$SdkLibDir = Join-Path $IdaSdk "lib\x64_win_64"
$IdaLib = Join-Path $SdkLibDir "ida.lib"
$IdalibLib = Join-Path $SdkLibDir "idalib.lib"
if (-not (Test-Path $IdaLib) -or -not (Test-Path $IdalibLib)) {
    throw "IDA 9.5 import libs missing under $SdkLibDir"
}

Write-Host "== [3/4] ASM kernels + pure C11 core + standalone tests =="
$sw = [Diagnostics.Stopwatch]::StartNew()
& ml64 /nologo /c /Fo (Join-Path $Build "kernels.obj") worker\asm\kernels_x64_msvc.asm
if ($LASTEXITCODE -ne 0) { throw "ml64 failed" }

$c11Files = @(
    "worker\c11\ih_arena.c",
    "worker\c11\ih_buf.c",
    "worker\c11\ih_json.c",
    "worker\c11\ih_regex.c",
    "worker\c11\ih_validate.c",
    "worker\c11\ih_proto.c",
    "worker\c11\ih_commands.c",
    "worker\c11\ih_main.c",
    "worker\c11\ih_kernels_ref.c"
)
& cl /nologo /TC /std:c11 /O2 /GL /MD /W4 /WX /utf-8 /D_CRT_SECURE_NO_WARNINGS /Iworker\c11 /c $c11Files "/Fo:$Build\"
if ($LASTEXITCODE -ne 0) { throw "C11 compilation failed" }

if (-not $SkipTests) {
    & cl /nologo /TC /std:c11 /O2 /GL /MD /W4 /WX /utf-8 /D_CRT_SECURE_NO_WARNINGS /Iworker\c11 /c worker\tests\test_c11_asm.c "/Fo:$Build\"
    if ($LASTEXITCODE -ne 0) { throw "test_c11_asm compilation failed" }
    & link /nologo /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO "/OUT:$Build\test_c11_asm.exe" `
        "$Build\ih_arena.obj" "$Build\ih_buf.obj" "$Build\ih_json.obj" `
        "$Build\ih_regex.obj" "$Build\ih_validate.obj" "$Build\ih_kernels_ref.obj" `
        "$Build\test_c11_asm.obj" "$Build\kernels.obj"
    if ($LASTEXITCODE -ne 0) { throw "test_c11_asm link failed" }
    & (Join-Path $Build "test_c11_asm.exe")
    if ($LASTEXITCODE -ne 0) { throw "C11+ASM unit tests failed" }
}

Write-Host "== [4/4] Minimal extern `"C`" IDA 9.5 ABI bridge + link =="
$abiFiles = @(
    "worker\abi\abi_core.cpp",
    "worker\abi\abi_data.cpp",
    "worker\abi\abi_analysis.cpp",
    "worker\abi\abi_types_flow.cpp",
    "worker\abi\abi_plugins.cpp"
)
& cl /nologo /TP /std:c++17 /O2 /GL /MD /EHs /Zc:wchar_t /Zc:inline /utf-8 `
    /W4 /WX /we4996 /external:W0 /external:I"$SdkInc" /external:I"$IdaSdk" `
    /D__NT__ /D__EA64__=1 /DIDALIB_IMPL /D_CRT_SECURE_NO_WARNINGS `
    /Iworker\c11 /Iworker\abi `
    /c $abiFiles "/Fo:$Build\"
if ($LASTEXITCODE -ne 0) { throw "IDA 9.5 ABI bridge compilation failed" }

$workerObjs = @(
    "$Build\ih_arena.obj", "$Build\ih_buf.obj", "$Build\ih_json.obj",
    "$Build\ih_regex.obj", "$Build\ih_validate.obj", "$Build\ih_proto.obj",
    "$Build\ih_commands.obj", "$Build\ih_main.obj", "$Build\ih_kernels_ref.obj",
    "$Build\kernels.obj",
    "$Build\abi_core.obj", "$Build\abi_data.obj", "$Build\abi_analysis.obj",
    "$Build\abi_types_flow.obj", "$Build\abi_plugins.obj"
)
$workerOut = Join-Path $Build "ida_mcp_worker.exe"
& link /nologo /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO "/OUT:$workerOut" $workerObjs $IdalibLib $IdaLib shell32.lib
if ($LASTEXITCODE -ne 0) { throw "ida_mcp_worker.exe link failed" }

Set-Content -Path (Join-Path $Build "worker-path.txt") -Value $workerOut -NoNewline
$wSize = (Get-Item $workerOut).Length
Write-Host ("  OK ida_mcp_worker.exe ({0:N1} KB, {1:N2}s)" -f ($wSize / 1024), $sw.Elapsed.TotalSeconds)
