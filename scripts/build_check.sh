#!/usr/bin/env bash
# Zero-Cargo, zero-CMake gate script for ida-hive v3.0.0.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SDK_TAG="${SDK_TAG:-v9.5.0-release}"
SDK_CACHE="${SDK_CACHE:-$ROOT/worker/.ida-sdk-cache/$SDK_TAG}"
case "$(uname -s)" in Darwin) sdk_platform=mac ;; *) sdk_platform=linux ;; esac
case "$(uname -m)" in arm64|aarch64) sdk_arch=arm64 ;; *) sdk_arch=x64 ;; esac
IDABIN="${IDABIN:-}"
if [ -z "$IDABIN" ] && [ "$sdk_platform" = "mac" ]; then
    cfg_dir="$(python3 -c '
import json, pathlib
p = pathlib.Path.home() / ".idapro" / "ida-config.json"
if p.is_file():
    d = json.loads(p.read_text(encoding="utf-8")).get("Paths", {}).get("ida-install-dir", "")
    if d:
        print(pathlib.Path(d) / "Contents" / "MacOS")
' 2>/dev/null || true)"
    for cand in "$cfg_dir" "/Applications/IDA Professional 9.5.app/Contents/MacOS"; do
        if [ -n "$cand" ] && [ -f "$cand/libidalib.dylib" ] && { [ -x "$cand/idat" ] || [ -x "$cand/ida" ]; }; then
            IDABIN="$cand"
            break
        fi
    done
elif [ -z "$IDABIN" ] && [ "$sdk_platform" = "linux" ]; then
    cfg_dir="$(python3 -c '
import json, pathlib
p = pathlib.Path.home() / ".idapro" / "ida-config.json"
if p.is_file():
    d = json.loads(p.read_text(encoding="utf-8")).get("Paths", {}).get("ida-install-dir", "")
    if d:
        print(d)
' 2>/dev/null || true)"
    for cand in "${IDA_HIVE_IDA_PATH:-}" "$cfg_dir" "$HOME/ida-pro-9.5" "/opt/ida-pro-9.5"; do
        if [ -n "$cand" ] && [ -f "$cand/libidalib.so" ] && { [ -x "$cand/idat" ] || [ -x "$cand/ida" ]; }; then
            IDABIN="$cand"
            break
        fi
    done
fi
TEST_BINARY="${IDA_HIVE_TEST_BINARY:-/usr/bin/grep}"
WORKER=""
pass=0; fail=0; skip=0
step()    { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
skipped() { skip=$((skip+1)); printf '  \033[33mSKIP\033[0m %s\n' "$*"; }
ok()      { pass=$((pass+1)); printf '  \033[32mOK\033[0m   %s\n' "$*"; }
bad()     { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m %s\n' "$*"; }

step "1/4  Rust coordinator (rustc, ZERO Cargo) + unit tests"
if make rust test-rust; then ok "ida-hive built & unit tests passed"; else bad "Rust build/tests failed"; fi

step "2/4  Pure C11 + SIMD ASM unit tests & benchmarks"
if make test-c11; then ok "test_c11_asm passed"; else bad "test_c11_asm failed"; fi

if [ "${SKIP_WORKER:-0}" != "1" ]; then
    step "3/4  Worker build against IDA 9.5.0 SDK (ZERO CMake)"
    if [ -z "${IDASDK:-}" ]; then
        if [ ! -f "$SDK_CACHE/src/include/ida.hpp" ]; then
            git clone --branch "$SDK_TAG" --depth 1 https://github.com/HexRaysSA/ida-sdk.git "$SDK_CACHE"
        fi
        export IDASDK="$SDK_CACHE/src"
    fi
    if IDABIN="$IDABIN" make worker; then
        WORKER="$(cat build/worker-path.txt)"
        ok "built $WORKER"
    else
        bad "worker build failed"
    fi
else
    step "3/4  Worker build"
    skipped "SKIP_WORKER=1"
fi

step "4/4  Coordinator suite (mock worker)"
if [ -x build/ida-hive ]; then
    if python3 tests/test_coordinator.py; then ok "coordinator suite passed"; else bad "coordinator suite failed"; fi
else
    bad "build/ida-hive missing"
fi

sdk_source="${IDASDK:-}"
if [ -n "$sdk_source" ] && [ -f "$sdk_source/src/include/pro.h" ]; then sdk_source="$sdk_source/src"; fi
export IDABIN="${IDABIN:-$sdk_source/lib/${sdk_arch}_${sdk_platform}_64}"

if [ -n "$WORKER" ] && { [ -x "$IDABIN/idat" ] || [ -x "$IDABIN/ida" ]; }; then
    step "Live IDA 9.5 suites"
    IDABIN="$IDABIN" python3 tests/worker_lifecycle.py --worker "$WORKER" && ok "lifecycle" || bad "lifecycle"
    IDABIN="$IDABIN" python3 tests/functional_tools.py --worker "$WORKER" --target "$TEST_BINARY" && ok "functional" || bad "functional"
    IDABIN="$IDABIN" python3 tests/stress_worker.py --worker "$WORKER" --target "$TEST_BINARY" && ok "stress" || bad "stress"
    IDABIN="$IDABIN" python3 tests/endurance_worker.py --worker "$WORKER" --target "$TEST_BINARY" && ok "endurance" || bad "endurance"
    IDABIN="$IDABIN" python3 tests/integration_real_ida.py --worker "$WORKER" && ok "integration" || bad "integration"
else
    skipped "Live IDA suites skipped (no runnable IDA at IDABIN=$IDABIN)"
fi

printf '\n== summary: %d passed, %d failed, %d skipped ==\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
