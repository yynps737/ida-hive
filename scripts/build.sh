#!/usr/bin/env bash
# ida-hive v3.0.0 — Zero-Cargo, Zero-CMake Unix build wrapper.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGETS=("rust" "test-rust" "test-c11")
if [ "${SKIP_WORKER:-0}" != "1" ]; then
    TARGETS+=("worker")
fi
make "${TARGETS[@]}"
