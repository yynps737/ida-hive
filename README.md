# ida-hive v3.0.0

A minimal, zero-Cargo, zero-CMake, zero-third-party multi-instance **IDA Pro 9.5.0** MCP server built with **pure `std` Rust**, **pure C11**, and **native SSE2 / NEON Assembly**.

Each binary or database you open runs inside an isolated `idalib` 9.5 worker process. No Python bridge, no GIL, no Cargo crates, no `nlohmann/json`, and no legacy IDA 9.4 compatibility shims.

> **Requires IDA Pro 9.5.0** (or newer) with a valid license and a worker built against the official IDA 9.5.0 SDK (`v9.5.0-release`). No SDK source or binaries are bundled.

## Architecture & Honest Dependency Disclosure

```
MCP Client (Claude / Codex / Antigravity)
          |  stdio JSON-RPC 2.0 (2024-11-05 / 2025-11-25 / 2026-07-28)
          v
  ┌─────────────────────────┐
  │  ida-hive (Rust std)    │  rustc directly (ZERO Cargo, ZERO crates)
  │  RFC 8259 JSON, MCP,    │  Job Object / SIGTERM self-pipe,
  │  session pool & routing │  hard-link atomic batch publishing
  └────────────┬────────────┘
               │  JSON-Lines over binary stdin/stdout
        ┌──────┼──────┬─── ...
        v      v      v
  [worker] [worker] [worker]   pure C11 core + SSE2/NEON ASM kernels
                               + minimal extern "C" IDA 9.5 ABI shim
```

- **Coordinator (`src/`)**: 100% pure Rust `std`, compiled directly with `rustc --edition 2021 -C opt-level=3 -C lto=fat -C codegen-units=1 -C strip=symbols -D warnings`. Only OS libraries (`kernel32`/`bcrypt` on Windows, libc + `/dev/urandom` on Unix).
- **Worker core (`worker/c11/`)**: Pure C11 (`/TC /std:c11 /W4 /WX`, `-std=c11 -Wall -Wextra -Werror`) — arena allocator, streaming UTF-8-safe JSON parser/writer, linear-time Thompson NFA regex engine (ReDoS-immune), strict hex validation, binary stdio framing, and `O(log N)` `bsearch` command dispatch.
- **SIMD Assembly kernels (`worker/asm/`)**:
  - `kernels_x64_msvc.asm` (Windows x64 SSE2, MASM)
  - `kernels_x64_sysv.S` (Linux/macOS x86-64 SSE2, GAS)
  - `kernels_arm64.S` (Linux/macOS AArch64 NEON, GAS)
  - Accelerates `json_scan_plain`, `hex_encode`, `hex_decode`, `find_substr_ci`, and `scan_masked`.
- **Minimal `extern "C"` IDA 9.5 ABI shim (`worker/abi/`)**: Strictly necessary because official Hex-Rays IDA 9.5 SDK headers require C++17 (`<string_view>`, `qvector<T>`, `tinfo_t`, virtual service interfaces `kcu_svc_t`/`uefi_svc_t`/`dscu_svc_t`, and `qexit_exc_t` exceptions). Zero JSON, zero third-party libraries, zero business logic — only flat C11 ABI entry points (`ih_ida_abi.h`).

## Verified v2.0.0 → v3.0.0 Footprint & Speed

Measured on Windows x64 (MSVC `19.51.36256` `/GL /LTCG /W4 /WX`, `rustc 1.97.1 -D warnings`, IDA Pro `9.5.261026`):

| Metric | v2.0.0 | v3.0.0 | Improvement |
|--------|--------|--------|-------------|
| Coordinator binary | 6.47 MB | **575.0 KB** | **11.5x smaller** |
| Worker binary | ~1.2 MB | **513.5 KB** | **2.3x smaller** |
| Combined total | ~7.7 MB | **1.06 MB** | **7.2x smaller** |
| `tools/list` schema | 69,619 B (~17,405 tok) | **33,585 B (~8,396 tok)** | **-51.8% tokens** |
| Third-party libraries | rmcp, tokio, serde, nlohmann/json... | **0** | **100% eliminated** |
| `json_scan_plain` (C11 vs SSE2 ASM) | — | 2,451 → **8,923 MB/s** | **3.64x** |
| `hex_encode` (C11 vs SSE2 ASM) | — | 1,101 → **4,574 MB/s** | **4.15x** |
| `hex_decode` (C11 vs SSE2 ASM) | — | 1,300 → **8,054 MB/s** | **6.19x** |
| ReDoS `^(a+)+b$` on 199 `'a'`s | backtracking risk | **0.004 ms** (NFA) | **O(N·M) linear** |

## Platform Status

- **Windows x64 (primary)**: Built with `scripts/build.ps1` (`rustc -D warnings` + MSVC C11 `/GL /W4 /WX` + `ml64` SSE2 + C++17 IDA 9.5 ABI shim `/GL /W4 /WX /we4996 /external:W0`, `/LTCG /OPT:REF /OPT:ICF`), **0 warnings**, `CREATE_NO_WINDOW`, immediate Job Object teardown, NTFS retry cleanup, case-insensitive batch collision checks, and verified live end-to-end across all 9 test suites against IDA Pro `9.5.261026`.
- **macOS ARM64 (verified live)**: Built with `Makefile` (`rustc 1.100.1 -D warnings` + Apple Clang 21 C11 `-Wall -Wextra -Werror` + AArch64 NEON GAS + C++17 IDA 9.5 ABI shim + `-Wl,-dead_strip`), **0 warnings**, quoted `LC_RPATH` for `/Applications/IDA Professional 9.5.app/Contents/MacOS`, coordinator `IDA_HIVE_IDA_PATH`/`IDABIN` → `DYLD_LIBRARY_PATH` forwarding (surviving SIP), APFS `_PC_CASE_SENSITIVE` batch collision checks, and verified live end-to-end against IDA Pro `9.5.261026` on macOS 27.2.1 (`ida-hive` 608 KB, `ida_mcp_worker` 379 KB; NEON speedups: `json_scan_plain` 15.64x, `hex_encode` 6.93x, `hex_decode` 8.90x; ReDoS 0.002 ms).
- **Linux x64 (verified live)**: Built with `Makefile` (`rustc 1.97.1 -D warnings` + GCC 15.2.0 C11 `-Wall -Wextra -Werror` + x86-64 SSE2 GAS + C++17 IDA 9.5 ABI shim), **0 warnings**, embedded `RUNPATH` (`$ORIGIN` + `IDABIN`), coordinator `IDA_HIVE_IDA_PATH`/`IDABIN` → `LD_LIBRARY_PATH` forwarding, worker stdout FD isolation from `idalib`, zombie-free child reaping, and verified live end-to-end across all 9 gate suites (`scripts/build_check.sh`, including 52 functional checks), `tests/test_v3_regressions.py`, `tests/live/test_smoke.py`, and `tests/live/test_batch.py` against IDA Pro `9.5.261026`.
- **Honest runtime note**: Apple `kc_*` and `dsc_*` positive runtime tests require real Apple kernelcache/dyld shared cache fixtures; on plain PE/Mach-O fixtures only negative probes (`is_kernelcache: false`, `is_shared_cache: false`) are exercised. Real compiled `.efi` (UEFI) fixtures require MSVC `cl`/`link` and are skipped on non-Windows hosts; Dalvik `.dex` (class model) fixtures are tested live on all hosts.

## Tools

102 MCP tools across 13 orthogonal categories. Address parameters (`ea` / `target`) accept **hex integers, `0x...` strings, or symbol names**. Session tools require `session_id` returned by `open_file`.

| Category | Tools | Count |
|----------|-------|-------|
| Pool | open_file, close_session, list_instances, batch_convert, server_health | 5 |
| Lifecycle | get_info, analysis_status, wait_analysis, save_idb, license_info | 5 |
| Nav & Search | list_funcs, lookup_func, list_segments, exports, imports, list_globals, strings, strings_synthetic, synth_string_set, strings_rebuild, find_bytes, index_search | 12 |
| Disasm & Graph | decompile, disasm, xrefs, xrefs_to_field, callees, basic_blocks, callgraph, insn_query, analyze_function, survey_binary, trace_data_flow, analyze_component, diff_before_after, microcode, export_listing | 15 |
| Memory | get_bytes, patch_bytes, get_string, get_int, put_int, get_global_value | 6 |
| Modify | get_name, rename, get_comment, set_comment, define_func, define_code, undefine | 7 |
| Types & Stack | type_inspect, set_type, declare_type, type_query, enum_upsert, infer_types, stack_frame, declare_stack, delete_stack | 9 |
| Flow & Metadata | switch_info, try_blocks, reg_value, problems, fixups, seg_regs | 6 |
| Sig, Offset & DB | signatures, apply_signature, func_flags, set_func_flag, get_offset, set_offset, clear_offset, offset_candidates, netnode_list, netnode_get, netnode_set, parser_config, undo_control | 13 |
| Class Model | class_list, class_info, class_render | 3 |
| KernelCache | kc_status, kc_kexts, kc_locate, kc_kext_info, kc_find, kc_kalloc_views, kc_load | 7 |
| Dyld Shared Cache | dsc_status, dsc_images, dsc_locate, dsc_dependencies, dsc_regions, dsc_load, dsc_find | 7 |
| UEFI | uefi_status, uefi_modules, uefi_protocols, uefi_interfaces, uefi_member_xrefs, uefi_guid, uefi_analyze | 7 |

Internal worker-only commands (not exposed as MCP tools): `ping`, `shutdown`.

### Key v3.0.0 Improvements

- **Redaction by default**: `license_info` redacts raw `id` and `source_ids` unless `include_sensitive: true`.
- **Truthful responses & strict validation**: `declare_type` returns `success: false` on parse errors; `patch_bytes` strictly rejects odd-length or invalid hex via `ih_asm_hex_decode`; `enum_upsert` and `set_type` reject malformed arrays; `list_funcs`/`exports`/`imports`/`list_globals`/`strings` report truthful `matched` counts; `enum_upsert` handles arbitrary member name lengths; `get_string` supports `auto|utf8|utf16|utf32`; `get_global_value` respects DB endianness.
- **New capabilities**: `exports`, `get_comment` / `set_comment(append, pseudocode)`, `synth_string_set`, `export_listing(whole_disassembly)`, `reg_value(max_depth, operand)`, `kc_load`, `dsc_load` / `dsc_find`, and `uefi_analyze(analyze|link_calls|set_struct)`.
- **IDA 9.5 precision**: `switch_info` uses `::calc_switch_cases()`, `try_blocks` covers all function chunks, `find_bytes` is hole-safe and overlap-deduplicated with SIMD masked scanning, `trace_data_flow` enforces `max_edges`, and `batch_convert` clamps concurrency cleanly to `max_slots` while refusing collisions/overwrites via hard-link publication.
- **Cancel-aware shutdown**: `Coordinator::shutdown()` cancels in-flight `Slot::start()` and RPC waits immediately without blocking on `open_timeout`.

## Build (Zero Cargo, Zero CMake)

Clone the official IDA 9.5.0 SDK:

```bash
git clone --branch v9.5.0-release --depth 1 https://github.com/HexRaysSA/ida-sdk.git /path/to/ida-sdk-9.5
```

### Windows x64

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -IdaSdk C:\path\to\ida-sdk-9.5\src
```

Outputs: `build\ida-hive.exe`, `build\ida_mcp_worker.exe`, `build\worker-path.txt`.

### Linux x64 / macOS ARM64

```bash
# Linux
make -j"$(nproc)" IDASDK=/path/to/ida-sdk-9.5/src rust test-rust test-c11 worker

# macOS ARM64 (embeds LC_RPATH for IDA Pro 9.5 even when paths contain spaces)
make -j"$(sysctl -n hw.ncpu)" \
  IDASDK=/path/to/ida-sdk-9.5/src \
  IDABIN="/Applications/IDA Professional 9.5.app/Contents/MacOS" \
  rust test-rust test-c11 worker
```

Outputs: `build/ida-hive`, `build/ida_mcp_worker`, `build/worker-path.txt`.

## Configure

| Variable | Purpose | Default |
|----------|---------|---------|
| `IDA_MCP_WORKER_EXE` | Path to `ida_mcp_worker` binary | `ida_mcp_worker` (PATH) |
| `IDA_HIVE_IDA_PATH` | Linux/macOS: prepended to worker `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` (falls back to `IDABIN`) | unset |
| `IDA_MCP_MAX_SLOTS` | Max concurrent worker processes | `100` |
| `IDA_MCP_OPEN_TIMEOUT` | Worker startup timeout in seconds | `600` |
| `IDA_MCP_DECOMPILE_TIMEOUT_MS` | Default Hex-Rays timeout in ms (`0` disables) | `120000` |
| `RUST_LOG` | Stderr log level (`off`/`error`/`warn`/`info`/`debug`/`trace`) | `info` |

```json
"ida-hive": {
  "type": "stdio",
  "command": "/path/to/ida-hive-wrapper",
  "args": []
}
```

## Testing

```bash
# License-free unit & coordinator tests
python3 tests/test_coordinator.py

# Live IDA Pro 9.5 verification (set IDABIN to your IDA 9.5 directory)
py tests/worker_lifecycle.py
py tests/test_v3_regressions.py
py tests/stress_worker.py --target C:\Windows\System32\whoami.exe
py tests/endurance_worker.py --target C:\Windows\System32\whoami.exe
py tests/integration_real_ida.py
py tests/functional_tools.py --target C:\Windows\System32\whoami.exe
py tests/live/test_smoke.py /path/to/binary
py tests/live/test_batch.py /path/to/binary1 /path/to/binary2
```

## License

MIT
