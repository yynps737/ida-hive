# ida-hive

A native multi-instance IDA Pro 9.5 MCP server built with Rust and C++.

Each binary or database you open gets its own dedicated `idalib` worker process. No session
switching, no Python API bridge or GIL-bound request dispatch. AI models can query saved `.i64/.idb`
databases — or raw binaries that IDA 9.5 can load directly — through a single MCP endpoint.

> **Requires IDA Pro 9.5.0** (or newer) with a valid license and a worker built with the matching
> IDA 9.5 SDK (`v9.5.0-release`). Support for IDA 9.4 and earlier has been removed in `v2.0.0`.
> No SDK source code or binaries are included.

## Platform status

- **SDK**: IDA 9.5.0 (`v9.5.0-release` tag of `HexRaysSA/ida-sdk`). Enforced at configure time
  (`find_package(idasdk 9.5 REQUIRED)`), compile time (`static_assert(IDA_SDK_VERSION >= 950)`),
  and with `/we4996` / `-Werror=deprecated-declarations` so zero deprecated IDA APIs are used.
- **Windows x64**: built with MSVC and validated end-to-end against IDA Pro 9.5 (`idalib.dll`).
- **Linux x64 & macOS ARM64**: CI compiles the Rust coordinator (with deny-level clippy lints) and
  the C++ worker against the official `v9.5.0-release` SDK on every push.
- **Single codebase**: one MCP contract and one 123-tool surface across Windows, Linux, and macOS.

## Why

Existing IDA MCP servers are Python-based and single-instance — they load one binary at a time, and
switching databases costs real time. ida-hive spawns a lightweight C++ worker per binary,
coordinates them from Rust, and lets AI models talk to all of them at once.

## Architecture

```
Claude / Codex / any MCP client
          |  stdio (MCP 2026-07-28)
          v
   ┌───────────────────┐
   │  Rust Coordinator  │   rmcp + tokio
   │  session routing   │
   │  process pool      │
   └────────┬──────────┘
            │  JSON Lines over stdin/stdout
     ┌──────┼──────┬──────┬─── ...
     v      v      v      v
   [C++]  [C++]  [C++]  [C++]    idalib 9.5 worker processes
                                  one database each, isolated
```

- **Coordinator** (Rust): MCP protocol (spec `2026-07-28`), session→worker routing, process-pool
  lifecycle. Built on [rmcp](https://github.com/modelcontextprotocol/rust-sdk) 3.x. Requests are
  handled concurrently — a slow call on one session does not block other sessions.
- **Worker** (C++): a headless `idalib` 9.5 process. Loads one `.i64/.idb` or raw binary, answers
  JSON commands by calling the IDA 9.5 SDK directly.

## Concurrency & isolation

- **Private database per worker.** Each worker keeps IDA's database files in its own temp directory
  (raw binaries are initialized there via `init_database()`; `.i64/.idb` inputs are copied in and
  the copy is opened). The input file's own directory is never written to, and **two workers — even
  in separate server processes — can open the same binary at once** without colliding on lock files.
- **One worker per file (dedup by canonical path).** Within a single coordinator, opening the same
  file path (any spelling — relative, `./`, symlink) from several sessions **reuses one shared
  worker**. That worker holds **one mutable database**: a `rename`/`set_comment`/`set_type` in
  session A is visible in session B. Different files open concurrently.
- **Session lifecycle.** Opens and closes of a given session are serialized. Closing one session
  stops a worker only once no other session still references it. Workers that die on their own are
  reaped and their temp directories removed.
- **Request deadlines.** The response deadline includes queue admission and stdin writes.
  Cancelled or expired commands still in the writer queue are discarded. Decompilation tools honor
  optional per-call `timeout_ms` via Hex-Rays 9.5 `set_decompiler_timeout()`.
- **Batch outputs.** `batch_convert` rejects colliding destinations and preserves existing files
  (including symlinks). Each successful save is staged beside its target and published atomically
  without replacement (requires hard-link support: NTFS, ext4, APFS).

## Analysis model

- Opening a **`.i64/.idb` database is instant** (no re-analysis).
- Opening a **raw binary is synchronous**: `open_file` blocks until IDA's initial auto-analysis
  finishes. The startup wait is bounded by `IDA_MCP_OPEN_TIMEOUT` (default 600s).
- `save_idb` on a legacy `.idb` input without an explicit `output_path` saves to `<stem>.i64`
  instead of overwriting the `.idb` with converted 9.5 `.i64` content.
- `IDA_MCP_DECOMPILE_TIMEOUT_MS` configures the default Hex-Rays per-function decompilation
  timeout in milliseconds (default `120000`, `0` disables).

## Tools

123 MCP tools across 21 categories. Address arguments (`ea` / `target`) accept **either a hex address
(`0x...`) or a function/symbol name**.

| Category | Tools | Count |
|----------|-------|-------|
| Management | open_file, list_instances, close_session, analysis_status, wait_analysis, batch_convert, server_health, server_warmup | 8 |
| Core Query | get_info, list_funcs, func_query, lookup_func, list_segments, list_globals, entity_query, imports, imports_query, int_convert, find_regex, save_idb | 12 |
| Analysis | decompile, decompile_recursive, disasm, xrefs_to, xrefs_from, xref_query, xrefs_to_field, callees, func_profile, analyze_function, analyze_batch, export_funcs | 12 |
| Search | find_bytes, insn_query, basic_blocks, callgraph | 4 |
| Types | set_type, type_inspect, declare_type, type_query, search_structs, infer_types, enum_upsert, read_struct, type_apply_batch | 9 |
| Modify | rename, set_comment, get_name, append_comments, define_func, define_code, undefine | 7 |
| Memory | get_bytes, get_string, patch_bytes, get_int, put_int, get_global_value | 6 |
| Stack | stack_frame, declare_stack, delete_stack | 3 |
| Composite | survey_binary, trace_data_flow, analyze_component, diff_before_after | 4 |
| Control flow | switch_info, try_blocks, reg_value, problems, fixups, seg_regs | 6 |
| Microcode | microcode, microcode_stats, microcode_maturities | 3 |
| Strings | strings, strings_decompiled, strings_synthetic, strings_rebuild | 4 |
| Signatures | signatures, apply_signature, function_origins, func_flags, set_func_flag | 5 |
| Offsets | set_offset, clear_offset, get_offset, offset_candidates | 4 |
| Index | index_search, index_search_kind, index_status | 3 |
| dyld cache | dsc_status, dsc_images, dsc_locate, dsc_dependencies, dsc_regions | 5 |
| Database internals | netnode_get, netnode_list, netnode_set, parser_status, select_parser, declare_type_for, undo_status, undo_point, undo, redo | 10 |
| Class model | class_list, class_info, class_render, class_render_member | 4 |
| KernelCache | kc_status, kc_kexts, kc_locate, kc_kext_info, kc_find, kc_kalloc_views | 6 |
| UEFI analysis | uefi_status, uefi_modules, uefi_protocols, uefi_interfaces, uefi_member_xrefs, uefi_guid | 6 |
| Licensing & export | license_info, export_listing | 2 |

Notes on IDA 9.5 availability-gated subsystems:

- **Indexer (`index_*`)**: exposes `type_members` and `debug_names` sub-indexes in addition to the
  existing six. IDA disables the indexer in headless/batch mode, so `index_status` reports
  `enabled: false` there.
- **Class model (`class_*`)**: backed by Hex-Rays' IDA 9.5 class API (`get_classes`,
  `get_class_info`, `render_class`, `render_member`) for languages with a class model such as
  Dalvik/Java, Swift, Go, and Rust. Returns `supported: false` for plain C/PE/ELF binaries.
- **KernelCache (`kc_*`)** and **dyld shared cache (`dsc_*`)**: return `is_kernelcache: false` /
  `is_shared_cache: false` on non-Apple databases.
- **UEFI analysis (`uefi_*`)**: returns `is_uefi: false` on non-UEFI databases.
- **Synthetic strings (`strings_synthetic`)**: queries IDA 9.5's generalized synthetic string
  store (`decompiler`, `swift`, and custom providers) including instruction `uses`/`parts`.
- **Listing export (`export_listing`)**: wraps `export_listing_to_string()` and
  `export_listing_to_file()` for plain text, tagged text, inline-styled HTML, class-based HTML
  (with optional `LLF_LINKS`), and full HTML documents. Inline output is capped at 512 KiB.
- **License (`license_info`)**: read-only query of `License` metadata, active add-ons, features,
  decompiler availability, and IDA/SDK versions.

Not included by design: debugger tools (use x64dbg/WinDbg) and Python eval (no Python in the stack).

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request against the official
`v9.5.0-release` SDK tag on Linux and Windows (plus license-free `scripts/build_check.sh` on Linux
and macOS). Hosted runners have no IDA license, so live runtime verification is run locally via
`scripts/build_check.sh` (or the Windows test scripts with `IDABIN` set).

## Build

### Prerequisites

- IDA Pro 9.5.0 installed and activated
- Matching IDA 9.5.0 SDK (`v9.5.0-release`):
  ```bash
  git clone --branch v9.5.0-release --depth 1 https://github.com/HexRaysSA/ida-sdk.git /path/to/ida-sdk-9.5
  ```
- CMake 3.27+
- Rust toolchain (`rustup`)
- MSVC 2022+ on Windows, GCC/Clang on Linux, or AppleClang on macOS

### Build environment

- `IDASDK` — point at the SDK's **`src` subdirectory** (e.g. `/path/to/ida-sdk-9.5/src`).
- `IDABIN` — your **IDA 9.5 runtime directory** (or `$IDASDK/lib/<platform>` for link-only builds).

### Windows build

```bat
set IDASDK=C:\path\to\ida-sdk-9.5\src
set IDABIN=%IDASDK%\lib\x64_win_64
cmake -S worker -B worker/build
cmake --build worker/build --config Release
cargo build --release --target x86_64-pc-windows-msvc
```

At runtime, ensure `PATH` includes your IDA 9.5 installation (e.g. `C:\Program Files\IDA Professional 9.5`).

Artifacts:

```text
target\x86_64-pc-windows-msvc\release\ida-hive.exe
worker\build\Release\ida_mcp_worker.exe
```

### Linux build

```bash
export IDASDK=/path/to/ida-sdk-9.5/src
export IDABIN=/opt/ida-pro-9.5
cmake -S worker -B worker/build-linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build worker/build-linux -j"$(nproc)"
cargo build --release
```

### macOS ARM64 build

```bash
export IDASDK=/path/to/ida-sdk-9.5/src
export IDABIN="/Applications/IDA Professional 9.5.app/Contents/MacOS"
cmake -S worker -B worker/build-macos -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES=arm64
cmake --build worker/build-macos --parallel 8
cargo build --release --locked
```

## Run / configure

| Variable | Purpose | Default |
|----------|---------|---------|
| `IDA_MCP_WORKER_EXE` | path to the `ida_mcp_worker` binary | `ida_mcp_worker` (PATH) |
| `IDA_MCP_MAX_SLOTS` | max concurrent worker processes | `100` |
| `IDA_MCP_OPEN_TIMEOUT` | seconds to wait for a worker to become ready | `600` |
| `IDA_MCP_DECOMPILE_TIMEOUT_MS` | default Hex-Rays per-function timeout in ms (`0` disables) | `120000` |

### Windows wrapper

```bat
@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
if not defined IDA_HIVE_IDA_PATH set "IDA_HIVE_IDA_PATH=C:\Program Files\IDA Professional 9.5"
set "PATH=%IDA_HIVE_IDA_PATH%;%PATH%"
if not defined IDA_MCP_WORKER_EXE set "IDA_MCP_WORKER_EXE=%SCRIPT_DIR%ida_mcp_worker.exe"
if not defined IDA_MCP_MAX_SLOTS set "IDA_MCP_MAX_SLOTS=32"
"%SCRIPT_DIR%ida-hive.exe"
```

### Linux wrapper

```bash
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="${IDA_HIVE_IDA_PATH:-/opt/ida-pro-9.5}:${LD_LIBRARY_PATH:-}"
export IDA_MCP_WORKER_EXE="${IDA_MCP_WORKER_EXE:-$SCRIPT_DIR/ida_mcp_worker}"
export IDA_MCP_MAX_SLOTS="${IDA_MCP_MAX_SLOTS:-32}"
exec "$SCRIPT_DIR/ida-hive"
```

Point your MCP client at the wrapper:

```json
"ida-hive": {
  "type": "stdio",
  "command": "/path/to/ida-hive-wrapper",
  "args": []
}
```

Restart your MCP client; the 123 tools appear automatically.

## Testing

```bash
python tests/test_coordinator.py
IDABIN="/path/to/IDA Professional 9.5" python tests/functional_tools.py --target /path/to/binary
IDABIN="/path/to/IDA Professional 9.5" python tests/worker_lifecycle.py
IDABIN="/path/to/IDA Professional 9.5" python tests/stress_worker.py --target /path/to/binary
IDABIN="/path/to/IDA Professional 9.5" python tests/endurance_worker.py --target /path/to/binary
IDABIN="/path/to/IDA Professional 9.5" python tests/integration_real_ida.py
python tests/live/test_smoke.py /path/to/binary
python tests/live/test_batch.py /path/to/binary1 /path/to/binary2
```

## License

MIT
