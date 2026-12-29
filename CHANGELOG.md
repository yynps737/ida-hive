# Changelog

## 3.0.0 — Zero-Cargo, Zero-CMake, Zero-Third-Party Refactor (Rust `std` + Pure C11 + SIMD ASM)

Complete ground-up refactor for **IDA Pro 9.5.0** with **zero Cargo** (`Cargo.toml` and `Cargo.lock`
removed), **zero CMake**, and **zero third-party libraries** (only OS libraries and the official
Hex-Rays IDA 9.5.0 SDK).

### Architecture

- **Pure `std` Rust coordinator (`src/`)**: RFC 8259 JSON parser/serializer, MCP stdio JSON-RPC 2.0
  (`2024-11-05`, `2025-11-25`, `2026-07-28`), semaphore/bounded-channel/oneshot/cancel primitives,
  Windows Kill-On-Close Job Object & `BCryptGenRandom`, Unix `SIGTERM`/`SIGINT` self-pipe &
  `/dev/urandom`, hard-link atomic `batch_convert`, compiled directly with `rustc --edition 2021`.
- **Pure C11 worker core (`worker/c11/`)**: Arena allocator, streaming UTF-8-safe JSON writer,
  linear-time Thompson NFA regex engine (ReDoS-immune), strict hex validation, binary stdio framing,
  and `O(log N)` `bsearch` command dispatch (`/TC /std:c11 /W4 /WX`, `-std=c11 -Wall -Wextra -Werror`).
- **Native SIMD Assembly kernels (`worker/asm/`)**: Win64 SSE2 (`ml64`), SysV x86-64 SSE2 (GAS),
  and AArch64 NEON (GAS) accelerating `json_scan_plain`, `hex_encode`, `hex_decode`,
  `find_substr_ci`, and `scan_masked`.
- **Minimal `extern "C"` IDA 9.5 ABI bridge (`worker/abi/`)**: Strictly bridges C++17 IDA 9.5 SDK
  headers (`<string_view>`, `qvector`, `tinfo_t`, `kcu_svc_t`/`uefi_svc_t`/`dscu_svc_t`,
  `qexit_exc_t`) to the flat C11 ABI (`ih_ida_abi.h`). Zero JSON, zero third-party libraries.

### Footprint & Performance (Windows x64)

- Coordinator binary: 6.47 MB → **576.5 KB** (**11.5x smaller**).
- Worker binary: ~1.2 MB → **366.5 KB** (**3.3x smaller**).
- `tools/list` schema: 69,619 B (~17,405 tokens) → **33,585 B (~8,396 tokens)** (**-51.8%**).
- ASM speedups vs pure C11: `json_scan_plain` 3.5–3.7x, `hex_encode` 4.4–7.5x, `hex_decode` 5.5–6.0x.

### Surface & Quality (102 Orthogonal Tools)

- Consolidated redundant v2.0.0 tools from 123 → **102 orthogonal tools** across 13 categories.
- **New capabilities**: `exports`, `get_comment` / `set_comment(append, pseudocode)`,
  `synth_string_set`, `export_listing(whole_disassembly)`, `reg_value(max_depth, operand)`,
  `kc_load`, `dsc_load` / `dsc_find`, and `uefi_analyze(analyze|link_calls|set_struct)`.
- **Security & truthfulness fixes**: `license_info` redacts raw `id`/`source_ids` by default;
  `declare_type` returns `success: false` on parse errors; `patch_bytes` strictly rejects invalid or
  odd-length hex; `enum_upsert` supports >80-char member names; `get_string` supports
  `auto|utf8|utf16|utf32`; `get_global_value` respects DB endianness; truthful `matched` pagination
  counts; `switch_info` uses `::calc_switch_cases()`; `try_blocks` covers all function chunks;
  `trace_data_flow` enforces `max_edges`; hole-safe & overlap-deduped `find_bytes`; `kc_load`
  validates optional `kc` collection filter; cancel-aware `Coordinator::shutdown()` cancels
  in-flight `Slot::start()` and RPC waits immediately.
- `batch_convert` clamps `concurrency` cleanly to `max_slots` while refusing output collisions and
  existing-file overwrites atomically.

### Build & CI

- Added `scripts/build.ps1` (Windows), `Makefile` + `scripts/build.sh` (Linux/macOS, top-level
  GNU Make 3.81 / `-j`-safe variables).
- Rewrote `.github/workflows/ci.yml` and `release.yml` for Linux x64, Windows x64, and macOS ARM64
  with zero Cargo and zero CMake.

### Linux x64 Adaptation (Verified Live on Ubuntu Linux x86_64 + IDA Pro 9.5.261026)

- Forwarded `IDA_HIVE_IDA_PATH` / `IDABIN` into spawned worker `LD_LIBRARY_PATH` on Linux in `src/slot.rs`, and reaped failed-start / dropped worker `Child` handles with `.take()` + `.wait()` in `kill_child()`, `Slot::stop()`, and `Slot::drop()` to prevent `<defunct>` zombie workers.
- Isolated the worker JSON-Lines stdout FD from `idalib` in `worker/c11/ih_proto.c` by duplicating the original stdout FD for protocol output and redirecting FD 1 (`stdout`) to `stderr`, preventing stray IDA stdout messages from corrupting `init_error` or JSON-Lines frames.
- Added Linux `IDABIN` auto-detection (`~/.idapro/ida-config.json`, `~/ida-pro-9.5`, `/opt/ida-pro-9.5`) in `scripts/build_check.sh` and `tests/test_v3_regressions.py`.
- Updated `tests/functional_tools.py` for v3.0.0 semantics (`switch_info` `calc_switch_cases` grouped targets, case-insensitive `strings` filtering, and `xrefs_to_field(struct_name, field_name)`), passing all 52 functional checks and all 9 gate suites on Linux x64.

### macOS ARM64 Adaptation (Verified Live on macOS 27.2.1 + IDA Pro 9.5.261026)

- Fixed `Makefile` quoting for macOS paths containing spaces (notably
  `/Applications/IDA Professional 9.5.app/Contents/MacOS` in `-Wl,-rpath` and `IDASDK` includes/libs)
  and added `-Wl,-dead_strip` on Darwin.
- Fixed dangling `.c_str()` return warning (`-Wreturn-stack-address`) in `strtype_name()`
  (`worker/abi/abi_data.cpp`) by returning `std::string`.
- Added APFS case-sensitivity detection via `pathconf(_PC_CASE_SENSITIVE)` in `src/batch.rs` so
  case-insensitive macOS volumes reject colliding batch outputs like Windows NTFS.
- Forwarded `IDA_HIVE_IDA_PATH` / `IDABIN` into spawned worker `DYLD_LIBRARY_PATH` in `src/slot.rs`
  on macOS so SIP-stripped environments still resolve `libidalib.dylib` and `libida.dylib`.
- Added macOS IDA auto-detection in `scripts/build_check.sh` and cross-platform native Mach-O/ELF
  fixture support (`char16_t` UTF-16LE, arch-aware registers/branches) in `tests/test_v3_regressions.py`.
- Added `macos` CI job and `build-macos` release packaging job (`ida-hive-*-macos-arm64.tar.gz`).

## 2.0.0 — IDA 9.5.0

Full native refactor targeting **IDA Pro 9.5.0** (`HexRaysSA/ida-sdk` tag `v9.5.0-release`).
All backward compatibility for IDA 9.4 and earlier has been removed.

### Breaking changes

- Minimum SDK is now IDA 9.5.0 (`find_package(idasdk 9.5 REQUIRED)` and `static_assert(IDA_SDK_VERSION >= 950)`).
- Compiler enforces zero deprecated IDA SDK calls (`/we4996` on MSVC, `-Werror=deprecated-declarations` on GCC/Clang).
- Migrated all worker modules off deprecated APIs (`get_func`/`getn_func` → `get_func_entry_info`/`get_func_entry_info_by_num`/`get_func_start`/`get_func_ranges_ea`, `getnseg`/`get_segm_name`/`get_segm_class` → `get_segment_info_by_num`, `qflow_chart_t` → `qflow_chart_ea_t`, `decompile` → `decompile_function`, `mba_ranges_t` → `decomp_ranges_t`, `decompiler_string`/`STRTYPE_DECOMP` → `synthetic_string`/`is_synth_strtype`).
- `save_idb` on legacy `.idb` inputs without an explicit `output_path` now writes `<stem>.i64` instead of overwriting the `.idb` with upgraded 9.5 `.i64` content.
- `wait_analysis` worker cap raised from 600s to 3600s to match the coordinator.
- Windows worker now reads `argv` as UTF-8 via `CommandLineToArgvW` + `WideCharToMultiByte`.

### Added (103 → 123 MCP tools across 21 categories)

- **Class model (`class_*`)**: `class_list`, `class_info`, `class_render`, `class_render_member` (Hex-Rays 9.5 class view API).
- **Apple KernelCache (`kc_*`)**: `kc_status`, `kc_kexts`, `kc_locate`, `kc_kext_info`, `kc_find`, `kc_kalloc_views` (`kcu.h`).
- **UEFI analysis (`uefi_*`)**: `uefi_status`, `uefi_modules`, `uefi_protocols`, `uefi_interfaces`, `uefi_member_xrefs`, `uefi_guid` (`uefi.h`).
- **Licensing & listing export**: `license_info` (`license.hpp`), `export_listing` (`lines.hpp`).
- **Recursive decompilation & synthetic strings**: `decompile_recursive`, `strings_synthetic`, plus `timeout_ms` / `recursive` on `decompile` and `timeout_ms` on `analyze_batch` / `microcode` / `microcode_stats`.
- **Decompiler timeout control**: `IDA_MCP_DECOMPILE_TIMEOUT_MS` (default `120000` ms, `0` disables) with `MERR_TIMEOUT` error reporting; `set_decompiler_timeout()` is only called after `is_decompiler_usable()` succeeds.
- **9.5 API enhancements**: `get_info` and `ready` include `ida_version`, `sdk_version`, and `decompiler_usable`; `xrefs_to` / `xref_query` support `exact` (`XREF_EXACT`) and report `xb.to`; `read_struct` uses `tinfo_t::get_bf_order()`; `declare_type` / `set_type` / `type_apply_batch` support `quoted_names`; `enum_upsert` wires up `bitfield` via `set_enum_is_bitmask()`; `reg_value` uses `find_regname_value_info()`; `func_flags` / `set_func_flag` add `oversized`, `fuzzy_sp`, `lumina`, `reanalyze`, `unwind`, `catch`; `index_*` adds `type_members` and `debug_names`.

## Unreleased — IDA 9.5 / macOS ARM64

- Support the 9.5 kernel-owned Hex-Rays dispatcher without falsely reporting an already loaded
  decompiler as unavailable; keep the 9.4 initialization path and retry after unavailable checks.
- Add the macOS worker build rpath and retain SDK/runtime paths across CMake regeneration.
- Default SDK fetching and release builds to public 9.5 commit
  `05a7724800b9e231b3edabf53c5ad4598973edb2`; CI also compiles against the 9.4 release tag.
- Run the license-free CI gate on macOS as well as Linux. Add native runtime environment,
  process, RSS and descriptor probes to the local test harnesses.
- Make ARM64/Mach-O fixtures meaningful and add a native decompilation regression. Scope the
  current Clippy exception to rmcp's generated async trait implementation.
- Fix standalone EOF/`shutdown` error `30500`: initialize raw private databases with the SDK's
  argv-based `init_database()` API, avoiding the kernel/IDAPython restart caused by passing
  `-odb` to `open_database()`. Keep normal database closing and isolated temporary files.
- Add real-worker lifecycle checks for clean EOF/explicit shutdown after decompilation and
  microcode generation, saved databases, read-only inputs, unusual paths and loader failures.
- Validated on macOS ARM64 with IDA `9.5.261001.a12ef234`: MCP smoke and batch conversion,
  42 coordinator tests, 42 functional checks, 2,029 hostile calls, endurance and real-worker
  concurrency/cleanup and standalone lifecycle checks. Large-binary scale testing was not run.

## 1.0.4

Two tools answered with something that could not be true. Both were found by asking a
second source the same question — objdump in one case, the tool's own sibling in the other.

### Fixed

- **`type_query` reported a size of 18446744073709551615.** `get_size()` answers BADSIZE for
  a function and for an incomplete struct; `type_inspect` had guarded against that since it
  was fixed, and its two siblings had not — so the two tools gave different answers for the
  same type. The three call sites now share one helper, and a type with no size reports none.
- **`xref_query` accepted any `direction` and answered nothing.** Values outside the three the
  parameter documents entered neither branch, and the empty result read as "this address has
  no xrefs" — for an address that had four. An unrecognised direction is now refused, which is
  what the server already did for an unknown source language.

### Testing

- Assertions over `type_inspect`, `type_query`, `xref_query` and `xrefs_to_field`, each checked
  against a source outside IDA: the compiler's own `sizeof`, and objdump's disassembly.
- The remaining test harnesses print line-buffered. A run killed rather than returned used to
  leave an empty log, which is exactly the run whose output is wanted.
- `int_convert` had a second implementation left in the worker after the tool moved to the
  coordinator. It was unreachable and had drifted — `"0x"` and `"08"` returned 0 there while
  the live one rejects them.

## 1.0.3

Two tools answered questions wrongly rather than incompletely. Both were found by checking
their output against an independent source — objdump for one, the C declaration for the other.

### Fixed

- **`xrefs_to_field` found nothing for the first field of any struct.** A zero-displacement
  access is written `[reg]` and typed `o_phrase`; the search looked only at `o_displ`, which the
  SDK defines as `[reg+N]`. An empty result asserts that a field has no references, so the answer
  was wrong rather than short. objdump counts two such accesses in the reference sample where the
  tool reported none.
- **`get_global_value` contradicted the type it reported.** An `int32_t` holding `0xFFFFFFFE` came
  back as `4294967294`, a number that type cannot hold. The variable's own type now decides how its
  bytes read. Float, pointer and unsigned types are unaffected — IDA reports no sign for them.

### Testing

- A killed test harness left its IDA worker running, reparented and holding two gigabytes for as
  long as the machine stayed up — which then made the next run more likely to be killed as well.
  Workers now exit with the harness that spawned them.
- The scale test kept its multi-gigabyte database in the default temp directory, which is a RAM
  disk on most systems, and printed nothing until analysis finished — so a run that was killed left
  no record of what it had been doing.

## 1.0.2

Four defects, two from adversarial testing of the 1.0.1 tools and two found while
diagnosing those — including one that strands a database on every restart.

### Fixed

- **A signal left every worker database behind.** The directories are removed by
  `Slot::drop`, which terminating on the default disposition never reaches: no
  unwinding, no destructors. An MCP client stops its servers with a signal, so each
  restart stranded one database per open session — gigabytes for a real binary, on a
  `/tmp` that is a RAM disk on most systems. SIGTERM and Ctrl-C now stop the workers
  and remove their directories first. Catching the signal alone was not enough: the
  stdio transport reads stdin on a blocking task the runtime waits for, and the peer's
  pipe is still open, so the process exits once everything it owns has been released.
- **`read_struct` could not read a bitfield.** `udm_t` carries offset and size in
  bits; both were divided by 8, which truncates anything narrower than a byte to
  nothing and loses the bit position of the rest — a 1-bit flag came back empty and a
  12-bit field came back as the byte beside it. Fields now report their value with its
  bit offset and width, sign-extended where the declaration is signed.
- **Unstored bytes read back as zeros.** `get_bytes` stops at the first byte the
  database holds no value for and returns the count it managed; three of the four call
  sites discarded it, leaving the caller's zero-filled buffer in place. `get_global_value`
  answered `0` for an uninitialized variable, indistinguishable from one that holds zero.
  A short read is now reported as such, and a field or variable with no stored bytes is
  marked rather than filled in.
- **The test scripts never removed their temp directories.** Each run left a database
  behind — several gigabytes for the scale suite — until `/tmp` filled and every
  process on the machine failed to write.

## 1.0.1

Five defects found by adversarial testing of the released 1.0.0 tools, each reproduced on a
purpose-built sample before and after the fix.

### Fixed

- **`switch_info` placed every case target 4 GiB too high** on tables of signed, table-relative
  entries. The entries were read unsigned, so a `movsxd` displacement of `0xFFFFF1C5` was added
  rather than subtracted. The base is now chosen from `SWI_SELFREL` / `SWI_ELBASE` / `SWI_SUBTRACT`
  as the SDK defines them — including the segment base that applies when `SWI_ELBASE` is absent,
  where the code had assumed zero. A target outside the database is reported as such instead of
  being emitted as a plausible address that resolves to nothing.
- **`switch_info` answered only at the jump itself**, though it claimed to work anywhere in the
  idiom: `get_switch_parent` is defined for the jump targets, not for the bounds check and table
  load that precede the jump. The idiom now resolves by walking forward, within the containing
  function, to the jump it ends at. Addresses that are genuinely not part of a switch still report
  `is_switch: false`.
- **`get_offset` resolved nothing.** `refinfo_t::target` is unset for most references — the target
  is computed from the operand value — so reading the field and falling back to the base reported
  address 0, which has a name. It now uses `calc_target()`, taking the operand value from `value`
  for immediates and `addr` otherwise.
- **`wait_analysis` could only ever time out** on work queued after the initial pass. idalib has no
  background analysis thread, and the worker never drove the queues, so polling `auto_is_ok()` in a
  sleep loop waited on something nothing was advancing. Redefining a type already applied across a
  database — from DWARF, for one — left `analysis_status` reporting pending work permanently.
- **`get_bytes` reported a negative size as exceeding the 64 KB cap**, having read it as unsigned.

### Changed

- `get_offset` and `clear_offset` no longer advertise the `type`, `base` and `target` parameters
  they share with `set_offset`. They read an operand; those three were accepted and discarded.

## 1.0.0 — IDA 9.4

First release built against the IDA 9.4 SDK. Earlier runtimes no longer configure: 9.4 replaced
the SDK's `bootstrap.cmake` with `cmake/idasdk_init.cmake`.

### Tools

64 → 103, in seven new categories reaching 9.4 subsystems that earlier releases did not expose:

- **Control flow** — `switch_info` resolves jump tables to their case targets; `try_blocks` exposes
  C++/SEH exception structure; `reg_value` asks IDA's value propagation what a register holds;
  plus `problems`, `fixups`, `seg_regs`.
- **Microcode** — the decompiler's IR, at any maturity level. The same function yields 8,242
  microinstructions at `generated` and 952 at `glbopt3`.
- **Strings** — including the entries the decompiler reconstructs, which carry no bytes at their
  address and no data scan finds.
- **Signatures** — FLIRT state, and function classification by origin. 130 of grep's 547 functions
  are thunks; separating them is the largest single noise reduction on a stripped binary.
- **Offsets** — mark an immediate as a reference so IDA resolves it to a name and creates the xref.
- **Index / dyld cache** — `index_*` (disabled by IDA under headless mode) and `dsc_*` for Apple
  shared caches.
- **Database internals** — netnode access, source-language parser selection, undo points.

### Fixed

- The worker aborted on a line that parsed but was not an object (`[]`, `null`), taking every
  in-flight request with it. Serialising a response containing invalid UTF-8 did the same.
- Concurrent opens could overshoot `IDA_MCP_MAX_SLOTS`: the capacity check released its lock
  before the slow `start()`, so opens of different paths all saw room. Capacity is now an atomic
  reservation held for the worker's life.
- A mutex was held across an await while sending to the worker; a full channel blocked every other
  caller in a phase no timeout covered.

### Architecture

- `worker/` split into `include/ida_hive/` and `src/`, with an `ida_hive` namespace. Ten headers
  that each declared one function collapsed into one.
- Commands are named functions registered from a table, not lambdas inline in a 400-line function.
- Shared preconditions and call-edge classification extracted; five duplicated copies of the xref
  walk removed.
- Warnings denied at build time on both sides. The SDK attaches `-w` to every target it defines,
  which had been silencing this project's own warnings as well.

### Testing

Ten gates, six of which need an activated IDA: adversarial (2,050 hostile calls), endurance
(no memory, descriptor or process leaks over 600 heavy calls), tool correctness (26 invariants),
real-IDA integration, and scale (454,461 functions, 2.1 GB, table sweeps still under a second).
CI covers the four that need no license, on Linux and Windows.


## Branch `fix/concurrency-and-locking`

Two waves of fixes. The concurrency/lifecycle work and the tool-surface work are independent and
were each verified (live MCP round-trips + the project smoke script).

### Concurrency, locking & lifecycle

- **Same-file concurrent open no longer fails.** IDA writes its database/lock files next to the
  input; previously the 2nd/3rd worker opening the same binary failed and exited before "ready"
  (the reported "open the same DLL from 3 agents → two die"). Each worker now uses a **private
  database directory** — raw binaries `chdir` into it and redirect via a bare relative `-odb`
  (so paths with spaces/backslashes can't break the redirect); `.i64/.idb` inputs are copied in and
  the copy is opened. The input's own directory is never written. Verified: 8 separate server
  processes opening the same binary concurrently all succeed.
- **Path canonicalization + dedup.** Opens are keyed by canonical path, so relative/`./`/symlink
  spellings of the same file dedup to one worker.
- **Per-path open locking.** Opens of the same binary serialize (dedup), while opens of *different*
  binaries run concurrently — one large, slow open no longer stalls the whole pool. Verified: a
  blocking open on one session does not delay requests on another.
- **`route()` no longer holds the sessions lock across long calls**, which previously let one
  `wait_analysis` stall every other session (tokio `RwLock` is write-preferring).
- **`close_session` is reference-counted.** Closing one session that shares a worker no longer kills
  it for the other sessions; the worker is stopped only when unreferenced.
- **Dead-worker reaping.** Workers that die on their own are pruned (freeing `max_slots` capacity)
  and their temp directories removed; `kill_on_drop` + `Drop` clean up on normal shutdown.
- **Structured startup errors.** A failed worker emits an `init_error` event (license / locked or
  unreadable file / copy / chdir) so the coordinator surfaces the real reason instead of a generic
  "exited before ready".
- **Atomic `save_idb`** (temp sibling + rename) so concurrent saves to the same path can't produce a
  torn database.
- **Configurable startup timeout** `IDA_MCP_OPEN_TIMEOUT` (default 600s) — raw-binary `open_file`
  blocks until initial analysis finishes, which can take minutes on large inputs.
- **Removed the one `unsafe` block** (raw pointer to `AtomicBool` → `Arc<AtomicBool>`); the crate is
  now `unsafe`-free. Preserved `batch_convert` input ordering. Bounded a worker-death race that could
  make a caller wait the full timeout.

### Tool-surface correctness (19 bugs, found by production validation)

- **Address-by-name everywhere.** `parse_ea` now resolves a function/symbol name (via `get_name_ea`)
  when the argument isn't numeric, instead of leaking a raw `{"error":"stoull"}`. This unblocks every
  `ea`-taking tool (`decompile`, `disasm`, `xrefs_*`, …) — names work as the schema always claimed.
  Unresolvable input returns a clear message.
- **Call-graph accuracy.** `callees`, `callgraph`, `func_profile`, `analyze_function`,
  `analyze_component` now count only real **call** xrefs (`fl_CN`/`fl_CF`), exclude the function
  itself, and dedup — previously every function listed itself as its own callee and fall-through /
  intra-function jumps were counted as calls.
- **`disasm`** starts at the requested address (was snapping to the containing function's start).
- **`diff_before_after`** invalidates the Hex-Rays cache before the "after" decompile, so the diff
  reflects the edit (was always `changed:false`).
- **`set_type`** tolerates a missing trailing `;` (the documented example omitted it).
- **`int_convert`** is computed without a worker session (was failing with "No active session").
- **`append_comments`** joins with an inline separator and returns the real result (the previous
  newline join was invisible to `disasm`, and success was hard-coded).
- **`get_global_value`** sizes the read from the item, not a hard-coded 8 bytes (was over-reading
  into the adjacent variable).
- **`lookup_func`** resolves export/alias names via the entry table + demangled match (e.g. `malloc`,
  `getc`), and its parameter is now `ea` for consistency with the other tools.
- **`save_idb`** returns an `error` message when the save fails (was a silent `success:false`).
- **`xref_query`** `from`-rows report the source function (consistent with `to`-rows).
- **`declare_stack`** builds the lvar locator via `locate_lvar` so a retype can apply, and no longer
  reports `success:true` when a requested retype was dropped (it returns an error instead).
- **`declare_type`** reports the parse result as `errors` (was mislabeled `parsed`).
- **`type_inspect`** returns a null size for function types (was the `BADSIZE` sentinel).
- **`undefine(size=0)`** defaults to the item size instead of doing nothing.
- **`imports`** default `limit` lowered to 100 (500 could overflow the response size cap).
- **`list_instances`** no longer reports a stale cached `analyzing` flag.

### Documentation

- README corrected: raw-binary `open_file` is **synchronous/blocking** (not "background"); added the
  concurrency/isolation model, the `IDASDK=…/src` + `IDABIN` build variables, `IDA_MCP_OPEN_TIMEOUT`,
  measured analysis timings, and a behavior/limitations section.
- The MCP server `instructions` and the `open_file` tool description were corrected to match (they
  previously claimed background analysis / immediate return).

### Known / not changed

- `wait_analysis` blocking the full timeout was observed once under heavy concurrent load but could
  not be reproduced in isolation; left for investigation under load.
- Same-file sessions sharing one mutable database, and a hard `SIGKILL` of the coordinator orphaning
  workers, are documented behaviors rather than fixes.
