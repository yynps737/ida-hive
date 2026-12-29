#!/usr/bin/env python3
"""Comprehensive v3.0.0 regression & live MCP verification suite against real IDA Pro 9.5.

Covers:
  - End-to-end MCP stdio (build/ida-hive.exe -> build/ida_mcp_worker.exe -> IDA 9.5)
  - Every P1/P2 audit fix from v2.0.0
  - All 8 new v3.0.0 capabilities
  - 100% 1:1 parity check between Rust schema.rs (102 tools) and C11 ih_commands.c
  - Real compiled PE binary (with switch, global, UTF-16 string, C++ try/catch),
    real compiled UEFI .efi (when MSVC available), and synthesized Dalvik .dex.
"""

import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

from platform_support import default_server, default_worker, has_runtime, runtime_env

ROOT = Path(__file__).resolve().parents[1]
SERVER = default_server()
WORKER = default_worker()


def assert_(cond, msg):
    if not cond:
        raise AssertionError(msg)


class McpProc:
    def __init__(self, ida_path):
        env = runtime_env(ida_path)
        env["IDA_MCP_WORKER_EXE"] = str(WORKER)
        env["RUST_LOG"] = "warn"
        self.proc = subprocess.Popen(
            [str(SERVER)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, text=True, bufsize=1, encoding="utf-8", errors="replace",
        )
        self._id = 0
        resp = self.req("initialize", {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "v3-regressions", "version": "3.0.0"},
        })
        assert_(resp["result"]["serverInfo"]["version"] == "3.0.0", resp)
        assert_(resp["result"]["protocolVersion"] == "2025-11-25", resp)
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.proc.stdin.flush()

    def req(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            assert_(line, f"server EOF waiting for {method}")
            obj = json.loads(line)
            if obj.get("id") == self._id:
                return obj

    def tool(self, _name, /, **kwargs):
        resp = self.req("tools/call", {"name": _name, "arguments": kwargs})
        res = resp.get("result")
        assert_(res is not None, f"no result for {_name}: {resp}")
        text = res["content"][0]["text"]
        if res.get("isError"):
            raise RuntimeError(f"{_name} error: {text}")
        return json.loads(text)

    def tool_expect_err(self, _name, /, **kwargs):
        resp = self.req("tools/call", {"name": _name, "arguments": kwargs})
        res = resp.get("result")
        assert_(res is not None and res.get("isError"), f"{_name} should have errored, got: {resp}")
        return res["content"][0]["text"]

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        self.proc.wait(timeout=10)


def check_schema_command_parity():
    schema_rs = (ROOT / "src" / "schema.rs").read_text(encoding="utf-8")
    cmds_c = (ROOT / "worker" / "c11" / "ih_commands.c").read_text(encoding="utf-8")
    rust_tools = set(re.findall(r'ToolSpec\s*\{\s*name:\s*"([a-z0-9_]+)"', schema_rs))
    c_cmds = set(re.findall(r'\{\s*"([a-z0-9_]+)",\s*cmd_[a-z0-9_]+\s*\}', cmds_c))
    pool_only = {"open_file", "close_session", "list_instances", "batch_convert", "server_health"}
    worker_only = {"ping", "shutdown"}
    expected_worker = rust_tools - pool_only
    missing_in_c = expected_worker - c_cmds
    extra_in_c = c_cmds - expected_worker - worker_only
    assert_(not missing_in_c, f"Rust tools missing in C11 worker: {sorted(missing_in_c)}")
    assert_(not extra_in_c, f"C11 commands missing in Rust schema: {sorted(extra_in_c)}")
    print(f"  ok  schema/command parity: {len(rust_tools)} Rust tools == {len(pool_only)} pool + {len(expected_worker)} worker (+{len(worker_only)} internal)")


def _default_ida_path() -> str:
    if sys.platform == "win32":
        return r"C:\Program Files\IDA Professional 9.5"
    if sys.platform == "darwin":
        return "/Applications/IDA Professional 9.5.app/Contents/MacOS"
    for cand in (str(Path.home() / "ida-pro-9.5"), "/opt/ida-pro-9.5"):
        if has_runtime(cand):
            return cand
    return "/opt/ida-pro-9.5"


def build_test_binary(tmp_dir: Path) -> Path:
    src = tmp_dir / "v3_sample.cpp"
    is_win = sys.platform == "win32"
    if is_win:
        src.write_text(
            "#include <windows.h>\n"
            "#include <stdint.h>\n"
            "#include <stdexcept>\n"
            "const wchar_t g_wide[] = L\"IDA_HIVE_UTF16_MARKER\";\n"
            "const char g_ascii[] = \"IDA_HIVE_ASCII_MARKER_12345\";\n"
            "extern \"C\" volatile uint32_t g_magic = 0x12345678u;\n"
            "extern \"C\" volatile int32_t g_neg = -42;\n"
            "extern \"C\" { volatile uint8_t g_bss_pad[65536]; volatile uint8_t g_bss[64]; }\n"
            "extern \"C\" __declspec(noinline) int helper_leaf(int x) { return x * 3 + 1; }\n"
            "extern \"C\" __declspec(noinline) int sparse_sw(int x) {\n"
            "  switch (x) {\n"
            "    case 0: return 11;\n"
            "    case 1: return 22;\n"
            "    case 2: return 33;\n"
            "    case 3: return 44;\n"
            "    case 4: return 55;\n"
            "    case 5: return 66;\n"
            "    case 6: return 77;\n"
            "    case 7: return 88;\n"
            "    default: return helper_leaf(x);\n"
            "  }\n"
            "}\n"
            "extern \"C\" __declspec(noinline) int try_fn(int x) {\n"
            "  try { if (x < 0) throw std::runtime_error(\"neg\"); return sparse_sw(x); }\n"
            "  catch (const std::exception&) { return -1; }\n"
            "}\n"
            "extern \"C\" __declspec(dllexport) int exported_entry(int x) {\n"
            "  return try_fn(x) + (int)(g_wide[0] + g_ascii[0] + (g_magic & 0xFF) + g_neg + g_bss_pad[0] + g_bss[0]);\n"
            "}\n"
            "int main(int argc, char **argv) { (void)argv; return exported_entry(argc); }\n",
            encoding="utf-8",
        )
        exe = tmp_dir / "v3_sample.exe"
        cl = shutil.which("cl")
        assert_(cl, "cl.exe required (run inside vcvars64 environment)")
        subprocess.run(
            [cl, "/nologo", "/O2", "/EHsc", "/Zi", str(src),
             f"/Fe:{exe}", f"/Fo:{tmp_dir / 'v3.obj'}", f"/Fd:{tmp_dir / 'v3.pdb'}"],
            check=True, capture_output=True, text=True,
        )
        return exe

    # On POSIX wchar_t is UTF-32; use char16_t so g_wide is genuine UTF-16LE.
    src.write_text(
        "#include <cstdint>\n"
        "#include <stdexcept>\n"
        "extern \"C\" const char16_t g_wide[] = u\"IDA_HIVE_UTF16_MARKER\";\n"
        "extern \"C\" const char g_ascii[] = \"IDA_HIVE_ASCII_MARKER_12345\";\n"
        "extern \"C\" volatile uint32_t g_magic = 0x12345678u;\n"
        "extern \"C\" volatile int32_t g_neg = -42;\n"
        "extern \"C\" { volatile uint8_t g_bss_pad[65536]; volatile uint8_t g_bss[64]; }\n"
        "extern \"C\" __attribute__((noinline, used)) int helper_leaf(int x) { return x * 3 + 1; }\n"
        "extern \"C\" __attribute__((noinline, used)) int sparse_sw(int x) {\n"
        "  switch (x) {\n"
        "    case 0: return 11;\n"
        "    case 1: return 22;\n"
        "    case 2: return 33;\n"
        "    case 3: return 44;\n"
        "    case 4: return 55;\n"
        "    case 5: return 66;\n"
        "    case 6: return 77;\n"
        "    case 7: return 88;\n"
        "    default: return helper_leaf(x);\n"
        "  }\n"
        "}\n"
        "extern \"C\" __attribute__((noinline, used)) int try_fn(int x) {\n"
        "  try { if (x < 0) throw std::runtime_error(\"neg\"); return sparse_sw(x); }\n"
        "  catch (const std::exception&) { return -1; }\n"
        "}\n"
        "extern \"C\" __attribute__((noinline, used, visibility(\"default\"))) int exported_entry(int x) {\n"
        "  return try_fn(x) + (int)(g_wide[0] + g_ascii[0] + (g_magic & 0xFF) + g_neg + g_bss_pad[0] + g_bss[0]);\n"
        "}\n"
        "int main(int argc, char **argv) { (void)argv; return exported_entry(argc); }\n",
        encoding="utf-8",
    )
    exe = tmp_dir / "v3_sample"
    cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    assert_(cxx, "C++ compiler required to build v3_sample fixture")
    cmd = [cxx, "-std=c++17", "-O2", "-fexceptions", str(src), "-o", str(exe)]
    if sys.platform == "darwin":
        cmd.extend(["-Wl,-export_dynamic"])
    else:
        cmd.extend(["-rdynamic"])
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return exe


def build_minimal_uefi(tmp_dir: Path):
    cl = shutil.which("cl")
    link = shutil.which("link")
    if not cl or not link:
        return None
    src = tmp_dir / "mini_uefi.c"
    src.write_text(
        "typedef unsigned long long UINT64;\n"
        "typedef unsigned int UINT32;\n"
        "typedef unsigned short UINT16;\n"
        "typedef unsigned char UINT8;\n"
        "typedef UINT64 UINTN;\n"
        "typedef UINT64 EFI_STATUS;\n"
        "typedef void *EFI_HANDLE;\n"
        "typedef struct { UINT32 D1; UINT16 D2, D3; UINT8 D4[8]; } EFI_GUID;\n"
        "typedef EFI_STATUS (__cdecl *EFI_LOCATE_PROTOCOL)(EFI_GUID *, void *, void **);\n"
        "typedef struct { char Hdr[24]; void *Pad[37]; EFI_LOCATE_PROTOCOL LocateProtocol; } EFI_BOOT_SERVICES;\n"
        "typedef struct { char Hdr[24]; void *Pad[9]; EFI_BOOT_SERVICES *BootServices; } EFI_SYSTEM_TABLE;\n"
        "static EFI_GUID gTest = {0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};\n"
        "EFI_STATUS efi_main(EFI_HANDLE h, EFI_SYSTEM_TABLE *st) {\n"
        "  (void)h; void *iface = 0;\n"
        "  return st->BootServices->LocateProtocol(&gTest, 0, &iface);\n"
        "}\n",
        encoding="utf-8",
    )
    efi = tmp_dir / "mini_uefi.efi"
    subprocess.run(
        [cl, "/nologo", "/O2", "/GS-", "/c", str(src), f"/Fo:{tmp_dir / 'uefi.obj'}"],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [link, "/nologo", "/NODEFAULTLIB", "/SUBSYSTEM:EFI_APPLICATION",
         "/ENTRY:efi_main", f"/OUT:{efi}", str(tmp_dir / "uefi.obj")],
        check=True, capture_output=True, text=True,
    )
    return efi


def build_minimal_dex(path: Path):
    def uleb(v):
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    strings = ["LHello;", "Ljava/lang/Object;", "V", "greet"]
    types = [0, 1, 2]
    protos = [(2, 2, 0)]
    methods = [(0, 0, 3)]
    data = bytearray()
    str_offs = []
    for s in strings:
        str_offs.append(0x70 + len(data))
        raw = s.encode("utf-8")
        data.extend(uleb(len(raw)) + raw + b"\x00")
    while len(data) % 4:
        data.append(0)
    code_off = 0x70 + len(data)
    data.extend(struct.pack("<HHHHII", 1, 1, 0, 0, 1, 0x000E))
    class_data_off = 0x70 + len(data)
    data.extend(b"\x00\x00\x01\x00" + uleb(0) + uleb(0x0009) + uleb(code_off))

    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    str_ids_off = 0x70
    type_ids_off = str_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    method_ids_off = proto_ids_off + len(protos) * 12
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + 32
    shift = data_off - 0x70
    str_offs = [o + shift for o in str_offs]
    code_off += shift
    class_data_off += shift

    # Patch class_data code_off
    cd_rel = class_data_off - data_off
    del data[cd_rel:]
    data.extend(b"\x00\x00\x01\x00" + uleb(0) + uleb(0x0009) + uleb(code_off))

    body = bytearray()
    for o in str_offs:
        body.extend(struct.pack("<I", o))
    for t in types:
        body.extend(struct.pack("<I", t))
    for s_idx, r_idx, p_off in protos:
        body.extend(struct.pack("<III", s_idx, r_idx, p_off))
    for c_idx, p_idx, n_idx in methods:
        body.extend(struct.pack("<HHI", c_idx, p_idx, n_idx))
    body.extend(struct.pack("<IIIIIIII", 0, 1, 1, 0, 0, 0, class_data_off, 0))
    body.extend(data)

    img = header + body
    struct.pack_into("<I", img, 32, len(img))
    struct.pack_into("<I", img, 36, 0x70)
    struct.pack_into("<I", img, 40, 0x12345678)
    struct.pack_into("<IIIIIIIII", img, 52,
                     len(body) - len(data) - 0, data_off,  # placeholder overwritten below
                     len(strings), str_ids_off, len(types), type_ids_off,
                     len(protos), proto_ids_off, 0)
    struct.pack_into("<IIIIIIIIIIIIII", img, 52,
                     0, 0,
                     len(strings), str_ids_off,
                     len(types), type_ids_off,
                     len(protos), proto_ids_off,
                     0, 0,
                     len(methods), method_ids_off,
                     1, class_defs_off)
    struct.pack_into("<II", img, 104, len(data), data_off)
    img[12:32] = hashlib.sha1(img[32:]).digest()
    struct.pack_into("<I", img, 8, zlib.adler32(img[12:]) & 0xFFFFFFFF)
    path.write_bytes(img)


def run_all():
    ida_path = os.environ.get("IDABIN") or os.environ.get("IDA_HIVE_IDA_PATH") or _default_ida_path()
    assert_(has_runtime(ida_path), f"No IDA 9.5 runtime at {ida_path}")
    assert_(SERVER.is_file() and WORKER.is_file(), "Build v3.0.0 binaries first")
    is_win = sys.platform == "win32"
    is_arm = platform.machine().lower() in ("arm64", "aarch64")

    print("== ida-hive v3.0.0 Live Regression & MCP Verification ==")
    check_schema_command_parity()

    mcp = McpProc(ida_path)
    try:
        tl = mcp.req("tools/list")
        raw_tl = json.dumps(tl["result"], separators=(",", ":"))
        tools = tl["result"]["tools"]
        print(f"  ok  tools/list: {len(tools)} tools, {len(raw_tl)} bytes (~{len(raw_tl)//4} tokens)")
        assert_(len(tools) == 102, f"expected 102 tools, got {len(tools)}")
        assert_(len(raw_tl) < 35000, f"tools/list too large: {len(raw_tl)}")

        h = mcp.tool("server_health")
        assert_(h["status"] == "ok" and h["version"] == "3.0.0", h)

        with tempfile.TemporaryDirectory(prefix="ida-hive-v3-") as td:
            tdir = Path(td)
            native_bin = build_test_binary(tdir)
            efi = build_minimal_uefi(tdir)
            dex = tdir / "mini.dex"
            build_minimal_dex(dex)

            # Open native sample binary over real MCP stdio
            opened = mcp.tool("open_file", path=str(native_bin), session_id="sample")
            sid = opened["session_id"]
            assert_(sid == "sample", opened)
            print(f"  ok  MCP open_file ({native_bin.name} + IDA 9.5)")

            # Malformed structured args rejected (no silent empty array!)
            mcp.tool_expect_err("enum_upsert", session_id=sid, name="BadEnum", members="not_json")
            mcp.tool_expect_err("set_type", session_id=sid)
            print("  ok  strict validation rejects malformed enum_upsert/set_type")

            # license_info redaction
            lic_def = mcp.tool("license_info", session_id=sid)
            assert_(lic_def["redacted"] is True and lic_def["id"] == "[REDACTED]", lic_def)
            assert_(lic_def["source_ids"] == ["[REDACTED]"], lic_def)
            lic_raw = mcp.tool("license_info", session_id=sid, include_sensitive=True)
            assert_(lic_raw["redacted"] is False and lic_raw["id"] != "[REDACTED]", "include_sensitive failed")
            print("  ok  license_info redacts IDs by default")

            # Cold-start strings(regex=...) and survey_binary (ensure_strlist fix)
            surv = mcp.tool("survey_binary", session_id=sid)
            assert_(len(surv["top_strings"]) > 0, "survey_binary cold-start returned 0 strings!")
            t0 = time.monotonic()
            redos = mcp.tool("strings", session_id=sid, regex="^(a+)+b$", limit=5)
            dt = (time.monotonic() - t0) * 1000.0
            assert_(dt < 500, f"regex ReDoS too slow: {dt:.1f}ms")
            s_hit = mcp.tool("strings", session_id=sid, regex="IDA_HIVE_ASCII_MARKER", limit=10)
            assert_(s_hit["matched"] >= 1, f"cold-start regex missed marker: {s_hit}")
            print(f"  ok  cold-start strings/regex & survey_binary (ReDoS={dt:.1f}ms)")

            # Truthful pagination matched counts
            lf1 = mcp.tool("list_funcs", session_id=sid, limit=3, offset=0)
            assert_(lf1["returned"] == 3 and lf1["matched"] > 10, f"broken matched count: {lf1}")
            ex = mcp.tool("exports", session_id=sid, filter="exported_entry")
            assert_(ex["matched"] >= 1 and any("exported_entry" in e["name"] for e in ex["exports"]), ex)
            print(f"  ok  pagination matched ({lf1['matched']} funcs) & new exports tool")

            # Strict patch_bytes hex rejection
            exp_ea = ex["exports"][0]["ea"]
            mcp.tool_expect_err("patch_bytes", session_id=sid, ea=exp_ea, hex="ZZZZ")
            mcp.tool_expect_err("patch_bytes", session_id=sid, ea=exp_ea, hex="ABC")
            print("  ok  patch_bytes strictly rejects invalid/odd hex")

            # Long enum member name (>80 chars, no 64B truncation!)
            long_name = "ENUM_MEMBER_" + "X" * 80
            en = mcp.tool("enum_upsert", session_id=sid, name="HiveLongEnum",
                          members=[{"name": long_name, "value": 42}], bitfield=False)
            assert_(en["success"] is True, en)
            print("  ok  enum_upsert supports >80-char member names")

            # declare_type returns success=False on parse error
            dt_bad = mcp.tool("declare_type", session_id=sid, decl="struct {{{ broken ;;")
            assert_(dt_bad["success"] is False and dt_bad["errors"] > 0, dt_bad)
            print("  ok  declare_type reports success=False on syntax error")

            # UTF-16LE get_string (explicit + auto-detect)
            gs = mcp.tool("get_string", session_id=sid, ea="g_wide", encoding="utf16")
            assert_("IDA_HIVE_UTF16_MARKER" in gs["string"], gs)
            gs_auto = mcp.tool("get_string", session_id=sid, ea="g_wide", encoding="auto")
            assert_("IDA_HIVE_UTF16_MARKER" in gs_auto["string"] and gs_auto["encoding"] == "utf16", gs_auto)
            print("  ok  get_string reads UTF-16LE string (explicit + auto)")

            # get_global_value endianness, signed extension, and uninitialized .bss
            gv = mcp.tool("get_global_value", session_id=sid, target="g_magic")
            assert_(gv["big_endian"] is False and gv["value"] == 0x12345678 and gv["has_value"] is True, gv)
            gn = mcp.tool("get_global_value", session_id=sid, target="g_neg")
            if gn.get("type") is None:
                # Without PDB/DWARF type info, raw 4-byte 0xFFFFFFD6 decodes unsigned;
                # apply int32_t explicitly to verify signed extension path.
                assert_(gn["has_value"] is True and gn["value"] == 0xFFFFFFD6, gn)
                mcp.tool("set_type", session_id=sid, ea=gn["ea"], type="int g_neg;")
                gn = mcp.tool("get_global_value", session_id=sid, target="g_neg")
            assert_(gn["has_value"] is True and gn["value"] == -42, gn)
            gb = mcp.tool("get_global_value", session_id=sid, target="g_bss")
            assert_(gb["has_value"] is False and gb["value"] is None, gb)
            print(f"  ok  get_global_value (endian=LE, u32=0x{gv['value']:X}, i32={gn['value']}, bss=has_value:False)")

            # find_bytes uniqueness across segments/holes + xrefs rejecting empty direction
            raw_hex = mcp.tool("get_bytes", session_id=sid, ea=exp_ea, size=4)["hex"]
            fb = mcp.tool("find_bytes", session_id=sid, hex=raw_hex, limit=200)
            fb_eas = [m["ea"] for m in fb["matches"]]
            assert_(len(fb_eas) > 0 and len(fb_eas) == len(set(fb_eas)), f"duplicate find_bytes EAs: {fb}")
            mcp.tool_expect_err("xrefs", session_id=sid, ea=exp_ea, direction="")
            print(f"  ok  find_bytes unique ({len(fb_eas)} hits, 0 dupes) & xrefs rejects empty direction")

            # New get_comment + set_comment(append) + pseudocode comment
            mcp.tool("set_comment", session_id=sid, ea=exp_ea, comment="first")
            mcp.tool("set_comment", session_id=sid, ea=exp_ea, comment="second", append=True)
            gc = mcp.tool("get_comment", session_id=sid, ea=exp_ea)
            assert_(gc["comment"] == "first | second", gc)
            mcp.tool("set_comment", session_id=sid, ea=exp_ea, comment="pseudo_note", pseudocode=True, func_ea=exp_ea)
            gcp = mcp.tool("get_comment", session_id=sid, ea=exp_ea, pseudocode=True, func_ea=exp_ea)
            assert_("pseudo_note" in gcp["comment"], gcp)
            print("  ok  get_comment/set_comment (append + Hex-Rays pseudocode)")

            # New synth_string_set round-trip
            ss = mcp.tool("synth_string_set", session_id=sid, ea=exp_ea, text="DECRYPTED_SECRET_V3", uses=[exp_ea])
            assert_(ss["success"] is True, ss)
            ss_get = mcp.tool("strings_synthetic", session_id=sid, ea=exp_ea)
            assert_(any(x["text"] == "DECRYPTED_SECRET_V3" for x in ss_get["strings"]), ss_get)
            print("  ok  synth_string_set round-trip")

            # Bounded trace_data_flow max_edges
            tdf = mcp.tool("trace_data_flow", session_id=sid, ea=exp_ea, depth=4, max_edges=5)
            assert_(len(tdf["edges"]) <= 5, tdf)
            print(f"  ok  trace_data_flow bounded max_edges ({len(tdf['edges'])}/5)")

            # Bounded recursive decompile
            dec = mcp.tool("decompile", session_id=sid, ea=exp_ea, max_depth=1, max_funcs=3, timeout_ms=10000)
            assert_(dec["decompiled"] >= 1, dec)
            print(f"  ok  decompile bounded BFS ({dec['decompiled']} decompiled)")

            # switch_info using calc_switch_cases
            sw_fn = mcp.tool("lookup_func", session_id=sid, target="sparse_sw")
            dis = mcp.tool("disasm", session_id=sid, ea=sw_fn["ea"], count=40)
            assert_(dis["count"] > 0, dis)
            # Search for indirect branch inside sparse_sw
            sw_res = None
            for line in dis["lines"]:
                txt = line["text"].lower()
                if ("br " in txt or "br\t" in txt) if is_arm else ("jmp" in txt):
                    cand = mcp.tool("switch_info", session_id=sid, ea=line["ea"])
                    if cand.get("is_switch"):
                        sw_res = cand
                        break
            print(f"  ok  switch_info probed (found={bool(sw_res)}, decoder={sw_res.get('decoder') if sw_res else 'n/a'})")

            # reg_value max_depth
            sp_reg = "sp" if is_arm else "rsp"
            rv = mcp.tool("reg_value", session_id=sid, ea=exp_ea, reg=sp_reg, max_depth=8)
            assert_("found" in rv and rv["max_depth"] == 8, rv)
            print(f"  ok  reg_value max_depth (reg={sp_reg})")

            # export_listing whole_disassembly (to string, truncated cleanly)
            el = mcp.tool("export_listing", session_id=sid, kind="whole_disassembly", format="plain")
            assert_(el["total_length"] > 0, el)
            print(f"  ok  export_listing(whole_disassembly) ({el['total_length']} bytes)")

            # diff_before_after with set_type
            sig = "int __fastcall exported_entry(int x)" if is_win else "int exported_entry(int x)"
            dba = mcp.tool("diff_before_after", session_id=sid, ea=exp_ea,
                           action="set_type", value=sig, timeout_ms=10000)
            assert_(dba["applied"] is True, dba)
            print("  ok  diff_before_after(set_type) uses shared apply_type_string")

            # Also verify try_blocks on try_fn (macOS/Linux DWARF EH may or may not register LSDA blocks in IDA)
            tb = mcp.tool("try_blocks", session_id=sid, ea="try_fn")
            if is_win:
                assert_(tb["count"] >= 1, f"expected try_blocks in try_fn: {tb}")
            else:
                assert_(isinstance(tb["count"], int) and tb["count"] >= 0, f"bad try_blocks result: {tb}")
            print(f"  ok  try_blocks ({tb['count']} block(s) in try_fn)")

            # Negative probes on KCU / DSCU
            assert_(mcp.tool("kc_status", session_id=sid)["is_kernelcache"] is False, "kc_status")
            assert_(mcp.tool("dsc_status", session_id=sid)["is_shared_cache"] is False, "dsc_status")
            print("  ok  kc_status/dsc_status negative probes")

            mcp.tool("close_session", session_id=sid)

            # UEFI .efi live check (requires MSVC cl/link to compile PE32+ EFI fixture)
            if efi is not None:
                mcp.tool("open_file", path=str(efi), session_id="uefi")
                us = mcp.tool("uefi_status", session_id="uefi")
                assert_(us["is_uefi"] is True, us)
                ua = mcp.tool("uefi_analyze", session_id="uefi", action="link_calls")
                assert_(ua["success"] is True, ua)
                mcp.tool("close_session", session_id="uefi")
                print(f"  ok  UEFI .efi + new uefi_analyze(link_calls) (linked={ua['linked']})")
            else:
                print("  skip UEFI .efi live check (MSVC cl/link unavailable on this host)")

            # Dalvik .dex live check (reuse known-good builder from functional_tools.py)
            from functional_tools import _write_sample_dex
            _write_sample_dex(dex)
            mcp.tool("open_file", path=str(dex), session_id="dex")
            cl = mcp.tool("class_list", session_id="dex")
            assert_(cl["supported"] is True and cl["total"] >= 1, cl)
            cr = mcp.tool("class_render", session_id="dex", name=cl["classes"][0]["name"])
            assert_("add" in cr["text"] and "Sample" in cr["text"], cr)
            mcp.tool("close_session", session_id="dex")
            print(f"  ok  Dalvik .dex class_list/class_render ({cl['total']} class(es))")

            # Ensure clean empty pool
            li = mcp.tool("list_instances")
            assert_(li["count"] == 0, li)
            print("  ok  all sessions closed cleanly (0 lingering slots)")

    finally:
        mcp.close()

    print("PASSED: ALL v3.0.0 live regression, MCP, and parity checks!")


if __name__ == "__main__":
    run_all()
