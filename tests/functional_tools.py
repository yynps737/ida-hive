#!/usr/bin/env python3
"""Correctness pass over the IDA 9.4/9.5 tools, against a real database.

The adversarial suite proves these tools survive bad input; it says nothing about
whether the data they return is right. A handler that quietly returns an empty list,
or a count that disagrees with its own contents, passes every test written so far.

Each check here asserts an invariant that must hold for the answer to be meaningful:
a total that equals the sum of its parts, a round-trip that comes back unchanged, an
optimization stage that removes instructions rather than adding them. Where a result
depends on the binary, the check asserts the shape rather than a specific value.

Needs an activated IDA. Skips cleanly when one is not present.

Usage:
  python3 tests/functional_tools.py [--worker PATH] [--target BINARY]
"""

import argparse
import json
import os
import platform
import signal
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from platform_support import default_worker, has_runtime, runtime_env

ROOT = Path(__file__).resolve().parents[1]

CHECKS = []


def check(name):
    def wrap(fn):
        CHECKS.append((name, fn))
        return fn
    return wrap


def die_with_parent():
    """Ask the kernel to kill this child when its parent goes away.

    A harness killed outright — by a memory-pressure policy, most often — runs no
    cleanup, and the IDA worker it spawned is reparented and keeps running. Each one
    holds its resident set for as long as the machine is up, which is then the reason
    the next run gets killed too.
    """
    try:
        import ctypes
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
    except Exception:
        pass


class Worker:
    def __init__(self, worker, target, db_dir, ida_path):
        self.worker, self.ida_path = worker, ida_path
        env = runtime_env(ida_path)
        popen_kwargs = {"preexec_fn": die_with_parent} if os.name != "nt" else {}
        self.proc = subprocess.Popen(
            [str(worker), str(target), str(db_dir)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, text=True, bufsize=1, encoding="utf-8", errors="replace", **popen_kwargs,
        )
        self.next_id = 0
        deadline = time.time() + 300
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("worker exited before ready")
            msg = json.loads(line)
            if msg.get("event") == "ready":
                self.ready = msg["data"]
                return
            if msg.get("event") == "init_error":
                raise RuntimeError(f"init failed: {msg.get('data')}")
        raise RuntimeError("worker never became ready")

    def __call__(self, method, **params):
        """Returns the result payload, or raises with the worker's error message."""
        self.next_id += 1
        rid = self.next_id
        self.proc.stdin.write(json.dumps({"id": rid, "method": method, "params": params}) + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + 180
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"{method}: worker died")
            msg = json.loads(line)
            if msg.get("event"):
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise RuntimeError(f"{method}: {msg['error']['message']}")
            return msg["result"]
        raise TimeoutError(f"{method}: no reply")

    def try_call(self, method, **params):
        """As above, but returns None instead of raising — for optional features."""
        try:
            return self(method, **params)
        except RuntimeError:
            return None

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def assert_(cond, msg):
    if not cond:
        raise AssertionError(msg)


BITFIELD_SRC = (
    "struct bits_t { unsigned a:1; unsigned b:3; unsigned c:12; signed s:5;\n"
    "                long long pad1; long long pad2; };\n"
    "struct bits_t g_bits;\n"
    "int main(void) { return g_bits.a; }\n")


DWARF_TYPE_SRC = (
    "struct record_t { long a; long b; char pad[64]; };\n"
    "struct record_t g;\n"
    "long f(struct record_t *r) { return r->a + r->b; }\n"
    "int main(void) { return (int)f(&g); }\n")


SIGNED_SRC = (
    "#include <stdint.h>\n"
    "int64_t g_i64 = -2; int32_t g_i32 = -2; int16_t g_i16 = -2; int8_t g_i8 = -2;\n"
    "uint32_t g_u32 = 4294967294u;\n"
    "int main(void){ return (int)(g_i64+g_i32+g_i16+g_i8+g_u32); }\n")


STRUCT_FIELD_SRC = (
    "struct rec { int a; int b; long c; };\n"
    "int use(struct rec *r) { int t = r->a; t += r->b; t += (int)r->c; r->a = t; return t; }\n"
    "int main(void){ struct rec x = {1,2,3}; return use(&x); }\n")


TYPE_SIZE_SRC = (
    "#include <stdio.h>\n#include <stdint.h>\n"
    "struct plain { int a; long b; };\n"
    "typedef struct plain plain_td;\n"
    "typedef plain_td plain_td2;\n"
    "union onion { uint64_t q; double d; char c[8]; };\n"
    "enum colour { RED, GREEN, BLUE = 300 };\n"
    "struct bits { unsigned a:1; unsigned b:3; unsigned c:12; };\n"
    "struct flexy { int n; char tail[]; };\n"
    "#ifdef _MSC_VER\nstruct __declspec(align(64)) overaligned { char c; };\n#else\nstruct __attribute__((aligned(64))) overaligned { char c; };\n#endif\n"
    "typedef int (*fnptr)(int, long);\n"
    "typedef int arr10[10];\n"
    "struct plain gp; plain_td gt; plain_td2 gt2; union onion go; enum colour gc;\n"
    "struct bits gb; struct flexy gf; struct overaligned gv; fnptr gfn; arr10 ga;\n"
    "int main(void){\n"
    "  printf(\"plain %zu\\n\", sizeof(struct plain));\n"
    "  printf(\"plain_td %zu\\n\", sizeof(plain_td));\n"
    "  printf(\"plain_td2 %zu\\n\", sizeof(plain_td2));\n"
    "  printf(\"onion %zu\\n\", sizeof(union onion));\n"
    "  printf(\"colour %zu\\n\", sizeof(enum colour));\n"
    "  printf(\"bits %zu\\n\", sizeof(struct bits));\n"
    "  printf(\"flexy %zu\\n\", sizeof(struct flexy));\n"
    "  printf(\"overaligned %zu\\n\", sizeof(struct overaligned));\n"
    "  printf(\"fnptr %zu\\n\", sizeof(fnptr));\n"
    "  printf(\"arr10 %zu\\n\", sizeof(arr10));\n"
    "  return gp.a+gt.a+gt2.a+(int)go.q+gc+gb.a+gf.n+gv.c+(int)(size_t)gfn+ga[0];\n"
    "}\n")


XREF_SRC = (
    "int helper(int x) { return x * 3; }\n"
    "int caller_a(int x) { return helper(x) + 1; }\n"
    "int caller_b(int x) { return helper(x) + 2; }\n"
    "int main(void) { return caller_a(1) + caller_b(2) + helper(3); }\n")


CFG_SRC = (
    "int sink(int);\n"
    "int cfg(int n) {\n"
    "  int s = 0;\n"
    "  if (n > 10) { s = n * 2; } else { s = n + 7; }\n"
    "  while (n > 0) { s += n; n--; }\n"
    "  if (s & 1) s = sink(s);\n"
    "  return s;\n"
    "}\n"
    "int sink(int x) { return x ^ 0x5A; }\n"
    "int main(void) { return cfg(13) + cfg(3); }\n")


STRUCTS_SRC = (
    "struct alpha { int a; };\n"
    "struct beta { long b; char c; };\n"
    "union gamma_u { int i; float f; };\n"
    "union delta_u { long l; double d; char s[8]; };\n"
    "struct nested { struct alpha in; union gamma_u u; };\n"
    "struct alpha g1; struct beta g2; union gamma_u g3; union delta_u g4; struct nested g5;\n"
    "int main(void){ return g1.a+(int)g2.b+g3.i+(int)g4.l+g5.in.a; }\n")


def _build_sample(w, source):
    """Compiles a sample and opens it in its own worker.

    Returns (worker, tempdir) or a note explaining why the check is vacuous. The
    system binaries these tests run against are stripped and carry no struct types,
    so anything type-shaped needs a sample built here.
    """
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("cl")
    if cc is None:
        return "no compiler for a debug-info sample (vacuous)"

    tmp = tempfile.mkdtemp(prefix="ida-hive-sample-")
    c_file, db = Path(tmp) / "s.c", Path(tmp) / "db"
    c_file.write_text(source)
    if os.name == "nt" and Path(cc).name.lower().startswith("cl"):
        binary = Path(tmp) / "s.exe"
        cmd = [cc, "/nologo", "/Zi", "/Od", str(c_file),
               f"/Fe:{binary}", f"/Fo:{Path(tmp) / 's.obj'}",
               f"/Fd:{Path(tmp) / 's.pdb'}"]
    else:
        binary = Path(tmp) / "s"
        cmd = [cc, "-g", "-O0", "-o", str(binary), str(c_file)]
    if subprocess.run(cmd, capture_output=True).returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        return "the sample did not compile (vacuous)"
    db.mkdir()
    return Worker(w.worker, binary, db, w.ida_path), tmp


# ---- Control flow ----

@check("switch_info: target list agrees with the declared table size")
def _(w):
    # Find a switch by scanning jumps in the largest functions.
    funcs = w("func_query", min_size=2000, limit=10)["functions"]
    for f in funcs:
        for insn in w("insn_query", mnemonic="jmp", ea=f["ea"], limit=60).get("instructions", []):
            info = w("switch_info", ea=insn["ea"])
            if not info.get("is_switch"):
                continue
            assert_(info["cases"] > 0, f"switch at {insn['ea']} reports {info['cases']} cases")
            assert_(len(info["targets"]) == info["table_entries"],
                    f"{len(info['targets'])} targets for {info['table_entries']} table entries")
            assert_(all(t["target"].startswith("0x") for t in info["targets"]),
                    "a case target is not an address")
            return f"{info['cases']} cases at {info['start_ea']}"
    return "no switch in this binary (vacuous)"


@check("switch_info: every case target lands inside the database")
def _(w):
    # A table of signed, table-relative entries read as unsigned produces targets that
    # are still well-formed addresses, just impossible ones. Only a range check catches it.
    info = w("get_info")
    lo, hi = int(info["min_ea"], 16), int(info["max_ea"], 16)
    for f in w("func_query", min_size=2000, limit=10)["functions"]:
        for insn in w("insn_query", mnemonic="jmp", ea=f["ea"], limit=60).get("instructions", []):
            sw = w("switch_info", ea=insn["ea"])
            if not sw.get("is_switch"):
                continue
            for t in sw["targets"]:
                addr = int(t["target"], 16)
                assert_(lo <= addr < hi,
                        f"case {t['index']} targets {t['target']}, outside [{info['min_ea']},{info['max_ea']})")
            return f"{len(sw['targets'])} targets in range at {sw['start_ea']}"
    return "no switch in this binary (vacuous)"


@check("switch_info: the idiom resolves from its start, not only from the jump")
def _(w):
    # get_switch_parent answers at the jump targets only; the bounds check and table
    # load that precede the jump resolve through neither it nor get_switch_info.
    for f in w("func_query", min_size=2000, limit=10)["functions"]:
        for insn in w("insn_query", mnemonic="jmp", ea=f["ea"], limit=60).get("instructions", []):
            sw = w("switch_info", ea=insn["ea"])
            if not sw.get("is_switch"):
                continue
            at_start = w("switch_info", ea=sw["start_ea"])
            assert_(at_start.get("is_switch"),
                    f"start_ea {sw['start_ea']} is reported as not a switch by the tool that named it")
            assert_(at_start["jump_table"] == sw["jump_table"],
                    f"start_ea resolves to table {at_start['jump_table']}, the jump to {sw['jump_table']}")
            return f"{sw['start_ea']} and {sw['ea']} agree"
    return "no switch in this binary (vacuous)"


@check("switch_info: a non-switch address is reported as such, not guessed at")
def _(w):
    entry = w("get_info")["entry"]
    info = w("switch_info", ea=entry)
    assert_("is_switch" in info, "switch_info omitted is_switch")
    if not info["is_switch"]:
        assert_("targets" not in info, "a non-switch must not carry targets")
    return f"is_switch={info['is_switch']}"


@check("try_blocks: guarded ranges are non-empty and ordered")
def _(w):
    f = w("list_funcs", limit=1)["functions"][0]
    blocks = w("try_blocks", ea=f["ea"])
    assert_(blocks["count"] == len(blocks["blocks"]), "count disagrees with the block list")
    for b in blocks["blocks"]:
        for g in b["guarded"]:
            assert_(int(g["end"], 16) > int(g["start"], 16),
                    f"guarded range is not ordered: {g}")
    return f"{blocks['count']} blocks"


@check("reg_value: status and value stay consistent")
def _(w):
    f = w("list_funcs", limit=1)["functions"][0]
    info = w("get_info")
    reg = "SP" if info["processor"].lower() == "arm" else "rsp" if info["bits"] == 64 else "esp"
    r = w("reg_value", ea=f["ea"], reg=reg)
    assert_(r["status"] in ("constant", "numloop", "sp_delta", "dead_end", "aborted", "not_constant", "failed"),
            f"bad status {r['status']}")
    assert_(r["resolved"] == (r["status"] == "constant"),
            "resolved disagrees with status")
    assert_((r["value"] is not None) == r["resolved"],
            "a value is present exactly when the register resolved")
    return r["status"]


@check("problems: every entry carries an address and a kind")
def _(w):
    p = w("problems", limit=50)
    assert_(p["count"] == len(p["problems"]), "count disagrees with the list")
    for item in p["problems"]:
        assert_(item["ea"].startswith("0x"), f"bad address {item['ea']}")
        assert_(item["kind"], "problem without a kind")
    return f"{p['count']} problems"


@check("fixups: relocation targets are real addresses")
def _(w):
    fx = w("fixups", limit=50)
    assert_(fx["count"] == len(fx["fixups"]), "count disagrees with the list")
    for item in fx["fixups"]:
        assert_(item["ea"].startswith("0x") and item["target"].startswith("0x"),
                f"bad fixup {item}")
    return f"{fx['count']} fixups"


# ---- Microcode ----

@check("decompile: a compiled addition is available through the native API")
def _(w):
    built = _build_sample(w, "int add_values(int a, int b) { return a + b; }\n"
                             "int main(int argc, char **argv) { return add_values(argc, 7); }\n")
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        add = d("decompile", ea="add_values")["pseudocode"]
        main = d("decompile", ea="main")["pseudocode"]
        assert_(re.search(r"return[^;]*\+", add), f"addition missing from pseudocode: {add}")
        assert_("add_values" in main and "7" in main, f"call missing from pseudocode: {main}")
        return "addition and main's call both decompiled"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)

@check("microcode: optimization removes instructions rather than adding them")
def _(w):
    f = w("func_query", min_size=400, limit=1)["functions"][0]
    raw = w("microcode_stats", ea=f["ea"], maturity="generated")
    opt = w("microcode_stats", ea=f["ea"], maturity="glbopt3")
    assert_(raw["instructions"] > 0, "generated microcode is empty")
    assert_(opt["instructions"] <= raw["instructions"],
            f"optimization grew the microcode: {raw['instructions']} -> {opt['instructions']}")
    assert_(raw["maturity"] == "generated" and opt["maturity"] == "glbopt3",
            "the requested maturity was not honoured")
    return f"{raw['instructions']} -> {opt['instructions']} instructions"


@check("microcode: listing agrees with the stats for the same function")
def _(w):
    f = w("func_query", min_size=400, limit=1)["functions"][0]
    stats = w("microcode_stats", ea=f["ea"], maturity="generated")
    listing = w("microcode", ea=f["ea"], maturity="generated", limit=10 ** 6)
    assert_(listing["blocks"] == stats["blocks"],
            f"block count differs: {listing['blocks']} vs {stats['blocks']}")
    if not listing["truncated"]:
        total = sum(len(b["instructions"]) for b in listing["microcode"])
        assert_(total == stats["instructions"],
                f"instruction count differs: {total} vs {stats['instructions']}")
    return f"{listing['blocks']} blocks consistent"


@check("microcode_maturities: the advertised default is in the list")
def _(w):
    m = w("microcode_maturities")
    assert_(m["default"] in m["maturities"], "the default maturity is not among the levels")
    assert_(m["maturities"][0] == "generated", "the ladder does not start at generated")
    return f"{len(m['maturities'])} levels"


# ---- Strings ----

@check("strings: paging covers items exactly once")
def _(w):
    page = w("strings", limit=20, min_length=4)
    if page["returned"] < 20:
        return f"only {page['returned']} strings (vacuous)"
    first = {s["ea"] for s in page["strings"][:10]}
    second = {s["ea"] for s in w("strings", limit=10, offset=10, min_length=4)["strings"]}
    assert_(not (first & second), f"pages overlap on {len(first & second)} entries")
    return "no overlap between adjacent pages"


@check("strings: a filter only ever narrows the result")
def _(w):
    everything = w("strings", limit=200, min_length=4)["returned"]
    filtered = w("strings", limit=200, min_length=4, filter="lib")
    assert_(filtered["returned"] <= everything,
            "filtering returned more than the unfiltered query")
    for s in filtered["strings"]:
        assert_("lib" in s["text"], f"filter let through {s['text'][:40]!r}")
    return f"{filtered['returned']}/{everything} matched"


@check("strings: decompiler entries are flagged and carry text")
def _(w):
    dec = w("strings_decompiled", limit=20)
    assert_(dec["count"] == len(dec["strings"]), "count disagrees with the list")
    for s in dec["strings"]:
        assert_(s["text"], "a decompiler string has no text")
    return f"{dec['count']} decompiler strings"


# ---- Signatures and origins ----

@check("function_origins: the parts sum to the whole")
def _(w):
    a = w("function_origins", kind="all", limit=1)
    assert_(a["library"] + a["thunks"] + a["user"] == a["total"],
            f"library({a['library']}) + thunks({a['thunks']}) + user({a['user']}) "
            f"!= total({a['total']})")
    return f"{a['total']} = {a['library']} lib + {a['thunks']} thunk + {a['user']} user"


@check("function_origins: each kind returns only that kind")
def _(w):
    thunks = w("function_origins", kind="thunk", limit=20)
    for f in thunks["functions"]:
        assert_("thunk" in f["flags"], f"{f['name']} is in the thunk list without the flag")
    users = w("function_origins", kind="user", limit=20)
    for f in users["functions"]:
        assert_("thunk" not in f["flags"] and "library" not in f["flags"],
                f"{f['name']} is in the user list but flagged {f['flags']}")
    return f"{thunks['returned']} thunks, {users['returned']} user functions"


@check("set_func_flag: setting then clearing restores the original flags")
def _(w):
    f = w("function_origins", kind="user", limit=1)["functions"][0]
    before = set(w("func_flags", ea=f["ea"])["flags"])
    assert_("library" not in before, "picked a function that is already a library function")

    w("set_func_flag", ea=f["ea"], flag="library", on=True)
    during = set(w("func_flags", ea=f["ea"])["flags"])
    assert_("library" in during, "the flag did not take")

    counts = w("function_origins", kind="all", limit=1)
    assert_(counts["library"] >= 1, "the classification did not follow the flag")

    w("set_func_flag", ea=f["ea"], flag="library", on=False)
    after = set(w("func_flags", ea=f["ea"])["flags"])
    assert_(after == before, f"flags not restored: {before} -> {after}")
    return "round-trip clean"


# ---- Offsets ----

@check("offset: mark, read back, clear")
def _(w):
    # A candidate in a Mach-O header may be a 32-bit item. Use an actual pointer
    # object so the requested width is valid on both ELF and Mach-O.
    built = _build_sample(w, "int offset_value = 7; int *offset_pointer = &offset_value;\n"
                             "int main(void) { return *offset_pointer; }\n")
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        ea = next(g["ea"] for g in d("list_globals", filter="offset_pointer", limit=100)["globals"]
                  if g["name"] == "offset_pointer")
        kind = "off64" if d("get_info")["bits"] == 64 else "off32"
        d("clear_offset", ea=ea)
        d("set_offset", ea=ea, type=kind)
        marked = d("get_offset", ea=ea)
        assert_(marked["is_offset"], "the operand was not marked")
        assert_(marked["type"] == kind, f"type came back as {marked['type']}")
        d("clear_offset", ea=ea)
        assert_(not d("get_offset", ea=ea)["is_offset"], "the marking survived clear_offset")
        return f"round-trip at {ea}"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("get_offset: an operand resolves to its own target, not to the base")
def _(w):
    # refinfo_t.target is unset for most references; the target is computed from the
    # operand value. Reading the field and falling back to base reports address 0,
    # which has a name, so a wrong answer is indistinguishable from a right one.
    for f in w("func_query", min_size=2000, limit=6)["functions"]:
        for insn in w("disasm", ea=f["ea"], count=200).get("lines", []):
            for n in (0, 1):
                off = w("get_offset", ea=insn["ea"], operand=n)
                if not off.get("is_offset"):
                    continue
                assert_(off["target"] is not None,
                        f"{insn['ea']} carries reference info but resolves to nothing")
                refs = [x["to"] for x in w("xrefs_from", ea=insn["ea"]).get("xrefs", [])
                        if x.get("type") == "data"]
                if refs:
                    assert_(off["target"] in refs,
                            f"resolved {off['target']}, xrefs say {refs}")
                return f"{insn['ea']} -> {off['target']} ({off['name']})"
    return "no marked offset operand in this binary (vacuous)"


@check("offset_candidates: a candidate is not already marked")
def _(w):
    cands = w("offset_candidates", start=w("get_info")["min_ea"], limit=10)["candidates"]
    for c in cands[:5]:
        state = w("get_offset", ea=c["ea"])
        assert_(not state["is_offset"],
                f"{c['ea']} is offered as a candidate but is already an offset")
    return f"{len(cands)} candidates, none pre-marked"


@check("wait_analysis: work queued after the initial pass is driven to completion")
def _(w):
    # idalib has no background analysis thread. Anything queued after open — the
    # re-analysis that redefining an applied type schedules, for one — sits there until
    # the host drives it, so polling auto_is_ok() alone can only ever reach the timeout.
    #
    # Redefining a type only queues work where that type is already applied across the
    # database, which on a stripped binary it is not.
    built = _build_sample(w, DWARF_TYPE_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        assert_(d("wait_analysis", max_seconds=60)["done"], "the sample never settles")
        d("declare_type", decl="struct record_t { long long a; long long b; char pad[128]; };")

        pending = d("analysis_status")
        assert_(not pending["done"],
                "redefining an applied type queued nothing; the trigger no longer holds")

        result = d("wait_analysis", max_seconds=60)
        assert_(result["done"] and not result.get("timeout"),
                f"wait_analysis gave up after {result.get('elapsed')}s")
        assert_(d("analysis_status")["done"],
                "the status still reports pending work after wait_analysis returned done")
        return f"queued, then drained in {result['elapsed']:.2f}s"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("get_bytes: a negative size is named, not reported as too large")
def _(w):
    try:
        w("get_bytes", ea=w("get_info")["min_ea"], size=-16)
    except RuntimeError as exc:
        assert_("negative" in str(exc).lower(), f"a negative size was rejected as: {exc}")
        return "rejected on its own terms"
    raise AssertionError("a negative size was accepted")


@check("read_struct: a bitfield reports its own bits, not the bytes around it")
def _(w):
    # udm_t carries offset and size in bits. Dividing both by 8 truncates anything
    # narrower than a byte to nothing and loses the bit position of the rest, so the
    # answer for a 1-bit flag is either empty or a neighbouring byte's value.
    built = _build_sample(w, BITFIELD_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        ea = next(g["ea"] for g in d("list_globals", filter="g_bits", limit=100)["globals"] if g["name"] == "g_bits")
        d("patch_bytes", ea=ea, hex="ABCDEF12")   # little-endian uint32 0x12EFCDAB
        got = {f["name"]: f for f in d("read_struct", ea=ea, struct_name="bits_t")["fields"]}

        # Hand-computed from 0x12EFCDAB: bit 0, bits 1-3, bits 4-15, bits 16-20.
        for name, width, want in (("a", 1, 1), ("b", 3, 5), ("c", 12, 0xCDA), ("s", 5, 15)):
            f = got[name]
            assert_(f.get("bit_width") == width,
                    f"{name}: bit_width {f.get('bit_width')}, expected {width}")
            assert_(f.get("value") == want,
                    f"{name}: value {f.get('value')}, expected {want}")

        # The sign bit of a signed bitfield must extend, not read as a large positive.
        d("patch_bytes", ea=ea, hex="00001F00")   # bits 16-20 all set
        s = next(f for f in d("read_struct", ea=ea, struct_name="bits_t")["fields"]
                 if f["name"] == "s")
        assert_(s["value"] == -1, f"a 5-bit signed 0b11111 came back as {s['value']}")
        return "4 widths correct, sign extension correct"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("an address with no stored bytes is reported as such, never as zeros")
def _(w):
    # get_bytes stops at the first byte the database holds no value for. Ignoring the
    # count leaves the caller's zero-filled buffer in place, so .bss reads back as a
    # variable whose value is 0 rather than one with no value at all.
    built = _build_sample(w, BITFIELD_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        bss = [x for x in d("list_segments")["segments"]
               if x.get("name") in (".bss", "__bss", "__common")]
        ea = next(x["ea"] for x in d("list_globals", filter="g_bits", limit=100)["globals"] if x["name"] == "g_bits")
        start = bss[0]["start"] if bss else ea

        raw = d("get_bytes", ea=start, size=32)
        assert_(raw["size"] < 32 and raw.get("truncated") is True,
                f"a read over unstored bytes returned {raw['size']} bytes without saying so")
        assert_(raw.get("requested") == 32, "the requested size is not reported back")

        g = d("get_global_value", target=start)
        assert_(g.get("has_value") is False and g.get("value") is None,
                f"an uninitialized global reported a value: {g.get('value')}")

        d("patch_bytes", ea=ea, hex="ABCDEF12")   # 4 of the struct's bytes, no more
        st = d("read_struct", ea=ea, struct_name="bits_t")
        assert_(st.get("truncated") is True and st.get("stored") == 4,
                f"read_struct did not report the shortfall: stored={st.get('stored')}")
        beyond = [f for f in st["fields"] if f.get("no_data")]
        assert_(beyond, "fields past the stored bytes were emitted as zeros")
        assert_(all(f["hex"] is None for f in beyond), "a field with no data still carries hex")
        return f"{raw['size']}/32 bytes stored, {len(beyond)} fields without data"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("get_global_value: a value is read as the type reported beside it")
def _(w):
    # The response carries the variable's type. Reporting the unsigned reading of a
    # signed one contradicts it in the same object: an int32_t holding 0xFFFFFFFE is
    # -2, and 4294967294 is a number that type cannot hold.
    built = _build_sample(w, SIGNED_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        for name, want in (("g_i64", -2), ("g_i32", -2), ("g_i16", -2), ("g_i8", -2),
                           ("g_u32", 4294967294)):
            r = d("get_global_value", target=name)
            assert_(r.get("value") == want,
                    f"{name} ({r.get('type')}) came back as {r.get('value')}, expected {want}")
        return "4 signed widths and 1 unsigned correct"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("xrefs_to_field: field 0 is found, and objdump agrees on the count")
def _(w):
    # A zero-displacement access is written [reg] and typed o_phrase, not o_displ.
    # Matching only o_displ answers "no references" for the first field of every
    # struct — a false statement, not a missing one. objdump supplies the count.
    objdump = shutil.which("objdump")
    if objdump is None:
        return "no objdump for an independent count (vacuous)"
    # The pattern below is x86-64 AT&T. Elsewhere it would match nothing, which must
    # read as "not checked here" rather than as a failed check.
    if platform.machine() != "x86_64":
        return f"the reference pattern is x86-64 only, host is {platform.machine()} (vacuous)"

    built = _build_sample(w, STRUCT_FIELD_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        binary = Path(tmp) / "s"
        dis = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(binary)],
                             capture_output=True, text=True)
        if dis.returncode != 0:
            return "objdump could not read the sample (vacuous)"

        body, seen = [], False
        for line in dis.stdout.splitlines():
            if line.endswith("<use>:"):
                seen = True
                continue
            if seen:
                if not line.strip():
                    break
                body.append(line)
        assert_(body, "objdump produced no body for use()")

        # `(%rax)` with nothing but a space or comma before the paren — a register
        # indirect with no displacement. `-0x4(%rbp)` does not match.
        truth = sum(1 for l in body if re.search(r"(?:^|[\s,])\(%r[a-z0-9]+\)", l))
        assert_(truth > 0, "the sample compiled without a zero-displacement access")

        fn = d("lookup_func", ea="use")
        got = d("xrefs_to_field", ea=fn["ea"], field_offset=0).get("refs", [])
        assert_(len(got) == truth,
                f"field 0: objdump counts {truth} zero-displacement accesses, the tool found {len(got)}")

        # The o_phrase branch must not leak into a non-zero query.
        four = d("xrefs_to_field", ea=fn["ea"], field_offset=4).get("refs", [])
        assert_(all("+" in r["disasm"] or "-" in r["disasm"] for r in four),
                f"a zero-displacement operand was returned for field 4: {four}")
        return f"{truth} references at field 0, matching objdump"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("type_inspect: every size matches what the compiler reports for the same type")
def _(w):
    # The sample prints its own sizeof values, so the reference comes from the
    # compiler rather than from IDA. Bitfields, a flexible array member and an
    # over-aligned struct are the three the arithmetic is easiest to get wrong on.
    built = _build_sample(w, TYPE_SIZE_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        sample_exe = Path(tmp) / ("s.exe" if os.name == "nt" else "s")
        run = subprocess.run([str(sample_exe)], capture_output=True, text=True)
        truth = {}
        for line in run.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                truth[parts[0]] = int(parts[1])
        assert_(len(truth) == 10, f"the sample reported {len(truth)} sizes, expected 10")

        missing, wrong = [], []
        for name, want in truth.items():
            r = d("type_inspect", name=name)
            if "size" not in r:
                missing.append(name)
            elif r["size"] != want:
                wrong.append(f"{name}: {r['size']} vs {want}")
        assert_(not missing, f"types absent from the database: {missing}")
        assert_(not wrong, f"sizes disagreeing with the compiler: {wrong}")

        # A typedef must answer for the type it names, not for the reference.
        assert_(d("type_inspect", name="plain_td2")["is_struct"] is True,
                "a typedef of a typedef of a struct is not reported as a struct")
        # A function type has no size; the BADSIZE sentinel must not leak.
        fn = d("lookup_func", ea="main")
        by_ea = d("type_inspect", ea=fn["ea"])
        assert_(by_ea["is_func"] is True and by_ea["size"] is None,
                f"a function type came back as {by_ea}")
        return f"{len(truth)} sizes match the compiler"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("type_query: a type with no size reports none, not the BADSIZE sentinel")
def _(w):
    # get_size() answers BADSIZE for a function and for an incomplete struct. Passed
    # through it renders as 18446744073709551615, a size no type can have — and it
    # contradicts type_inspect, which answers null for the very same type.
    BADSIZE = 0xFFFFFFFFFFFFFFFF
    w("declare_type", decl="struct fnc_incomplete_t;")
    w("declare_type", decl="typedef int fnc_fn_t(int, long);")
    w("declare_type", decl="struct fnc_sized_t { int a; long long b; };")

    seen = {}
    for name in ("fnc_incomplete_t", "fnc_fn_t", "fnc_sized_t"):
        rows = w("type_query", filter=name).get("types", [])
        row = next((r for r in rows if r["name"] == name), None)
        assert_(row is not None, f"{name} was declared but type_query does not list it")
        seen[name] = row["size"]

    assert_(BADSIZE not in seen.values(), f"the BADSIZE sentinel reached the response: {seen}")
    assert_(seen["fnc_incomplete_t"] is None, f"an incomplete struct reported {seen['fnc_incomplete_t']}")
    assert_(seen["fnc_fn_t"] is None, f"a function type reported {seen['fnc_fn_t']}")
    assert_(seen["fnc_sized_t"] == 16, f"a sized struct reported {seen['fnc_sized_t']}, expected 16")

    # The two tools must not disagree about the same type.
    for name, size in seen.items():
        assert_(w("type_inspect", name=name)["size"] == size,
                f"type_query and type_inspect disagree on {name}")
    return "no sentinel, and both tools agree"


@check("xref_query: objdump agrees on the call sites, and a bad direction is refused")
def _(w):
    # Neither loop runs for a direction outside the three the parameter documents, and
    # the empty result that follows claims the address has no xrefs at all. The project
    # refuses unknown enum values elsewhere (select_parser); this one accepted them.
    objdump = shutil.which("objdump")
    built = _build_sample(w, XREF_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        helper = d("lookup_func", ea="helper")

        if objdump is not None and platform.machine() == "x86_64":
            dis = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(Path(tmp) / "s")],
                                 capture_output=True, text=True)
            truth = {int(m.group(1), 16) for m in
                     re.finditer(r"^\s*([0-9a-f]+):\s+call\s+\S+\s+<helper>", dis.stdout, re.M)}
            assert_(truth, "objdump found no call to helper in the sample")
            got = {int(x["from"], 16) for x in
                   d("xref_query", ea=helper["ea"], direction="to", code_only=True)["xrefs"]}
            assert_(truth <= got,
                    f"call sites objdump lists are missing: {[hex(x) for x in sorted(truth - got)]}")
            note = f"{len(truth)} call sites match objdump"
        else:
            note = "objdump comparison skipped (vacuous on this host)"

        both = d("xref_query", ea=helper["ea"], direction="both")["count"]
        assert_(both > 0, "the sample's helper has no xrefs at all")

        for bad in ("TO", "outgoing", "", "tofrom"):
            try:
                r = d("xref_query", ea=helper["ea"], direction=bad)
            except RuntimeError:
                continue      # Refused, which is the point.
            raise AssertionError(
                f"direction={bad!r} was accepted and answered count={r.get('count')} "
                f"for an address with {both} xrefs")
        return f"{note}, 4 bad directions refused"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("basic_blocks: boundaries match objdump's leaders and the edges are dual")
def _(w):
    # Leaders are the entry, every jump target, and every instruction after a jump.
    # Calls do not end a block — FC_CALL_ENDS is not set — so the instruction after a
    # call is not a leader. A miscomputed boundary shows up as a difference here, and
    # an off-by-one in the successor indexing breaks the duality below.
    built = _build_sample(w, CFG_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        fn = d("lookup_func", ea="cfg")
        r = d("basic_blocks", ea=fn["ea"])
        blocks = r["blocks"]
        assert_(blocks, "the sample's cfg() produced no basic blocks")
        assert_(r["count"] == len(blocks), f"count {r['count']} vs {len(blocks)} blocks")

        for b in blocks:
            start, end = int(b["start"], 16), int(b["end"], 16)
            assert_(end > start, f"block {b['id']} ends at or before it starts")
            assert_(b["size"] == end - start, f"block {b['id']} size disagrees with its endpoints")
            for key in ("succs", "preds"):
                for x in b[key]:
                    assert_(0 <= x < len(blocks), f"block {b['id']} {key} holds out-of-range {x}")

        for b in blocks:
            for succ in b["succs"]:
                assert_(b["id"] in blocks[succ]["preds"],
                        f"edge {b['id']}->{succ} has no matching predecessor")
            for pred in b["preds"]:
                assert_(b["id"] in blocks[pred]["succs"],
                        f"edge {pred}->{b['id']} has no matching successor")

        spans = sorted((int(b["start"], 16), int(b["end"], 16)) for b in blocks)
        for (s1, e1), (s2, _) in zip(spans, spans[1:]):
            assert_(e1 <= s2, f"blocks [{s1:x},{e1:x}) and {s2:x} overlap")

        objdump = shutil.which("objdump")
        if objdump is None or platform.machine() != "x86_64":
            return f"{len(blocks)} blocks, edges dual (leader comparison vacuous on this host)"

        dis = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(Path(tmp) / "s")],
                             capture_output=True, text=True).stdout
        body, seen = [], False
        for line in dis.splitlines():
            if line.endswith("<cfg>:"):
                seen = True
                continue
            if seen:
                if not line.strip():
                    break
                m = re.match(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*)", line)
                if m:
                    body.append((int(m.group(1), 16), m.group(2), m.group(3)))
        assert_(body, "objdump produced no body for cfg()")

        addrs = [a for a, _, _ in body]
        leaders = {addrs[0]}
        for i, (_, mnemonic, ops) in enumerate(body):
            if mnemonic.startswith("j"):
                target = re.match(r"([0-9a-f]+)", ops)
                if target:
                    leaders.add(int(target.group(1), 16))
                if i + 1 < len(body):
                    leaders.add(addrs[i + 1])
        leaders = {a for a in leaders if addrs[0] <= a <= addrs[-1]}

        starts = {int(b["start"], 16) for b in blocks}
        assert_(leaders == starts,
                f"missing {[hex(x) for x in sorted(leaders - starts)]}, "
                f"extra {[hex(x) for x in sorted(starts - leaders)]}")
        return f"{len(leaders)} leaders match objdump, edges dual"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("search_structs: finds every declared struct and union, and the filter only narrows")
def _(w):
    # The C source names the complete set, so a type that fails to appear is a real
    # omission. The limit must count matches rather than scanned ordinals — applied
    # the other way round, a filtered query with a small limit returns nothing.
    built = _build_sample(w, STRUCTS_SRC)
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        want = {"alpha": False, "beta": False, "nested": False,
                "gamma_u": True, "delta_u": True}
        rows = {r["name"]: r for r in d("search_structs", limit=10000)["structs"]}
        for name, is_union in want.items():
            assert_(name in rows, f"{name} is declared in the sample but was not found")
            assert_(rows[name]["is_union"] == is_union,
                    f"{name}: is_union={rows[name]['is_union']}, expected {is_union}")
            assert_(isinstance(rows[name]["size"], int) and rows[name]["size"] > 0,
                    f"{name}: size came back as {rows[name]['size']}")

        for needle in ("alpha", "_u", "zzz"):
            got = {r["name"] for r in
                   d("search_structs", filter=needle, limit=10000)["structs"]}
            stray = {n for n in got if needle not in n}
            assert_(not stray, f"filter {needle!r} returned names without it: {sorted(stray)}")

        # Two unions match "_u"; asking for one must yield one, not zero.
        one = d("search_structs", filter="_u", limit=1)["structs"]
        assert_(len(one) == 1, f"filter with limit=1 returned {len(one)} rows")
        assert_("_u" in one[0]["name"], f"limit=1 returned {one[0]['name']}, which does not match")
        return f"{len(want)} types found, filter narrows, limit counts matches"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("put_int: the value reported is the one stored, not the one asked for")
def _(w):
    # Patching a value wider than the size keeps its low bytes, which is correct.
    # Echoing the argument instead makes the write report a number that get_int then
    # contradicts at the very same address — and it happens for -1 into four bytes,
    # which is an ordinary thing to want.
    ea = w("get_info")["entry"]
    original = w("get_bytes", ea=ea, size=8)["hex"]
    try:
        for value, size in (("0x1234", 1), ("0x12345678", 2), ("0x123456789ABCDEF0", 4),
                            ("0x100", 1), ("-1", 4), ("0x7F", 1), ("0xDEADBEEF", 4)):
            wrote = w("put_int", ea=ea, value=value, size=size)
            read = w("get_int", ea=ea, size=size)
            assert_(wrote["value"] == read["value"],
                    f"put_int({value}, size={size}) reported {wrote['value']}, "
                    f"get_int reads {read['value']}")
            assert_(wrote["success"] is True, f"put_int({value}) did not report success")

        # A value that did not fit must say so rather than look like an exact write.
        narrowed = w("put_int", ea=ea, value="0x1234", size=1)
        assert_(narrowed.get("truncated") is True and narrowed.get("requested") == 0x1234,
                f"a truncated write did not report it: {narrowed}")
        exact = w("put_int", ea=ea, value="0x7F", size=1)
        assert_("truncated" not in exact, f"an exact write was marked truncated: {exact}")
        return "7 writes agree with the read-back"
    finally:
        w("patch_bytes", ea=ea, hex=original)


# ---- Availability-gated subsystems ----

@check("index_status: availability is reported, never guessed")
def _(w):
    s = w("index_status")
    assert_(isinstance(s["enabled"], bool), "enabled is not a boolean")
    assert_(s["indexes"] and s["modes"], "index names and modes must be listed either way")
    if not s["enabled"]:
        # Headless IDA disables the indexer; the query tools must say so rather than
        # returning an empty result that reads like 'nothing matched'.
        failed = w.try_call("index_search", query="main")
        assert_(failed is None, "index_search returned data while the indexer is disabled")
    return f"enabled={s['enabled']}"


@check("dsc_status: a non-cache database is reported cleanly")
def _(w):
    s = w("dsc_status")
    assert_(isinstance(s["is_shared_cache"], bool), "is_shared_cache is not a boolean")
    if not s["is_shared_cache"]:
        assert_(w.try_call("dsc_images") is None,
                "dsc_images returned data for a database that is not a shared cache")
    return f"is_shared_cache={s['is_shared_cache']}"


@check("seg_regs: values are addresses")
def _(w):
    f = w("list_funcs", limit=1)["functions"][0]
    regs = w("seg_regs", ea=f["ea"])["registers"]
    for r in regs:
        assert_(r["reg"] and r["value"].startswith("0x"), f"bad segment register {r}")
    return f"{len(regs)} segment registers"



# ---- Database internals ----

@check("netnode: a node you own round-trips; IDA's own are refused")
def _(w):
    name = "idahive_functional_probe"
    w("netnode_set", name=name, value="probe-value")
    got = w("netnode_get", name=name)
    assert_(got["value"] == "probe-value", f"value came back as {got.get('value')!r}")
    assert_(not got["reserved"], "a self-named node was reported as reserved")

    # Writing to IDA's own storage must be refused, not attempted.
    refused = w.try_call("netnode_set", name="$ imports", value="x")
    assert_(refused is None, "a reserved netnode accepted a write")
    return "round-trip clean, reserved node protected"


@check("netnode_list: reserved nodes are flagged, and can be filtered out")
def _(w):
    everything = w("netnode_list", limit=200)
    reserved = [n for n in everything["nodes"] if n["reserved"]]
    for n in reserved:
        assert_(n["name"].startswith("$ "), f"{n['name']!r} flagged reserved without the prefix")

    without = w("netnode_list", limit=200, include_reserved=False)
    assert_(all(not n["reserved"] for n in without["nodes"]),
            "include_reserved=false still returned reserved nodes")
    assert_(without["returned"] <= everything["returned"],
            "excluding reserved nodes returned more entries")
    return f"{len(reserved)}/{everything['returned']} reserved"


@check("parser_status: the language list is stable and non-empty")
def _(w):
    s = w("parser_status")
    assert_(s["languages"], "no source languages reported")
    for lang in ("c", "cpp", "swift", "go"):
        assert_(lang in s["languages"], f"{lang} missing from the language list")
    return f"{len(s['languages'])} languages"


@check("select_parser: an unknown language is refused, not silently ignored")
def _(w):
    assert_(w.try_call("select_parser", language="cobol") is None,
            "an unknown language was accepted")
    return "unknown language refused"


@check("undo: status is consistent with what undo/redo will do")
def _(w):
    before = w("undo_status")
    assert_(isinstance(before["can_undo"], bool) and isinstance(before["can_redo"], bool),
            "can_undo/can_redo are not booleans")
    assert_((before["undo"] is not None) == before["can_undo"],
            "a label is present exactly when undo is possible")

    # Undoing with nothing to undo must fail rather than report a false success.
    if not before["can_undo"]:
        assert_(w.try_call("undo") is None, "undo succeeded with an empty history")
    return f"can_undo={before['can_undo']}"


@check("undo_point: creating a point makes undo available")
def _(w):
    w("undo_point", tag="functional-probe")
    f = w("function_origins", kind="user", limit=1)["functions"][0]
    w("set_comment", ea=f["ea"], comment="undo probe")
    after = w("undo_status")
    assert_(after["can_undo"], "an edit after an undo point left nothing to undo")
    # The label comes from IDA's own record of the edits, not from the tag above.
    assert_(after["undo"] is not None, "can_undo is set but no label field came back")
    return "an edit after a point becomes undoable"


# ---- IDA 9.5 features ----

def _build_uefi_sample(w):
    """Compile a minimal freestanding UEFI PE32+ driver calling gBS->LocateProtocol."""
    cl = shutil.which("cl")
    link = shutil.which("link")
    if not cl or not link:
        return None, None
    tmp = tempfile.mkdtemp(prefix="ida-hive-uefi-")
    c_file = Path(tmp) / "drv.c"
    obj_file = Path(tmp) / "drv.obj"
    efi_file = Path(tmp) / "drv.efi"
    db = Path(tmp) / "db"
    c_file.write_text(
        "typedef unsigned char UINT8;\n"
        "typedef unsigned short UINT16;\n"
        "typedef unsigned int UINT32;\n"
        "typedef unsigned long long UINT64;\n"
        "typedef UINT64 EFI_STATUS;\n"
        "typedef void *EFI_HANDLE;\n"
        "typedef struct { UINT32 Data1; UINT16 Data2; UINT16 Data3; UINT8 Data4[8]; } EFI_GUID;\n"
        "typedef struct { UINT64 Signature; UINT32 Revision; UINT32 HeaderSize; UINT32 CRC32; UINT32 Reserved; } EFI_TABLE_HEADER;\n"
        "typedef EFI_STATUS (__cdecl *EFI_LOCATE_PROTOCOL)(const EFI_GUID *Protocol, void *Registration, void **Interface);\n"
        "typedef struct { EFI_TABLE_HEADER Hdr; void *Pad[37]; EFI_LOCATE_PROTOCOL LocateProtocol; } EFI_BOOT_SERVICES;\n"
        "typedef struct { EFI_TABLE_HEADER Hdr; void *Pad[9]; EFI_BOOT_SERVICES *BootServices; } EFI_SYSTEM_TABLE;\n"
        "const EFI_GUID gEfiLoadedImageProtocolGuid = { 0x5B1B31A1u, 0x9562u, 0x11D2u, { 0x8Eu, 0x3Fu, 0x00u, 0xA0u, 0xC9u, 0x69u, 0x72u, 0x3Bu } };\n"
        "EFI_BOOT_SERVICES *gBS;\n"
        "EFI_STATUS EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {\n"
        "  void *iface = 0;\n"
        "  (void)ImageHandle;\n"
        "  gBS = SystemTable->BootServices;\n"
        "  return gBS->LocateProtocol(&gEfiLoadedImageProtocolGuid, 0, &iface);\n"
        "}\n"
    )
    rc1 = subprocess.run([cl, "/nologo", "/c", "/GS-", "/O1", f"/Fo:{obj_file}", str(c_file)],
                         capture_output=True)
    rc2 = subprocess.run([link, "/nologo", "/SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER", "/DLL",
                          "/NODEFAULTLIB", "/ENTRY:EfiMain", f"/OUT:{efi_file}", str(obj_file)],
                         capture_output=True) if rc1.returncode == 0 else rc1
    if rc2.returncode != 0 or not efi_file.is_file():
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None
    db.mkdir()
    return Worker(w.worker, efi_file, db, w.ida_path), tmp


def _uleb128(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _write_sample_dex(path):
    """Synthesize a minimal valid DEX 035 file with class Lcom/idahive/Sample;."""
    import hashlib
    import struct
    import zlib

    strings = [
        "I",
        "III",
        "Lcom/idahive/Sample;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "Sample.java",
        "TAG",
        "add",
    ]
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    proto_ids_off = type_ids_off + 4 * 4
    field_ids_off = proto_ids_off + 12 * 1
    method_ids_off = field_ids_off + 8 * 1
    class_defs_off = method_ids_off + 8 * 1
    data_off = class_defs_off + 32 * 1

    data = bytearray()

    def align4():
        while (data_off + len(data)) % 4 != 0:
            data.append(0)

    # type_list: (II)
    align4()
    type_list_off = data_off + len(data)
    data += struct.pack("<IHH", 2, 0, 0)

    # code_item for add(II)I: add-int v0, v1, v2; return v0
    align4()
    code_item_off = data_off + len(data)
    insns = struct.pack("<HHH", 0x0090, 0x0201, 0x000F)
    data += struct.pack("<HHHHI", 3, 2, 0, 0, 0) + struct.pack("<I", len(insns) // 2) + insns

    # string_data_item entries
    string_data_offs = []
    for s in strings:
        string_data_offs.append(data_off + len(data))
        b = s.encode("utf-8")
        data += _uleb128(len(b)) + b + b"\x00"

    # class_data_item: 1 static field (TAG), 1 virtual method (add)
    class_data_off = data_off + len(data)
    data += (
        _uleb128(1) + _uleb128(0) + _uleb128(0) + _uleb128(1)
        + _uleb128(0) + _uleb128(0x0019)               # public static final TAG
        + _uleb128(0) + _uleb128(0x0001) + _uleb128(code_item_off)  # public add
    )

    # map_list
    align4()
    map_off = data_off + len(data)
    map_entries = [
        (0x0000, 1, 0),
        (0x0001, len(strings), string_ids_off),
        (0x0002, 4, type_ids_off),
        (0x0003, 1, proto_ids_off),
        (0x0004, 1, field_ids_off),
        (0x0005, 1, method_ids_off),
        (0x0006, 1, class_defs_off),
        (0x1001, 1, type_list_off),
        (0x2001, 1, code_item_off),
        (0x2002, len(strings), string_data_offs[0]),
        (0x2000, 1, class_data_off),
        (0x1000, 1, map_off),
    ]
    data += struct.pack("<I", len(map_entries))
    for code, count, off in map_entries:
        data += struct.pack("<HHII", code, 0, count, off)

    data_size = len(data)
    file_size = data_off + data_size

    buf = bytearray()
    buf += b"dex\n035\x00"
    buf += b"\x00" * 4   # checksum placeholder
    buf += b"\x00" * 20  # signature placeholder
    buf += struct.pack(
        "<IIIIIIIIIIIIIIIIIIII",
        file_size, header_size, 0x12345678,
        0, 0, map_off,
        len(strings), string_ids_off,
        4, type_ids_off,
        1, proto_ids_off,
        1, field_ids_off,
        1, method_ids_off,
        1, class_defs_off,
        data_size, data_off,
    )
    assert len(buf) == header_size
    for off in string_data_offs:
        buf += struct.pack("<I", off)
    for str_idx in (0, 2, 3, 4):
        buf += struct.pack("<I", str_idx)
    buf += struct.pack("<III", 1, 0, type_list_off)   # proto_id: (II)I
    buf += struct.pack("<HHI", 1, 3, 6)               # field_id: Sample.TAG: String
    buf += struct.pack("<HHI", 1, 0, 7)               # method_id: Sample.add(II)I
    buf += struct.pack("<IIIIIIII", 1, 0x0001, 2, 0, 5, 0, class_data_off, 0)
    buf += data
    assert len(buf) == file_size

    sig = hashlib.sha1(bytes(buf[32:])).digest()
    buf[12:32] = sig
    cksum = zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF
    buf[8:12] = struct.pack("<I", cksum)
    path.write_bytes(bytes(buf))


@check("get_info & license_info: report IDA 9.5 version and active license")
def _(w):
    info = w("get_info")
    assert_(info.get("sdk_version") == 950, f"expected sdk_version 950, got {info.get('sdk_version')}")
    assert_(str(info.get("ida_version", "")).startswith("9.5."),
            f"expected ida_version starting with 9.5., got {info.get('ida_version')!r}")
    assert_(isinstance(info.get("decompiler_usable"), bool), "decompiler_usable missing")

    lic = w("license_info")
    assert_(isinstance(lic.get("valid"), bool), "license valid is not bool")
    assert_(lic.get("sdk_version") == 950, f"license sdk_version={lic.get('sdk_version')}")
    assert_(lic.get("decompiler_usable") == info["decompiler_usable"],
            "license_info and get_info disagree on decompiler_usable")
    assert_(isinstance(lic.get("add_ons"), list), "add_ons is not a list")
    assert_(isinstance(lic.get("features"), list), "features is not a list")
    return f"ida={info['ida_version']} valid={lic['valid']} product={lic.get('product')} addons={len(lic['add_ons'])}"


@check("export_listing: plain, html_inline, html_classes+links, and file export")
def _(w):
    f = w("func_query", min_size=32, limit=1)["functions"][0]
    plain = w("export_listing", kind="function", ea=f["ea"], format="plain")
    assert_(plain["content"] and plain["total_length"] > 0, "empty plain export")

    html_in = w("export_listing", kind="function", ea=f["ea"], format="html_inline")
    assert_("<span" in html_in["content"] or "style=" in html_in["content"],
            f"html_inline missing inline styling: {html_in['content'][:120]!r}")

    html_cls = w("export_listing", kind="function", ea=f["ea"], format="html_classes", links=True)
    assert_(html_cls["links"] is True and html_cls["content"], "empty html_classes export")

    with tempfile.TemporaryDirectory(prefix="ida-hive-exp-") as td:
        out_html = Path(td) / "func.html"
        res = w("export_listing", kind="function", ea=f["ea"],
                output_path=str(out_html), title="ida-hive-test")
        assert_(res["success"] is True and out_html.is_file(), f"file export failed: {res}")
        body = out_html.read_text(encoding="utf-8", errors="replace")
        assert_("ida-hive-test" in body and "<html" in body.lower(), "exported HTML malformed")
    return f"plain={plain['total_length']}B html={html_in['total_length']}B"


@check("decompile: timeout_ms and recursive options succeed")
def _(w):
    built = _build_sample(
        w,
        "int leaf(int x) { return x + 41; }\n"
        "int mid(int x) { return leaf(x) * 2; }\n"
        "int main(int argc, char **argv) { return mid(argc); }\n",
    )
    if isinstance(built, str):
        return built
    d, tmp = built
    try:
        r = d("decompile", ea="main", timeout_ms=60000, recursive=True)
        assert_(r.get("recursive") is True and isinstance(r.get("recursive_ok"), bool),
                f"recursive flag missing: {r}")
        assert_("mid" in r["pseudocode"], f"main pseudocode missing mid: {r['pseudocode']}")

        rec = d("decompile_recursive", ea="main", max_funcs=5, max_depth=3, timeout_ms=60000)
        assert_(rec["decompiled"] >= 2, f"expected >=2 decompiled functions: {rec}")
        names = {fn["name"] for fn in rec["functions"] if fn["ok"]}
        assert_("main" in names, f"root missing from decompile_recursive: {names}")
        return f"recursive_ok={r['recursive_ok']}, bfs={rec['decompiled']} funcs"
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("strings_synthetic: returns structured synthetic string results")
def _(w):
    res = w("strings_synthetic", limit=50)
    assert_(res["mode"] == "all" and res["count"] == len(res["strings"]), f"bad shape: {res}")
    for item in res["strings"]:
        assert_(item["ea"].startswith("0x") and "provider" in item, f"bad entry: {item}")
    return f"{res['count']} synthetic strings"


@check("xref_query: exact=True and exact=False both return valid results")
def _(w):
    f = w("list_funcs", limit=1)["functions"][0]
    loose = w("xref_query", ea=f["ea"], direction="to", exact=False)
    exact = w("xref_query", ea=f["ea"], direction="to", exact=True)
    assert_(loose["exact"] is False and exact["exact"] is True, "exact flag not echoed")
    assert_(exact["count"] <= loose["count"], "exact returned more xrefs than non-exact")
    return f"loose={loose['count']} exact={exact['count']}"


@check("index_status: advertises IDA 9.5 type_members and debug_names")
def _(w):
    s = w("index_status")
    for idx in ("type_members", "debug_names"):
        assert_(idx in s["indexes"], f"{idx} missing from indexes: {s['indexes']}")
    return f"{len(s['indexes'])} indexes"


@check("enum_upsert: bitfield=True sets bitmask flag and bitfield=False clears it")
def _(w):
    members = [{"name": "IH_FLAG_A", "value": 1}, {"name": "IH_FLAG_B", "value": 2}, {"name": "IH_FLAG_C", "value": 4}]
    bm = w("enum_upsert", name="IH_BITMASK_ENUM", members=members, bitfield=True)
    assert_(bm["success"] is True and bm["bitfield"] is True, f"expected bitmask=true: {bm}")
    plain = w("enum_upsert", name="IH_PLAIN_ENUM", members=members, bitfield=False)
    assert_(plain["success"] is True and plain["bitfield"] is False, f"expected bitfield=false: {plain}")
    return "bitmask=true, plain=false"


@check("class_list / kc_status / uefi_status: clean negative answers on plain PE")
def _(w):
    cls = w("class_list")
    assert_(cls["supported"] is False, f"unexpected class model on plain PE: {cls}")
    kc = w("kc_status")
    assert_(kc["is_kernelcache"] is False, f"unexpected kernelcache on plain PE: {kc}")
    uefi = w("uefi_status")
    assert_(uefi["is_uefi"] is False, f"unexpected UEFI on plain PE: {uefi}")
    return "all 3 cleanly report unsupported/false"


@check("uefi: real compiled .efi driver yields modules, protocols, and GUIDs")
def _(w):
    built, tmp = _build_uefi_sample(w)
    if built is None:
        return "MSVC cl/link unavailable for UEFI fixture (vacuous)"
    try:
        st = built("uefi_status")
        assert_(st["is_uefi"] is True, f"expected is_uefi=true on .efi driver: {st}")
        mods = built("uefi_modules")
        assert_(mods["total"] >= 1, f"expected >=1 UEFI module: {mods}")
        guid = built("uefi_guid", guid="5B1B31A1-9562-11D2-8E3F-00A0C969723B")
        assert_(guid["found"] is True and guid["name"], f"EfiLoadedImageProtocolGuid not resolved: {guid}")
        protos = built("uefi_protocols")
        ifaces = built("uefi_interfaces")
        return f"mods={mods['total']} protos={protos['total']} ifaces={ifaces['total']} guid={guid['name']}"
    finally:
        built.close()
        shutil.rmtree(tmp, ignore_errors=True)


@check("classes: real Dalvik .dex yields class_list, class_info, render, render_member")
def _(w):
    tmp = tempfile.mkdtemp(prefix="ida-hive-dex-")
    dex_path = Path(tmp) / "sample.dex"
    db_dir = Path(tmp) / "db"
    db_dir.mkdir()
    _write_sample_dex(dex_path)
    dw = Worker(w.worker, dex_path, db_dir, w.ida_path)
    try:
        cl = dw("class_list")
        assert_(cl["supported"] is True and cl["total"] >= 1, f"DEX class_list failed: {cl}")
        target = next((c for c in cl["classes"] if "Sample" in c["name"]), None)
        assert_(target is not None, f"Sample class missing: {cl['classes']}")

        info = dw("class_info", name=target["name"])
        assert_(info["methods"], f"Sample methods empty: {info}")
        method = info["methods"][0]

        rendered = dw("class_render", name=target["name"])
        assert_("Sample" in rendered["text"] and rendered["lines"] > 0,
                f"class_render unexpected: {rendered}")

        if method.get("ea"):
            rm = dw("class_render_member", ea=method["ea"])
            assert_(rm["lines"] > 0 and rm["text"], f"class_render_member empty: {rm}")
        return f"class={target['name']} fields={len(info['fields'])} methods={len(info['methods'])}"
    finally:
        dw.close()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    # Redirected stdout is block-buffered, so a run that is killed rather than
    # returning loses everything it printed — exactly the run whose output is needed.
    sys.stdout.reconfigure(line_buffering=True)

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--worker", default=str(default_worker()))
    ap.add_argument("--target", default="/usr/bin/grep")
    ap.add_argument("--ida", default=os.environ.get("IDABIN"))
    args = ap.parse_args()

    if not Path(args.worker).exists():
        print(f"SKIPPED: worker not built at {args.worker}")
        return 0
    if not has_runtime(args.ida):
        print("SKIPPED: IDABIN does not point at an IDA installation")
        return 0

    tmp = tempfile.mkdtemp(prefix="ida-hive-func-")
    try:
        return _run_checks(args, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_checks(args, tmp):
    started = time.time()
    w = Worker(args.worker, args.target, tmp, args.ida)
    print(f"  {Path(args.target).name}: {w.ready.get('functions')} functions")

    passed, failures = 0, []
    for name, fn in CHECKS:
        try:
            note = fn(w)
            passed += 1
            print(f"    ok    {name}  ({note})")
        except AssertionError as exc:
            failures.append(f"{name}: {exc}")
            print(f"    FAIL  {name}")
        except Exception as exc:
            failures.append(f"{name}: unexpected {type(exc).__name__}: {exc}")
            print(f"    ERROR {name}")
    w.close()

    elapsed = time.time() - started
    print()
    if failures:
        print(f"FAILED: {len(failures)} of {len(CHECKS)} checks in {elapsed:.0f}s")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(f"PASSED: {passed} functional checks in {elapsed:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
