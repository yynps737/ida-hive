#include "ih_commands.h"
#include "ih_ida_abi.h"
#include "ih_kernels.h"
#include "ih_regex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Local pure-C11 helpers ---- */

static int parse_req_ea(const ih_jval_t *params, const char *key, uint64_t *out_ea, ih_err_t *err)
{
    const ih_jval_t *v = ih_jobj_get(params, key);
    if (!v || v->type == IH_JNULL) {
        ih_err_set(err, "missing required parameter '%s'", key);
        return -1;
    }
    uint64_t raw = 0;
    const char *sym = NULL;
    if (ih_extract_ea(v, &raw, &sym, err) != 0) return -1;
    return ih_abi_resolve_ea(raw, sym, out_ea, err);
}

static int parse_opt_ea(const ih_jval_t *params, const char *key, int *has, uint64_t *out_ea, ih_err_t *err)
{
    const ih_jval_t *v = ih_jobj_get(params, key);
    if (!v || v->type == IH_JNULL) {
        *has = 0;
        *out_ea = 0;
        return 0;
    }
    uint64_t raw = 0;
    const char *sym = NULL;
    if (ih_extract_ea(v, &raw, &sym, err) != 0) return -1;
    if (ih_abi_resolve_ea(raw, sym, out_ea, err) != 0) return -1;
    *has = 1;
    return 0;
}

static int parse_ea_array(
    ih_arena_t *arena,
    const ih_jval_t *arr,
    uint64_t **out_eas,
    size_t *out_count,
    ih_err_t *err)
{
    if (!arr || arr->type != IH_JARR) {
        ih_err_set(err, "expected array of addresses");
        return -1;
    }
    size_t n = arr->v.arr.len;
    uint64_t *eas = n ? (uint64_t *)ih_arena_alloc(arena, n * sizeof(uint64_t)) : NULL;
    if (n && !eas) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t raw = 0;
        const char *sym = NULL;
        if (ih_extract_ea(arr->v.arr.items[i], &raw, &sym, err) != 0) return -1;
        if (ih_abi_resolve_ea(raw, sym, &eas[i], err) != 0) return -1;
    }
    *out_eas = eas;
    *out_count = n;
    return 0;
}

static int parse_str_array(
    ih_arena_t *arena,
    const ih_jval_t *arr,
    const char ***out_strs,
    size_t *out_count,
    ih_err_t *err)
{
    if (!arr || arr->type != IH_JARR) {
        ih_err_set(err, "expected array of strings");
        return -1;
    }
    size_t n = arr->v.arr.len;
    const char **strs = n ? (const char **)ih_arena_alloc(arena, n * sizeof(const char *)) : NULL;
    if (n && !strs) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        const ih_jval_t *it = arr->v.arr.items[i];
        if (!it || it->type != IH_JSTR || !it->v.s.ptr) {
            ih_err_set(err, "array element %zu must be a string", i);
            return -1;
        }
        strs[i] = it->v.s.ptr;
    }
    *out_strs = strs;
    *out_count = n;
    return 0;
}

/* Parses hex byte pattern supporting spaces and '??' or '?' wildcards. */
static int parse_binpat(
    ih_arena_t *arena,
    const char *src,
    uint8_t **out_pat,
    uint8_t **out_mask,
    size_t *out_len,
    ih_err_t *err)
{
    size_t slen = strlen(src);
    char *clean = (char *)ih_arena_alloc(arena, slen + 1);
    if (!clean) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    size_t n = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-') continue;
        clean[n++] = (char)c;
    }
    if (n == 0 || (n & 1u) != 0) {
        ih_err_set(err, "invalid byte pattern length");
        return -1;
    }
    size_t plen = n / 2;
    uint8_t *pat = (uint8_t *)ih_arena_alloc(arena, plen);
    uint8_t *mask = (uint8_t *)ih_arena_alloc(arena, plen);
    if (!pat || !mask) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < plen; i++) {
        unsigned char hi = (unsigned char)clean[i * 2];
        unsigned char lo = (unsigned char)clean[i * 2 + 1];
        uint8_t pv = 0, mv = 0;
        if (hi == '?') {
            mv &= 0x0Fu;
        } else {
            int d = (hi >= '0' && hi <= '9') ? (hi - '0')
                  : (hi >= 'a' && hi <= 'f') ? (hi - 'a' + 10)
                  : (hi >= 'A' && hi <= 'F') ? (hi - 'A' + 10) : -1;
            if (d < 0) { ih_err_set(err, "invalid hex char in pattern"); return -1; }
            pv |= (uint8_t)(d << 4);
            mv |= 0xF0u;
        }
        if (lo == '?') {
            mv &= 0xF0u;
        } else {
            int d = (lo >= '0' && lo <= '9') ? (lo - '0')
                  : (lo >= 'a' && lo <= 'f') ? (lo - 'a' + 10)
                  : (lo >= 'A' && lo <= 'F') ? (lo - 'A' + 10) : -1;
            if (d < 0) { ih_err_set(err, "invalid hex char in pattern"); return -1; }
            pv |= (uint8_t)d;
            mv |= 0x0Fu;
        }
        pat[i] = pv;
        mask[i] = mv;
    }
    *out_pat = pat;
    *out_mask = mask;
    *out_len = plen;
    return 0;
}

static int regex_cb(void *ctx, const char *text, size_t len)
{
    return ih_regex_search((const ih_regex_t *)ctx, text, len);
}

/* ---- Built-in lifecycle commands ---- */

static int cmd_ping(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a; (void)p; (void)e;
    ih_jw_obj_begin(w);
    ih_jw_kv_bool(w, "pong", 1);
    ih_jw_obj_end(w);
    return 0;
}

static int cmd_shutdown(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a; (void)p; (void)e;
    ih_proto_request_stop();
    ih_jw_obj_begin(w);
    ih_jw_kv_bool(w, "shutdown", 1);
    ih_jw_obj_end(w);
    return 0;
}

static int cmd_get_info(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_get_info(w, e); }

static int cmd_analysis_status(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_analysis_status(w, e); }

static int cmd_wait_analysis(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int max_sec = (int)ih_opt_i64(p, "max_seconds", 300);
    if (max_sec < 1) max_sec = 1;
    if (max_sec > 3600) max_sec = 3600;
    return ih_abi_wait_analysis(max_sec, w, e);
}

static int cmd_save_idb(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_save_idb(ih_opt_str(p, "output_path", NULL), w, e);
}

static int cmd_license_info(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_license_info(ih_opt_bool(p, "include_sensitive", 0), w, e);
}

/* ---- Nav & Search ---- */

static int cmd_list_funcs(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *filter = ih_opt_str(p, "filter", "");
    int64_t min_s = ih_opt_i64(p, "min_size", 0);
    if (min_s < 0) min_s = 0;
    uint64_t max_s = ih_opt_u64(p, "max_size", UINT64_MAX);
    const char *kind = ih_opt_str(p, "kind", "all");
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    size_t limit = ih_opt_limit(p, 100, 10000);
    int inc_flags = ih_opt_bool(p, "include_flags", 0);
    return ih_abi_list_funcs(filter, (size_t)min_s, (size_t)max_s, kind, (size_t)off, limit, inc_flags, w, e);
}

static int cmd_lookup_func(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const ih_jval_t *v = ih_jobj_get(p, "target");
    if (!v || v->type == IH_JNULL) v = ih_jobj_get(p, "ea");
    uint64_t raw = 0;
    const char *sym = NULL;
    if (ih_extract_ea(v, &raw, &sym, e) != 0) return -1;
    return ih_abi_lookup_func(raw, sym, w, e);
}

static int cmd_list_segments(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_list_segments(w, e); }

static int cmd_exports(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    return ih_abi_exports(ih_opt_str(p, "filter", ""), (size_t)off, ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_imports(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    return ih_abi_imports(ih_opt_str(p, "filter", ""), ih_opt_str(p, "module", ""),
                          (size_t)off, ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_list_globals(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    return ih_abi_list_globals(ih_opt_str(p, "filter", ""), (size_t)off, ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_strings(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    const char *filter = ih_opt_str(p, "filter", "");
    const char *rx_str = ih_opt_str(p, "regex", NULL);
    ih_regex_t *rx = NULL;
    if (rx_str && *rx_str) {
        char rerr[256];
        if (ih_regex_compile(a, rx_str, 1, &rx, rerr, sizeof(rerr)) != 0) {
            ih_err_set(e, "invalid regex: %s", rerr);
            return -1;
        }
    }
    int64_t min_len = ih_opt_i64(p, "min_length", 4);
    if (min_len < 0) min_len = 0;
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    size_t limit = ih_opt_limit(p, 200, 10000);
    const char *source = ih_opt_str(p, "source", "all");
    return ih_abi_strings(filter, rx ? regex_cb : NULL, rx, (size_t)min_len, (size_t)off, limit, source, w, e);
}

static int cmd_strings_synthetic(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0, has_start = 0, has_end = 0;
    uint64_t ea = 0, start = 0, end = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    if (parse_opt_ea(p, "start", &has_start, &start, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &has_end, &end, e) != 0) return -1;
    return ih_abi_strings_synthetic(has_ea, ea, has_start || has_end,
                                    has_start ? start : UINT64_MAX,
                                    has_end ? end : UINT64_MAX,
                                    ih_opt_str(p, "provider", ""),
                                    ih_opt_bool(p, "related", 0),
                                    ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_synth_string_set(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *text = ih_req_str(p, "text", e);
    if (!text) return -1;
    int64_t prov = ih_opt_i64(p, "provider", 0x80);
    if (prov < 0x80 || prov > 0xFF) {
        ih_err_set(e, "provider must be in custom range 128..255");
        return -1;
    }
    uint32_t flags = (uint32_t)ih_opt_u64(p, "flags", 0);
    uint64_t *uses = NULL, *parts = NULL;
    size_t nuses = 0, nparts = 0;
    const ih_jval_t *uv = ih_jobj_get(p, "uses");
    if (uv && uv->type != IH_JNULL) {
        if (parse_ea_array(a, uv, &uses, &nuses, e) != 0) return -1;
    }
    const ih_jval_t *pv = ih_jobj_get(p, "parts");
    if (pv && pv->type != IH_JNULL) {
        if (parse_ea_array(a, pv, &parts, &nparts, e) != 0) return -1;
    }
    return ih_abi_synth_string_set(ea, text, (uint8_t)prov, flags, uses, nuses, parts, nparts, w, e);
}

static int cmd_strings_rebuild(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_strings_rebuild(w, e); }

static int cmd_find_bytes(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    const char *hex = ih_req_str(p, "hex", e);
    if (!hex) return -1;
    uint8_t *pat = NULL, *mask = NULL;
    size_t plen = 0;
    if (parse_binpat(a, hex, &pat, &mask, &plen, e) != 0) return -1;
    int hs = 0, he = 0;
    uint64_t start = 0, end = 0;
    if (parse_opt_ea(p, "start", &hs, &start, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &he, &end, e) != 0) return -1;
    return ih_abi_find_bytes(pat, mask, plen, hs, start, he, end, ih_opt_limit(p, 10, 10000), w, e);
}

static int cmd_index_search(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_index_search(ih_opt_str(p, "query", NULL),
                               ih_opt_str(p, "index", NULL),
                               ih_opt_str(p, "mode", "substring"),
                               (int)ih_opt_i64(p, "score_cutoff", 0),
                               ih_opt_limit(p, 100, 2000), w, e);
}

/* ---- Disasm / Decomp / Graph ---- */

static int cmd_decompile(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    int depth = (int)ih_opt_i64(p, "max_depth", 0);
    if (depth < 0) depth = 0;
    if (depth > 10) depth = 10;
    int64_t mfuncs = ih_opt_i64(p, "max_funcs", 10);
    if (mfuncs < 1) mfuncs = 1;
    if (mfuncs > 50) mfuncs = 50;
    return ih_abi_decompile(ea, depth, (size_t)mfuncs,
                            ih_opt_bool(p, "skip_library", 1),
                            ih_opt_bool(p, "include_pseudocode", 1), tms, w, e);
}

static int cmd_disasm(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int64_t cnt = ih_opt_i64(p, "count", 50);
    if (cnt < 1) cnt = 1;
    if (cnt > 2000) cnt = 2000;
    return ih_abi_disasm(ea, (int)cnt, w, e);
}

static int cmd_xrefs(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_xrefs(ea, ih_opt_str(p, "direction", NULL),
                        ih_opt_str(p, "kind", NULL),
                        ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_xrefs_to_field(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *sn = ih_req_str(p, "struct_name", e);
    if (!sn) return -1;
    const char *fn = ih_req_str(p, "field_name", e);
    if (!fn) return -1;
    return ih_abi_xrefs_to_field(sn, fn, ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_callees(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_callees(ea, w, e);
}

static int cmd_basic_blocks(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_basic_blocks(ea, w, e);
}

static int cmd_callgraph(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    uint64_t *roots = NULL;
    size_t nroots = 0;
    if (parse_ea_array(a, ih_jobj_get(p, "roots"), &roots, &nroots, e) != 0) return -1;
    int depth = (int)ih_opt_i64(p, "depth", 3);
    if (depth < 0) depth = 0;
    if (depth > 16) depth = 16;
    return ih_abi_callgraph(roots, nroots, depth, w, e);
}

static int cmd_insn_query(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_insn_query(has_ea, ea, ih_opt_str(p, "mnemonic", ""),
                             ih_opt_limit(p, 50, 10000), w, e);
}

static int cmd_analyze_function(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_analyze_function(ea, ih_opt_bool(p, "include_pseudocode", 1), tms, w, e);
}

static int cmd_survey_binary(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_survey_binary(w, e); }

static int cmd_trace_data_flow(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *dir = ih_opt_str(p, "direction", "forward");
    int depth = (int)ih_opt_i64(p, "depth", 5);
    if (depth < 0) depth = 0;
    if (depth > 32) depth = 32;
    int64_t me = ih_opt_i64(p, "max_edges", 1000);
    if (me < 1) me = 1;
    if (me > 10000) me = 10000;
    return ih_abi_trace_data_flow(ea, strcmp(dir, "backward") != 0, depth, (size_t)me, w, e);
}

static int cmd_analyze_component(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    uint64_t *eas = NULL;
    size_t neas = 0;
    if (parse_ea_array(a, ih_jobj_get(p, "addresses"), &eas, &neas, e) != 0) return -1;
    return ih_abi_analyze_component(eas, neas, w, e);
}

static int cmd_diff_before_after(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *action = ih_req_str(p, "action", e);
    if (!action) return -1;
    const char *value = ih_req_str(p, "value", e);
    if (!value) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_diff_before_after(ea, action, value, tms, w, e);
}

static int cmd_microcode(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_microcode(ea, ih_opt_str(p, "maturity", ""),
                            ih_opt_bool(p, "stats_only", 0),
                            ih_opt_limit(p, 2000, 20000), tms, w, e);
}

static int cmd_export_listing(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    const char *kind = ih_opt_str(p, "kind", "function");
    uint64_t *eas = NULL;
    size_t neas = 0;
    const ih_jval_t *av = ih_jobj_get(p, "addresses");
    if (av && av->type != IH_JNULL) {
        if (parse_ea_array(a, av, &eas, &neas, e) != 0) return -1;
    } else {
        int has_ea = 0;
        uint64_t one = 0;
        if (parse_opt_ea(p, "ea", &has_ea, &one, e) != 0) return -1;
        if (has_ea) {
            eas = (uint64_t *)ih_arena_alloc(a, sizeof(uint64_t));
            if (!eas) { ih_err_set(e, "out of memory"); return -1; }
            eas[0] = one;
            neas = 1;
        }
    }
    int hs = 0, he = 0;
    uint64_t start = 0, end = 0;
    if (parse_opt_ea(p, "start", &hs, &start, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &he, &end, e) != 0) return -1;
    const ih_jval_t *ov = ih_jobj_get(p, "ordinal");
    int has_ord = (ov && (ov->type == IH_JUINT || ov->type == IH_JINT));
    uint32_t ord = has_ord ? (uint32_t)ih_opt_u64(p, "ordinal", 0) : 0;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_export_listing(kind, eas, neas, hs, start, he, end,
                                 has_ord, ord, ih_opt_str(p, "name", NULL),
                                 ih_opt_str(p, "format", "plain"),
                                 ih_opt_bool(p, "links", 0),
                                 ih_opt_bool(p, "expand", 0),
                                 ih_opt_str(p, "title", NULL),
                                 ih_opt_str(p, "output_path", NULL),
                                 tms, w, e);
}

/* ---- Memory & Modify ---- */

static int cmd_get_bytes(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const ih_jval_t *sv = ih_jobj_get(p, "size");
    if (!sv || (sv->type != IH_JINT && sv->type != IH_JUINT)) {
        ih_err_set(e, "missing required integer parameter 'size'");
        return -1;
    }
    int64_t sz = ih_opt_i64(p, "size", -1);
    if (sz < 0) { ih_err_set(e, "size must not be negative"); return -1; }
    if (sz > 0x10000) { ih_err_set(e, "size too large (max 65536)"); return -1; }
    return ih_abi_get_bytes(ea, (size_t)sz, w, e);
}

static int cmd_patch_bytes(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const ih_jval_t *hv = ih_jobj_get(p, "hex");
    if (!hv || hv->type != IH_JSTR || !hv->v.s.ptr) {
        ih_err_set(e, "missing required string parameter 'hex'");
        return -1;
    }
    uint8_t *bytes = NULL;
    size_t blen = 0;
    if (ih_decode_hex_strict(a, hv->v.s.ptr, hv->v.s.len, &bytes, &blen, e) != 0) return -1;
    return ih_abi_patch_bytes(ea, bytes, blen, w, e);
}

static int cmd_get_string(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_get_string(ea, ih_opt_str(p, "encoding", "auto"), w, e);
}

static int cmd_get_int(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_get_int(ea, (int)ih_opt_i64(p, "size", 4), w, e);
}

static int cmd_put_int(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const ih_jval_t *vv = ih_jobj_get(p, "value");
    if (!vv || vv->type == IH_JNULL) {
        ih_err_set(e, "missing required parameter 'value'");
        return -1;
    }
    uint64_t val = 0;
    if (vv->type == IH_JUINT) val = vv->v.u;
    else if (vv->type == IH_JINT) val = (uint64_t)vv->v.i;
    else if (vv->type == IH_JSTR && vv->v.s.ptr) {
        char *end = NULL;
        val = (uint64_t)strtoull(vv->v.s.ptr, &end, 0);
        if (!end || end == vv->v.s.ptr || *end != '\0') {
            ih_err_set(e, "invalid integer value '%s'", vv->v.s.ptr);
            return -1;
        }
    } else {
        ih_err_set(e, "invalid type for 'value'");
        return -1;
    }
    return ih_abi_put_int(ea, val, (int)ih_opt_i64(p, "size", 4), w, e);
}

static int cmd_get_global_value(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "target", &ea, e) != 0) return -1;
    return ih_abi_get_global_value(ea, w, e);
}

static int cmd_get_name(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_get_name(ea, w, e);
}

static int cmd_rename(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *name = ih_req_str(p, "name", e);
    if (!name) return -1;
    return ih_abi_rename(ea, name, w, e);
}

static int cmd_get_comment(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int hf = 0;
    uint64_t fea = 0;
    if (parse_opt_ea(p, "func_ea", &hf, &fea, e) != 0) return -1;
    return ih_abi_get_comment(ea, ih_opt_bool(p, "repeatable", 0),
                              ih_opt_bool(p, "pseudocode", 0), hf, fea, w, e);
}

static int cmd_set_comment(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *cmt = ih_req_str(p, "comment", e);
    if (!cmt) return -1;
    int hf = 0;
    uint64_t fea = 0;
    if (parse_opt_ea(p, "func_ea", &hf, &fea, e) != 0) return -1;
    return ih_abi_set_comment(ea, cmt, ih_opt_bool(p, "repeatable", 0),
                              ih_opt_bool(p, "append", 0),
                              ih_opt_bool(p, "pseudocode", 0), hf, fea, w, e);
}

static int cmd_define_func(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0, end = 0;
    int has_end = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &has_end, &end, e) != 0) return -1;
    return ih_abi_define_func(ea, has_end, end, w, e);
}

static int cmd_define_code(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_define_code(ea, w, e);
}

static int cmd_undefine(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_undefine(ea, ih_opt_u64(p, "size", 1), w, e);
}

/* ---- Types & Stack ---- */

static int cmd_type_inspect(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_type_inspect(has_ea, ea, ih_opt_str(p, "name", NULL), w, e);
}

static int cmd_set_type(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    int quoted = ih_opt_bool(p, "quoted_names", 0);
    const ih_jval_t *items = ih_jobj_get(p, "items");
    if (items && items->type != IH_JNULL) {
        if (items->type != IH_JARR) {
            ih_err_set(e, "'items' must be an array of {ea, type}");
            return -1;
        }
        size_t n = items->v.arr.len;
        ih_type_item_t *list = n ? (ih_type_item_t *)ih_arena_alloc(a, n * sizeof(ih_type_item_t)) : NULL;
        if (n && !list) { ih_err_set(e, "out of memory"); return -1; }
        for (size_t i = 0; i < n; i++) {
            const ih_jval_t *it = items->v.arr.items[i];
            if (!it || it->type != IH_JOBJ) {
                ih_err_set(e, "items[%zu] must be an object", i);
                return -1;
            }
            if (parse_req_ea(it, "ea", &list[i].ea, e) != 0) return -1;
            list[i].type_str = ih_req_str(it, "type", e);
            if (!list[i].type_str) return -1;
        }
        return ih_abi_set_type_batch(list, n, quoted, w, e);
    }
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *ts = ih_req_str(p, "type", e);
    if (!ts) return -1;
    return ih_abi_set_type_one(ea, ts, quoted, w, e);
}

static int cmd_declare_type(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *decl = ih_req_str(p, "decl", e);
    if (!decl) return -1;
    return ih_abi_declare_type(decl, ih_opt_str(p, "language", NULL),
                               ih_opt_bool(p, "quoted_names", 0), w, e);
}

static int cmd_type_query(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int64_t off = ih_opt_i64(p, "offset", 0);
    if (off < 0) off = 0;
    return ih_abi_type_query(ih_opt_str(p, "filter", ""), ih_opt_str(p, "kind", "all"),
                             (size_t)off, ih_opt_limit(p, 50, 10000), w, e);
}

static int cmd_enum_upsert(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    const char *name = ih_req_str(p, "name", e);
    if (!name) return -1;
    const ih_jval_t *mv = ih_jobj_get(p, "members");
    if (!mv || mv->type != IH_JARR) {
        ih_err_set(e, "missing required array parameter 'members'");
        return -1;
    }
    size_t n = mv->v.arr.len;
    ih_enum_member_t *list = n ? (ih_enum_member_t *)ih_arena_alloc(a, n * sizeof(ih_enum_member_t)) : NULL;
    if (n && !list) { ih_err_set(e, "out of memory"); return -1; }
    for (size_t i = 0; i < n; i++) {
        const ih_jval_t *m = mv->v.arr.items[i];
        if (!m || m->type != IH_JOBJ) {
            ih_err_set(e, "members[%zu] must be an object", i);
            return -1;
        }
        list[i].name = ih_req_str(m, "name", e);
        if (!list[i].name) return -1;
        const ih_jval_t *valv = ih_jobj_get(m, "value");
        if (!valv || (valv->type != IH_JINT && valv->type != IH_JUINT)) {
            ih_err_set(e, "members[%zu] requires integer 'value'", i);
            return -1;
        }
        list[i].value = ih_opt_i64(m, "value", 0);
    }
    return ih_abi_enum_upsert(name, list, n, ih_opt_bool(p, "bitfield", 0), w, e);
}

static int cmd_infer_types(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_infer_types(ea, tms, w, e);
}

static int cmd_stack_frame(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_stack_frame(ea, tms, w, e);
}

static int cmd_declare_stack(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *old_n = ih_req_str(p, "old_name", e);
    if (!old_n) return -1;
    int tms = ih_opt_timeout_ms(p, e);
    if (tms == -2) return -1;
    return ih_abi_declare_stack(ea, old_n, ih_opt_str(p, "new_name", ""),
                                ih_opt_str(p, "type", ""), tms, w, e);
}

static int cmd_delete_stack(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    return ih_abi_delete_stack(ea, n, w, e);
}

/* ---- Flow & Metadata ---- */

static int cmd_switch_info(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_switch_info(ea, w, e);
}

static int cmd_try_blocks(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_try_blocks(ea, w, e);
}

static int cmd_reg_value(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const ih_jval_t *ov = ih_jobj_get(p, "operand");
    int has_op = (ov && (ov->type == IH_JINT || ov->type == IH_JUINT));
    int operand = has_op ? (int)ih_opt_i64(p, "operand", 0) : 0;
    int max_depth = (int)ih_opt_i64(p, "max_depth", 0);
    if (max_depth < -1) max_depth = -1;
    if (max_depth > 256) max_depth = 256;
    return ih_abi_reg_value(ea, ih_opt_str(p, "reg", ""), has_op, operand,
                            max_depth, ih_opt_str(p, "kind", "value"), w, e);
}

static int cmd_problems(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_problems(ih_opt_str(p, "kind", ""), ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_fixups(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int hs = 0, he = 0;
    uint64_t start = 0, end = 0;
    if (parse_opt_ea(p, "start", &hs, &start, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &he, &end, e) != 0) return -1;
    return ih_abi_fixups(hs, start, he, end, ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_seg_regs(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_seg_regs(ea, ih_opt_str(p, "reg", ""), w, e);
}

/* ---- Signatures / Offsets / DB ---- */

static int cmd_signatures(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_signatures(w, e); }

static int cmd_apply_signature(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    return ih_abi_apply_signature(n, w, e);
}

static int cmd_func_flags(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_func_flags(ea, w, e);
}

static int cmd_set_func_flag(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    const char *flag = ih_req_str(p, "flag", e);
    if (!flag) return -1;
    return ih_abi_set_func_flag(ea, flag, ih_opt_bool(p, "on", 1), w, e);
}

static int cmd_get_offset(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_get_offset(ea, (int)ih_opt_i64(p, "operand", 0), w, e);
}

static int cmd_set_offset(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0, base = 0, target = 0;
    int hb = 0, ht = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    if (parse_opt_ea(p, "base", &hb, &base, e) != 0) return -1;
    if (parse_opt_ea(p, "target", &ht, &target, e) != 0) return -1;
    return ih_abi_set_offset(ea, (int)ih_opt_i64(p, "operand", 0),
                             ih_opt_str(p, "type", ""), hb, base, ht, target, w, e);
}

static int cmd_clear_offset(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_clear_offset(ea, (int)ih_opt_i64(p, "operand", 0), w, e);
}

static int cmd_offset_candidates(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t start = 0, end = 0;
    int he = 0;
    if (parse_req_ea(p, "start", &start, e) != 0) return -1;
    if (parse_opt_ea(p, "end", &he, &end, e) != 0) return -1;
    return ih_abi_offset_candidates(start, he, end, ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_netnode_list(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_netnode_list(ih_opt_str(p, "filter", ""),
                               ih_opt_bool(p, "include_reserved", 1),
                               ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_netnode_get(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    return ih_abi_netnode_get(n, ih_opt_limit(p, 64, 10000), w, e);
}

static int cmd_netnode_set(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    const ih_jval_t *vv = ih_jobj_get(p, "value");
    int has_val = (vv && vv->type == IH_JSTR);
    const ih_jval_t *iv = ih_jobj_get(p, "index");
    const ih_jval_t *av = ih_jobj_get(p, "alt");
    int has_alt = (iv && av && iv->type != IH_JNULL && av->type != IH_JNULL);
    return ih_abi_netnode_set(n, has_val, has_val ? vv->v.s.ptr : NULL,
                              has_alt, ih_opt_u64(p, "index", 0), ih_opt_u64(p, "alt", 0), w, e);
}

static int cmd_parser_config(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_parser_config(ih_opt_str(p, "language", NULL), ih_opt_str(p, "parser", NULL), w, e);
}

static int cmd_undo_control(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_undo_control(ih_opt_str(p, "action", "status"), ih_opt_str(p, "tag", "ida-hive"), w, e);
}

/* ---- Classes ---- */

static int cmd_class_list(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_class_list(ih_opt_str(p, "filter", ""), has_ea, ea,
                             ih_opt_bool(p, "toplevel_only", 0),
                             ih_opt_bool(p, "include_hidden", 0),
                             ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_class_info(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_class_info(n, has_ea, ea, ih_opt_bool(p, "no_text", 0), w, e);
}

static int cmd_class_render(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_class_render(ih_opt_str(p, "name", NULL), has_ea, ea,
                               ih_opt_bool(p, "member", 0),
                               ih_opt_bool(p, "no_bodies", 0),
                               ih_opt_bool(p, "no_nested", 0),
                               ih_opt_bool(p, "no_attrs", 0), w, e);
}

/* ---- KCU ---- */

static int cmd_kc_status(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_kc_status(w, e); }

static int cmd_kc_kexts(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_kc_kexts(ih_opt_str(p, "filter", ""), ih_opt_str(p, "kc", ""),
                           ih_opt_bool(p, "loaded_only", 0), ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_kc_locate(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_kc_locate(ea, w, e);
}

static int cmd_kc_kext_info(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *n = ih_req_str(p, "name", e);
    if (!n) return -1;
    return ih_abi_kc_kext_info(n, w, e);
}

static int cmd_kc_find(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *q = ih_req_str(p, "query", e);
    if (!q) return -1;
    return ih_abi_kc_find(q, ih_opt_str(p, "kind", "symbol"),
                          ih_opt_bool(p, "loaded_only", 0),
                          ih_opt_bool(p, "case_insensitive", 0),
                          ih_opt_bool(p, "scope_linked", 0),
                          ih_opt_bool(p, "all_sections", 0),
                          ih_opt_limit(p, 100, 10000), w, e);
}

static int cmd_kc_kalloc_views(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int has_ea = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &has_ea, &ea, e) != 0) return -1;
    return ih_abi_kc_kalloc_views(has_ea, ea, ih_opt_str(p, "type_name", NULL),
                                  ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_kc_load(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    const char **names = NULL;
    size_t count = 0;
    if (parse_str_array(a, ih_jobj_get(p, "names"), &names, &count, e) != 0) return -1;
    return ih_abi_kc_load(names, count, ih_opt_str(p, "kc", ""),
                          (uint32_t)ih_opt_u64(p, "flags", 0), w, e);
}

/* ---- DSCU ---- */

static int cmd_dsc_status(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_dsc_status(w, e); }

static int cmd_dsc_images(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_dsc_images(ih_opt_str(p, "filter", ""), ih_opt_bool(p, "loaded_only", 0),
                             ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_dsc_locate(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    uint64_t ea = 0;
    if (parse_req_ea(p, "ea", &ea, e) != 0) return -1;
    return ih_abi_dsc_locate(ea, w, e);
}

static int cmd_dsc_dependencies(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *img = ih_req_str(p, "image", e);
    if (!img) return -1;
    return ih_abi_dsc_dependencies(img, (int)ih_opt_i64(p, "depth", 1), w, e);
}

static int cmd_dsc_regions(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *img = ih_req_str(p, "image", e);
    if (!img) return -1;
    return ih_abi_dsc_regions(img, w, e);
}

static int cmd_dsc_load(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *img = ih_req_str(p, "image", e);
    if (!img) return -1;
    return ih_abi_dsc_load(img, (uint32_t)ih_opt_u64(p, "flags", 0), w, e);
}

static int cmd_dsc_find(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *q = ih_req_str(p, "query", e);
    if (!q) return -1;
    return ih_abi_dsc_find(q, ih_opt_str(p, "kind", "symbol"), ih_opt_limit(p, 100, 10000), w, e);
}

/* ---- UEFI ---- */

static int cmd_uefi_status(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{ (void)a; (void)p; return ih_abi_uefi_status(w, e); }

static int cmd_uefi_modules(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    return ih_abi_uefi_modules(ih_opt_str(p, "filter", ""), ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_uefi_protocols(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const ih_jval_t *mv = ih_jobj_get(p, "module");
    int hm = (mv && (mv->type == IH_JINT || mv->type == IH_JUINT));
    return ih_abi_uefi_protocols(ih_opt_str(p, "kind", ""), ih_opt_str(p, "guid", ""),
                                 ih_opt_str(p, "name", ""), hm, (int)ih_opt_i64(p, "module", -1),
                                 ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_uefi_interfaces(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const ih_jval_t *mv = ih_jobj_get(p, "module");
    int hm = (mv && (mv->type == IH_JINT || mv->type == IH_JUINT));
    return ih_abi_uefi_interfaces(ih_opt_str(p, "struct_name", ""), hm,
                                  (int)ih_opt_i64(p, "module", -1),
                                  ih_opt_limit(p, 200, 10000), w, e);
}

static int cmd_uefi_member_xrefs(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *sn = ih_req_str(p, "struct_name", e);
    if (!sn) return -1;
    const ih_jval_t *ov = ih_jobj_get(p, "offset");
    int ho = (ov && (ov->type == IH_JUINT || ov->type == IH_JINT));
    return ih_abi_uefi_member_xrefs(sn, ih_opt_str(p, "member", NULL),
                                    ho, ih_opt_u64(p, "offset", 0), w, e);
}

static int cmd_uefi_guid(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    int he = 0;
    uint64_t ea = 0;
    if (parse_opt_ea(p, "ea", &he, &ea, e) != 0) return -1;
    return ih_abi_uefi_guid(ih_opt_str(p, "guid", NULL), ih_opt_str(p, "name", NULL), he, ea, w, e);
}

static int cmd_uefi_analyze(ih_arena_t *a, const ih_jval_t *p, ih_jw_t *w, ih_err_t *e)
{
    (void)a;
    const char *action = ih_req_str(p, "action", e);
    if (!action) return -1;
    return ih_abi_uefi_analyze(action, (uint32_t)ih_opt_u64(p, "flags", 0),
                               ih_opt_str(p, "guid", NULL),
                               ih_opt_str(p, "struct_name", NULL), w, e);
}

static const ih_cmd_entry_t kCommands[] = {
    { "ping",               cmd_ping },
    { "shutdown",           cmd_shutdown },
    { "get_info",           cmd_get_info },
    { "analysis_status",    cmd_analysis_status },
    { "wait_analysis",      cmd_wait_analysis },
    { "save_idb",           cmd_save_idb },
    { "license_info",       cmd_license_info },
    { "list_funcs",         cmd_list_funcs },
    { "lookup_func",        cmd_lookup_func },
    { "list_segments",      cmd_list_segments },
    { "exports",            cmd_exports },
    { "imports",            cmd_imports },
    { "list_globals",       cmd_list_globals },
    { "strings",            cmd_strings },
    { "strings_synthetic",  cmd_strings_synthetic },
    { "synth_string_set",   cmd_synth_string_set },
    { "strings_rebuild",    cmd_strings_rebuild },
    { "find_bytes",         cmd_find_bytes },
    { "index_search",       cmd_index_search },
    { "decompile",          cmd_decompile },
    { "disasm",             cmd_disasm },
    { "xrefs",              cmd_xrefs },
    { "xrefs_to_field",     cmd_xrefs_to_field },
    { "callees",            cmd_callees },
    { "basic_blocks",       cmd_basic_blocks },
    { "callgraph",          cmd_callgraph },
    { "insn_query",         cmd_insn_query },
    { "analyze_function",   cmd_analyze_function },
    { "survey_binary",      cmd_survey_binary },
    { "trace_data_flow",    cmd_trace_data_flow },
    { "analyze_component",  cmd_analyze_component },
    { "diff_before_after",  cmd_diff_before_after },
    { "microcode",          cmd_microcode },
    { "export_listing",     cmd_export_listing },
    { "get_bytes",          cmd_get_bytes },
    { "patch_bytes",        cmd_patch_bytes },
    { "get_string",         cmd_get_string },
    { "get_int",            cmd_get_int },
    { "put_int",            cmd_put_int },
    { "get_global_value",   cmd_get_global_value },
    { "get_name",           cmd_get_name },
    { "rename",             cmd_rename },
    { "get_comment",        cmd_get_comment },
    { "set_comment",        cmd_set_comment },
    { "define_func",        cmd_define_func },
    { "define_code",        cmd_define_code },
    { "undefine",           cmd_undefine },
    { "type_inspect",       cmd_type_inspect },
    { "set_type",           cmd_set_type },
    { "declare_type",       cmd_declare_type },
    { "type_query",         cmd_type_query },
    { "enum_upsert",        cmd_enum_upsert },
    { "infer_types",        cmd_infer_types },
    { "stack_frame",        cmd_stack_frame },
    { "declare_stack",      cmd_declare_stack },
    { "delete_stack",       cmd_delete_stack },
    { "switch_info",        cmd_switch_info },
    { "try_blocks",         cmd_try_blocks },
    { "reg_value",          cmd_reg_value },
    { "problems",           cmd_problems },
    { "fixups",             cmd_fixups },
    { "seg_regs",           cmd_seg_regs },
    { "signatures",         cmd_signatures },
    { "apply_signature",    cmd_apply_signature },
    { "func_flags",         cmd_func_flags },
    { "set_func_flag",      cmd_set_func_flag },
    { "get_offset",         cmd_get_offset },
    { "set_offset",         cmd_set_offset },
    { "clear_offset",       cmd_clear_offset },
    { "offset_candidates",  cmd_offset_candidates },
    { "netnode_list",       cmd_netnode_list },
    { "netnode_get",        cmd_netnode_get },
    { "netnode_set",        cmd_netnode_set },
    { "parser_config",      cmd_parser_config },
    { "undo_control",       cmd_undo_control },
    { "class_list",         cmd_class_list },
    { "class_info",         cmd_class_info },
    { "class_render",       cmd_class_render },
    { "kc_status",          cmd_kc_status },
    { "kc_kexts",           cmd_kc_kexts },
    { "kc_locate",          cmd_kc_locate },
    { "kc_kext_info",       cmd_kc_kext_info },
    { "kc_find",            cmd_kc_find },
    { "kc_kalloc_views",    cmd_kc_kalloc_views },
    { "kc_load",            cmd_kc_load },
    { "dsc_status",         cmd_dsc_status },
    { "dsc_images",         cmd_dsc_images },
    { "dsc_locate",         cmd_dsc_locate },
    { "dsc_dependencies",   cmd_dsc_dependencies },
    { "dsc_regions",        cmd_dsc_regions },
    { "dsc_load",           cmd_dsc_load },
    { "dsc_find",           cmd_dsc_find },
    { "uefi_status",        cmd_uefi_status },
    { "uefi_modules",       cmd_uefi_modules },
    { "uefi_protocols",     cmd_uefi_protocols },
    { "uefi_interfaces",    cmd_uefi_interfaces },
    { "uefi_member_xrefs",  cmd_uefi_member_xrefs },
    { "uefi_guid",          cmd_uefi_guid },
    { "uefi_analyze",       cmd_uefi_analyze },
};

const ih_cmd_entry_t *ih_get_commands(size_t *out_count)
{
    if (out_count) *out_count = sizeof(kCommands) / sizeof(kCommands[0]);
    return kCommands;
}
