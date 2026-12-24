#include "abi_common.hpp"

#include <gdl.hpp>
#include <lines.hpp>
#include <segment.hpp>
#include <ua.hpp>

#include <queue>

using namespace ih_abi;

namespace {

constexpr size_t kMaxInlineExportBytes = 512 * 1024;

struct maturity_entry_t { mba_maturity_t level; const char *name; };
const maturity_entry_t kMaturities[] = {
    { MMAT_GENERATED,    "generated"    },
    { MMAT_PREOPTIMIZED, "preoptimized" },
    { MMAT_LOCOPT,       "locopt"       },
    { MMAT_CALLS,        "calls"        },
    { MMAT_GLBOPT1,      "glbopt1"      },
    { MMAT_GLBOPT2,      "glbopt2"      },
    { MMAT_GLBOPT3,      "glbopt3"      },
    { MMAT_LVARS,        "lvars"        },
};

const char *maturity_name(mba_maturity_t m)
{
    for (const auto &e : kMaturities) if (e.level == m) return e.name;
    return "unknown";
}

bool parse_maturity(const char *s, mba_maturity_t *out)
{
    if (!s || !*s) { *out = MMAT_GLBOPT3; return true; }
    for (const auto &e : kMaturities) {
        if (strcmp(s, e.name) == 0) { *out = e.level; return true; }
    }
    return false;
}

class mba_holder_t {
public:
    explicit mba_holder_t(mba_t *p) : p_(p) {}
    ~mba_holder_t() { delete p_; }
    mba_holder_t(const mba_holder_t &) = delete;
    mba_holder_t &operator=(const mba_holder_t &) = delete;
    mba_t *get() const { return p_; }
private:
    mba_t *p_;
};

const char *xref_type_name(uchar t, bool is_code)
{
    if (is_code) {
        switch (t) {
            case fl_CF: return "call_far";
            case fl_CN: return "call_near";
            case fl_JF: return "jump_far";
            case fl_JN: return "jump_near";
            case fl_F:  return "flow";
            default:    return "code";
        }
    }
    switch (t) {
        case dr_O: return "offset";
        case dr_W: return "write";
        case dr_R: return "read";
        case dr_T: return "text";
        case dr_I: return "info";
        default:   return "data";
    }
}

} // namespace

extern "C" {

int ih_abi_decompile(
    uint64_t ea_in, int max_depth, size_t max_funcs,
    int skip_library, int include_pseudocode, int timeout_ms,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!hexrays_available())
            return fail_cstr(err, "Hex-Rays decompiler not available");
        func_entry_info_t root;
        if (!get_func_entry_info(&root, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");

        scoped_decompiler_timeout_t guard(timeout_ms);

        if (max_depth <= 0) {
            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(root.start_ea, &hf);
            if (!cfunc) return fail_msg(err, std::string("Decompilation failed: ") + format_hexrays_failure(hf));
            std::string code = include_pseudocode ? extract_pseudocode(*cfunc) : std::string();
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)root.start_ea);
            ih_jw_kv_str(w, "name", root.get_name());
            ih_jw_kv_u64(w, "size", (uint64_t)true_func_size(root.start_ea));
            if (include_pseudocode) ih_jw_kv_strn(w, "pseudocode", code.data(), code.size());
            ih_jw_obj_end(w);
            return 0;
        }

        struct item_t { ea_t ea; int depth; };
        std::queue<item_t> q;
        std::set<ea_t> visited;
        visited.insert(root.start_ea);
        q.push({ root.start_ea, 0 });

        size_t emitted = 0, decompiled_cnt = 0, failed_cnt = 0, skipped_lib = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "root", (uint64_t)root.start_ea);
        ih_jw_key(w, "functions");
        ih_jw_arr_begin(w);

        while (!q.empty() && emitted < max_funcs) {
            item_t cur = q.front();
            q.pop();
            func_entry_info_t fei;
            if (!get_func_entry_info(&fei, cur.ea, GFI_NAME)) continue;
            if (skip_library && cur.ea != root.start_ea && fei.is_lib()) {
                skipped_lib++;
                continue;
            }
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
            ih_jw_kv_str(w, "name", fei.get_name());
            ih_jw_kv_u64(w, "size", (uint64_t)true_func_size(fei.start_ea));
            ih_jw_kv_i64(w, "depth", cur.depth);
            ih_jw_kv_bool(w, "library", fei.is_lib());

            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
            if (cfunc) {
                decompiled_cnt++;
                ih_jw_kv_bool(w, "ok", 1);
                if (include_pseudocode) {
                    std::string code = extract_pseudocode(*cfunc);
                    ih_jw_kv_strn(w, "pseudocode", code.data(), code.size());
                }
            } else {
                failed_cnt++;
                ih_jw_kv_bool(w, "ok", 0);
                ih_jw_kv_str(w, "error", format_hexrays_failure(hf).c_str());
            }

            if (cur.depth < max_depth) {
                ih_jw_key(w, "callees");
                ih_jw_arr_begin(w);
                for (const call_edge_t &ce : collect_callees(fei.start_ea)) {
                    ih_jw_ea(w, (uint64_t)ce.callee_ea);
                    if (visited.insert(ce.callee_ea).second)
                        q.push({ ce.callee_ea, cur.depth + 1 });
                }
                ih_jw_arr_end(w);
            }
            ih_jw_obj_end(w);
            emitted++;
        }

        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)emitted);
        ih_jw_kv_u64(w, "decompiled", (uint64_t)decompiled_cnt);
        ih_jw_kv_u64(w, "failed", (uint64_t)failed_cnt);
        ih_jw_kv_u64(w, "skipped_library", (uint64_t)skipped_lib);
        ih_jw_kv_i64(w, "max_depth", max_depth);
        ih_jw_kv_u64(w, "max_funcs", (uint64_t)max_funcs);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* Chunk-aware disassembly: iterates ALL chunks of a function (fixes tail-chunk bug!). */
int ih_abi_disasm(uint64_t ea_in, int count, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        rangeset_t ranges;
        ea_t fstart = get_func_ranges_ea(&ranges, ea);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_key(w, "lines");
        ih_jw_arr_begin(w);

        int emitted = 0;
        if (fstart != BADADDR && !ranges.empty()) {
            // Find the chunk containing ea, then walk forward through remaining chunks.
            bool started = false;
            for (const range_t &r : ranges) {
                if (emitted >= count) break;
                if (!started) {
                    if (ea >= r.start_ea && ea < r.end_ea) {
                        started = true;
                    } else if (ea < r.start_ea) {
                        started = true;
                    } else {
                        continue;
                    }
                }
                ea_t cur = (ea >= r.start_ea && ea < r.end_ea) ? ea : r.start_ea;
                while (cur < r.end_ea && cur != BADADDR && emitted < count) {
                    qstring line;
                    generate_disasm_line(&line, cur, GENDSM_REMOVE_TAGS);
                    asize_t sz = get_item_size(cur);
                    ih_jw_obj_begin(w);
                    ih_jw_kv_ea(w, "ea", (uint64_t)cur);
                    ih_jw_kv_str(w, "text", line.c_str());
                    ih_jw_kv_u64(w, "size", (uint64_t)sz);
                    ih_jw_obj_end(w);
                    emitted++;
                    ea_t next = next_head(cur, r.end_ea);
                    if (next == BADADDR || next <= cur) break;
                    cur = next;
                }
            }
        } else {
            ea_t end = inf_get_max_ea();
            ea_t cur = ea;
            while (cur < end && cur != BADADDR && emitted < count) {
                qstring line;
                generate_disasm_line(&line, cur, GENDSM_REMOVE_TAGS);
                asize_t sz = get_item_size(cur);
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "ea", (uint64_t)cur);
                ih_jw_kv_str(w, "text", line.c_str());
                ih_jw_kv_u64(w, "size", (uint64_t)sz);
                ih_jw_obj_end(w);
                emitted++;
                ea_t next = next_head(cur, end);
                if (next == BADADDR || next <= cur) break;
                cur = next;
            }
        }

        ih_jw_arr_end(w);
        ih_jw_kv_i64(w, "count", emitted);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_xrefs(uint64_t ea_in, const char *direction, const char *kind,
                  size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        const char *dir = direction ? direction : "both";
        const char *k = kind ? kind : "all";
        bool want_to = (strcmp(dir, "to") == 0 || strcmp(dir, "both") == 0);
        bool want_from = (strcmp(dir, "from") == 0 || strcmp(dir, "both") == 0);
        if (!want_to && !want_from) return fail_cstr(err, "direction must be to, from, or both");

        int xflags = XREF_ALL;
        if (strcmp(k, "data") == 0) xflags = XREF_DATA;
        else if (strcmp(k, "code") == 0) xflags = XREF_ALL;
        else if (strcmp(k, "all") != 0) return fail_cstr(err, "kind must be all, code, or data");
        bool code_only = (strcmp(k, "code") == 0);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        size_t n_to = 0, n_from = 0;

        if (want_to) {
            ih_jw_key(w, "xrefs_to");
            ih_jw_arr_begin(w);
            xrefblk_t xb;
            for (bool ok = xb.first_to(ea, xflags); ok && n_to < limit; ok = xb.next_to()) {
                if (code_only && !xb.iscode) continue;
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "from", (uint64_t)xb.from);
                ih_jw_kv_ea(w, "to", (uint64_t)xb.to);
                ih_jw_kv_str(w, "type", xref_type_name(xb.type, xb.iscode));
                ih_jw_kv_bool(w, "is_code", xb.iscode);
                ih_jw_kv_str(w, "from_func", func_name_of(xb.from).c_str());
                ih_jw_obj_end(w);
                n_to++;
            }
            ih_jw_arr_end(w);
        }
        if (want_from) {
            ih_jw_key(w, "xrefs_from");
            ih_jw_arr_begin(w);
            xrefblk_t xb;
            for (bool ok = xb.first_from(ea, xflags); ok && n_from < limit; ok = xb.next_from()) {
                if (code_only && !xb.iscode) continue;
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "from", (uint64_t)xb.from);
                ih_jw_kv_ea(w, "to", (uint64_t)xb.to);
                ih_jw_kv_str(w, "type", xref_type_name(xb.type, xb.iscode));
                ih_jw_kv_bool(w, "is_code", xb.iscode);
                ih_jw_kv_str(w, "to_func", func_name_of(xb.to).c_str());
                ih_jw_obj_end(w);
                n_from++;
            }
            ih_jw_arr_end(w);
        }
        ih_jw_kv_u64(w, "count", (uint64_t)(n_to + n_from));
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_xrefs_to_field(const char *struct_name, const char *field_name,
                           size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        tinfo_t tif;
        if (!tif.get_named_type(nullptr, struct_name))
            return fail_msg(err, std::string("Struct not found: ") + struct_name);
        if (!tif.is_udt())
            return fail_msg(err, std::string("Not a struct/union: ") + struct_name);
        udm_t udm;
        udm.name = field_name;
        int idx = tif.find_udm(&udm, STRMEM_NAME);
        if (idx < 0)
            return fail_msg(err, std::string("Field not found: ") + struct_name + "." + field_name);

        tid_t tid = tif.get_udm_tid((size_t)idx);
        if (tid == BADADDR)
            return fail_msg(err, std::string("No TID for field: ") + struct_name + "." + field_name);

        size_t count = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "struct_name", struct_name);
        ih_jw_kv_str(w, "field_name", field_name);
        ih_jw_kv_u64(w, "offset", (uint64_t)(udm.offset / 8));
        ih_jw_key(w, "xrefs");
        ih_jw_arr_begin(w);
        xrefblk_t xb;
        for (bool ok = xb.first_to(tid, XREF_ALL); ok && count < limit; ok = xb.next_to()) {
            qstring line;
            generate_disasm_line(&line, xb.from, GENDSM_REMOVE_TAGS);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)xb.from);
            ih_jw_kv_str(w, "func", func_name_of(xb.from).c_str());
            ih_jw_kv_str(w, "text", line.c_str());
            ih_jw_obj_end(w);
            count++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_callees(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        auto edges = collect_callees(fei.start_ea);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_key(w, "callees");
        ih_jw_arr_begin(w);
        for (const call_edge_t &ce : edges) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)ce.callee_ea);
            ih_jw_kv_str(w, "name", func_name_of(ce.callee_ea).c_str());
            ih_jw_kv_bool(w, "tail_call", ce.via_jump);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)edges.size());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_basic_blocks(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        qflow_chart_ea_t fc;
        fc.create("", fei.start_ea, BADADDR, BADADDR, FC_NOEXT);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_key(w, "blocks");
        ih_jw_arr_begin(w);
        for (int i = 0; i < fc.size(); i++) {
            const qbasic_block_t &bb = fc.blocks[i];
            ih_jw_obj_begin(w);
            ih_jw_kv_i64(w, "id", i);
            ih_jw_kv_ea(w, "start", (uint64_t)bb.start_ea);
            ih_jw_kv_ea(w, "end", (uint64_t)bb.end_ea);
            ih_jw_kv_u64(w, "size", (uint64_t)(bb.end_ea - bb.start_ea));
            ih_jw_key(w, "succs"); ih_jw_arr_begin(w);
            for (int j = 0; j < fc.nsucc(i); j++) ih_jw_i64(w, fc.succ(i, j));
            ih_jw_arr_end(w);
            ih_jw_key(w, "preds"); ih_jw_arr_begin(w);
            for (int j = 0; j < fc.npred(i); j++) ih_jw_i64(w, fc.pred(i, j));
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_i64(w, "count", fc.size());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_callgraph(const uint64_t *roots, size_t nroots, int max_depth, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        struct Q { ea_t ea; int depth; };
        std::queue<Q> q;
        std::set<ea_t> visited;
        for (size_t i = 0; i < nroots; i++) {
            ea_t s = get_func_start((ea_t)roots[i]);
            if (s != BADADDR) q.push({ s, 0 });
        }
        std::vector<std::pair<ea_t, ea_t>> edge_list;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "nodes");
        ih_jw_arr_begin(w);
        size_t nodes = 0;
        while (!q.empty() && nodes < 200) {
            Q cur = q.front();
            q.pop();
            if (!visited.insert(cur.ea).second) continue;
            func_entry_info_t fei;
            if (!get_func_entry_info(&fei, cur.ea, GFI_NAME)) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
            ih_jw_kv_str(w, "name", fei.get_name());
            ih_jw_kv_i64(w, "depth", cur.depth);
            ih_jw_obj_end(w);
            nodes++;
            if (cur.depth >= max_depth) continue;
            for (const call_edge_t &ce : collect_callees(fei.start_ea)) {
                edge_list.push_back({ fei.start_ea, ce.callee_ea });
                if (!visited.count(ce.callee_ea)) q.push({ ce.callee_ea, cur.depth + 1 });
            }
        }
        ih_jw_arr_end(w);
        ih_jw_key(w, "edges");
        ih_jw_arr_begin(w);
        for (const auto &e : edge_list) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "from", (uint64_t)e.first);
            ih_jw_kv_ea(w, "to", (uint64_t)e.second);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_insn_query(int has_ea, uint64_t ea_in, const char *mnemonic, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        rangeset_t ranges;
        if (has_ea) {
            ea_t s = get_func_start((ea_t)ea_in);
            if (s == BADADDR || get_func_ranges_ea(&ranges, s) == BADADDR)
                return fail_cstr(err, "No function at address");
        } else {
            ranges.add(inf_get_min_ea(), inf_get_max_ea());
        }
        size_t count = 0;
        insn_t insn;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "instructions");
        ih_jw_arr_begin(w);
        for (const range_t &r : ranges) {
            if (count >= limit) break;
            for (ea_t cur = r.start_ea; cur < r.end_ea && cur != BADADDR && count < limit; ) {
                int len = decode_insn(&insn, cur);
                if (len <= 0) {
                    ea_t next = next_head(cur, r.end_ea);
                    if (next == BADADDR || next <= cur) break;
                    cur = next;
                    continue;
                }
                qstring mnem;
                print_insn_mnem(&mnem, cur);
                if (!mnemonic || !*mnemonic || icontains(mnem.c_str(), mnemonic)) {
                    qstring line;
                    generate_disasm_line(&line, cur, GENDSM_REMOVE_TAGS);
                    ih_jw_obj_begin(w);
                    ih_jw_kv_ea(w, "ea", (uint64_t)cur);
                    ih_jw_kv_str(w, "mnemonic", mnem.c_str());
                    ih_jw_kv_str(w, "text", line.c_str());
                    ih_jw_kv_i64(w, "size", len);
                    ih_jw_obj_end(w);
                    count++;
                }
                cur += len;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_analyze_function(uint64_t ea_in, int include_pseudocode, int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        std::string pseudocode;
        if (include_pseudocode && hexrays_available()) {
            scoped_decompiler_timeout_t guard(timeout_ms);
            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
            if (cfunc) pseudocode = extract_pseudocode(*cfunc);
        }
        qflow_chart_ea_t fc;
        fc.create("", fei.start_ea, BADADDR, BADADDR, FC_NOEXT);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_kv_u64(w, "size", (uint64_t)true_func_size(fei.start_ea));
        ih_jw_kv_i64(w, "block_count", fc.size());
        if (include_pseudocode) ih_jw_kv_strn(w, "pseudocode", pseudocode.data(), pseudocode.size());

        ih_jw_key(w, "callers");
        ih_jw_arr_begin(w);
        size_t nc = 0;
        xrefblk_t xb;
        for (bool ok = xb.first_to(fei.start_ea, XREF_ALL); ok && nc < 20; ok = xb.next_to()) {
            if (!xb.iscode) continue;
            ea_t cs = get_func_start(xb.from);
            if (cs == BADADDR) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)cs);
            ih_jw_kv_str(w, "name", func_name_of(cs).c_str());
            ih_jw_obj_end(w);
            nc++;
        }
        ih_jw_arr_end(w);

        ih_jw_key(w, "callees");
        ih_jw_arr_begin(w);
        for (const call_edge_t &ce : collect_callees(fei.start_ea)) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)ce.callee_ea);
            ih_jw_kv_str(w, "name", func_name_of(ce.callee_ea).c_str());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);

        ih_jw_key(w, "strings");
        ih_jw_arr_begin(w);
        for (const string_ref_t &sr : collect_string_refs(fei.start_ea, 20)) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)sr.ea);
            ih_jw_kv_str(w, "string", sr.text.c_str());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_survey_binary(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ensure_strlist();
        qstring procname = inf_get_procname();
        size_t func_count = get_func_qty();
        int seg_count = get_segm_qty();

        std::vector<std::pair<size_t, ea_t>> sizes;
        sizes.reserve(func_count);
        for (size_t i = 0; i < func_count; i++) {
            func_entry_info_t fei;
            if (get_func_entry_info_by_num(&fei, i, 0))
                sizes.push_back({ true_func_size(fei.start_ea), fei.start_ea });
        }
        std::sort(sizes.rbegin(), sizes.rend());

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "processor", procname.c_str());
        ih_jw_kv_i64(w, "bits", inf_is_64bit() ? 64 : 32);
        ih_jw_kv_ea(w, "entry", (uint64_t)inf_get_start_ip());
        ih_jw_kv_ea(w, "min_ea", (uint64_t)inf_get_min_ea());
        ih_jw_kv_ea(w, "max_ea", (uint64_t)inf_get_max_ea());
        ih_jw_kv_u64(w, "function_count", (uint64_t)func_count);
        ih_jw_kv_i64(w, "import_modules", get_import_module_qty());

        ih_jw_key(w, "segments"); ih_jw_arr_begin(w);
        for (int i = 0; i < seg_count; i++) {
            segment_info_t seg;
            if (!get_segment_info_by_num(&seg, i, GSI_NAME | GSI_SCLASS)) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "name", seg.get_name());
            ih_jw_kv_str(w, "class", seg.get_sclass());
            ih_jw_kv_ea(w, "start", (uint64_t)seg.start_ea);
            ih_jw_kv_ea(w, "end", (uint64_t)seg.end_ea);
            ih_jw_kv_u64(w, "size", (uint64_t)seg.size());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);

        ih_jw_key(w, "top_functions"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < 15 && i < sizes.size(); i++) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)sizes[i].second);
            ih_jw_kv_str(w, "name", func_name_of(sizes[i].second).c_str());
            ih_jw_kv_u64(w, "size", (uint64_t)sizes[i].first);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);

        ih_jw_key(w, "top_strings"); ih_jw_arr_begin(w);
        size_t sc = 0;
        string_info_ex_t si;
        for (size_t i = 0; get_strlist_item_ex(&si, i) && sc < 15; i++) {
            if (si.length < 5) continue;
            qstring str = strlist_text(si);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)si.ea);
            ih_jw_kv_str(w, "string", str.c_str());
            ih_jw_kv_u64(w, "length", (uint64_t)si.length);
            ih_jw_obj_end(w);
            sc++;
        }
        ih_jw_arr_end(w);

        ih_jw_key(w, "entries"); ih_jw_arr_begin(w);
        size_t eq = get_entry_qty();
        for (size_t i = 0; i < eq && i < 10; i++) {
            uval_t ord = get_entry_ordinal(i);
            ea_t eea = get_entry(ord);
            qstring en;
            get_entry_name(&en, ord);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)eea);
            ih_jw_kv_str(w, "name", en.c_str());
            if ((ea_t)ord != eea) ih_jw_kv_u64(w, "ordinal", (uint64_t)ord);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_trace_data_flow(uint64_t ea_in, int forward, int max_depth, size_t max_edges, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        struct Q { ea_t ea; int depth; };
        std::queue<Q> q;
        std::set<ea_t> visited;
        q.push({ (ea_t)ea_in, 0 });

        struct Edge { ea_t from; ea_t to; bool code; };
        std::vector<Edge> edges;

        ih_jw_obj_begin(w);
        ih_jw_key(w, "nodes"); ih_jw_arr_begin(w);
        size_t nodes = 0;
        while (!q.empty() && nodes < 200) {
            Q cur = q.front();
            q.pop();
            if (!visited.insert(cur.ea).second) continue;
            qstring name, dis;
            get_ea_name(&name, cur.ea);
            generate_disasm_line(&dis, cur.ea, GENDSM_REMOVE_TAGS);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)cur.ea);
            ih_jw_kv_str(w, "name", name.c_str());
            ih_jw_kv_str(w, "disasm", dis.c_str());
            ih_jw_kv_i64(w, "depth", cur.depth);
            ih_jw_obj_end(w);
            nodes++;
            if (cur.depth >= max_depth || edges.size() >= max_edges) continue;

            xrefblk_t xb;
            if (forward) {
                for (bool ok = xb.first_from(cur.ea, XREF_ALL); ok && edges.size() < max_edges; ok = xb.next_from()) {
                    edges.push_back({ cur.ea, xb.to, xb.iscode != 0 });
                    if (!visited.count(xb.to)) q.push({ xb.to, cur.depth + 1 });
                }
            } else {
                for (bool ok = xb.first_to(cur.ea, XREF_ALL); ok && edges.size() < max_edges; ok = xb.next_to()) {
                    edges.push_back({ xb.from, xb.to, xb.iscode != 0 });
                    if (!visited.count(xb.from)) q.push({ xb.from, cur.depth + 1 });
                }
            }
        }
        ih_jw_arr_end(w);
        ih_jw_key(w, "edges"); ih_jw_arr_begin(w);
        for (const Edge &e : edges) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "from", (uint64_t)e.from);
            ih_jw_kv_ea(w, "to", (uint64_t)e.to);
            ih_jw_kv_str(w, "type", e.code ? "code" : "data");
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_bool(w, "edges_truncated", edges.size() >= max_edges);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_analyze_component(const uint64_t *eas, size_t neas, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        std::set<ea_t> comp;
        for (size_t i = 0; i < neas; i++) {
            ea_t s = get_func_start((ea_t)eas[i]);
            if (s != BADADDR) comp.insert(s);
        }
        std::vector<std::pair<ea_t, ea_t>> internal_edges;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "functions"); ih_jw_arr_begin(w);
        for (ea_t fea : comp) {
            func_entry_info_t fei;
            if (!get_func_entry_info(&fei, fea, GFI_NAME)) continue;
            int int_callers = 0, ext_callers = 0;
            xrefblk_t xb;
            for (bool ok = xb.first_to(fei.start_ea, XREF_ALL); ok; ok = xb.next_to()) {
                if (!xb.iscode) continue;
                ea_t cs = get_func_start(xb.from);
                if (cs == BADADDR) continue;
                if (comp.count(cs)) int_callers++; else ext_callers++;
            }
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
            ih_jw_kv_str(w, "name", fei.get_name());
            ih_jw_kv_u64(w, "size", (uint64_t)true_func_size(fei.start_ea));
            ih_jw_kv_i64(w, "internal_callers", int_callers);
            ih_jw_kv_i64(w, "external_callers", ext_callers);
            ih_jw_key(w, "callees"); ih_jw_arr_begin(w);
            for (const call_edge_t &ce : collect_callees(fei.start_ea)) {
                bool is_int = comp.count(ce.callee_ea) > 0;
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "ea", (uint64_t)ce.callee_ea);
                ih_jw_kv_str(w, "name", func_name_of(ce.callee_ea).c_str());
                ih_jw_kv_bool(w, "internal", is_int);
                ih_jw_obj_end(w);
                if (is_int) internal_edges.push_back({ fei.start_ea, ce.callee_ea });
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_key(w, "internal_call_graph"); ih_jw_arr_begin(w);
        for (const auto &e : internal_edges) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "from", (uint64_t)e.first);
            ih_jw_kv_ea(w, "to", (uint64_t)e.second);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "component_size", (uint64_t)comp.size());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_diff_before_after(
    uint64_t ea_in, const char *action, const char *value,
    int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        ea_t func_ea = get_func_start(ea);
        if (func_ea == BADADDR) return fail_cstr(err, "No function containing address");
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays required for diff");

        scoped_decompiler_timeout_t guard(timeout_ms);
        auto decomp = [](ea_t fea) -> std::string {
            hexrays_failure_t hf;
            cfuncptr_t cf = decompile_function(fea, &hf);
            if (!cf) return "(decompile failed)";
            return extract_pseudocode(*cf);
        };
        std::string before = decomp(func_ea);
        bool applied = false;
        if (strcmp(action, "rename") == 0) {
            applied = set_name(ea, value, SN_CHECK);
        } else if (strcmp(action, "set_type") == 0) {
            applied = apply_type_string(ea, value, false);
        } else if (strcmp(action, "set_comment") == 0) {
            applied = set_cmt(ea, value, false);
        } else {
            return fail_msg(err, std::string("Unknown action: ") + action);
        }
        mark_cfunc_dirty(func_ea);
        std::string after = decomp(func_ea);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_str(w, "action", action);
        ih_jw_kv_str(w, "value", value);
        ih_jw_kv_bool(w, "applied", applied);
        ih_jw_kv_strn(w, "before", before.data(), before.size());
        ih_jw_kv_strn(w, "after", after.data(), after.size());
        ih_jw_kv_bool(w, "changed", before != after);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_microcode(
    uint64_t ea_in, const char *maturity, int stats_only,
    size_t limit, int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t func_ea = get_func_start((ea_t)ea_in);
        if (func_ea == BADADDR) return fail_cstr(err, "no function at address");
        mba_maturity_t level;
        if (!parse_maturity(maturity, &level))
            return fail_msg(err, std::string("unknown maturity '") + maturity + "'");
        if (!hexrays_available())
            return fail_cstr(err, "Hex-Rays decompiler is not available");

        scoped_decompiler_timeout_t guard(timeout_ms);
        hexrays_failure_t hf;
        decomp_ranges_t dcr(func_ea);
        mba_holder_t mba(gen_microcode(dcr, &hf, nullptr, DECOMP_NO_CACHE, level));
        if (!mba.get())
            return fail_msg(err, format_hexrays_failure(hf, "microcode generation failed"));

        if (stats_only) {
            int total = 0, max_block = 0;
            for (int i = 0; i < mba.get()->qty; i++) {
                const mblock_t *blk = mba.get()->natural[i];
                if (!blk) continue;
                int n = 0;
                for (const minsn_t *ins = blk->head; ins; ins = ins->next) n++;
                total += n;
                if (n > max_block) max_block = n;
            }
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)func_ea);
            ih_jw_kv_str(w, "name", func_name_of(func_ea).c_str());
            ih_jw_kv_str(w, "maturity", maturity_name(mba.get()->maturity));
            ih_jw_kv_i64(w, "blocks", mba.get()->qty);
            ih_jw_kv_i64(w, "instructions", total);
            ih_jw_kv_i64(w, "largest_block", max_block);
            ih_jw_obj_end(w);
            return 0;
        }

        size_t emitted = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)func_ea);
        ih_jw_kv_str(w, "name", func_name_of(func_ea).c_str());
        ih_jw_kv_str(w, "maturity", maturity_name(mba.get()->maturity));
        ih_jw_kv_i64(w, "blocks", mba.get()->qty);
        ih_jw_key(w, "microcode"); ih_jw_arr_begin(w);
        for (int i = 0; i < mba.get()->qty; i++) {
            const mblock_t *blk = mba.get()->natural[i];
            if (!blk) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_i64(w, "index", i);
            ih_jw_kv_ea(w, "start", (uint64_t)blk->start);
            ih_jw_kv_ea(w, "end", (uint64_t)blk->end);
            ih_jw_key(w, "instructions"); ih_jw_arr_begin(w);
            for (const minsn_t *ins = blk->head; ins && emitted < limit; ins = ins->next, emitted++) {
                qstring txt;
                ins->print(&txt);
                tag_remove(&txt, txt);
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "ea", (uint64_t)ins->ea);
                ih_jw_kv_str(w, "text", txt.c_str());
                ih_jw_obj_end(w);
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_bool(w, "truncated", emitted >= limit);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_export_listing(
    const char *kind, const uint64_t *eas, size_t neas,
    int has_start, uint64_t start, int has_end, uint64_t end,
    int has_ord, uint32_t ord, const char *name,
    const char *format, int links, int expand,
    const char *title, const char *output_path,
    int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *fmt = (format && *format) ? format : "plain";
        uint32 flags = 0;
        if (strcmp(fmt, "plain") == 0) flags = LLFMT_PLAIN;
        else if (strcmp(fmt, "tagged") == 0) flags = LLFMT_TAGGED;
        else if (strcmp(fmt, "html_inline") == 0) flags = LLFMT_HTML_INLINE;
        else if (strcmp(fmt, "html_classes") == 0) flags = LLFMT_HTML_CLASSES;
        else return fail_msg(err, std::string("invalid format: ") + fmt);
        if (links) flags |= LLF_LINKS;

        export_listing_t cfg;
        if (title && *title) cfg.title = title;

        if (strcmp(kind, "function") == 0) {
            if (neas == 0) return fail_cstr(err, "kind 'function' requires 'ea' or 'addresses'");
            for (size_t i = 0; i < neas; i++) {
                if (!cfg.add_function((ea_t)eas[i], expand != 0))
                    return fail_cstr(err, "no function at address");
            }
        } else if (strcmp(kind, "pseudocode") == 0) {
            if (neas == 0) return fail_cstr(err, "kind 'pseudocode' requires 'ea' or 'addresses'");
            if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
            scoped_decompiler_timeout_t guard(timeout_ms);
            for (size_t i = 0; i < neas; i++) {
                ea_t fea = get_func_start((ea_t)eas[i]);
                if (fea == BADADDR) return fail_cstr(err, "no function at address");
                hexrays_failure_t hf;
                cfuncptr_t cf = decompile_function(fea, &hf);
                if (!cf) return fail_msg(err, format_hexrays_failure(hf));
                const strvec_t &sv = cf->get_pseudocode();
                if (!cfg.add_pseudocode(&sv, fea))
                    return fail_cstr(err, "failed to add pseudocode range");
            }
        } else if (strcmp(kind, "disasm_range") == 0) {
            if (!has_start) return fail_cstr(err, "kind 'disasm_range' requires 'start'");
            cfg.add_disasm_range((ea_t)start, has_end ? (ea_t)end : BADADDR, expand != 0);
        } else if (strcmp(kind, "whole_disassembly") == 0) {
            cfg.add_whole_disassembly(expand != 0);
        } else if (strcmp(kind, "item") == 0) {
            if (neas == 0) return fail_cstr(err, "kind 'item' requires 'ea' or 'addresses'");
            for (size_t i = 0; i < neas; i++) {
                if (!cfg.add_item((ea_t)eas[i], expand != 0))
                    return fail_cstr(err, "address is not mapped");
            }
        } else if (strcmp(kind, "type") == 0) {
            uint32 target_ord = ord;
            if (!has_ord) {
                if (!name || !*name) return fail_cstr(err, "kind 'type' requires 'ordinal' or 'name'");
                tinfo_t tif;
                if (!tif.get_named_type(nullptr, name))
                    return fail_msg(err, std::string("type not found: ") + name);
                target_ord = tif.get_ordinal();
                if (target_ord == 0)
                    return fail_msg(err, std::string("type has no local ordinal: ") + name);
            }
            if (!cfg.add_type(target_ord))
                return fail_cstr(err, "no local type with given ordinal");
        } else if (strcmp(kind, "all_types") == 0) {
            cfg.add_all_types();
        } else {
            return fail_msg(err, std::string("unknown export kind: ") + kind);
        }

        if (output_path && *output_path) {
            qstring errbuf;
            int line_count = 0;
            if (!export_listing_to_file(output_path, &cfg, &errbuf, &line_count))
                return fail_msg(err, std::string("export_listing_to_file failed: ") + errbuf.c_str());
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kind", kind);
            ih_jw_kv_str(w, "format", "html_classes");
            ih_jw_kv_str(w, "output_path", output_path);
            ih_jw_kv_i64(w, "lines", line_count);
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_obj_end(w);
            return 0;
        }

        qstring rendered;
        if (!export_listing_to_string(&rendered, &cfg, flags))
            return fail_cstr(err, "export_listing_to_string failed");
        size_t tlen = rendered.length();
        bool trunc = tlen > kMaxInlineExportBytes;
        size_t emit_len = trunc ? kMaxInlineExportBytes : tlen;

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "kind", kind);
        ih_jw_kv_str(w, "format", fmt);
        ih_jw_kv_bool(w, "links", links != 0);
        ih_jw_kv_u64(w, "total_length", (uint64_t)tlen);
        ih_jw_kv_bool(w, "truncated", trunc);
        ih_jw_kv_strn(w, "content", rendered.c_str(), emit_len);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

} // extern "C"
