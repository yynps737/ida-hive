#include "abi_common.hpp"
#include "ih_proto.h"

#include <auto.hpp>
#include <fpro.h>
#include <license.hpp>
#include <loader.hpp>
#include <segment.hpp>

#include <chrono>

namespace ih_abi {
std::string g_original_input;
std::string g_db_dir;
}

using namespace ih_abi;

extern "C" {

void ih_abi_set_ctx(const char *original_input, const char *db_dir)
{
    g_original_input = original_input ? original_input : "";
    g_db_dir = db_dir ? db_dir : "";
}

int ih_abi_init_library(void)
{
    try {
        return init_library();
    } catch (...) {
        return 1;
    }
}

void ih_abi_enable_console(int on)
{
    enable_console_messages(on != 0);
}

int ih_abi_copy_file(const char *src, const char *dst)
{
    return qcopyfile(src, dst, true);
}

int ih_abi_chdir(const char *dir)
{
    return qchdir(dir);
}

int ih_abi_open_database(const char *path, int auto_analyze, int private_binary)
{
    if (!private_binary) {
        try {
            return open_database(path, auto_analyze != 0);
        } catch (const qexit_exc_t &e) {
            return e.code != 0 ? e.code : 1;
        } catch (...) {
            return 1;
        }
    }
    // open_database(..., "-odb") reinitializes the kernel in IDA 9.5 and triggers
    // assertion 30500 on close. init_database + set_qexit_throws + auto_wait avoids it.
    const char *db_argv[] = { "idalib", "-odb", path };
    int newfile = 0;
    struct ExitThrowGuard {
        bool previous = set_qexit_throws(true);
        ~ExitThrowGuard() { set_qexit_throws(previous); }
    } guard;
    try {
        int rc = init_database(3, db_argv, &newfile);
        if (rc == 0)
            auto_wait();
        return rc;
    } catch (const qexit_exc_t &e) {
        return e.code != 0 ? e.code : 1;
    } catch (...) {
        return 1;
    }
}

void ih_abi_close_database(int save)
{
    try {
        close_database(save != 0);
    } catch (...) {}
}

int ih_abi_get_version_info(char *ver_buf, size_t ver_cap, int *sdk_ver)
{
    std::string v = ida_version_str();
    if (ver_buf && ver_cap > 0) qstrncpy(ver_buf, v.c_str(), ver_cap);
    if (sdk_ver) *sdk_ver = IDA_SDK_VERSION;
    return 0;
}

int ih_abi_get_ready_info(char *proc_buf, size_t proc_cap, uint64_t *funcs, int *segs)
{
    qstring pn = inf_get_procname();
    if (proc_buf && proc_cap > 0) qstrncpy(proc_buf, pn.c_str(), proc_cap);
    if (funcs) *funcs = (uint64_t)get_func_qty();
    if (segs) *segs = get_segm_qty();
    return 0;
}

int ih_abi_resolve_ea(uint64_t ea_in, const char *sym, uint64_t *out_ea, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!sym) {
            if (out_ea) *out_ea = ea_in;
            return 0;
        }
        ea_t e = resolve_name_ea_impl(sym);
        if (e == BADADDR)
            return fail_msg(err, std::string("Could not resolve '") + sym + "' as an address or name");
        if (out_ea) *out_ea = (uint64_t)e;
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_info(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        qstring procname = inf_get_procname();
        std::string ver = ida_version_str();
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "processor", procname.c_str());
        ih_jw_kv_i64(w, "bits", inf_is_64bit() ? 64 : 32);
        ih_jw_kv_bool(w, "big_endian", inf_is_be());
        ih_jw_kv_ea(w, "entry", (uint64_t)inf_get_start_ip());
        ih_jw_kv_ea(w, "min_ea", (uint64_t)inf_get_min_ea());
        ih_jw_kv_ea(w, "max_ea", (uint64_t)inf_get_max_ea());
        ih_jw_kv_u64(w, "func_count", (uint64_t)get_func_qty());
        ih_jw_kv_i64(w, "seg_count", get_segm_qty());
        ih_jw_kv_str(w, "ida_version", ver.c_str());
        ih_jw_kv_i64(w, "sdk_version", IDA_SDK_VERSION);
        ih_jw_kv_bool(w, "decompiler_usable", hexrays_available());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_analysis_status(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        bool done = auto_is_ok();
        auto_display_t ad{};
        bool has_display = get_auto_display(&ad);

        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "done", done);
        ih_jw_kv_u64(w, "functions", (uint64_t)get_func_qty());
        ih_jw_kv_i64(w, "segments", get_segm_qty());
        if (!done && has_display) {
            const char *state_name = "other";
            switch (ad.type) {
                case AU_UNK:    state_name = "AU_UNK"; break;
                case AU_CODE:   state_name = "AU_CODE"; break;
                case AU_WEAK:   state_name = "AU_WEAK"; break;
                case AU_PROC:   state_name = "AU_PROC"; break;
                case AU_TAIL:   state_name = "AU_TAIL"; break;
                case AU_FCHUNK: state_name = "AU_FCHUNK"; break;
                case AU_USED:   state_name = "AU_USED"; break;
                case AU_USD2:   state_name = "AU_USD2"; break;
                case AU_TYPE:   state_name = "AU_TYPE"; break;
                case AU_LIBF:   state_name = "AU_LIBF"; break;
                case AU_LBF2:   state_name = "AU_LBF2"; break;
                case AU_LBF3:   state_name = "AU_LBF3"; break;
                case AU_CHLB:   state_name = "AU_CHLB"; break;
                case AU_FINAL:  state_name = "AU_FINAL"; break;
                case AU_NONE:   state_name = "none"; break;
                default:        break;
            }
            const char *ida_state = "unknown";
            switch (ad.state) {
                case st_Ready:   ida_state = "ready"; break;
                case st_Think:   ida_state = "think"; break;
                case st_Waiting: ida_state = "waiting"; break;
                case st_Work:    ida_state = "work"; break;
                default:         break;
            }
            ih_jw_kv_str(w, "state", state_name);
            ih_jw_kv_ea(w, "current_ea", (uint64_t)ad.ea);
            ih_jw_kv_str(w, "ida_state", ida_state);
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_wait_analysis(int max_seconds, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!auto_is_ok())
            auto_wait_range(inf_get_min_ea(), inf_get_max_ea());
        if (auto_is_ok()) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "done", 1);
            ih_jw_kv_f64(w, "elapsed", 0.0);
            ih_jw_kv_u64(w, "functions", (uint64_t)get_func_qty());
            ih_jw_kv_i64(w, "segments", get_segm_qty());
            ih_jw_obj_end(w);
            return 0;
        }
        auto start = std::chrono::steady_clock::now();
        int last_report = 0;
        while (true) {
            double elapsed = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - start).count();
            if (auto_is_ok()) {
                ih_jw_obj_begin(w);
                ih_jw_kv_bool(w, "done", 1);
                ih_jw_kv_f64(w, "elapsed", elapsed);
                ih_jw_kv_u64(w, "functions", (uint64_t)get_func_qty());
                ih_jw_kv_i64(w, "segments", get_segm_qty());
                ih_jw_obj_end(w);
                return 0;
            }
            if (elapsed >= max_seconds) {
                ih_jw_obj_begin(w);
                ih_jw_kv_bool(w, "done", 0);
                ih_jw_kv_f64(w, "elapsed", elapsed);
                ih_jw_kv_bool(w, "timeout", 1);
                ih_jw_kv_u64(w, "functions", (uint64_t)get_func_qty());
                ih_jw_kv_i64(w, "segments", get_segm_qty());
                ih_jw_obj_end(w);
                return 0;
            }
            if ((int)elapsed >= last_report + 2) {
                last_report = (int)elapsed;
                char pbuf[256];
                qsnprintf(pbuf, sizeof(pbuf), "{\"done\":false,\"elapsed\":%.2f,\"functions\":%llu,\"segments\":%d}",
                          elapsed, (unsigned long long)get_func_qty(), get_segm_qty());
                ih_send_event("analysis_progress", pbuf);
            }
            if (auto_wait_range(inf_get_min_ea(), inf_get_max_ea()) == 0 && !auto_is_ok())
                auto_wait();
        }
    } IH_ABI_CATCH(err)
}

int ih_abi_save_idb(const char *output_path, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        std::string outpath;
        if (output_path && *output_path) {
            outpath = output_path;
        } else {
            const std::string &in = g_original_input;
            if (in.empty()) outpath = get_path(PATH_TYPE_IDB);
            else if (has_idb_ext(in)) outpath = in.substr(0, in.size() - 4) + ".i64";
            else if (has_db_ext(in)) outpath = in;
            else outpath = in + ".i64";
        }
        std::string uniq = g_db_dir.empty()
            ? std::string("tmp")
            : g_db_dir.substr(g_db_dir.find_last_of("/\\") + 1);
        std::string tmp = outpath + ".sav-" + uniq;
        size_t slash = outpath.find_last_of("/\\");
        std::string outdir = (slash == std::string::npos) ? std::string(".")
                           : (slash == 0 ? std::string("/") : outpath.substr(0, slash));

        bool ok = save_database(tmp.c_str(), 0, nullptr, nullptr);
        std::string error;
        if (ok) {
            if (qrename(tmp.c_str(), outpath.c_str()) != 0) {
                qunlink(outpath.c_str());
                if (qrename(tmp.c_str(), outpath.c_str()) != 0) {
                    qunlink(tmp.c_str());
                    ok = false;
                    error = "wrote database but could not move into place at '" + outpath +
                            "' (directory '" + outdir + "' may be read-only)";
                }
            }
        } else {
            qunlink(tmp.c_str());
            error = "save_database failed writing to '" + tmp + "'";
        }
        if (!ok && (!output_path || !*output_path))
            error += " - pass 'output_path' to save to a writable directory";

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "path", outpath.c_str());
        ih_jw_kv_bool(w, "success", ok);
        ih_jw_kv_u64(w, "func_count", (uint64_t)get_func_qty());
        ih_jw_kv_i64(w, "seg_count", get_segm_qty());
        if (!ok) ih_jw_kv_str(w, "error", error.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_license_info(int include_sensitive, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        License lic;
        const qstrvec_t addons = lic.add_ons();
        const qstrvec_t features = lic.features();
        const qstrvec_t src_ids = lic.source_ids();
        std::string ver = ida_version_str();

        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "valid", lic.valid());
        ih_jw_kv_str(w, "id", include_sensitive ? lic.id().c_str() : "[REDACTED]");
        ih_jw_kv_str(w, "product", lic.product().c_str());
        ih_jw_kv_str(w, "edition", lic.edition().c_str());
        ih_jw_kv_str(w, "description", lic.description().c_str());
        ih_jw_kv_u64(w, "product_version", (uint64_t)lic.product_version());
        ih_jw_kv_bool(w, "floating", lic.floating());
        ih_jw_kv_i64(w, "start", (int64_t)lic.start());
        ih_jw_kv_i64(w, "end", (int64_t)lic.end());
        ih_jw_kv_i64(w, "issued_on", (int64_t)lic.issued_on());
        ih_jw_kv_bool(w, "decompiler_available", lic.decompiler_available());
        ih_jw_kv_bool(w, "decompiler_usable", hexrays_available());
        ih_jw_kv_bool(w, "redacted", !include_sensitive);
        ih_jw_key(w, "add_ons");
        ih_jw_arr_begin(w);
        for (const qstring &s : addons) ih_jw_str(w, s.c_str());
        ih_jw_arr_end(w);
        ih_jw_key(w, "features");
        ih_jw_arr_begin(w);
        for (const qstring &s : features) ih_jw_str(w, s.c_str());
        ih_jw_arr_end(w);
        ih_jw_key(w, "source_ids");
        ih_jw_arr_begin(w);
        if (include_sensitive) {
            for (const qstring &s : src_ids) ih_jw_str(w, s.c_str());
        } else {
            ih_jw_str(w, "[REDACTED]");
        }
        ih_jw_arr_end(w);
        ih_jw_kv_str(w, "ida_version", ver.c_str());
        ih_jw_kv_i64(w, "sdk_version", IDA_SDK_VERSION);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_list_funcs(
    const char *filter, size_t min_size, size_t max_size,
    const char *kind, size_t offset, size_t limit,
    int include_flags, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *k = (kind && *kind) ? kind : "all";
        bool want_all = strcmp(k, "all") == 0;
        bool want_user = strcmp(k, "user") == 0;
        bool want_lib = strcmp(k, "library") == 0;
        bool want_thunk = strcmp(k, "thunk") == 0;
        if (!want_all && !want_user && !want_lib && !want_thunk)
            return fail_cstr(err, "kind must be one of: all, user, library, thunk");

        size_t total = get_func_qty();
        size_t matched = 0, lib_total = 0, thunk_total = 0, returned = 0;

        ih_jw_obj_begin(w);
        ih_jw_key(w, "functions");
        ih_jw_arr_begin(w);

        // Full scan computes truthful total/matched/library/thunk counts.
        for (size_t i = 0; i < total; i++) {
            func_entry_info_t fei;
            if (!get_func_entry_info_by_num(&fei, i, GFI_NAME))
                continue;
            bool is_lib = fei.is_lib();
            bool is_thunk = fei.is_thunk();
            if (is_lib) lib_total++;
            if (is_thunk) thunk_total++;

            bool keep_kind = want_all || (want_lib && is_lib) ||
                             (want_thunk && is_thunk) || (want_user && !is_lib && !is_thunk);
            if (!keep_kind) continue;

            size_t fsize = true_func_size(fei.start_ea);
            if (fsize < min_size || fsize > max_size) continue;

            const char *name = fei.get_name();
            if (filter && *filter && !icontains(name, filter)) continue;

            size_t idx = matched++;
            if (idx < offset || returned >= limit) continue;

            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
            ih_jw_kv_str(w, "name", name);
            ih_jw_kv_u64(w, "size", (uint64_t)fsize);
            if (include_flags) {
                ih_jw_key(w, "flags");
                write_func_flags_array(w, fei.get_flags());
            }
            ih_jw_obj_end(w);
            returned++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "total", (uint64_t)total);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "returned", (uint64_t)returned);
        ih_jw_kv_u64(w, "library", (uint64_t)lib_total);
        ih_jw_kv_u64(w, "thunks", (uint64_t)thunk_total);
        ih_jw_kv_u64(w, "user", (uint64_t)(total >= lib_total + thunk_total ? total - lib_total - thunk_total : 0));
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_lookup_func(uint64_t ea_in, const char *sym, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = sym ? resolve_name_ea_impl(sym) : (ea_t)ea_in;
        if (ea == BADADDR)
            return fail_msg(err, std::string("Not found: ") + (sym ? sym : ""));
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, ea, GFI_NAME))
            return fail_cstr(err, "No function at target");

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_kv_u64(w, "size", (uint64_t)true_func_size(fei.start_ea));
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_list_segments(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        int qty = get_segm_qty();
        ih_jw_obj_begin(w);
        ih_jw_key(w, "segments");
        ih_jw_arr_begin(w);
        for (int i = 0; i < qty; i++) {
            segment_info_t seg;
            if (!get_segment_info_by_num(&seg, i, GSI_NAME | GSI_SCLASS))
                continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "name", seg.get_name());
            ih_jw_kv_str(w, "class", seg.get_sclass());
            ih_jw_kv_ea(w, "start", (uint64_t)seg.start_ea);
            ih_jw_kv_ea(w, "end", (uint64_t)seg.end_ea);
            ih_jw_kv_u64(w, "size", (uint64_t)seg.size());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_exports(const char *filter, size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        size_t total = get_entry_qty();
        size_t matched = 0, returned = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "exports");
        ih_jw_arr_begin(w);
        for (size_t i = 0; i < total; i++) {
            uval_t ord = get_entry_ordinal(i);
            ea_t ea = get_entry(ord);
            qstring ename;
            get_entry_name(&ename, ord);
            if (filter && *filter && !icontains(ename.c_str(), filter)) continue;
            size_t idx = matched++;
            if (idx < offset || returned >= limit) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)ea);
            ih_jw_kv_str(w, "name", ename.c_str());
            if ((ea_t)ord != ea) ih_jw_kv_u64(w, "ordinal", (uint64_t)ord);
            ih_jw_obj_end(w);
            returned++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "total", (uint64_t)total);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "returned", (uint64_t)returned);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_imports(const char *filter, const char *mod_filter,
                   size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        int mod_count = get_import_module_qty();
        size_t matched = 0, returned = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "imports");
        ih_jw_arr_begin(w);

        struct Ctx {
            ih_jw_t *w;
            const char *mod;
            const char *filter;
            size_t offset;
            size_t limit;
            size_t *matched;
            size_t *returned;
        };

        for (int i = 0; i < mod_count; i++) {
            qstring mod_name;
            get_import_module_name(&mod_name, i);
            if (mod_filter && *mod_filter && !icontains(mod_name.c_str(), mod_filter))
                continue;
            Ctx ctx = { w, mod_name.c_str(), filter, offset, limit, &matched, &returned };
            enum_import_names(i, [](ea_t ea, const char *name, uval_t ord, void *param) -> int {
                Ctx *c = (Ctx *)param;
                const char *nm = name ? name : "";
                if (c->filter && *c->filter && !icontains(nm, c->filter)) return 1;
                size_t idx = (*c->matched)++;
                if (idx < c->offset || *c->returned >= c->limit) return 1;
                ih_jw_obj_begin(c->w);
                ih_jw_kv_ea(c->w, "ea", (uint64_t)ea);
                ih_jw_kv_str(c->w, "name", nm);
                ih_jw_kv_u64(c->w, "ordinal", (uint64_t)ord);
                ih_jw_kv_str(c->w, "module", c->mod);
                ih_jw_obj_end(c->w);
                (*c->returned)++;
                return 1;
            }, &ctx);
        }

        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "count", (uint64_t)returned);
        ih_jw_kv_i64(w, "modules", mod_count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_list_globals(const char *filter, size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        size_t qty = get_nlist_size();
        size_t matched = 0, returned = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "globals");
        ih_jw_arr_begin(w);
        for (size_t i = 0; i < qty; i++) {
            ea_t ea = get_nlist_ea(i);
            if (get_func_start(ea) != BADADDR) continue;
            const char *name = get_nlist_name(i);
            if (!name) continue;
            if (filter && *filter && !icontains(name, filter)) continue;
            size_t idx = matched++;
            if (idx < offset || returned >= limit) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)ea);
            ih_jw_kv_str(w, "name", name);
            ih_jw_obj_end(w);
            returned++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "returned", (uint64_t)returned);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

} // extern "C"
