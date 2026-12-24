#include "abi_common.hpp"

#include <dscu.h>
#include <indexer.hpp>
#include <kcu.h>
#include <uefi.h>

using namespace ih_abi;

namespace {

/* ---- indexer ---- */
struct subidx_t { builtin_idxes_t id; const char *name; };
const subidx_t kSubindexes[] = {
    { SUBIDX_FUNCTIONS,                    "functions"           },
    { SUBIDX_LTYPES,                       "types"               },
    { SUBIDX_LTYPE_MEMBERS,                "type_members"        },
    { SUBIDX_NAMES,                        "names"               },
    { SUBIDX_SEGMENTS,                     "segments"            },
    { SUBIDX_FUNCTION_COMMENTS,            "comments"            },
    { SUBIDX_REPEATABLE_FUNCTION_COMMENTS, "repeatable_comments" },
    { SUBIDX_DEBUG_NAMES,                  "debug_names"         },
};

const char *subidx_name(subindex_typeid_t id)
{
    for (const auto &e : kSubindexes) if ((subindex_typeid_t)e.id == id) return e.name;
    return "unknown";
}

bool parse_subidx(const char *s, builtin_idxes_t *out)
{
    for (const auto &e : kSubindexes) if (strcmp(s, e.name) == 0) { *out = e.id; return true; }
    return false;
}

class res_holder_t {
public:
    explicit res_holder_t(search_result_data_t *p) : p_(p) {}
    ~res_holder_t() { delete p_; }
    search_result_data_t *get() const { return p_; }
private:
    search_result_data_t *p_;
};

/* ---- classes ---- */
const char *class_kind_name(class_kind_t k)
{
    switch (k) {
        case CK_CLASS:      return "class";
        case CK_STRUCT:     return "struct";
        case CK_INTERFACE:  return "interface";
        case CK_ENUM:       return "enum";
        case CK_UNION:      return "union";
        case CK_ANNOTATION: return "annotation";
        default:            return "unknown";
    }
}

void write_class_flags(ih_jw_t *w, uint32 flags)
{
    static const struct { uint32 bit; const char *name; } kF[] = {
        { CLF_PUBLIC, "public" }, { CLF_PROTECTED, "protected" }, { CLF_PRIVATE, "private" },
        { CLF_INTERNAL, "internal" }, { CLF_STATIC, "static" }, { CLF_FINAL, "final" },
        { CLF_ABSTRACT, "abstract" }, { CLF_SYNTHETIC, "synthetic" }, { CLF_EXTERNAL, "external" },
        { CLF_HIDDEN, "hidden" }, { CLF_METHOD, "method" }, { CLF_CTOR, "ctor" },
        { CLF_CLASS_INIT, "class_init" }, { CLF_ENUM_CONST, "enum_const" },
    };
    ih_jw_arr_begin(w);
    for (const auto &f : kF) if ((flags & f.bit) != 0) ih_jw_str(w, f.name);
    ih_jw_arr_end(w);
}

void write_qstrvec(ih_jw_t *w, const qstrvec_t &v)
{
    ih_jw_arr_begin(w);
    for (const qstring &s : v) ih_jw_str(w, s.c_str());
    ih_jw_arr_end(w);
}

std::string join_lines(const qstrvec_t &lines)
{
    std::string out;
    for (size_t i = 0; i < lines.size(); i++) {
        if (i > 0) out += '\n';
        out += lines[i].c_str();
    }
    return out;
}

void write_class_member(ih_jw_t *w, const class_member_t &m)
{
    qstring ts;
    if (!m.type.empty()) m.type.print(&ts);
    ih_jw_obj_begin(w);
    ih_jw_kv_str(w, "name", m.name.c_str());
    ih_jw_kv_str(w, "typestr", m.typestr.c_str());
    ih_jw_kv_str(w, "type", ts.c_str());
    ih_jw_kv_str(w, "value", m.value.c_str());
    ih_jw_kv_str(w, "decl", m.decl.c_str());
    ih_jw_key(w, "attrs"); write_qstrvec(w, m.attrs);
    if (m.ea == BADADDR) ih_jw_kv_null(w, "ea");
    else ih_jw_kv_ea(w, "ea", (uint64_t)m.ea);
    ih_jw_key(w, "flags"); write_class_flags(w, m.flags);
    ih_jw_obj_end(w);
}

/* ---- kcu helpers ---- */
bool parse_kc_type(const char *s, kc_type_t *out)
{
    if (strcmp(s, "boot") == 0)   { *out = kc_boot; return true; }
    if (strcmp(s, "system") == 0) { *out = kc_system; return true; }
    if (strcmp(s, "aux") == 0)    { *out = kc_aux; return true; }
    return false;
}

std::string fmt_uuid(const uchar u[16])
{
    char buf[40];
    qsnprintf(buf, sizeof(buf),
              "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
              u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
}

void write_kcu_region(ih_jw_t *w, const kcu_region_info_t &r)
{
    ih_jw_obj_begin(w);
    ih_jw_kv_str(w, "type", kcu_region_type_name(r.type));
    ih_jw_kv_ea(w, "start", (uint64_t)r.start);
    ih_jw_kv_u64(w, "size", (uint64_t)r.size);
    ih_jw_kv_str(w, "segname", r.segname.c_str());
    ih_jw_kv_str(w, "sectname", r.sectname.c_str());
    ih_jw_obj_end(w);
}

void write_kcu_kext_ref(ih_jw_t *w, const char *key, const kcu_svc_t &svc, kext_coords_t kext)
{
    ih_jw_key(w, key);
    if (!kext.is_valid()) { ih_jw_null(w); return; }
    qstring nm;
    svc.get_kext_name(&nm, kext);
    ih_jw_obj_begin(w);
    ih_jw_kv_str(w, "kc", kc_type_name(kext.get_kc()));
    ih_jw_kv_u64(w, "index", (uint64_t)kext.get_index());
    ih_jw_kv_u64(w, "packed", (uint64_t)kext.packed);
    ih_jw_kv_str(w, "name", nm.c_str());
    ih_jw_obj_end(w);
}

void write_kalloc_view(ih_jw_t *w, const kcu_kalloc_view_t &v)
{
    ih_jw_obj_begin(w);
    ih_jw_kv_ea(w, "ea", (uint64_t)v.ea);
    ih_jw_kv_str(w, "site_name", v.site_name.c_str());
    ih_jw_kv_str(w, "type", v.type.c_str());
    ih_jw_kv_str(w, "sig", v.sig.c_str());
    ih_jw_kv_str(w, "sig_hdr", v.sig_hdr.c_str());
    ih_jw_kv_u64(w, "size", (uint64_t)v.size);
    ih_jw_kv_u64(w, "size_hdr", (uint64_t)v.size_hdr);
    ih_jw_kv_u64(w, "flags", (uint64_t)v.flags);
    ih_jw_kv_i64(w, "ptr_depth", v.ptr_depth);
    ih_jw_kv_bool(w, "var_view", v.var_view);
    ih_jw_obj_end(w);
}

/* ---- dscu helpers ---- */
const char *dsc_region_type(region_type_t t)
{
    switch (t) {
        case rt_image_entity: return "image_entity";
        case rt_island:       return "branch_island";
        case rt_header:       return "dyld_header";
        case rt_mapping:      return "subcache_mapping";
        case rt_got:          return "got";
        case rt_cache_data:   return "cache_data";
        case rt_unknown:      return "unknown";
        default:              return "invalid";
    }
}

/* ---- uefi helpers ---- */
const char *uefi_pk_name(uefi_proto_kind_t k)
{
    switch (k) {
        case UEFI_PK_INSTALL:   return "install";
        case UEFI_PK_UNINSTALL: return "uninstall";
        case UEFI_PK_LOCATE:    return "locate";
        case UEFI_PK_NOTIFY:    return "notify";
        default:                return "unknown";
    }
}

const char *uefi_gs_name(uefi_guid_state_t s)
{
    switch (s) {
        case UEFI_GS_UNKNOWN: return "unknown";
        case UEFI_GS_KNOWN:   return "known";
        case UEFI_GS_NULL:    return "null";
        default:              return "unknown";
    }
}

} // namespace

extern "C" {

int ih_abi_index_search(
    const char *query, const char *index_name, const char *mode,
    int score_cutoff, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!query || !*query) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "enabled", indexer_is_enabled());
            ih_jw_key(w, "indexes"); ih_jw_arr_begin(w);
            for (const auto &e : kSubindexes) ih_jw_str(w, e.name);
            ih_jw_arr_end(w);
            ih_jw_key(w, "modes"); ih_jw_arr_begin(w);
            ih_jw_str(w, "substring"); ih_jw_str(w, "fuzzy");
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        if (!indexer_is_enabled())
            return fail_cstr(err, "the indexer is disabled for this database");
        match_config_t cfg;
        bool fuzzy = (mode && strcmp(mode, "fuzzy") == 0);
        cfg.mode = fuzzy ? match_mode_t::FUZZY : match_mode_t::STR_MATCH;
        cfg.max_results = (int)limit;
        cfg.score_cutoff = score_cutoff;

        res_holder_t res(nullptr);
        if (index_name && *index_name) {
            builtin_idxes_t sub;
            if (!parse_subidx(index_name, &sub))
                return fail_msg(err, std::string("unknown index: ") + index_name);
            res = res_holder_t(indexer_match((subindex_typeid_t)sub, qstring(query), cfg));
        } else {
            res = res_holder_t(indexer_match_all(qstring(query), cfg));
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "query", query);
        ih_jw_kv_str(w, "mode", fuzzy ? "fuzzy" : "substring");
        if (index_name && *index_name) ih_jw_kv_str(w, "index", index_name);
        size_t cnt = res.get() ? res.get()->size() : 0;
        ih_jw_kv_u64(w, "count", (uint64_t)cnt);
        ih_jw_key(w, "results"); ih_jw_arr_begin(w);
        if (res.get()) {
            for (size_t i = 0; i < cnt; i++) {
                ea_t ea = res.get()->get_ea(i);
                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "name", res.get()->get_name_str(i).c_str());
                ih_jw_kv_str(w, "index", subidx_name(res.get()->get_subindex(i)));
                ih_jw_kv_i64(w, "score", res.get()->get_score(i));
                if (ea == BADADDR) ih_jw_kv_null(w, "ea");
                else ih_jw_kv_ea(w, "ea", (uint64_t)ea);
                int tord = res.get()->get_ltype_ordinal(i);
                if (tord != 0) ih_jw_kv_i64(w, "type_ordinal", tord);
                int midx = res.get()->get_ltype_member_idx(i);
                if (midx >= 0) ih_jw_kv_i64(w, "member_index", midx);
                ih_jw_obj_end(w);
            }
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* ---- Class model ---- */
int ih_abi_class_list(
    const char *filter, int has_ea, uint64_t ea,
    int toplevel_only, int include_hidden, size_t limit,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!hexrays_available()) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "supported", 0);
            ih_jw_kv_str(w, "reason", "Hex-Rays decompiler is not available");
            ih_jw_kv_u64(w, "total", 0);
            ih_jw_key(w, "classes"); ih_jw_arr_begin(w); ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        class_filter_t f;
        f.name = filter ? filter : "";
        if (has_ea) f.ea = (ea_t)ea;
        if (toplevel_only) f.flags |= GCL_TOPLEVEL_ONLY;
        if (include_hidden) f.flags |= GCL_INCLUDE_HIDDEN;
        classes_t classes;
        if (!get_classes(&classes, &f)) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "supported", 0);
            ih_jw_kv_str(w, "reason", "current decompiler/language has no class model");
            ih_jw_kv_u64(w, "total", 0);
            ih_jw_key(w, "classes"); ih_jw_arr_begin(w); ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "supported", 1);
        ih_jw_kv_u64(w, "total", (uint64_t)classes.size());
        ih_jw_key(w, "classes"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < classes.size() && ret < limit; i++, ret++) {
            const class_t &c = classes[i];
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "name", c.name.c_str());
            ih_jw_kv_str(w, "outer", c.outer.c_str());
            ih_jw_kv_str(w, "kind", class_kind_name(c.kind));
            if (c.ea == BADADDR) ih_jw_kv_null(w, "ea");
            else ih_jw_kv_ea(w, "ea", (uint64_t)c.ea);
            ih_jw_key(w, "flags"); write_class_flags(w, c.flags);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_class_info(const char *name, int has_ea, uint64_t ea, int no_text, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        class_t key;
        key.name = name;
        if (has_ea) key.ea = (ea_t)ea;
        class_info_t info;
        if (!get_class_info(&info, key, no_text ? GCI_NO_TEXT : 0))
            return fail_msg(err, std::string("class not found: ") + name);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", info.cls.name.c_str());
        ih_jw_kv_str(w, "outer", info.cls.outer.c_str());
        ih_jw_kv_str(w, "kind", class_kind_name(info.cls.kind));
        if (info.cls.ea == BADADDR) ih_jw_kv_null(w, "ea");
        else ih_jw_kv_ea(w, "ea", (uint64_t)info.cls.ea);
        ih_jw_key(w, "flags"); write_class_flags(w, info.cls.flags);
        ih_jw_kv_str(w, "source_file", info.source_file.c_str());
        ih_jw_kv_str(w, "type_params", info.type_params.c_str());
        ih_jw_kv_str(w, "enclosing_method", info.enclosing_method.c_str());
        ih_jw_key(w, "supertypes"); write_qstrvec(w, info.supertypes);
        ih_jw_key(w, "interfaces"); write_qstrvec(w, info.interfaces);
        ih_jw_key(w, "attrs"); write_qstrvec(w, info.attrs);
        ih_jw_key(w, "nested"); write_qstrvec(w, info.nested);
        ih_jw_key(w, "decl"); write_qstrvec(w, info.decl);
        ih_jw_key(w, "fields"); ih_jw_arr_begin(w);
        for (const auto &m : info.fields) write_class_member(w, m);
        ih_jw_arr_end(w);
        ih_jw_key(w, "methods"); ih_jw_arr_begin(w);
        for (const auto &m : info.methods) write_class_member(w, m);
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_class_render(
    const char *name, int has_ea, uint64_t ea, int is_member,
    int no_bodies, int no_nested, int no_attrs, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        int flags = 0;
        if (no_bodies) flags |= RCF_NO_BODIES;
        if (no_nested) flags |= RCF_NO_NESTED;
        if (no_attrs) flags |= RCF_NO_ATTRS;
        qstrvec_t lines;
        if (is_member) {
            if (!has_ea) return fail_cstr(err, "member render requires 'ea'");
            if (!render_member(&lines, (ea_t)ea, flags))
                return fail_cstr(err, "address is not a class member");
            std::string txt = join_lines(lines);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_u64(w, "lines", (uint64_t)lines.size());
            ih_jw_kv_strn(w, "text", txt.data(), txt.size());
            ih_jw_obj_end(w);
            return 0;
        }
        if (!name || !*name) return fail_cstr(err, "class render requires 'name'");
        class_t key;
        key.name = name;
        if (has_ea) key.ea = (ea_t)ea;
        if (!render_class(&lines, key, flags))
            return fail_msg(err, std::string("failed to render class: ") + name);
        std::string txt = join_lines(lines);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_u64(w, "lines", (uint64_t)lines.size());
        ih_jw_kv_strn(w, "text", txt.data(), txt.size());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* ---- Apple Kernelcache (KCU) ---- */
int ih_abi_kc_status(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "is_kernelcache", 0);
            ih_jw_obj_end(w);
            return 0;
        }
        kcu_linked_kc_info_vec_t linked;
        svc->get_linked_kcs(&linked);
        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "is_kernelcache", 1);
        ih_jw_kv_u64(w, "collections", (uint64_t)svc->get_kcs_count());
        ih_jw_kv_u64(w, "regions", (uint64_t)svc->get_regions_count());
        ih_jw_kv_u64(w, "extrefs", (uint64_t)svc->get_extrefs_count());
        ih_jw_kv_bool(w, "has_symbols", svc->has_symbols());
        ih_jw_kv_i64(w, "load_kexts_requests_count", svc->get_load_kexts_requests_count());
        ih_jw_key(w, "linked_kcs"); ih_jw_arr_begin(w);
        for (const auto &lk : linked) {
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kc", kc_type_name(lk.kc));
            ih_jw_kv_bool(w, "loaded", lk.loaded);
            if (lk.base == BADADDR) ih_jw_kv_null(w, "base");
            else ih_jw_kv_ea(w, "base", (uint64_t)lk.base);
            ih_jw_kv_str(w, "path", lk.path.c_str());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_kexts(const char *filter, const char *kc, int loaded_only, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        std::vector<kc_type_t> cols;
        if (kc && *kc) {
            kc_type_t t;
            if (!parse_kc_type(kc, &t)) return fail_msg(err, std::string("unknown collection: ") + kc);
            cols.push_back(t);
        } else {
            cols = { kc_boot, kc_system, kc_aux };
        }
        size_t total = 0, ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "kexts"); ih_jw_arr_begin(w);
        for (kc_type_t k : cols) {
            qstrvec_t names;
            svc->get_kc_kexts_names(&names, k);
            total += names.size();
            for (size_t i = 0; i < names.size() && ret < limit; i++) {
                if (filter && *filter && !icontains(names[i].c_str(), filter)) continue;
                kext_coords_t coords(k, (uint32)i);
                bool loaded = svc->is_kext_loaded(coords);
                if (loaded_only && !loaded) continue;
                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "kc", kc_type_name(k));
                ih_jw_kv_u64(w, "index", (uint64_t)i);
                ih_jw_kv_str(w, "name", names[i].c_str());
                ih_jw_kv_bool(w, "loaded", loaded);
                ih_jw_kv_u64(w, "size", (uint64_t)svc->get_kext_total_size(coords));
                ih_jw_kv_u64(w, "symbols_count", (uint64_t)svc->get_kext_symbols_count(coords));
                ih_jw_obj_end(w);
                ret++;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "total", (uint64_t)total);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_locate(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        kcu_address_info_t info = svc->locate_address((ea_t)ea_in);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_bool(w, "found", info.valid());
        if (info.valid()) {
            ih_jw_kv_str(w, "kc", kc_type_name(info.kc));
            ih_jw_kv_u64(w, "file_offset", (uint64_t)info.file_offset);
            ih_jw_key(w, "region"); write_kcu_region(w, info.region);
            write_kcu_kext_ref(w, "kext", *svc, info.kext);
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_kext_info(const char *name, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        kext_coords_t coords = svc->get_kext_coords(name);
        if (!coords.is_valid()) return fail_msg(err, std::string("no such KEXT: ") + name);
        kcu_kext_info_t info;
        bool hi = svc->get_kext_info(&info, coords);
        kcu_region_info_vec_t regions;
        svc->get_kext_regions(&regions, coords, true);

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "id", hi ? info.id.c_str() : name);
        ih_jw_kv_str(w, "name", hi ? info.name.c_str() : "");
        ih_jw_kv_str(w, "version", hi ? info.version.c_str() : "");
        ih_jw_kv_str(w, "path", hi ? info.path.c_str() : "");
        ih_jw_kv_str(w, "executable", hi ? info.executable.c_str() : "");
        ih_jw_kv_str(w, "kc", kc_type_name(coords.get_kc()));
        ih_jw_kv_u64(w, "index", (uint64_t)coords.get_index());
        ih_jw_kv_bool(w, "loaded", svc->is_kext_loaded(coords));
        ih_jw_kv_u64(w, "total_size", (uint64_t)svc->get_kext_total_size(coords));
        ih_jw_kv_u64(w, "symbols_count", (uint64_t)svc->get_kext_symbols_count(coords));
        if (hi && info.has_uuid()) ih_jw_kv_str(w, "uuid", fmt_uuid(info.uuid).c_str());
        else ih_jw_kv_null(w, "uuid");
        ih_jw_key(w, "deps"); ih_jw_arr_begin(w);
        if (hi) for (const auto &d : info.deps) {
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "id", d.id.c_str());
            ih_jw_kv_str(w, "version", d.version.c_str());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_key(w, "iokit_classes"); if (hi) write_qstrvec(w, info.iokit_classes); else { ih_jw_arr_begin(w); ih_jw_arr_end(w); }
        ih_jw_key(w, "regions"); ih_jw_arr_begin(w);
        for (const auto &r : regions) write_kcu_region(w, r);
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_find(
    const char *query, const char *kind, int loaded_only,
    int case_insensitive, int scope_linked, int all_sections,
    size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        uint32 flags = 0;
        if (loaded_only) flags |= KFSF_LOADED_KEXTS_ONLY;
        if (case_insensitive) flags |= KFSF_CASE_INSENSITIVE;
        if (scope_linked) flags |= KFSF_SCOPE_LINKED;
        if (all_sections) flags |= KFSF_ALL_SECTIONS;

        if (strcmp(kind, "symbol") == 0) {
            kcu_symbol_match_vec_t out;
            svc->find_symbol(&out, query, flags, limit);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kind", kind);
            ih_jw_kv_str(w, "query", query);
            ih_jw_kv_bool(w, "has_symbols", svc->has_symbols());
            ih_jw_kv_u64(w, "count", (uint64_t)out.size());
            ih_jw_key(w, "matches"); ih_jw_arr_begin(w);
            for (const auto &m : out) {
                ih_jw_obj_begin(w);
                ih_jw_kv_strn(w, "symbol", m.symbol.data(), m.symbol.size());
                ih_jw_kv_ea(w, "ea", (uint64_t)m.ea);
                write_kcu_kext_ref(w, "kext", *svc, m.kext);
                ih_jw_obj_end(w);
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(kind, "string") == 0) {
            kcu_string_match_vec_t out;
            svc->find_string(&out, query, flags, limit);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kind", kind);
            ih_jw_kv_str(w, "query", query);
            ih_jw_kv_u64(w, "count", (uint64_t)out.size());
            ih_jw_key(w, "matches"); ih_jw_arr_begin(w);
            for (const auto &m : out) {
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "ea", (uint64_t)m.ea);
                ih_jw_kv_u64(w, "file_offset", (uint64_t)m.file_offset);
                ih_jw_kv_str(w, "context", m.context.c_str());
                write_kcu_kext_ref(w, "kext", *svc, m.kext);
                ih_jw_obj_end(w);
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        return fail_cstr(err, "kind must be 'symbol' or 'string'");
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_kalloc_views(int has_ea, uint64_t ea, const char *type_name, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        if (has_ea) {
            kcu_kalloc_view_t v;
            bool found = svc->get_kalloc_view(&v, (ea_t)ea);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_bool(w, "found", found);
            ih_jw_key(w, "views"); ih_jw_arr_begin(w);
            if (found) write_kalloc_view(w, v);
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        kcu_kalloc_view_vec_t views;
        svc->get_kalloc_views(&views, (type_name && *type_name) ? type_name : nullptr);
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "total", (uint64_t)views.size());
        ih_jw_key(w, "views"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < views.size() && ret < limit; i++, ret++)
            write_kalloc_view(w, views[i]);
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_kc_load(const char **names, size_t count, const char *kc, uint32_t flags, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        kcu_svc_t *svc = get_kcu_svc();
        if (!svc) return fail_cstr(err, "not an Apple kernelcache database");
        bool has_kc = (kc && *kc);
        kc_type_t want_kc = kc_boot;
        if (has_kc && !parse_kc_type(kc, &want_kc))
            return fail_msg(err, std::string("unknown collection: ") + kc);
        kext_coords_vec_t vec;
        for (size_t i = 0; i < count; i++) {
            kext_coords_t c = svc->get_kext_coords(names[i]);
            if (!c.is_valid()) return fail_msg(err, std::string("no such KEXT: ") + names[i]);
            if (has_kc && c.get_kc() != want_kc)
                return fail_msg(err, std::string("KEXT '") + names[i] + "' is not in collection '" + kc + "'");
            vec.push_back(c);
        }
        bool ok = svc->load_kexts(vec, flags);
        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "success", ok);
        ih_jw_kv_u64(w, "requested", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* ---- Apple Dyld Shared Cache (DSCU) ---- */
int ih_abi_dsc_status(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "is_shared_cache", 0);
            ih_jw_obj_end(w);
            return 0;
        }
        qstring path;
        svc->get_input_file_path(&path);
        qstrvec_t files;
        svc->get_files_names(&files);
        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "is_shared_cache", 1);
        ih_jw_kv_str(w, "path", path.c_str());
        ih_jw_kv_i64(w, "images", svc->get_images_count());
        ih_jw_kv_u64(w, "files", (uint64_t)files.size());
        ih_jw_kv_i64(w, "dyld_slide", (int64_t)svc->get_dyld_slide());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_images(const char *filter, int loaded_only, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        int count = svc->get_images_count();
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_i64(w, "total", count);
        ih_jw_key(w, "images"); ih_jw_arr_begin(w);
        for (int i = 0; i < count && ret < limit; i++) {
            qstring nm;
            if (!svc->get_image_name(&nm, i)) continue;
            if (filter && *filter && !icontains(nm.c_str(), filter)) continue;
            bool loaded = svc->is_image_loaded(i);
            if (loaded_only && !loaded) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_i64(w, "index", i);
            ih_jw_kv_str(w, "name", nm.c_str());
            ih_jw_kv_bool(w, "loaded", loaded);
            ih_jw_kv_ea(w, "ea", (uint64_t)svc->get_image_address(i));
            ih_jw_kv_u64(w, "size", (uint64_t)svc->get_image_total_size(i));
            ih_jw_obj_end(w);
            ret++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_locate(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        address_info_t info = svc->locate_address((ea_t)ea_in);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_bool(w, "found", info.valid());
        if (info.valid()) {
            ih_jw_kv_u64(w, "file_offset", (uint64_t)info.file_offset);
            ih_jw_key(w, "region"); ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "type", dsc_region_type(info.region.type));
            ih_jw_kv_str(w, "name", info.region.name);
            ih_jw_kv_ea(w, "start", (uint64_t)info.region.start);
            ih_jw_kv_u64(w, "size", (uint64_t)info.region.size);
            ih_jw_obj_end(w);
            if (info.region.type == rt_image_entity && info.region.image_index >= 0) {
                qstring nm;
                if (svc->get_image_name(&nm, info.region.image_index)) {
                    ih_jw_key(w, "image"); ih_jw_obj_begin(w);
                    ih_jw_kv_i64(w, "index", info.region.image_index);
                    ih_jw_kv_str(w, "name", nm.c_str());
                    ih_jw_obj_end(w);
                }
            }
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_dependencies(const char *image, int depth, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        int idx = svc->get_image_index(image);
        if (idx < 0) return fail_msg(err, std::string("no such image in cache: ") + image);
        intvec_t deps;
        svc->get_image_dependencies(&deps, idx, depth);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "image", image);
        ih_jw_kv_i64(w, "index", idx);
        ih_jw_kv_i64(w, "depth", depth);
        ih_jw_key(w, "dependencies"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < deps.size(); i++) {
            qstring nm;
            if (svc->get_image_name(&nm, deps[i])) {
                ih_jw_obj_begin(w);
                ih_jw_kv_i64(w, "index", deps[i]);
                ih_jw_kv_str(w, "name", nm.c_str());
                ih_jw_obj_end(w);
            }
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_regions(const char *image, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        int idx = svc->get_image_index(image);
        if (idx < 0) return fail_msg(err, std::string("no such image in cache: ") + image);
        region_info_vec_t regions;
        svc->get_image_regions(&regions, idx);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "image", image);
        ih_jw_kv_i64(w, "index", idx);
        ih_jw_key(w, "regions"); ih_jw_arr_begin(w);
        for (const auto &r : regions) {
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "type", dsc_region_type(r.type));
            ih_jw_kv_str(w, "name", r.name);
            ih_jw_kv_ea(w, "start", (uint64_t)r.start);
            ih_jw_kv_u64(w, "size", (uint64_t)r.size);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_load(const char *image, uint32_t flags, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        int idx = svc->get_image_index(image);
        if (idx < 0) return fail_msg(err, std::string("no such image in cache: ") + image);
        bool ok = svc->load_image(idx, flags ? flags : DLRF_DEFAULT);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "image", image);
        ih_jw_kv_i64(w, "index", idx);
        ih_jw_kv_bool(w, "success", ok);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_dsc_find(const char *query, const char *kind, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        dscu_svc_t *svc = get_dscu_svc();
        if (!svc) return fail_cstr(err, "not a dyld shared cache database");
        if (strcmp(kind, "symbol") == 0) {
            symbol_match_vec_t out;
            svc->find_symbol(&out, query, 0, limit);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kind", kind);
            ih_jw_kv_str(w, "query", query);
            ih_jw_kv_u64(w, "count", (uint64_t)out.size());
            ih_jw_key(w, "matches"); ih_jw_arr_begin(w);
            for (const auto &m : out) {
                ih_jw_obj_begin(w);
                ih_jw_kv_strn(w, "symbol", m.symbol.data(), m.symbol.size());
                ih_jw_kv_ea(w, "ea", (uint64_t)m.ea);
                ih_jw_kv_i64(w, "image_index", m.image_index);
                ih_jw_obj_end(w);
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(kind, "string") == 0) {
            string_match_vec_t out;
            svc->find_string(&out, query, FSSF_CASE_INSENSITIVE, limit);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "kind", kind);
            ih_jw_kv_str(w, "query", query);
            ih_jw_kv_u64(w, "count", (uint64_t)out.size());
            ih_jw_key(w, "matches"); ih_jw_arr_begin(w);
            for (const auto &m : out) {
                ih_jw_obj_begin(w);
                if (m.ea == BADADDR) ih_jw_kv_null(w, "ea");
                else ih_jw_kv_ea(w, "ea", (uint64_t)m.ea);
                ih_jw_kv_i64(w, "image_index", m.image_index);
                ih_jw_kv_u64(w, "file_offset", (uint64_t)m.file_offset);
                ih_jw_kv_str(w, "context", m.context.c_str());
                ih_jw_obj_end(w);
            }
            ih_jw_arr_end(w);
            ih_jw_obj_end(w);
            return 0;
        }
        return fail_cstr(err, "kind must be 'symbol' or 'string'");
    } IH_ABI_CATCH(err)
}

/* ---- UEFI ---- */
int ih_abi_uefi_status(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) {
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "is_uefi", 0);
            ih_jw_obj_end(w);
            return 0;
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_bool(w, "is_uefi", 1);
        ih_jw_kv_i64(w, "api_version", svc->get_version());
        ih_jw_kv_bool(w, "analyzed", svc->is_analyzed());
        ih_jw_kv_u64(w, "modules_count", (uint64_t)svc->get_modules_count());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_modules(const char *filter, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        uefi_module_vec_t mods;
        svc->get_modules(&mods);
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "total", (uint64_t)mods.size());
        ih_jw_key(w, "modules"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < mods.size() && ret < limit; i++) {
            const auto &m = mods[i];
            if (filter && *filter && !icontains(m.name.c_str(), filter)) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_u64(w, "index", (uint64_t)i);
            ih_jw_kv_str(w, "name", m.name.c_str());
            ih_jw_kv_str_or_null(w, "guid", m.guid.empty() ? nullptr : m.guid.to_str().c_str());
            ih_jw_kv_str(w, "kind", m.kind.c_str());
            if (m.start == BADADDR) ih_jw_kv_null(w, "start"); else ih_jw_kv_ea(w, "start", (uint64_t)m.start);
            if (m.end == BADADDR) ih_jw_kv_null(w, "end"); else ih_jw_kv_ea(w, "end", (uint64_t)m.end);
            if (m.entry == BADADDR) ih_jw_kv_null(w, "entry"); else ih_jw_kv_ea(w, "entry", (uint64_t)m.entry);
            ih_jw_kv_u64(w, "ffs_type", (uint64_t)m.ffs_type);
            ih_jw_kv_bool(w, "is_64bit", m.is64());
            ih_jw_obj_end(w);
            ret++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_protocols(
    const char *kind, const char *guid, const char *name,
    int has_mod, int module, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        uefi_protocol_vec_t protos;
        svc->get_protocols(&protos);
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "total", (uint64_t)protos.size());
        ih_jw_key(w, "protocols"); ih_jw_arr_begin(w);
        for (const auto &p : protos) {
            if (ret >= limit) break;
            const char *kn = uefi_pk_name(p.kind);
            if (kind && *kind && strcmp(kn, kind) != 0) continue;
            if (has_mod && p.module != module) continue;
            if (name && *name && !icontains(p.name.c_str(), name)) continue;
            qstring gs = p.guid_state == UEFI_GS_KNOWN ? p.guid.to_str() : qstring();
            if (guid && *guid && !icontains(gs.c_str(), guid)) continue;
            ih_jw_obj_begin(w);
            if (p.call_ea == BADADDR) ih_jw_kv_null(w, "call_ea"); else ih_jw_kv_ea(w, "call_ea", (uint64_t)p.call_ea);
            if (p.iface == BADADDR) ih_jw_kv_null(w, "iface"); else ih_jw_kv_ea(w, "iface", (uint64_t)p.iface);
            ih_jw_kv_str(w, "kind", kn);
            ih_jw_kv_str(w, "guid_state", uefi_gs_name(p.guid_state));
            ih_jw_kv_str_or_null(w, "guid", p.guid_state == UEFI_GS_KNOWN ? gs.c_str() : nullptr);
            ih_jw_kv_str(w, "name", p.name.c_str());
            ih_jw_kv_str(w, "service", p.service.c_str());
            ih_jw_kv_i64(w, "module", p.module);
            ih_jw_obj_end(w);
            ret++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_interfaces(const char *struct_name, int has_mod, int module, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        uefi_interface_vec_t ifaces;
        svc->get_interfaces(&ifaces);
        size_t ret = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "total", (uint64_t)ifaces.size());
        ih_jw_key(w, "interfaces"); ih_jw_arr_begin(w);
        for (const auto &ifc : ifaces) {
            if (ret >= limit) break;
            if (has_mod && ifc.module != module) continue;
            if (struct_name && *struct_name && !icontains(ifc.struct_name.c_str(), struct_name)) continue;
            ih_jw_obj_begin(w);
            if (ifc.ea == BADADDR) ih_jw_kv_null(w, "ea"); else ih_jw_kv_ea(w, "ea", (uint64_t)ifc.ea);
            ih_jw_kv_str(w, "struct_name", ifc.struct_name.c_str());
            ih_jw_kv_str_or_null(w, "guid", ifc.guid.empty() ? nullptr : ifc.guid.to_str().c_str());
            ih_jw_kv_i64(w, "module", ifc.module);
            ih_jw_kv_bool(w, "synthesized", ifc.is_synthesized());
            ih_jw_kv_bool(w, "no_type_propagation", ifc.no_type_propagation());
            ih_jw_obj_end(w);
            ret++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)ret);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_member_xrefs(
    const char *struct_name, const char *member, int has_off, uint64_t offset_in,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        uint64 offset = offset_in;
        if (member && *member) {
            if (!svc->get_member_offset(&offset, struct_name, member))
                return fail_msg(err, std::string("member not found: ") + member);
        } else if (!has_off) {
            return fail_cstr(err, "must specify either 'member' or 'offset'");
        }
        eavec_t calls;
        svc->get_member_calls(&calls, struct_name, offset);
        uefi_member_impl_vec_t impls;
        svc->get_member_impls(&impls, struct_name, offset);

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "struct_name", struct_name);
        ih_jw_kv_str_or_null(w, "member", member);
        ih_jw_kv_u64(w, "offset", (uint64_t)offset);
        ih_jw_key(w, "calls"); ih_jw_arr_begin(w);
        for (ea_t c : calls) ih_jw_ea(w, (uint64_t)c);
        ih_jw_arr_end(w);
        ih_jw_key(w, "impls"); ih_jw_arr_begin(w);
        for (const auto &im : impls) {
            ih_jw_obj_begin(w);
            if (im.func == BADADDR) ih_jw_kv_null(w, "func"); else ih_jw_kv_ea(w, "func", (uint64_t)im.func);
            if (im.iface == BADADDR) ih_jw_kv_null(w, "iface"); else ih_jw_kv_ea(w, "iface", (uint64_t)im.iface);
            ih_jw_kv_i64(w, "module", im.module);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_guid(const char *guid, const char *name, int has_ea, uint64_t ea, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        if (guid && *guid) {
            uefi_guid_t g;
            if (!g.from_str(guid)) return fail_msg(err, std::string("invalid GUID: ") + guid);
            qstring nm, ps;
            bool found = svc->get_guid_name(&nm, g);
            bool has_ps = svc->get_protocol_struct(&ps, g);
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "found", found);
            ih_jw_kv_str(w, "guid", g.to_str().c_str());
            ih_jw_kv_str_or_null(w, "name", found ? nm.c_str() : nullptr);
            ih_jw_kv_str_or_null(w, "protocol_struct", has_ps ? ps.c_str() : nullptr);
            ih_jw_obj_end(w);
            return 0;
        }
        if (name && *name) {
            uefi_guid_t g;
            bool found = svc->find_guid(&g, name);
            qstring ps;
            bool has_ps = found && svc->get_protocol_struct(&ps, g);
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "found", found);
            ih_jw_kv_str(w, "name", name);
            ih_jw_kv_str_or_null(w, "guid", found ? g.to_str().c_str() : nullptr);
            ih_jw_kv_str_or_null(w, "protocol_struct", has_ps ? ps.c_str() : nullptr);
            ih_jw_obj_end(w);
            return 0;
        }
        if (has_ea) {
            uefi_guid_t g;
            if (!svc->read_guid(&g, (ea_t)ea)) return fail_cstr(err, "could not read GUID at address");
            qstring nm, ps;
            bool found = svc->get_guid_name(&nm, g);
            bool has_ps = svc->get_protocol_struct(&ps, g);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_bool(w, "found", found);
            ih_jw_kv_str(w, "guid", g.to_str().c_str());
            ih_jw_kv_str_or_null(w, "name", found ? nm.c_str() : nullptr);
            ih_jw_kv_str_or_null(w, "protocol_struct", has_ps ? ps.c_str() : nullptr);
            ih_jw_obj_end(w);
            return 0;
        }
        return fail_cstr(err, "must specify one of 'guid', 'name', or 'ea'");
    } IH_ABI_CATCH(err)
}

int ih_abi_uefi_analyze(
    const char *action, uint32_t flags, const char *guid, const char *struct_name,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uefi_svc_t *svc = get_uefi_svc();
        if (!svc) return fail_cstr(err, "not a UEFI database");
        if (strcmp(action, "analyze") == 0) {
            bool ok = svc->analyze(flags);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "action", action);
            ih_jw_kv_bool(w, "success", ok);
            ih_jw_kv_u64(w, "modules_count", (uint64_t)svc->get_modules_count());
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(action, "link_calls") == 0) {
            int linked = svc->link_protocol_calls();
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "action", action);
            ih_jw_kv_i64(w, "linked", linked);
            ih_jw_kv_bool(w, "success", linked >= 0);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(action, "set_struct") == 0) {
            if (!guid || !*guid || !struct_name || !*struct_name)
                return fail_cstr(err, "set_struct requires 'guid' and 'struct_name'");
            uefi_guid_t g;
            if (!g.from_str(guid)) return fail_msg(err, std::string("invalid GUID: ") + guid);
            bool ok = svc->set_protocol_struct(g, struct_name);
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "action", action);
            ih_jw_kv_str(w, "guid", g.to_str().c_str());
            ih_jw_kv_str(w, "struct_name", struct_name);
            ih_jw_kv_bool(w, "success", ok);
            ih_jw_obj_end(w);
            return 0;
        }
        return fail_msg(err, std::string("unknown uefi_analyze action: ") + action);
    } IH_ABI_CATCH(err)
}

} // extern "C"
