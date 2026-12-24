#include "abi_common.hpp"

#include <fixup.hpp>
#include <frame.hpp>
#include <netnode.hpp>
#include <offset.hpp>
#include <problems.hpp>
#include <regfinder.hpp>
#include <segment.hpp>
#include <segregs.hpp>
#include <srclang.hpp>
#include <tryblks.hpp>
#include <ua.hpp>
#include <undo.hpp>

using namespace ih_abi;

namespace {

void write_type_size(ih_jw_t *w, const char *key, const tinfo_t &tif)
{
    asize_t n = tif.get_size();
    ih_jw_key(w, key);
    if (tif.is_func() || n == BADSIZE) ih_jw_null(w);
    else ih_jw_u64(w, (uint64_t)n);
}

struct lang_map_t { srclang_t lang; const char *name; };
const lang_map_t kLanguages[] = {
    { SRCLANG_C,      "c"      },
    { SRCLANG_CPP,    "cpp"    },
    { SRCLANG_OBJC,   "objc"   },
    { SRCLANG_SWIFT,  "swift"  },
    { SRCLANG_GO,     "go"     },
    { SRCLANG_OBJCPP, "objcpp" },
};

bool parse_srclang(const char *s, srclang_t *out)
{
    for (const auto &e : kLanguages) {
        if (strcmp(s, e.name) == 0) { *out = e.lang; return true; }
    }
    return false;
}

const char *reftype_name(uint32 t)
{
    switch (t & REFINFO_TYPE) {
        case REF_OFF8:   return "off8";
        case REF_OFF16:  return "off16";
        case REF_OFF32:  return "off32";
        case REF_OFF64:  return "off64";
        case REF_LOW8:   return "low8";
        case REF_LOW16:  return "low16";
        case REF_HIGH8:  return "high8";
        case REF_HIGH16: return "high16";
        default:         return "unknown";
    }
}

bool parse_reftype(const char *s, uint32 *out)
{
    if (!s || !*s) { *out = get_default_reftype(BADADDR); return true; }
    if (strcmp(s, "off8") == 0)   { *out = REF_OFF8; return true; }
    if (strcmp(s, "off16") == 0)  { *out = REF_OFF16; return true; }
    if (strcmp(s, "off32") == 0)  { *out = REF_OFF32; return true; }
    if (strcmp(s, "off64") == 0)  { *out = REF_OFF64; return true; }
    if (strcmp(s, "low8") == 0)   { *out = REF_LOW8; return true; }
    if (strcmp(s, "low16") == 0)  { *out = REF_LOW16; return true; }
    if (strcmp(s, "high8") == 0)  { *out = REF_HIGH8; return true; }
    if (strcmp(s, "high16") == 0) { *out = REF_HIGH16; return true; }
    return false;
}

int64 read_table_slot(ea_t slot, int esize, bool is_signed)
{
    switch (esize) {
        case 1:  return is_signed ? (int64)(int8)get_byte(slot)   : (int64)get_byte(slot);
        case 2:  return is_signed ? (int64)(int16)get_word(slot)  : (int64)get_word(slot);
        case 4:  return is_signed ? (int64)(int32)get_dword(slot) : (int64)get_dword(slot);
        default: return (int64)get_qword(slot);
    }
}

ea_t decode_switch_target(const switch_info_t &si, ea_t slot, int64 raw)
{
    ea_t base = (si.flags & SWI_SELFREL) != 0 ? slot
              : (si.flags & SWI_ELBASE) != 0  ? si.elbase
                                              : get_segment_base(si.startea);
    int64 off = raw << si.get_shift();
    return si.is_subtract() ? (ea_t)((int64)base - off) : (ea_t)((int64)base + off);
}

ea_t find_switch(switch_info_t *si, ea_t ea)
{
    if (get_switch_info(si, ea) > 0) return ea;
    ea_t parent = get_switch_parent(ea);
    if (parent != BADADDR && get_switch_info(si, parent) > 0) return parent;
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, ea) == BADADDR) return BADADDR;
    for (const range_t &r : ranges) {
        if (r.end_ea <= ea) continue;
        ea_t start = r.start_ea > ea ? r.start_ea : ea;
        for (ea_t cur = start; cur < r.end_ea; ) {
            if (get_switch_info(si, cur) > 0 && si->startea <= ea) return cur;
            ea_t nxt = next_head(cur, r.end_ea);
            if (nxt == BADADDR || nxt <= cur) break;
            cur = nxt;
        }
    }
    return BADADDR;
}

bool is_reserved_node(const char *name)
{
    return name && name[0] == '$' && name[1] == ' ';
}

const char *well_known_node(const char *name)
{
    if (!name || !*name) return nullptr;
    if (qstrcmp(name, "$ vmapping") == 0)     return "loader memory map";
    if (qstrcmp(name, "$ segstrings") == 0)   return "segment names";
    if (qstrcmp(name, "$ fileregions") == 0)  return "file region map";
    if (qstrcmp(name, "$ entry points") == 0) return "entry point table";
    if (qstrcmp(name, "$ imports") == 0)      return "import table";
    if (qstrncmp(name, "$ ", 2) == 0)         return "IDA internal";
    return nullptr;
}

struct prob_name_t { problist_id_t id; const char *name; };
const prob_name_t kProblems[] = {
    { PR_NOBASE,    "nobase"    },
    { PR_NONAME,    "noname"    },
    { PR_NOFOP,     "nofop"     },
    { PR_NOCMT,     "nocmt"     },
    { PR_NOXREFS,   "noxrefs"   },
    { PR_JUMP,      "jump"      },
    { PR_DISASM,    "disasm"    },
    { PR_HEAD,      "head"      },
    { PR_ILLADDR,   "illaddr"   },
    { PR_MANYLINES, "manylines" },
    { PR_BADSTACK,  "badstack"  },
    { PR_ATTN,      "attn"      },
    { PR_FINAL,     "final"     },
    { PR_ROLLED,    "rolled"    },
    { PR_COLLISION, "collision" },
    { PR_DECIMP,    "decimp"    },
};

const char *fixup_name(fixup_type_t t)
{
    switch (t) {
        case FIXUP_OFF8:   return "off8";
        case FIXUP_OFF16:  return "off16";
        case FIXUP_SEG16:  return "seg16";
        case FIXUP_PTR16:  return "ptr16";
        case FIXUP_OFF32:  return "off32";
        case FIXUP_PTR32:  return "ptr32";
        case FIXUP_HI8:    return "hi8";
        case FIXUP_HI16:   return "hi16";
        case FIXUP_LOW8:   return "low8";
        case FIXUP_LOW16:  return "low16";
        case FIXUP_OFF64:  return "off64";
        case FIXUP_OFF8S:  return "off8s";
        case FIXUP_OFF16S: return "off16s";
        case FIXUP_OFF32S: return "off32s";
        default:           return "custom";
    }
}

void write_handler_ranges(ih_jw_t *w, const rangevec_t &rv, const char *kind, int64_t *type_id)
{
    for (size_t i = 0; i < rv.size(); i++) {
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "start", (uint64_t)rv[i].start_ea);
        ih_jw_kv_ea(w, "end", (uint64_t)rv[i].end_ea);
        ih_jw_kv_str(w, "kind", kind);
        if (type_id) ih_jw_kv_i64(w, "type_id", *type_id);
        ih_jw_obj_end(w);
    }
}

void emit_rvi(ih_jw_t *w, const reg_value_info_t &rvi)
{
    ih_jw_kv_bool(w, "aborted", rvi.aborted());
    ih_jw_kv_u64(w, "count", (uint64_t)rvi.vals_size());
    ih_jw_key(w, "values"); ih_jw_arr_begin(w);
    for (auto it = rvi.vals_begin(); it != rvi.vals_end(); ++it) {
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "val", (uint64_t)it->val);
        ih_jw_kv_ea(w, "hex", (uint64_t)it->val);
        ih_jw_kv_ea(w, "def_ea", (uint64_t)it->def_ea);
        ih_jw_kv_u64(w, "flags", (uint64_t)it->flags);
        ih_jw_kv_u64(w, "def_itype", (uint64_t)it->def_itype);
        ih_jw_obj_end(w);
    }
    ih_jw_arr_end(w);
}

} // namespace

extern "C" {

int ih_abi_type_inspect(int has_ea, uint64_t ea, const char *name, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        tinfo_t tif;
        if (has_ea) {
            if (!get_tinfo(&tif, (ea_t)ea)) return fail_cstr(err, "No type at address");
        } else if (name && *name) {
            if (!tif.get_named_type(nullptr, name))
                return fail_msg(err, std::string("Type not found: ") + name);
        } else {
            return fail_cstr(err, "Must specify 'ea' or 'name'");
        }
        qstring ts;
        tif.print(&ts);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "type", ts.c_str());
        write_type_size(w, "size", tif);
        ih_jw_kv_bool(w, "is_ptr", tif.is_ptr());
        ih_jw_kv_bool(w, "is_func", tif.is_func());
        ih_jw_kv_bool(w, "is_struct", tif.is_struct());
        ih_jw_kv_bool(w, "is_enum", tif.is_enum());
        ih_jw_kv_bool(w, "is_array", tif.is_array());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_set_type_one(uint64_t ea, const char *type_str, int quoted_names, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!apply_type_string((ea_t)ea, type_str, quoted_names != 0))
            return fail_msg(err, std::string("Failed to apply type: ") + type_str);
        tinfo_t rt;
        qstring applied;
        if (get_tinfo(&rt, (ea_t)ea)) rt.print(&applied);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_str(w, "type", applied.c_str());
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_set_type_batch(const ih_type_item_t *items, size_t count, int quoted_names, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        size_t applied_cnt = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "results"); ih_jw_arr_begin(w);
        for (size_t i = 0; i < count; i++) {
            bool ok = apply_type_string((ea_t)items[i].ea, items[i].type_str, quoted_names != 0);
            if (ok) applied_cnt++;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", items[i].ea);
            ih_jw_kv_bool(w, "ok", ok);
            ih_jw_kv_str(w, "type", items[i].type_str);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "applied", (uint64_t)applied_cnt);
        ih_jw_kv_u64(w, "total", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_declare_type(const char *decl, const char *language, int quoted_names, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        int errors = 0;
        if (language && *language) {
            srclang_t lang;
            if (!parse_srclang(language, &lang))
                return fail_msg(err, std::string("unknown source language: ") + language);
            errors = parse_decls_for_srclang(lang, nullptr, decl, false);
            if (errors < 0)
                return fail_msg(err, std::string("the ") + language + " parser is unavailable");
        } else {
            int flags = HTI_DCL | (quoted_names ? HTI_QUOTED_NAMES : 0);
            errors = parse_decls(nullptr, decl, nullptr, flags);
            if (errors < 0)
                return fail_cstr(err, "Failed to parse declaration");
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_i64(w, "errors", errors);
        ih_jw_kv_bool(w, "parsed", errors == 0);
        ih_jw_kv_bool(w, "success", errors == 0); // Truthful! Never true when errors > 0.
        if (language && *language) ih_jw_kv_str(w, "language", language);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_type_query(const char *filter, const char *kind, size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *k = (kind && *kind) ? kind : "all";
        til_t *ti = get_idati();
        size_t total = ti ? (size_t)get_ordinal_count(ti) : 0;
        size_t matched = 0, returned = 0;

        ih_jw_obj_begin(w);
        ih_jw_key(w, "types"); ih_jw_arr_begin(w);
        if (ti) {
            for (uint32_t ord = 1; ord <= (uint32_t)total; ord++) {
                const char *name = get_numbered_type_name(ti, ord);
                if (!name) continue;
                if (filter && *filter && !icontains(name, filter)) continue;
                tinfo_t tif;
                if (!tif.get_numbered_type(ti, ord)) continue;
                if (strcmp(k, "struct") == 0 && !tif.is_struct()) continue;
                if (strcmp(k, "union") == 0 && !tif.is_union()) continue;
                if (strcmp(k, "enum") == 0 && !tif.is_enum()) continue;
                if (strcmp(k, "func") == 0 && !tif.is_func()) continue;

                size_t idx = matched++;
                if (idx < offset || returned >= limit) continue;

                qstring ts;
                tif.print(&ts);
                ih_jw_obj_begin(w);
                ih_jw_kv_u64(w, "ordinal", (uint64_t)ord);
                ih_jw_kv_str(w, "name", name);
                ih_jw_kv_str(w, "type", ts.c_str());
                write_type_size(w, "size", tif);
                ih_jw_kv_bool(w, "is_struct", tif.is_struct());
                ih_jw_kv_bool(w, "is_union", tif.is_union());
                ih_jw_kv_bool(w, "is_enum", tif.is_enum());
                ih_jw_obj_end(w);
                returned++;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "total", (uint64_t)total);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "returned", (uint64_t)returned);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* Dynamic buffer — fixes v2.0.0 64-byte member name truncation bug! */
int ih_abi_enum_upsert(
    const char *name, const ih_enum_member_t *members, size_t count,
    int bitfield, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        std::string decl = std::string("enum ") + name + " { ";
        for (size_t i = 0; i < count; i++) {
            if (i > 0) decl += ", ";
            decl += members[i].name;
            decl += " = ";
            decl += std::to_string((long long)members[i].value);
        }
        decl += " };";

        int errors = parse_decls(nullptr, decl.c_str(), nullptr, HTI_DCL);
        if (errors < 0)
            return fail_msg(err, std::string("Failed to create enum: ") + name);
        if (errors > 0)
            return fail_msg(err, std::string("Enum declaration had ") + std::to_string(errors) + " parse error(s)");

        tinfo_t tif;
        if (!tif.get_named_type(nullptr, name) || !tif.is_enum())
            return fail_msg(err, std::string("Created enum could not be reloaded: ") + name);

        auto stance = bitfield ? tinfo_t::ENUMBM_ON : tinfo_t::ENUMBM_OFF;
        tinfo_code_t rc = tif.set_enum_is_bitmask(stance);
        if (bitfield && rc != TERR_OK)
            return fail_msg(err, std::string("Failed to set enum as bitmask: ") + name);
        if (rc == TERR_OK) {
            tinfo_code_t src = tif.set_named_type(nullptr, name, NTF_TYPE | NTF_REPLACE);
            if (bitfield && src != TERR_OK)
                return fail_msg(err, std::string("Failed to persist bitmask enum: ") + name);
        }
        tinfo_t verified;
        bool is_bm = verified.get_named_type(nullptr, name) && verified.is_bitmask_enum();

        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_u64(w, "members", (uint64_t)count);
        ih_jw_kv_bool(w, "bitfield", is_bm);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_infer_types(uint64_t ea_in, int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t fea = get_func_start((ea_t)ea_in);
        if (fea == BADADDR) return fail_cstr(err, "no function at address");
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        scoped_decompiler_timeout_t guard(timeout_ms);
        hexrays_failure_t hf;
        cfuncptr_t cf = decompile_function(fea, &hf);
        if (!cf) return fail_msg(err, format_hexrays_failure(hf));

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fea);
        ih_jw_key(w, "variables"); ih_jw_arr_begin(w);
        lvars_t *lvars = cf->get_lvars();
        if (lvars) {
            for (size_t i = 0; i < lvars->size(); i++) {
                lvar_t &lv = (*lvars)[i];
                qstring ts;
                lv.type().print(&ts);
                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "name", lv.name.c_str());
                ih_jw_kv_str(w, "type", ts.c_str());
                ih_jw_kv_bool(w, "is_arg", lv.is_arg_var());
                ih_jw_obj_end(w);
            }
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_stack_frame(uint64_t ea_in, int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        scoped_decompiler_timeout_t guard(timeout_ms);
        hexrays_failure_t hf;
        cfuncptr_t cf = decompile_function(fei.start_ea, &hf);
        if (!cf) return fail_msg(err, format_hexrays_failure(hf));

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_kv_u64(w, "frame_size", (uint64_t)fei.get_frsize());
        ih_jw_key(w, "variables"); ih_jw_arr_begin(w);
        lvars_t *lvars = cf->get_lvars();
        if (lvars) {
            for (size_t i = 0; i < lvars->size(); i++) {
                lvar_t &lv = (*lvars)[i];
                qstring ts;
                lv.type().print(&ts);
                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "name", lv.name.c_str());
                ih_jw_kv_str(w, "type", ts.c_str());
                ih_jw_kv_bool(w, "is_arg", lv.is_arg_var());
                ih_jw_kv_bool(w, "is_stack", lv.is_stk_var());
                ih_jw_kv_u64(w, "width", (uint64_t)lv.width);
                ih_jw_obj_end(w);
            }
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_declare_stack(
    uint64_t ea_in, const char *old_name, const char *new_name,
    const char *type_str, int timeout_ms, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t fea = get_func_start((ea_t)ea_in);
        if (fea == BADADDR) return fail_cstr(err, "no function at address");
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        scoped_decompiler_timeout_t guard(timeout_ms);
        hexrays_failure_t hf;
        cfuncptr_t cf = decompile_function(fea, &hf);
        if (!cf) return fail_msg(err, format_hexrays_failure(hf));

        lvars_t *lvars = cf->get_lvars();
        if (!lvars) return fail_cstr(err, "No local variables");
        bool found = false;
        for (size_t i = 0; i < lvars->size(); i++) {
            if ((*lvars)[i].name == old_name) { found = true; break; }
        }
        if (!found) return fail_msg(err, std::string("Variable not found: ") + old_name);

        bool want_ren = new_name && *new_name;
        bool want_typ = type_str && *type_str;
        bool renamed = false, retyped = false, type_ok = false;
        std::string errmsg;
        tinfo_t tif;
        if (want_typ) {
            type_ok = parse_decl(&tif, nullptr, nullptr, type_str, PT_SIL | PT_SEMICOLON);
            if (!type_ok) {
                std::string named = std::string(type_str) + " __hive_tmp_decl;";
                type_ok = parse_decl(&tif, nullptr, nullptr, named.c_str(), PT_SIL | PT_SEMICOLON);
            }
            if (!type_ok) errmsg = "type parse failed";
        }
        if (want_ren && (!want_typ || type_ok)) {
            renamed = rename_lvar(fea, old_name, new_name);
            if (!renamed && errmsg.empty()) errmsg = "rename_lvar failed";
        }
        if (want_typ && type_ok) {
            const char *cur_name = (want_ren && renamed) ? new_name : old_name;
            lvar_saved_info_t lsi;
            if (!locate_lvar(&lsi.ll, fea, cur_name)) {
                if (errmsg.empty()) errmsg = "locate_lvar failed";
            } else {
                lsi.name = cur_name;
                lsi.type = tif;
                lsi.size = tif.get_size();
                retyped = modify_user_lvar_info(fea, MLI_NAME | MLI_TYPE, lsi);
                if (!retyped && errmsg.empty()) errmsg = "modify_user_lvar_info failed";
            }
        }
        bool success = (!want_ren || renamed) && (!want_typ || retyped);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fea);
        ih_jw_kv_str(w, "old_name", old_name);
        ih_jw_kv_bool(w, "renamed", renamed);
        ih_jw_kv_bool(w, "retyped", retyped);
        ih_jw_kv_bool(w, "success", success);
        if (!success && !errmsg.empty()) ih_jw_kv_str(w, "error", errmsg.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_delete_stack(uint64_t ea_in, const char *name, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t fea = get_func_start((ea_t)ea_in);
        if (fea == BADADDR) return fail_cstr(err, "no function at address");
        if (!hexrays_available()) return fail_cstr(err, "Hex-Rays decompiler is not available");
        bool ok = rename_lvar(fea, name, "");
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fea);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_bool(w, "reset", ok);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* Uses IDA 9.5 ::calc_switch_cases() first (handles sparse & indirect tables!). */
int ih_abi_switch_info(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        switch_info_t si;
        ea_t ea = find_switch(&si, (ea_t)ea_in);
        if (ea == BADADDR) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea_in);
            ih_jw_kv_bool(w, "is_switch", 0);
            ih_jw_obj_end(w);
            return 0;
        }

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)ea);
        ih_jw_kv_bool(w, "is_switch", 1);
        ih_jw_kv_ea(w, "start_ea", (uint64_t)si.startea);
        ih_jw_kv_ea(w, "jump_table", (uint64_t)si.jumps);
        ih_jw_kv_i64(w, "element_size", si.get_jtable_element_size());
        ih_jw_kv_i64(w, "cases", (int64_t)si.ncases);
        ih_jw_kv_i64(w, "table_entries", si.get_jtable_size());
        ih_jw_kv_i64(w, "lowest_case", (int64_t)si.get_lowcase());
        if (si.defjump == BADADDR) ih_jw_kv_null(w, "default_jump");
        else ih_jw_kv_ea(w, "default_jump", (uint64_t)si.defjump);
        ih_jw_kv_i64(w, "reg", si.regnum);
        ih_jw_kv_bool(w, "sparse", si.is_sparse());
        ih_jw_kv_bool(w, "indirect", si.is_indirect());

        casevec_t cases;
        eavec_t targets;
        bool used_sdk = ::calc_switch_cases(&cases, &targets, ea, si);
        ih_jw_kv_str(w, "decoder", used_sdk ? "calc_switch_cases" : "manual_fallback");
        ih_jw_key(w, "targets"); ih_jw_arr_begin(w);
        if (used_sdk && !targets.empty()) {
            size_t n = targets.size() < 4096 ? targets.size() : 4096;
            for (size_t i = 0; i < n; i++) {
                ea_t tgt = targets[i];
                bool mapped = tgt >= inf_get_min_ea() && tgt < inf_get_max_ea();
                std::string fn = mapped ? func_name_of(tgt) : std::string();
                ih_jw_obj_begin(w);
                ih_jw_kv_u64(w, "index", (uint64_t)i);
                ih_jw_kv_ea(w, "target", (uint64_t)tgt);
                ih_jw_kv_str_or_null(w, "func", fn.c_str());
                if (!mapped) ih_jw_kv_bool(w, "out_of_range", 1);
                if (i < cases.size()) {
                    ih_jw_key(w, "values"); ih_jw_arr_begin(w);
                    for (sval_t cv : cases[i]) ih_jw_i64(w, (int64_t)cv);
                    ih_jw_arr_end(w);
                }
                ih_jw_obj_end(w);
            }
        } else {
            int cnt = si.get_jtable_size();
            int esize = si.get_jtable_element_size();
            bool is_signed = (si.flags & SWI_SIGNED) != 0;
            for (int i = 0; si.jumps != BADADDR && i < cnt && i < 4096; i++) {
                ea_t slot = si.jumps + (ea_t)i * esize;
                ea_t tgt = decode_switch_target(si, slot, read_table_slot(slot, esize, is_signed));
                bool mapped = tgt >= inf_get_min_ea() && tgt < inf_get_max_ea();
                std::string fn = mapped ? func_name_of(tgt) : std::string();
                ih_jw_obj_begin(w);
                ih_jw_kv_i64(w, "index", i);
                ih_jw_kv_ea(w, "target", (uint64_t)tgt);
                ih_jw_kv_str_or_null(w, "func", fn.c_str());
                if (!mapped) ih_jw_kv_bool(w, "out_of_range", 1);
                ih_jw_obj_end(w);
            }
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

/* Multi-chunk try_blocks: iterates ALL ranges from get_func_ranges_ea. */
int ih_abi_try_blocks(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        rangeset_t ranges;
        get_func_ranges_ea(&ranges, fei.start_ea);
        if (ranges.empty()) ranges.add(fei.start_ea, fei.end_ea);

        std::set<std::pair<ea_t, ea_t>> seen;
        size_t count = 0;

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_key(w, "try_blocks"); ih_jw_arr_begin(w);
        for (const range_t &r : ranges) {
            tryblks_t tbv;
            get_tryblks(&tbv, r);
            for (size_t i = 0; i < tbv.size(); i++) {
                const tryblk_t &tb = tbv[i];
                ea_t t0 = tb.empty() ? BADADDR : tb.front().start_ea;
                ea_t t1 = tb.empty() ? BADADDR : tb.back().end_ea;
                if (!seen.insert({ t0, t1 }).second) continue;

                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "kind", tb.is_cpp() ? "cpp" : tb.is_seh() ? "seh" : "unknown");
                ih_jw_key(w, "try_ranges"); ih_jw_arr_begin(w);
                write_handler_ranges(w, tb, "try", nullptr);
                ih_jw_arr_end(w);
                ih_jw_key(w, "handlers"); ih_jw_arr_begin(w);
                if (tb.is_cpp()) {
                    const catchvec_t &cv = tb.cpp();
                    for (size_t j = 0; j < cv.size(); j++) {
                        int64_t tid = (int64_t)cv[j].type_id;
                        write_handler_ranges(w, cv[j], "catch", &tid);
                    }
                } else if (tb.is_seh()) {
                    write_handler_ranges(w, tb.seh(), "seh_handler", nullptr);
                    write_handler_ranges(w, tb.seh().filter, "seh_filter", nullptr);
                }
                ih_jw_arr_end(w);
                ih_jw_obj_end(w);
                count++;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_reg_value(
    uint64_t ea_in, const char *reg, int has_op, int operand,
    int max_depth, const char *kind, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        if (kind && strcmp(kind, "sp") == 0) {
            sval_t sp = 0;
            bool ok = find_sp_value(&sp, ea) > 0;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea_in);
            ih_jw_kv_str(w, "kind", "sp");
            ih_jw_kv_bool(w, "found", ok);
            if (ok) ih_jw_kv_i64(w, "sp_delta", (int64_t)sp);
            ih_jw_obj_end(w);
            return 0;
        }
        if (has_op) {
            insn_t insn;
            if (decode_insn(&insn, ea) <= 0 || operand < 0 || operand >= UA_MAXOP)
                return fail_cstr(err, "failed to decode instruction or invalid operand index");
            reg_value_info_t rvi;
            bool ok = find_op_value_info(&rvi, insn, insn.ops[operand], max_depth);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea_in);
            ih_jw_kv_i64(w, "operand", operand);
            ih_jw_kv_i64(w, "max_depth", max_depth);
            ih_jw_kv_bool(w, "found", ok);
            if (ok) emit_rvi(w, rvi);
            ih_jw_obj_end(w);
            return 0;
        }
        if (!reg || !*reg) return fail_cstr(err, "must specify 'reg' or 'operand'");
        int reg_id = -1;
        char *end = nullptr;
        long parsed = strtol(reg, &end, 0);
        if (end && end != reg && *end == '\0') {
            reg_id = (int)parsed;
        } else {
            reg_info_t ri;
            if (!parse_reg_name(&ri, reg))
                return fail_msg(err, std::string("unknown register: ") + reg);
            reg_id = ri.reg;
        }
        reg_value_info_t rvi;
        bool ok = find_reg_value_info(&rvi, ea, reg_id, max_depth);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_str(w, "reg", reg);
        ih_jw_kv_i64(w, "reg_id", reg_id);
        ih_jw_kv_i64(w, "max_depth", max_depth);
        ih_jw_kv_bool(w, "found", ok);
        if (ok) emit_rvi(w, rvi);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_problems(const char *kind, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        size_t count = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "problems"); ih_jw_arr_begin(w);
        for (const auto &p : kProblems) {
            if (kind && *kind && strcmp(kind, p.name) != 0) continue;
            ea_t cur = inf_get_min_ea();
            while (count < limit) {
                cur = get_problem(p.id, cur);
                if (cur == BADADDR) break;
                qstring desc;
                get_problem_desc(&desc, p.id, cur);
                ih_jw_obj_begin(w);
                ih_jw_kv_str(w, "kind", p.name);
                ih_jw_kv_ea(w, "ea", (uint64_t)cur);
                ih_jw_kv_str(w, "desc", desc.c_str());
                ih_jw_obj_end(w);
                count++;
                cur = cur + 1;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_fixups(int has_start, uint64_t start, int has_end, uint64_t end, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t s = has_start ? (ea_t)start : inf_get_min_ea();
        ea_t e = has_end ? (ea_t)end : inf_get_max_ea();
        size_t count = 0;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "fixups"); ih_jw_arr_begin(w);
        for (ea_t ea = get_first_fixup_ea(); ea != BADADDR && count < limit; ea = get_next_fixup_ea(ea)) {
            if (ea < s) continue;
            if (ea >= e) break;
            fixup_data_t fd;
            if (!get_fixup(&fd, ea)) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)ea);
            ih_jw_kv_str(w, "type", fixup_name(fd.get_type()));
            ih_jw_kv_ea(w, "target", (uint64_t)fd.off);
            ih_jw_kv_u64(w, "sel", (uint64_t)fd.sel);
            ih_jw_kv_i64(w, "displacement", (int64_t)fd.displacement);
            ih_jw_obj_end(w);
            count++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_seg_regs(uint64_t ea_in, const char *reg, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_key(w, "regs"); ih_jw_arr_begin(w);
        int first = PH.reg_first_sreg;
        int last = PH.reg_last_sreg;
        for (int r = first; r <= last; r++) {
            qstring rn;
            get_reg_name(&rn, r, inf_is_64bit() ? 8 : 4);
            if (reg && *reg && strcmp(rn.c_str(), reg) != 0) continue;
            sel_t val = get_sreg(ea, r);
            ih_jw_obj_begin(w);
            ih_jw_kv_i64(w, "reg", r);
            ih_jw_kv_str(w, "name", rn.c_str());
            if (val == BADSEL) ih_jw_kv_null(w, "value");
            else ih_jw_kv_u64(w, "value", (uint64_t)val);
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_signatures(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        int qty = get_idasgn_qty();
        ih_jw_obj_begin(w);
        ih_jw_kv_i64(w, "count", qty);
        ih_jw_kv_i64(w, "current", get_current_idasgn());
        ih_jw_key(w, "signatures"); ih_jw_arr_begin(w);
        for (int i = 0; i < qty; i++) {
            qstring name, optlibs;
            int32 matched = get_idasgn_desc(&name, &optlibs, i);
            ih_jw_obj_begin(w);
            ih_jw_kv_i64(w, "index", i);
            ih_jw_kv_str(w, "name", name.c_str());
            ih_jw_kv_str(w, "optlibs", optlibs.c_str());
            if (matched < 0) ih_jw_kv_null(w, "matched");
            else ih_jw_kv_i64(w, "matched", matched);
            ih_jw_kv_i64(w, "state", calc_idasgn_state(i));
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_apply_signature(const char *name, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        int rc = plan_to_apply_idasgn(name);
        if (rc == 0) return fail_msg(err, std::string("signature file not found or not applicable: ") + name);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_i64(w, "planned", rc);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_func_flags(uint64_t ea_in, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, GFI_NAME))
            return fail_cstr(err, "no function at address");
        uint64 flags = fei.get_flags();
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "name", fei.get_name());
        ih_jw_kv_u64(w, "raw", flags);
        ih_jw_key(w, "flags"); write_func_flags_array(w, flags);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_set_func_flag(uint64_t ea_in, const char *flag_name, int on, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, (ea_t)ea_in, 0))
            return fail_cstr(err, "no function at address");
        uint64 flag = 0;
        if (!find_func_flag_by_name(flag_name, &flag))
            return fail_msg(err, std::string("unknown function flag: ") + flag_name);
        if (!set_func_flag(fei.start_ea, flag, on != 0))
            return fail_msg(err, std::string("failed to change flag: ") + flag_name);
        func_entry_info_t updated;
        uint64 nf = get_func_entry_info(&updated, fei.start_ea, 0) ? updated.get_flags() : 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", (uint64_t)fei.start_ea);
        ih_jw_kv_str(w, "flag", flag_name);
        ih_jw_kv_bool(w, "on", on != 0);
        ih_jw_key(w, "flags"); write_func_flags_array(w, nf);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_offset(uint64_t ea_in, int operand, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t ea = (ea_t)ea_in;
        refinfo_t ri;
        if (!get_refinfo(&ri, ea, operand)) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea_in);
            ih_jw_kv_i64(w, "operand", operand);
            ih_jw_kv_bool(w, "is_offset", 0);
            ih_jw_obj_end(w);
            return 0;
        }
        ea_t target = ri.target;
        if (target == BADADDR) {
            insn_t insn;
            if (decode_insn(&insn, ea) > 0 && operand >= 0 && operand < UA_MAXOP) {
                const op_t &op = insn.ops[operand];
                ea_t computed = calc_target(ea, op.type == o_imm ? op.value : op.addr, ri);
                if (computed != BADADDR) target = computed;
            }
        }
        if (target == BADADDR) {
            xrefblk_t xb;
            for (bool ok = xb.first_from(ea, XREF_DATA); ok; ok = xb.next_from()) {
                if (!xb.iscode) { target = xb.to; break; }
            }
        }
        qstring nm;
        if (target != BADADDR) get_name(&nm, target);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_i64(w, "operand", operand);
        ih_jw_kv_bool(w, "is_offset", 1);
        ih_jw_kv_str(w, "type", reftype_name(ri.flags));
        ih_jw_kv_ea(w, "base", (uint64_t)ri.base);
        if (target == BADADDR) ih_jw_kv_null(w, "target");
        else ih_jw_kv_ea(w, "target", (uint64_t)target);
        ih_jw_kv_str_or_null(w, "name", nm.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_set_offset(
    uint64_t ea_in, int operand, const char *type_name,
    int has_base, uint64_t base_in, int has_target, uint64_t target_in,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uint32 rtype = 0;
        if (!parse_reftype(type_name, &rtype))
            return fail_msg(err, std::string("unknown reference type: ") + type_name);
        ea_t base = has_base ? (ea_t)base_in : 0;
        ea_t target = has_target ? (ea_t)target_in : BADADDR;
        if (!op_offset((ea_t)ea_in, operand, rtype, target, base))
            return fail_cstr(err, "failed to mark operand as offset");
        refinfo_t ri;
        bool has = get_refinfo(&ri, (ea_t)ea_in, operand);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_i64(w, "operand", operand);
        ih_jw_kv_str(w, "type", has ? reftype_name(ri.flags) : "unknown");
        ih_jw_kv_ea(w, "base", has ? (uint64_t)ri.base : (uint64_t)base);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_clear_offset(uint64_t ea_in, int operand, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        clr_op_type((ea_t)ea_in, operand);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea_in);
        ih_jw_kv_i64(w, "operand", operand);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_offset_candidates(uint64_t start_in, int has_end, uint64_t end_in, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t start = (ea_t)start_in;
        ea_t end = has_end ? (ea_t)end_in : inf_get_max_ea();
        size_t count = 0;
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "start", (uint64_t)start);
        ih_jw_kv_ea(w, "end", (uint64_t)end);
        ih_jw_key(w, "candidates"); ih_jw_arr_begin(w);
        for (ea_t ea = start; ea < end && ea != BADADDR && count < limit; ) {
            refinfo_t ri;
            if (!get_refinfo(&ri, ea, 0)) {
                ea_t target = can_be_off32(ea);
                if (target != BADADDR) {
                    qstring nm;
                    get_name(&nm, target);
                    ih_jw_obj_begin(w);
                    ih_jw_kv_ea(w, "ea", (uint64_t)ea);
                    ih_jw_kv_ea(w, "target", (uint64_t)target);
                    ih_jw_kv_str_or_null(w, "name", nm.c_str());
                    ih_jw_obj_end(w);
                    count++;
                }
            }
            ea_t nxt = next_head(ea, end);
            if (nxt == BADADDR || nxt <= ea) break;
            ea = nxt;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_netnode_list(const char *filter, int include_reserved, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        size_t count = 0;
        netnode n;
        ih_jw_obj_begin(w);
        ih_jw_key(w, "nodes"); ih_jw_arr_begin(w);
        for (bool ok = n.start(); ok && count < limit; ok = n.next()) {
            qstring nm;
            if (n.get_name(&nm) <= 0) continue;
            if (!include_reserved && is_reserved_node(nm.c_str())) continue;
            if (filter && *filter && !icontains(nm.c_str(), filter)) continue;
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "name", nm.c_str());
            ih_jw_kv_u64(w, "index", (uint64_t)(nodeidx_t)n);
            ih_jw_kv_bool(w, "reserved", is_reserved_node(nm.c_str()));
            if (const char *desc = well_known_node(nm.c_str()))
                ih_jw_kv_str(w, "known_as", desc);
            ih_jw_obj_end(w);
            count++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "returned", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_netnode_get(const char *name, size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        netnode n(name, strlen(name), false);
        if ((nodeidx_t)n == BADNODE)
            return fail_msg(err, std::string("no netnode named: ") + name);
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_u64(w, "index", (uint64_t)(nodeidx_t)n);
        ih_jw_kv_bool(w, "reserved", is_reserved_node(name));
        if (const char *desc = well_known_node(name))
            ih_jw_kv_str(w, "known_as", desc);
        if (n.value_exists()) {
            qstring v;
            if (n.valstr(&v) > 0) ih_jw_kv_str(w, "value", v.c_str());
            ih_jw_kv_u64(w, "value_long", (uint64_t)n.long_value());
        }
        size_t ac = 0;
        ih_jw_key(w, "alts"); ih_jw_arr_begin(w);
        for (nodeidx_t i = n.altfirst(); i != BADNODE && ac < limit; i = n.altnext(i), ac++) {
            ih_jw_obj_begin(w);
            ih_jw_kv_u64(w, "index", (uint64_t)i);
            ih_jw_kv_u64(w, "value", (uint64_t)n.altval(i));
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "alt_count", (uint64_t)ac);

        size_t sc = 0;
        ih_jw_key(w, "sups"); ih_jw_arr_begin(w);
        for (nodeidx_t i = n.supfirst(); i != BADNODE && sc < limit; i = n.supnext(i), sc++) {
            qstring s;
            n.supstr(&s, i);
            ih_jw_obj_begin(w);
            ih_jw_kv_u64(w, "index", (uint64_t)i);
            ih_jw_kv_str(w, "value", s.c_str());
            ih_jw_obj_end(w);
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "sup_count", (uint64_t)sc);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_netnode_set(
    const char *name, int has_val, const char *val,
    int has_alt, uint64_t idx, uint64_t alt, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (is_reserved_node(name))
            return fail_msg(err, std::string("reserved IDA netnode cannot be modified: ") + name);
        netnode n(name, strlen(name), true);
        if (has_val && val) {
            if (!n.set(val, strlen(val) + 1)) return fail_cstr(err, "failed to store netnode value");
        }
        if (has_alt) {
            if (!n.altset((nodeidx_t)idx, (nodeidx_t)alt)) return fail_cstr(err, "failed to store altval");
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_u64(w, "index", (uint64_t)(nodeidx_t)n);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_parser_config(const char *language, const char *parser, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (language && *language) {
            srclang_t lang;
            if (!parse_srclang(language, &lang))
                return fail_msg(err, std::string("unknown source language: ") + language);
            if (!select_parser_by_srclang(lang))
                return fail_msg(err, std::string("no parser available for: ") + language);
        } else if (parser && *parser) {
            if (!select_parser_by_name(parser))
                return fail_msg(err, std::string("no parser named: ") + parser);
        }
        qstring cur;
        get_selected_parser_name(&cur);
        ih_jw_obj_begin(w);
        ih_jw_kv_str_or_null(w, "parser", cur.c_str());
        ih_jw_key(w, "languages"); ih_jw_arr_begin(w);
        for (const auto &e : kLanguages) ih_jw_str(w, e.name);
        ih_jw_arr_end(w);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_undo_control(const char *action, const char *tag, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *act = (action && *action) ? action : "status";
        if (strcmp(act, "status") == 0) {
            qstring ul, rl;
            bool hu = get_undo_action_label(&ul);
            bool hr = get_redo_action_label(&rl);
            ih_jw_obj_begin(w);
            ih_jw_kv_bool(w, "can_undo", hu);
            ih_jw_kv_bool(w, "can_redo", hr);
            ih_jw_kv_str_or_null(w, "undo", hu ? ul.c_str() : nullptr);
            ih_jw_kv_str_or_null(w, "redo", hr ? rl.c_str() : nullptr);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(act, "point") == 0) {
            const char *t = (tag && *tag) ? tag : "ida-hive";
            if (!create_undo_point(reinterpret_cast<const uchar *>(t), strlen(t)))
                return fail_cstr(err, "failed to create undo point (undo may be disabled)");
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "tag", t);
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(act, "undo") == 0) {
            qstring lbl;
            if (!get_undo_action_label(&lbl)) return fail_cstr(err, "nothing to undo");
            if (!perform_undo()) return fail_cstr(err, "undo failed");
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "undone", lbl.c_str());
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_obj_end(w);
            return 0;
        }
        if (strcmp(act, "redo") == 0) {
            qstring lbl;
            if (!get_redo_action_label(&lbl)) return fail_cstr(err, "nothing to redo");
            if (!perform_redo()) return fail_cstr(err, "redo failed");
            ih_jw_obj_begin(w);
            ih_jw_kv_str(w, "redone", lbl.c_str());
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_obj_end(w);
            return 0;
        }
        return fail_msg(err, std::string("unknown undo action: ") + act);
    } IH_ABI_CATCH(err)
}

} // extern "C"
