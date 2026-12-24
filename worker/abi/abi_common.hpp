/* Shared internal helpers for the minimal extern "C" IDA Pro 9.5 ABI bridge.
 *
 * Notice the include order: ih_ida_abi.h (which pulls standard C headers)
 * MUST come strictly BEFORE <ida.hpp>/<pro.h>, because pro.h macro-redefines
 * snprintf, fprintf, stderr, etc. */

#pragma once

#include "ih_ida_abi.h"
#include "ih_kernels.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif

#include <ida.hpp>
#include <idp.hpp>
#include <kernwin.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <entry.hpp>
#include <bytes.hpp>
#include <range.hpp>
#include <xref.hpp>
#include <nalt.hpp>
#include <strlist.hpp>
#include <typeinf.hpp>
#include <hexrays.hpp>
#include <idalib.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

static_assert(IDA_SDK_VERSION >= 950, "ida-hive v3.0 requires IDA SDK 9.5 or newer");

namespace ih_abi {

extern std::string g_original_input;
extern std::string g_db_dir;

inline int fail_msg(ih_err_t *err, const std::string &msg)
{
    if (err) {
        qstrncpy(err->msg, msg.c_str(), sizeof(err->msg));
    }
    return -1;
}

inline int fail_cstr(ih_err_t *err, const char *msg)
{
    if (err) {
        qstrncpy(err->msg, msg ? msg : "error", sizeof(err->msg));
    }
    return -1;
}

inline bool icontains(const char *hay, const char *needle)
{
    if (!needle || !*needle) return true;
    if (!hay) return false;
    return ih_asm_find_substr_ci(hay, strlen(hay), needle, strlen(needle)) >= 0;
}

inline bool contains_sub(const char *hay, const char *needle)
{
    if (!needle || !*needle) return true;
    if (!hay) return false;
    return strstr(hay, needle) != nullptr;
}

inline bool has_idb_ext(const std::string &p)
{
    return ih_has_idb_ext(p.c_str()) != 0;
}

inline bool has_db_ext(const std::string &p)
{
    return ih_has_db_ext(p.c_str()) != 0;
}

inline std::string ida_version_str()
{
    int maj = 0, min = 0, bld = 0;
    if (!get_library_version(maj, min, bld))
        return std::string();
    char buf[64];
    qsnprintf(buf, sizeof(buf), "%d.%d.%d", maj, min, bld);
    return buf;
}

inline std::string func_name_of(ea_t ea)
{
    qstring nm;
    get_func_name(&nm, ea);
    return nm.empty() ? std::string() : std::string(nm.c_str());
}

inline size_t true_func_size(ea_t start_ea)
{
    asize_t sz = calc_func_size_ea(start_ea);
    return sz != BADSIZE ? (size_t)sz : 0;
}

inline void ensure_strlist()
{
    if (get_strlist_qty() == 0)
        build_strlist();
}

inline std::string synth_provider_label(uchar pid)
{
    if (pid == SYNTHSTR_PROVIDER_DECOMPILER) return "decompiler";
    if (pid == SYNTHSTR_PROVIDER_SWIFT) return "swift";
    const char *name = synth_string_provider_name(pid);
    if (name && *name) return name;
    return "custom_" + std::to_string((int)pid);
}

inline bool is_synth_entry(const string_info_ex_t &si)
{
    return is_synth_strtype(si.type) && !si.synthetic_string.empty();
}

inline qstring strlist_text(const string_info_ex_t &si)
{
    if (is_synth_entry(si)) return si.synthetic_string;
    qstring raw;
    get_strlit_contents(&raw, si.ea, si.length, si.type);
    return raw;
}

inline size_t read_available(uint8_t *buf, size_t size, ea_t ea)
{
    const ssize_t got = get_bytes(buf, size, ea);
    return got > 0 ? (size_t)got : 0;
}

/* Tiered symbol resolver matching v2.0.0 semantics. */
inline ea_t resolve_name_ea_impl(const char *s_raw)
{
    if (!s_raw || !*s_raw) return BADADDR;
    std::string s(s_raw);

    ea_t e = get_name_ea(BADADDR, s.c_str());
    if (e != BADADDR) return e;

    auto matches_decorated = [&s](const char *name) -> bool {
        if (!name) return false;
        std::string cur = name;
        if (cur == s) return true;
        static const char *const pfx[] = { "__GI_", "__libc_", "__", "_" };
        bool stripped = true;
        while (stripped) {
            stripped = false;
            for (const char *p : pfx) {
                size_t plen = qstrlen(p);
                if (cur.size() > plen && cur.compare(0, plen, p) == 0) {
                    cur.erase(0, plen);
                    if (cur == s) return true;
                    stripped = true;
                    break;
                }
            }
        }
        return false;
    };

    size_t n = get_nlist_size();
    ea_t decorated_hit = BADADDR;
    for (size_t i = 0; i < n; i++) {
        ea_t a = get_nlist_ea(i);
        const char *nm = get_nlist_name(i);
        if (nm && s == nm) return a;
        qstring sn = get_short_name(a);
        if (!sn.empty() && s == sn.c_str()) return a;
        if (decorated_hit == BADADDR && matches_decorated(nm))
            decorated_hit = a;
    }

    size_t eq = get_entry_qty();
    for (size_t i = 0; i < eq; i++) {
        uval_t ord = get_entry_ordinal(i);
        qstring en;
        if (get_entry_name(&en, ord) > 0 && !en.empty() && s == en.c_str()) {
            ea_t a = get_entry(ord);
            if (a != BADADDR) return a;
        }
    }

    return decorated_hit;
}

/* IMPORTANT: set_decompiler_timeout() crashes on null get_hexdsp()!
 * ONLY call after is_decompiler_usable() returns true. */
inline bool hexrays_available()
{
    if (!is_decompiler_usable()) {
        init_hexrays_plugin();
        if (!is_decompiler_usable())
            return false;
    }
    static bool s_configured = false;
    if (!s_configured) {
        s_configured = true;
        int default_ms = 120000;
        qstring env_val;
        if (qgetenv("IDA_MCP_DECOMPILE_TIMEOUT_MS", &env_val) && !env_val.empty()) {
            try {
                int parsed = std::stoi(env_val.c_str());
                if (parsed >= 0) default_ms = parsed;
            } catch (...) {}
        }
        set_decompiler_timeout(default_ms);
    }
    return true;
}

class scoped_decompiler_timeout_t {
public:
    explicit scoped_decompiler_timeout_t(int timeout_ms)
        : active_(timeout_ms >= 0)
    {
        if (active_) prev_ = set_decompiler_timeout(timeout_ms);
    }
    ~scoped_decompiler_timeout_t()
    {
        if (active_) set_decompiler_timeout(prev_);
    }
    scoped_decompiler_timeout_t(const scoped_decompiler_timeout_t &) = delete;
    scoped_decompiler_timeout_t &operator=(const scoped_decompiler_timeout_t &) = delete;
private:
    bool active_;
    int prev_ = 0;
};

inline std::string format_hexrays_failure(const hexrays_failure_t &hf, const char *fallback = "decompilation failed")
{
    qstring d = hf.desc();
    if (hf.code == MERR_TIMEOUT) {
        if (d.empty()) return "decompilation timed out (MERR_TIMEOUT)";
        return std::string("decompilation timed out (MERR_TIMEOUT): ") + d.c_str();
    }
    return d.empty() ? std::string(fallback) : std::string(d.c_str());
}

inline std::string extract_pseudocode(cfunc_t &cfunc)
{
    const strvec_t &sv = cfunc.get_pseudocode();
    std::string out;
    out.reserve(sv.size() * 48);
    for (size_t i = 0; i < sv.size(); i++) {
        qstring clean;
        tag_remove(&clean, sv[i].line);
        out += clean.c_str();
        out += '\n';
    }
    return out;
}

inline bool apply_type_string(ea_t ea, const char *type_str, bool quoted_names)
{
    if (!type_str) return false;
    std::string cdecl_str(type_str);
    size_t last = cdecl_str.find_last_not_of(" \t\r\n");
    if (last == std::string::npos || cdecl_str[last] != ';')
        cdecl_str += ';';

    bool ok = false;
    if (!quoted_names)
        ok = apply_cdecl(nullptr, ea, cdecl_str.c_str());
    if (!ok) {
        tinfo_t tif;
        const int pt_flags = PT_SIL | (quoted_names ? PT_QUOTED_NAMES : 0);
        if (parse_decl(&tif, nullptr, nullptr, type_str, pt_flags))
            ok = apply_tinfo(ea, tif, TINFO_DEFINITE);
    }
    return ok;
}

struct call_edge_t {
    ea_t callee_ea;
    bool via_jump;
};

inline bool is_branch_xref(const xrefblk_t &xb, bool *is_jump)
{
    bool call = xb.type == fl_CN || xb.type == fl_CF;
    bool jump = xb.type == fl_JN || xb.type == fl_JF;
    *is_jump = jump;
    return call || jump;
}

inline std::vector<call_edge_t> collect_callees(ea_t func_ea)
{
    std::vector<call_edge_t> out;
    std::set<ea_t> seen;
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, func_ea) == BADADDR)
        return out;
    for (const range_t &r : ranges) {
        for (ea_t curr = r.start_ea; curr < r.end_ea && curr != BADADDR; curr = next_head(curr, r.end_ea)) {
            xrefblk_t xb;
            for (bool ok = xb.first_from(curr, XREF_ALL); ok; ok = xb.next_from()) {
                if (!xb.iscode) continue;
                bool is_jump = false;
                if (!is_branch_xref(xb, &is_jump)) continue;
                ea_t callee_start = get_func_start(xb.to);
                if (callee_start == BADADDR) continue;
                if (is_jump && xb.to != callee_start) continue;
                if (seen.insert(callee_start).second)
                    out.push_back({ callee_start, is_jump });
            }
        }
    }
    return out;
}

struct string_ref_t {
    ea_t ea;
    std::string text;
};

inline std::vector<string_ref_t> collect_string_refs(ea_t func_ea, size_t limit)
{
    std::vector<string_ref_t> out;
    std::set<ea_t> seen;
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, func_ea) == BADADDR)
        return out;
    for (const range_t &r : ranges) {
        for (ea_t curr = r.start_ea; curr < r.end_ea && curr != BADADDR && out.size() < limit;
             curr = next_head(curr, r.end_ea)) {
            xrefblk_t xb;
            for (bool ok = xb.first_from(curr, XREF_ALL); ok && out.size() < limit; ok = xb.next_from()) {
                if (xb.iscode) continue;
                size_t len = get_max_strlit_length(xb.to, STRTYPE_C);
                if (len <= 2 || !seen.insert(xb.to).second) continue;
                std::vector<uint8_t> buf(len + 1, 0);
                get_bytes(buf.data(), len, xb.to);
                out.push_back({ xb.to, std::string(reinterpret_cast<char *>(buf.data())) });
            }
        }
    }
    return out;
}

inline int count_callers(ea_t ea)
{
    int n = 0;
    xrefblk_t xb;
    for (bool ok = xb.first_to(ea, XREF_ALL); ok; ok = xb.next_to())
        if (xb.iscode) n++;
    return n;
}

inline void write_func_flags_array(ih_jw_t *w, uint64 flags)
{
    static const struct { uint64 bit; const char *name; } kFlags[] = {
        { FUNC_NORET,         "noret"         },
        { FUNC_FAR,           "far"           },
        { FUNC_LIB,           "library"       },
        { FUNC_STATICDEF,     "static"        },
        { FUNC_FRAME,         "frame"         },
        { FUNC_USERFAR,       "userfar"       },
        { FUNC_HIDDEN,        "hidden"        },
        { FUNC_THUNK,         "thunk"         },
        { FUNC_BOTTOMBP,      "bottombp"      },
        { FUNC_NORET_PENDING, "noret_pending" },
        { FUNC_SP_READY,      "sp_ready"      },
        { FUNC_FUZZY_SP,      "fuzzy_sp"      },
        { FUNC_PURGED_OK,     "purged_ok"     },
        { FUNC_TAIL,          "tail"          },
        { FUNC_LUMINA,        "lumina"        },
        { FUNC_OUTLINE,       "outline"       },
        { FUNC_REANALYZE,     "reanalyze"     },
        { FUNC_UNWIND,        "unwind"        },
        { FUNC_CATCH,         "catch"         },
        { FUNC_OVERSIZED,     "oversized"     },
    };
    ih_jw_arr_begin(w);
    for (const auto &f : kFlags) {
        if ((flags & f.bit) != 0) ih_jw_str(w, f.name);
    }
    ih_jw_arr_end(w);
}

inline bool find_func_flag_by_name(const char *s, uint64 *out_flag)
{
    static const struct { uint64 bit; const char *name; } kFlags[] = {
        { FUNC_NORET,         "noret"         },
        { FUNC_FAR,           "far"           },
        { FUNC_LIB,           "library"       },
        { FUNC_STATICDEF,     "static"        },
        { FUNC_FRAME,         "frame"         },
        { FUNC_USERFAR,       "userfar"       },
        { FUNC_HIDDEN,        "hidden"        },
        { FUNC_THUNK,         "thunk"         },
        { FUNC_BOTTOMBP,      "bottombp"      },
        { FUNC_NORET_PENDING, "noret_pending" },
        { FUNC_SP_READY,      "sp_ready"      },
        { FUNC_FUZZY_SP,      "fuzzy_sp"      },
        { FUNC_PURGED_OK,     "purged_ok"     },
        { FUNC_TAIL,          "tail"          },
        { FUNC_LUMINA,        "lumina"        },
        { FUNC_OUTLINE,       "outline"       },
        { FUNC_REANALYZE,     "reanalyze"     },
        { FUNC_UNWIND,        "unwind"        },
        { FUNC_CATCH,         "catch"         },
        { FUNC_OVERSIZED,     "oversized"     },
    };
    for (const auto &f : kFlags) {
        if (strcmp(s, f.name) == 0) { *out_flag = f.bit; return true; }
    }
    return false;
}

} // namespace ih_abi

#define IH_ABI_TRY try
#define IH_ABI_CATCH(err) \
    catch (const qexit_exc_t &ex) { return ih_abi::fail_msg((err), std::string("IDA exit requested: ") + std::to_string(ex.code)); } \
    catch (const std::exception &ex) { return ih_abi::fail_cstr((err), ex.what()); } \
    catch (...) { return ih_abi::fail_cstr((err), "unexpected C++ exception in IDA ABI bridge"); }
