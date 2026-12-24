// The IDA SDK macro-redefines snprintf/fprintf/stderr, so these helpers wrap the
// q-prefixed SDK equivalents instead.

#pragma once

#include <ida.hpp>
#include <pro.h>
#include <name.hpp>
#include <entry.hpp>
#include <bytes.hpp>
#include <idalib.hpp>
#include <nalt.hpp>
#include <strlist.hpp>

#include <string>
#include <stdexcept>
#include <nlohmann/json.hpp>

static_assert(IDA_SDK_VERSION >= 950, "ida-hive 2.0 requires IDA SDK 9.5 or newer");

using json = nlohmann::json;


namespace ida_hive {
// The launch path, and the default save target. The live database is usually a
// private copy in a temp dir, not the path the caller gave. Defined in main.cpp.
extern std::string g_original_input;

// This worker's private database directory, empty for in-place manual runs.
// Defined in main.cpp.
extern std::string g_db_dir;

// Selects database over raw-binary handling. The comparison is case-insensitive so
// an uppercase .I64 is not mistaken for a raw binary.
inline bool has_db_extension(const std::string& p)
{
    if (p.size() < 4) return false;
    std::string e = p.substr(p.size() - 4);
    for (char& c : e) if (c >= 'A' && c <= 'Z') c += 32;
    return e == ".i64" || e == ".idb";
}

inline bool has_idb_extension(const std::string& p)
{
    if (p.size() < 4) return false;
    std::string e = p.substr(p.size() - 4);
    for (char& c : e) if (c >= 'A' && c <= 'Z') c += 32;
    return e == ".idb";
}

inline std::string ida_library_version_str()
{
    int maj = 0, min = 0, bld = 0;
    if (!get_library_version(maj, min, bld))
        return std::string();
    char buf[64];
    qsnprintf(buf, sizeof(buf), "%d.%d.%d", maj, min, bld);
    return buf;
}

inline std::string synth_provider_label(uchar provider_id)
{
    if (provider_id == SYNTHSTR_PROVIDER_DECOMPILER)
        return "decompiler";
    if (provider_id == SYNTHSTR_PROVIDER_SWIFT)
        return "swift";
    const char* name = synth_string_provider_name(provider_id);
    if (name != nullptr && *name != '\0')
        return name;
    return "custom_" + std::to_string((int)provider_id);
}

inline bool is_synthetic_strlist_entry(const string_info_ex_t& si)
{
    return is_synth_strtype(si.type) && !si.synthetic_string.empty();
}

inline qstring strlist_entry_text(const string_info_ex_t& si)
{
    if (is_synthetic_strlist_entry(si))
        return si.synthetic_string;
    qstring raw;
    get_strlit_contents(&raw, si.ea, si.length, si.type);
    return raw;
}

inline std::string ea_hex(ea_t ea)
{
    char buf[32];
    qsnprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)ea);
    return buf;
}

// Reads up to size bytes, returning how many carried a value.
//
// get_bytes stops at the first byte the database holds no value for — an
// uninitialized .bss hole, most often — and returns the count it managed. Whatever
// the buffer held beyond that point stays there, so a zero-filled buffer makes "no
// data" read exactly like a stored zero. Callers must honour the count.
inline size_t read_available(uint8_t* buf, size_t size, ea_t ea)
{
    const ssize_t got = get_bytes(buf, size, ea);
    return got > 0 ? (size_t)got : 0;
}

inline std::string to_hex(const uint8_t* buf, size_t n)
{
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; i++)
    {
        char h[4];
        qsnprintf(h, sizeof(h), "%02X", buf[i]);
        out += h;
    }
    return out;
}

// stderr only; stdout carries the protocol.
#define LOG(fmt, ...) qeprintf("[worker] " fmt "\n", ##__VA_ARGS__)

// Resolves a symbol name, matching lookup_func's tiers so decompile(ea="malloc")
// works wherever lookup_func("malloc") does. Returns BADADDR on no match.
//
// The tiers are tried in the order below, strongest first. Many libc names are
// reachable only through a weaker one: the address at 'malloc' may carry the
// primary name '__libc_malloc', and an alias like 'printf' may be registered
// nowhere.
inline ea_t resolve_name_ea(const std::string& s)
{
    // Primary/registered name.
    ea_t e = get_name_ea(BADADDR, s.c_str());
    if (e != BADADDR)
        return e;

    // glibc stacks decorations arbitrarily (free -> __libc_free -> __GI___libc_free),
    // so the combinations cannot be enumerated. Peeling instead terminates on any depth.
    auto matches_decorated = [&s](const char* name) -> bool {
        if (name == nullptr) return false;
        std::string cur = name;
        if (cur == s) return true;
        static const char* const pfx[] = { "__GI_", "__libc_", "__", "_" };
        bool stripped = true;
        while (stripped)
        {
            stripped = false;
            for (const char* p : pfx)
            {
                size_t plen = qstrlen(p);
                if (cur.size() > plen && cur.compare(0, plen, p) == 0)
                {
                    cur.erase(0, plen);
                    if (cur == s) return true;
                    stripped = true;
                    break;
                }
            }
        }
        return false;
    };

    // Name list, exact on the raw or demangled name. A decoration-stripped hit is
    // only remembered here, never returned, so an exact match later still wins.
    size_t n = get_nlist_size();
    ea_t decorated_hit = BADADDR;
    for (size_t i = 0; i < n; i++)
    {
        ea_t a = get_nlist_ea(i);
        const char* nm = get_nlist_name(i);
        if (nm != nullptr && s == nm)
            return a;
        qstring sn = get_short_name(a);
        if (!sn.empty() && s == sn.c_str())
            return a;
        if (decorated_hit == BADADDR && matches_decorated(nm))
            decorated_hit = a;
    }

    // Entry-point table, exact on the export name.
    size_t eq = get_entry_qty();
    for (size_t i = 0; i < eq; i++)
    {
        uval_t ord = get_entry_ordinal(i);
        qstring en;
        if (get_entry_name(&en, ord) > 0 && !en.empty() && s == en.c_str())
        {
            ea_t a = get_entry(ord);
            if (a != BADADDR)
                return a;
        }
    }

    // Weakest tier: the decoration-stripped hit held back above.
    if (decorated_hit != BADADDR)
        return decorated_hit;

    return BADADDR;
}

// Accepts an integer, a numeric string, or a symbol name.
inline ea_t parse_ea(const json& val)
{
    if (val.is_string())
    {
        std::string s = val.get<std::string>();
        try
        {
            // Base 0: "0x" reads as hex, a leading "0" as octal, otherwise decimal.
            return (ea_t)std::stoull(s, nullptr, 0);
        }
        catch (...)
        {
            ea_t e = resolve_name_ea(s);
            if (e == BADADDR)
                throw std::runtime_error("Could not resolve '" + s + "' as an address or name");
            return e;
        }
    }
    return (ea_t)val.get<uint64_t>();
}

}  // namespace ida_hive
