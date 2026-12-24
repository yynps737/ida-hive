// Request-parameter accessors shared by every command handler.
//
// Handlers state their preconditions by calling these instead of re-deriving them:
// each throws std::runtime_error with a caller-facing message, which the dispatcher
// turns into an {"error"} reply.

#pragma once

#include <ida.hpp>
#include <funcs.hpp>
#include <lines.hpp>
#include <name.hpp>
#include <hexrays.hpp>

#include <string>
#include <stdexcept>
#include <nlohmann/json.hpp>

#include "ida_hive/util.hpp"

using json = nlohmann::json;


namespace ida_hive {

// IDA 9.5 checks both plugin load state and active license entitlement via
// is_decompiler_usable(). Only touch set_decompiler_timeout() after this
// returns true, because HEXDSP does not guard a null dispatcher pointer.
inline bool hexrays_available()
{
    if (!is_decompiler_usable())
    {
        init_hexrays_plugin();
        if (!is_decompiler_usable())
            return false;
    }

    static bool s_timeout_configured = false;
    if (!s_timeout_configured)
    {
        s_timeout_configured = true;
        int default_ms = 120000;
        qstring env_val;
        if (qgetenv("IDA_MCP_DECOMPILE_TIMEOUT_MS", &env_val) && !env_val.empty())
        {
            try
            {
                int parsed = std::stoi(env_val.c_str());
                if (parsed >= 0)
                    default_ms = parsed;
            }
            catch (...)
            {
                // Keep default timeout when env var is malformed.
            }
        }
        set_decompiler_timeout(default_ms);
    }
    return true;
}

// Temporarily overrides Hex-Rays' per-call decompilation timeout.
// Caller must already have verified hexrays_available() is true.
class scoped_decompiler_timeout_t
{
public:
    explicit scoped_decompiler_timeout_t(int timeout_ms)
        : active_(timeout_ms >= 0)
    {
        if (active_)
            prev_ = set_decompiler_timeout(timeout_ms);
    }

    ~scoped_decompiler_timeout_t()
    {
        if (active_)
            set_decompiler_timeout(prev_);
    }

    scoped_decompiler_timeout_t(const scoped_decompiler_timeout_t &) = delete;
    scoped_decompiler_timeout_t &operator=(const scoped_decompiler_timeout_t &) = delete;

private:
    bool active_;
    int  prev_ = 0;
};

inline int opt_decompile_timeout_ms(const json &params)
{
    if (!params.contains("timeout_ms") || params["timeout_ms"].is_null())
        return -1;
    const int64_t ms = params["timeout_ms"].get<int64_t>();
    if (ms < 0 || ms > 3600000)
        throw std::runtime_error("timeout_ms must be between 0 and 3600000");
    return (int)ms;
}

inline std::string format_hexrays_failure(
    const hexrays_failure_t &hf,
    const char *fallback = "decompilation failed")
{
    if (hf.code == MERR_TIMEOUT)
    {
        qstring d = hf.desc();
        if (d.empty())
            return "decompilation timed out (MERR_TIMEOUT)";
        return std::string("decompilation timed out (MERR_TIMEOUT): ") + d.c_str();
    }
    qstring d = hf.desc();
    return d.empty() ? std::string(fallback) : std::string(d.c_str());
}

inline std::string extract_pseudocode(cfunc_t &cfunc)
{
    const strvec_t &sv = cfunc.get_pseudocode();
    std::string out;
    for (size_t i = 0; i < sv.size(); i++)
    {
        qstring clean;
        tag_remove(&clean, sv[i].line);
        out += clean.c_str();
        out += "\n";
    }
    return out;
}

// Required address, accepting a hex string, an integer, or a symbol name.
inline ea_t require_ea(const json &params, const char *key = "ea")
{
    if (!params.contains(key))
        throw std::runtime_error(std::string("missing required parameter '") + key + "'");
    return parse_ea(params.at(key));
}

// Required address that must resolve to a function start address.
inline ea_t require_func_ea(const json &params, const char *key = "ea")
{
    ea_t ea = require_ea(params, key);
    ea_t start = get_func_start(ea);
    if (start == BADADDR)
        throw std::runtime_error("no function at " + ea_hex(ea));
    return start;
}

// Required address that must resolve to a function entry descriptor.
inline func_entry_info_t require_func(const json &params, const char *key = "ea", int gfi_flags = 0)
{
    ea_t ea = require_ea(params, key);
    func_entry_info_t fei;
    if (!get_func_entry_info(&fei, ea, gfi_flags))
        throw std::runtime_error("no function at " + ea_hex(ea));
    return fei;
}

inline std::string require_str(const json &params, const char *key)
{
    if (!params.contains(key) || !params.at(key).is_string())
        throw std::runtime_error(std::string("missing required string parameter '") + key + "'");
    return params.at(key).get<std::string>();
}

inline std::string opt_str(const json &params, const char *key, const char *dflt = "")
{
    return params.contains(key) && params.at(key).is_string()
         ? params.at(key).get<std::string>()
         : std::string(dflt);
}

// Result limits are clamped rather than rejected: an over-large request should
// return a capped page, not an error.
inline size_t opt_limit(const json &params, size_t dflt, size_t cap = 10000)
{
    size_t v = params.value("limit", dflt);
    return v > cap ? cap : v;
}

inline size_t opt_size(const json &params, const char *key, size_t dflt)
{
    return params.value(key, dflt);
}

// The decompiler is optional at runtime, so every tool that needs it must say so
// before touching a cfunc_t.
inline cfuncptr_t require_decompiled(ea_t func_ea, int timeout_ms = -1)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler is not available");

    scoped_decompiler_timeout_t timeout_guard(timeout_ms);
    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_function(func_ea, &hf);
    if (cfunc == nullptr)
        throw std::runtime_error(format_hexrays_failure(hf));
    return cfunc;
}

// Function name as a std::string, empty when the address has none.
inline std::string func_name_of(ea_t ea)
{
    qstring nm;
    get_func_name(&nm, ea);
    return nm.empty() ? std::string() : std::string(nm.c_str());
}

}  // namespace ida_hive
