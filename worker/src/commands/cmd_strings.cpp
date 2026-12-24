#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <bytes.hpp>
#include <strlist.hpp>
#include <nalt.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

// IDA 9.5 generalizes decompiler-recovered strings into synthetic strings stored
// in the database and surfaced via STRTYPE_SYNTH + provider ID. Such entries hold
// no raw string bytes at their address: the text lives in synthetic_string.

std::string strtype_name(int type)
{
    if (is_synth_strtype(type))
        return synth_provider_label(get_synth_provider_id(type));
    switch (get_str_type_code(type))
    {
        case STRTYPE_C:      return "c";
        case STRTYPE_C_16:   return "utf16";
        case STRTYPE_C_32:   return "utf32";
        case STRTYPE_PASCAL: return "pascal";
        case STRTYPE_LEN2:   return "len2";
        case STRTYPE_LEN4:   return "len4";
        default:             return "other";
    }
}

// The string list is built on demand; an empty list usually means it was never
// requested rather than that the binary has no strings.
void ensure_strlist()
{
    if (get_strlist_qty() == 0)
        build_strlist();
}

json ea_list_json(const eavec_t &eas)
{
    json out = json::array();
    for (ea_t a : eas)
        out.push_back(ea_hex(a));
    return out;
}

json serialize_synth_string(const synth_string_t &s)
{
    return {
        { "ea",       ea_hex(s.ea) },
        { "text",     s.text.c_str() },
        { "provider", synth_provider_label(s.provider) },
        { "flags",    s.flags },
        { "uses",     ea_list_json(s.uses) },
        { "parts",    ea_list_json(s.parts) },
    };
}

// Every string with both its raw contents and synthetic strings.
json cmd_strings(const json &params)
{
    const size_t limit     = opt_limit(params, 200);
    const size_t offset    = opt_size(params, "offset", 0);
    const size_t min_len   = opt_size(params, "min_length", 4);
    const std::string filt = opt_str(params, "filter");

    ensure_strlist();

    const size_t total = get_strlist_qty();
    json items = json::array();
    size_t scanned = 0;

    for (size_t i = 0; i < total && items.size() < limit; i++)
    {
        string_info_ex_t si;
        if (!get_strlist_item_ex(&si, i))
            continue;
        if ((size_t)si.length < min_len)
            continue;

        const qstring text = strlist_entry_text(si);
        if (!filt.empty() && qstrstr(text.c_str(), filt.c_str()) == nullptr)
            continue;

        if (scanned++ < offset)
            continue;

        const bool is_synth = is_synthetic_strlist_entry(si);
        const uchar pid = is_synth ? get_synth_provider_id(si.type) : SYNTHSTR_PROVIDER_NONE;

        json item = {
            { "ea",              ea_hex(si.ea) },
            { "length",          si.length },
            { "type",            strtype_name(si.type) },
            { "text",            text.c_str() },
            { "from_decompiler", is_synth && pid == SYNTHSTR_PROVIDER_DECOMPILER },
            { "synthetic",       is_synth },
        };
        if (is_synth)
            item["provider"] = synth_provider_label(pid);
        items.push_back(item);
    }

    return {
        { "total",    (uint64)total },
        { "returned", (int)items.size() },
        { "strings",  items },
    };
}

// Only strings reconstructed by the decompiler provider (lazy until functions
// are decompiled).
json cmd_strings_decompiled(const json &params)
{
    const size_t limit = opt_limit(params, 100);

    ensure_strlist();

    const size_t total = get_strlist_qty();
    json items = json::array();

    for (size_t i = 0; i < total && items.size() < limit; i++)
    {
        string_info_ex_t si;
        if (!get_strlist_item_ex(&si, i) || !is_synthetic_strlist_entry(si))
            continue;
        if (get_synth_provider_id(si.type) != SYNTHSTR_PROVIDER_DECOMPILER)
            continue;

        items.push_back({
            { "ea",   ea_hex(si.ea) },
            { "text", si.synthetic_string.c_str() },
        });
    }

    return {
        { "count",   (int)items.size() },
        { "strings", items },
        { "note",    "populated lazily; decompile the functions of interest first" },
    };
}

// Queries IDA 9.5's synthetic string store across all providers (decompiler,
// Swift, or custom providers), including instruction relations (uses/parts).
json cmd_strings_synthetic(const json &params)
{
    const size_t limit = opt_limit(params, 100);
    const std::string provider_filter = opt_str(params, "provider");
    const bool related = params.value("related", false);

    auto matches_provider = [&provider_filter](uchar pid) -> bool {
        if (provider_filter.empty())
            return true;
        return synth_provider_label(pid) == provider_filter;
    };

    json items = json::array();

    if (params.contains("ea") && !params["ea"].is_null())
    {
        const ea_t ea = require_ea(params, "ea");
        synth_strings_t ss;
        if (related)
            synth_string_get_related(&ss, ea, SYNTHREL_ALL);
        else
            synth_string_get(&ss, ea);

        for (const synth_string_t &s : ss)
        {
            if (items.size() >= limit)
                break;
            if (!matches_provider(s.provider))
                continue;
            items.push_back(serialize_synth_string(s));
        }

        return {
            { "mode",    related ? "related" : "ea" },
            { "ea",      ea_hex(ea) },
            { "count",   (int)items.size() },
            { "strings", items },
        };
    }

    if (params.contains("start") || params.contains("end"))
    {
        const ea_t start = params.contains("start") && !params["start"].is_null()
            ? require_ea(params, "start")
            : inf_get_min_ea();
        const ea_t end = params.contains("end") && !params["end"].is_null()
            ? require_ea(params, "end")
            : inf_get_max_ea();

        synth_strings_t ss;
        synth_string_get_range(&ss, start, end);

        for (const synth_string_t &s : ss)
        {
            if (items.size() >= limit)
                break;
            if (!matches_provider(s.provider))
                continue;
            items.push_back(serialize_synth_string(s));
        }

        return {
            { "mode",    "range" },
            { "start",   ea_hex(start) },
            { "end",     ea_hex(end) },
            { "count",   (int)items.size() },
            { "strings", items },
        };
    }

    ensure_strlist();
    const size_t total = get_strlist_qty();
    for (size_t i = 0; i < total && items.size() < limit; i++)
    {
        string_info_ex_t si;
        if (!get_strlist_item_ex(&si, i) || !is_synthetic_strlist_entry(si))
            continue;

        const uchar pid = get_synth_provider_id(si.type);
        if (!matches_provider(pid))
            continue;

        synth_strings_t ss;
        if (synth_string_get(&ss, si.ea))
        {
            bool emitted = false;
            for (const synth_string_t &s : ss)
            {
                if (s.provider == pid && s.text == si.synthetic_string)
                {
                    items.push_back(serialize_synth_string(s));
                    emitted = true;
                    break;
                }
            }
            if (emitted)
                continue;
        }

        items.push_back({
            { "ea",       ea_hex(si.ea) },
            { "text",     si.synthetic_string.c_str() },
            { "provider", synth_provider_label(pid) },
            { "flags",    0 },
            { "uses",     json::array() },
            { "parts",    json::array() },
        });
    }

    return {
        { "mode",    "all" },
        { "count",   (int)items.size() },
        { "strings", items },
    };
}

// Forces a rebuild, which the caller needs after patching or defining new data.
json cmd_strings_rebuild(const json &)
{
    clear_strlist();
    build_strlist();
    return { { "count", (uint64)get_strlist_qty() } };
}

const command_entry_t kCommands[] = {
    { "strings",            cmd_strings            },
    { "strings_decompiled", cmd_strings_decompiled },
    { "strings_synthetic",  cmd_strings_synthetic  },
    { "strings_rebuild",    cmd_strings_rebuild    },
};

}  // namespace

void register_string_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
