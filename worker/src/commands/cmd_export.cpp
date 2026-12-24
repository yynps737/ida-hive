#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <kernwin.hpp>
#include <lines.hpp>
#include <funcs.hpp>
#include <typeinf.hpp>
#include <hexrays.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

constexpr size_t kMaxInlineBytes = 512 * 1024;

uint32 parse_format_flags(const std::string &format, bool links)
{
    uint32 flags = 0;
    if (format == "plain")
        flags = LLFMT_PLAIN;
    else if (format == "tagged")
        flags = LLFMT_TAGGED;
    else if (format == "html_inline")
        flags = LLFMT_HTML_INLINE;
    else if (format == "html_classes")
        flags = LLFMT_HTML_CLASSES;
    else
        throw std::runtime_error(
            "format must be 'plain', 'tagged', 'html_inline', or 'html_classes', got '" + format + "'");

    if (links)
        flags |= LLF_LINKS;
    return flags;
}

uint32 resolve_type_ordinal(const json &params)
{
    if (params.contains("ordinal") && !params["ordinal"].is_null())
        return params["ordinal"].get<uint32>();

    if (params.contains("name") && !params["name"].is_null())
    {
        const std::string name = params["name"].get<std::string>();
        tinfo_t tif;
        if (!tif.get_named_type(nullptr, name.c_str()))
            throw std::runtime_error("type not found: " + name);
        const uint32 ord = tif.get_ordinal();
        if (ord == 0)
            throw std::runtime_error("type has no local ordinal: " + name);
        return ord;
    }

    throw std::runtime_error("kind 'type' requires 'ordinal' or 'name'");
}

json cmd_export_listing(const json &params)
{
    const std::string kind = opt_str(params, "kind", "function");
    const std::string format = opt_str(params, "format", "plain");
    const bool links = params.value("links", false);
    const bool expand = params.value("expand", false);
    const uint32 flags = parse_format_flags(format, links);

    export_listing_t cfg;
    if (params.contains("title") && !params["title"].is_null())
        cfg.title = params["title"].get<std::string>().c_str();

    // Retain cfuncptr_t owners alive? add_pseudocode copies strvec_t, so no lifetime issue.
    auto collect_eas = [&params]() -> std::vector<ea_t> {
        std::vector<ea_t> out;
        if (params.contains("addresses") && params["addresses"].is_array())
        {
            for (const auto &v : params["addresses"])
                out.push_back(parse_ea(v));
        }
        else
        {
            out.push_back(require_ea(params, "ea"));
        }
        return out;
    };

    if (kind == "function")
    {
        for (ea_t ea : collect_eas())
        {
            if (!cfg.add_function(ea, expand))
                throw std::runtime_error("no function at " + ea_hex(ea));
        }
    }
    else if (kind == "pseudocode")
    {
        if (!hexrays_available())
            throw std::runtime_error("Hex-Rays decompiler is not available");

        for (ea_t ea : collect_eas())
        {
            const ea_t func_ea = get_func_start(ea);
            if (func_ea == BADADDR)
                throw std::runtime_error("no function at " + ea_hex(ea));
            cfuncptr_t cfunc = require_decompiled(func_ea);
            const strvec_t &sv = cfunc->get_pseudocode();
            if (!cfg.add_pseudocode(&sv, func_ea))
                throw std::runtime_error("failed to add pseudocode range for " + ea_hex(func_ea));
        }
    }
    else if (kind == "disasm_range")
    {
        const ea_t start = require_ea(params, "start");
        const ea_t end = params.contains("end") && !params["end"].is_null()
            ? require_ea(params, "end")
            : BADADDR;
        cfg.add_disasm_range(start, end, expand);
    }
    else if (kind == "item")
    {
        for (ea_t ea : collect_eas())
        {
            if (!cfg.add_item(ea, expand))
                throw std::runtime_error("address is not mapped: " + ea_hex(ea));
        }
    }
    else if (kind == "type")
    {
        const uint32 ord = resolve_type_ordinal(params);
        if (!cfg.add_type(ord))
            throw std::runtime_error("no local type with ordinal " + std::to_string(ord));
    }
    else if (kind == "all_types")
    {
        cfg.add_all_types();
    }
    else
    {
        throw std::runtime_error(
            "kind must be 'function', 'pseudocode', 'disasm_range', 'item', 'type', or 'all_types', got '"
            + kind + "'");
    }

    if (params.contains("output_path") && !params["output_path"].is_null())
    {
        const std::string out_path = params["output_path"].get<std::string>();
        qstring errbuf;
        int line_count = 0;
        if (!export_listing_to_file(out_path.c_str(), &cfg, &errbuf, &line_count))
            throw std::runtime_error("export_listing_to_file failed: "
                                     + std::string(errbuf.c_str()));

        return {
            { "kind",        kind },
            { "format",      "html_classes" },
            { "output_path", out_path },
            { "lines",       line_count },
            { "success",     true },
        };
    }

    qstring rendered;
    if (!export_listing_to_string(&rendered, &cfg, flags))
        throw std::runtime_error("export_listing_to_string failed");

    const size_t total_length = rendered.length();
    const bool truncated = total_length > kMaxInlineBytes;
    std::string content = truncated
        ? std::string(rendered.c_str(), kMaxInlineBytes)
        : std::string(rendered.c_str(), total_length);

    return {
        { "kind",         kind },
        { "format",       format },
        { "links",        links },
        { "total_length", total_length },
        { "truncated",    truncated },
        { "content",      content },
    };
}

const command_entry_t kCommands[] = {
    { "export_listing", cmd_export_listing },
};

}  // namespace

void register_export_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
