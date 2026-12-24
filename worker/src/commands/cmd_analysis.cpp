#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <bytes.hpp>
#include <lines.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <range.hpp>
#include <hexrays.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"
#include "ida_hive/xrefs.hpp"

#include <queue>
#include <set>

namespace ida_hive {
namespace {

json cmd_decompile(const json &params)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler not available");

    const func_entry_info_t fei = require_func(params, "ea", GFI_NAME);
    const int timeout_ms = opt_decompile_timeout_ms(params);
    const bool recursive = params.value("recursive", false);

    scoped_decompiler_timeout_t timeout_guard(timeout_ms);

    bool recursive_ok = false;
    if (recursive)
    {
        eavec_t eas;
        eas.push_back(fei.start_ea);
        recursive_ok = decompile_many(nullptr, &eas, VDRUN_RECURSIVE | VDRUN_SILENT);
    }

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
    if (!cfunc)
        throw std::runtime_error(std::string("Decompilation failed: ") + format_hexrays_failure(hf));

    json out = {
        {"ea",         ea_hex(fei.start_ea)},
        {"name",       fei.get_name()},
        {"pseudocode", extract_pseudocode(*cfunc)},
    };
    if (recursive)
    {
        out["recursive"]    = true;
        out["recursive_ok"] = recursive_ok;
    }
    return out;
}

json cmd_decompile_recursive(const json &params)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler not available");

    const ea_t root_ea = require_func_ea(params);
    size_t max_funcs = opt_size(params, "max_funcs", 10);
    if (max_funcs < 1)  max_funcs = 1;
    if (max_funcs > 50) max_funcs = 50;

    int max_depth = (int)opt_size(params, "max_depth", 3);
    if (max_depth < 0)  max_depth = 0;
    if (max_depth > 10) max_depth = 10;

    const bool include_pseudocode = params.value("include_pseudocode", true);
    const bool skip_library       = params.value("skip_library", true);
    const int timeout_ms          = opt_decompile_timeout_ms(params);

    scoped_decompiler_timeout_t timeout_guard(timeout_ms);

    struct item_t { ea_t ea; int depth; };
    std::queue<item_t> q;
    std::set<ea_t> visited;

    visited.insert(root_ea);
    q.push({root_ea, 0});

    json functions = json::array();
    size_t decompiled_count = 0;
    size_t failed_count = 0;
    size_t skipped_library = 0;

    while (!q.empty() && functions.size() < max_funcs)
    {
        const item_t cur = q.front();
        q.pop();

        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, cur.ea, GFI_NAME))
            continue;

        if (skip_library && cur.ea != root_ea && fei.is_lib())
        {
            skipped_library++;
            continue;
        }

        json entry = {
            {"ea",      ea_hex(fei.start_ea)},
            {"name",    fei.get_name()},
            {"size",    (size_t)fei.size()},
            {"depth",   cur.depth},
            {"library", fei.is_lib()},
        };

        hexrays_failure_t hf;
        cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
        if (cfunc)
        {
            decompiled_count++;
            entry["ok"] = true;
            if (include_pseudocode)
                entry["pseudocode"] = extract_pseudocode(*cfunc);
        }
        else
        {
            failed_count++;
            entry["ok"]    = false;
            entry["error"] = format_hexrays_failure(hf);
        }

        if (cur.depth < max_depth)
        {
            json callee_eas = json::array();
            for (const call_edge_t &e : collect_callees(fei.start_ea))
            {
                callee_eas.push_back(ea_hex(e.callee_ea));
                if (visited.insert(e.callee_ea).second)
                    q.push({e.callee_ea, cur.depth + 1});
            }
            entry["callees"] = callee_eas;
        }

        functions.push_back(entry);
    }

    return {
        {"root",             ea_hex(root_ea)},
        {"count",            functions.size()},
        {"decompiled",       decompiled_count},
        {"failed",           failed_count},
        {"skipped_library",  skipped_library},
        {"max_funcs",        max_funcs},
        {"max_depth",        max_depth},
        {"functions",        functions},
    };
}

json cmd_disasm(const json &params)
{
    ea_t ea = require_ea(params);
    size_t count = params.value("count", 50);

    func_entry_info_t fei;
    const bool has_func = get_func_entry_info(&fei, ea, GFI_NAME);
    ea_t start = ea;
    ea_t end   = has_func ? fei.end_ea : BADADDR;

    json lines = json::array();
    ea_t curr = start;

    for (size_t i = 0; i < count && curr < end && curr != BADADDR; i++)
    {
        qstring buf;
        generate_disasm_line(&buf, curr, GENDSM_REMOVE_TAGS);

        insn_t insn;
        int insn_len = decode_insn(&insn, curr);

        lines.push_back({
            {"ea",   ea_hex(curr)},
            {"text", buf.c_str()},
            {"size", insn_len > 0 ? insn_len : 1},
        });

        curr = insn_len > 0 ? curr + insn_len : next_head(curr, end);
    }

    return {
        {"ea",    ea_hex(start)},
        {"name",  has_func ? fei.get_name() : ""},
        {"lines", lines},
    };
}

json cmd_xrefs_to(const json &params)
{
    const ea_t ea = require_ea(params);
    const bool exact = params.value("exact", false);
    const int xflags = exact ? (XREF_ALL | XREF_EXACT) : XREF_ALL;

    json refs = json::array();
    xrefblk_t xb;
    for (bool ok = xb.first_to(ea, xflags); ok; ok = xb.next_to())
    {
        const ea_t from_start = get_func_start(xb.from);
        const std::string from_name = from_start != BADADDR ? func_name_of(from_start) : std::string();

        json ref = {
            {"from", ea_hex(xb.from)},
            {"type", xb.iscode ? "code" : "data"},
            {"func", from_name},
        };
        if (xb.to != ea)
            ref["to"] = ea_hex(xb.to);
        refs.push_back(ref);
    }

    return {{"ea", ea_hex(ea)}, {"exact", exact}, {"xrefs", refs}};
}

json cmd_xrefs_from(const json &params)
{
    ea_t ea = require_ea(params);

    json refs = json::array();
    xrefblk_t xb;
    for (bool ok = xb.first_from(ea, XREF_ALL); ok; ok = xb.next_from())
    {
        const ea_t to_start = get_func_start(xb.to);
        const std::string to_name = to_start != BADADDR ? func_name_of(to_start) : std::string();

        refs.push_back({
            {"to",   ea_hex(xb.to)},
            {"type", xb.iscode ? "code" : "data"},
            {"func", to_name},
        });
    }

    return {{"ea", ea_hex(ea)}, {"xrefs", refs}};
}

json cmd_callees(const json &params)
{
    const ea_t func_ea = require_func_ea(params);

    json callees = json::array();
    for (const call_edge_t &e : collect_callees(func_ea))
        callees.push_back({
            {"ea",   ea_hex(e.callee_ea)},
            {"name", func_name_of(e.callee_ea)},
        });

    return {{"callees", callees}};
}

json cmd_xref_query(const json &params)
{
    ea_t ea = require_ea(params);
    std::string direction = params.value("direction", std::string("both"));
    bool code_only = params.value("code_only", false);
    bool exact = params.value("exact", false);
    size_t limit = opt_limit(params, 100);

    // Neither branch runs for a value outside the three, and the empty result that
    // follows reads as "this address has no xrefs" rather than as a rejected argument.
    if (direction != "to" && direction != "from" && direction != "both")
        throw std::runtime_error("direction must be 'to', 'from' or 'both', got '" + direction + "'");

    const int to_flags = exact ? (XREF_ALL | XREF_EXACT) : XREF_ALL;
    json refs = json::array();

    if (direction == "to" || direction == "both")
    {
        xrefblk_t xb;
        for (bool ok = xb.first_to(ea, to_flags); ok && refs.size() < limit; ok = xb.next_to())
        {
            if (code_only && !xb.iscode) continue;
            const ea_t from_start = get_func_start(xb.from);
            const std::string fname = from_start != BADADDR ? func_name_of(from_start) : std::string();
            refs.push_back({
                {"from", ea_hex(xb.from)}, {"to", ea_hex(xb.to)},
                {"direction", "to"}, {"type", xb.iscode ? "code" : "data"},
                {"func", fname},
            });
        }
    }

    if (direction == "from" || direction == "both")
    {
        const ea_t cur_start = get_func_start(ea);
        const std::string fname = cur_start != BADADDR ? func_name_of(cur_start) : std::string();
        xrefblk_t xb;
        for (bool ok = xb.first_from(ea, XREF_ALL); ok && refs.size() < limit; ok = xb.next_from())
        {
            if (code_only && !xb.iscode) continue;
            refs.push_back({
                {"from", ea_hex(ea)}, {"to", ea_hex(xb.to)},
                {"direction", "from"}, {"type", xb.iscode ? "code" : "data"},
                {"func", fname},
            });
        }
    }

    return {{"ea", ea_hex(ea)}, {"exact", exact}, {"xrefs", refs}, {"count", refs.size()}};
}

// Matches on the displacement in [reg+offset] operands, so it finds uses that
// carry no type information.
json cmd_xrefs_to_field(const json &params)
{
    const ea_t func_ea = require_func_ea(params);
    int field_offset = params.at("field_offset").get<int>();
    size_t limit = opt_limit(params, 50);

    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, func_ea) == BADADDR)
        throw std::runtime_error("No function at address");

    json refs = json::array();
    insn_t insn;

    for (const range_t &r : ranges)
    {
        if (refs.size() >= limit)
            break;

        ea_t curr = r.start_ea;
        while (curr < r.end_ea && curr != BADADDR && refs.size() < limit)
        {
            int len = decode_insn(&insn, curr);
            if (len <= 0) { curr = next_head(curr, r.end_ea); continue; }

            for (int op = 0; op < UA_MAXOP; op++)
            {
                const op_t &o = insn.ops[op];
                if (o.type == o_void) break;

                // [reg] carries no displacement and is typed o_phrase, not o_displ. Its
                // effective offset is zero — the first field of every struct — so looking
                // only at o_displ answers "no references" for the most common field there is.
                const bool hit = o.type == o_displ  ? o.addr == (ea_t)field_offset
                               : o.type == o_phrase ? field_offset == 0
                                                    : false;
                if (hit)
                {
                    qstring dline;
                    generate_disasm_line(&dline, curr, GENDSM_REMOVE_TAGS);
                    refs.push_back({
                        {"ea", ea_hex(curr)}, {"disasm", dline.c_str()},
                    });
                    break;
                }
            }
            curr += len;
        }
    }

    return {{"ea", ea_hex(func_ea)}, {"field_offset", field_offset}, {"refs", refs}};
}

json cmd_analyze_batch(const json &params)
{
    auto addrs = params.at("addresses");
    const bool has_hexrays = hexrays_available();
    const int timeout_ms = opt_decompile_timeout_ms(params);

    scoped_decompiler_timeout_t timeout_guard(has_hexrays ? timeout_ms : -1);

    json results = json::array();
    for (auto& addr_val : addrs)
    {
        ea_t ea = parse_ea(addr_val);
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, ea, GFI_NAME))
        {
            results.push_back({{"ea", ea_hex(ea)}, {"error", "No function at address"}});
            continue;
        }

        json entry = {
            {"ea", ea_hex(fei.start_ea)},
            {"name", fei.get_name()},
            {"size", (size_t)fei.size()},
        };

        if (has_hexrays)
        {
            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
            if (cfunc)
                entry["pseudocode"] = extract_pseudocode(*cfunc);
            else
                entry["decompile_error"] = format_hexrays_failure(hf);
        }

        results.push_back(entry);
    }

    return {{"results", results}, {"count", results.size()}};
}

json cmd_export_funcs(const json &params)
{
    size_t limit = opt_limit(params, 100);

    json funcs = json::array();

    auto push_func = [&funcs](const func_entry_info_t &fei) {
        tinfo_t tif;
        qstring proto;
        if (get_tinfo(&tif, fei.start_ea))
            tif.print(&proto);

        funcs.push_back({
            {"ea", ea_hex(fei.start_ea)},
            {"name", fei.get_name()},
            {"size", (size_t)fei.size()},
            {"prototype", proto.c_str()},
        });
    };

    if (params.contains("addresses"))
    {
        for (auto& addr_val : params["addresses"])
        {
            ea_t ea = parse_ea(addr_val);
            func_entry_info_t fei;
            if (!get_func_entry_info(&fei, ea, GFI_NAME))
                continue;
            push_func(fei);
        }
    }
    else
    {
        size_t total = get_func_qty();
        for (size_t i = 0; i < total && funcs.size() < limit; i++)
        {
            func_entry_info_t fei;
            if (!get_func_entry_info_by_num(&fei, i, GFI_NAME))
                continue;
            push_func(fei);
        }
    }

    return {{"functions", funcs}, {"count", funcs.size()}};
}

const command_entry_t kCommands[] = {
    { "decompile",           cmd_decompile },
    { "decompile_recursive", cmd_decompile_recursive },
    { "disasm",              cmd_disasm },
    { "xrefs_to",            cmd_xrefs_to },
    { "xrefs_from",          cmd_xrefs_from },
    { "callees",             cmd_callees },
    { "xref_query",          cmd_xref_query },
    { "xrefs_to_field",      cmd_xrefs_to_field },
    { "analyze_batch",       cmd_analyze_batch },
    { "export_funcs",        cmd_export_funcs },
};

}  // namespace

void register_analysis_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
