#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <bytes.hpp>
#include <lines.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <segment.hpp>
#include <hexrays.hpp>
#include <nalt.hpp>
#include <gdl.hpp>
#include <entry.hpp>
#include <strlist.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"
#include "ida_hive/xrefs.hpp"

#include <algorithm>
#include <queue>
#include <set>

namespace ida_hive {
namespace {

json cmd_analyze_function(const json &params)
{
    const func_entry_info_t fei = require_func(params, "ea", GFI_NAME);

    std::string pseudocode;
    if (hexrays_available())
    {
        hexrays_failure_t hf;
        cfuncptr_t cfunc = decompile_function(fei.start_ea, &hf);
        if (cfunc)
            pseudocode = extract_pseudocode(*cfunc);
    }

    json callers = json::array();
    xrefblk_t xb;
    for (bool ok = xb.first_to(fei.start_ea, XREF_ALL); ok && callers.size() < 20; ok = xb.next_to())
    {
        if (!xb.iscode) continue;
        const ea_t caller_ea = get_func_start(xb.from);
        if (caller_ea == BADADDR) continue;
        callers.push_back({{"ea", ea_hex(caller_ea)}, {"name", func_name_of(caller_ea)}});
    }

    json callees = json::array();
    for (const call_edge_t &e : collect_callees(fei.start_ea))
        callees.push_back({{"ea", ea_hex(e.callee_ea)}, {"name", func_name_of(e.callee_ea)}});

    json strings = json::array();
    for (const string_ref_t &s : collect_string_refs(fei.start_ea, 20))
        strings.push_back({{"ea", ea_hex(s.ea)}, {"string", s.text}});

    qflow_chart_ea_t fc;
    fc.create("", fei.start_ea, BADADDR, BADADDR, FC_NOEXT);

    return {
        {"ea",          ea_hex(fei.start_ea)},
        {"name",        fei.get_name()},
        {"size",        (size_t)fei.size()},
        {"pseudocode",  pseudocode},
        {"callers",     callers},
        {"callees",     callees},
        {"strings",     strings},
        {"block_count", fc.size()},
    };
}

json cmd_survey_binary(const json &)
{
    qstring procname = inf_get_procname();
    size_t func_count = get_func_qty();
    int seg_count = get_segm_qty();

    json segments = json::array();
    for (int i = 0; i < seg_count; i++)
    {
        segment_info_t seg;
        if (!get_segment_info_by_num(&seg, i, GSI_NAME | GSI_SCLASS))
            continue;
        segments.push_back({
            {"name", seg.get_name()}, {"class", seg.get_sclass()},
            {"start", ea_hex(seg.start_ea)}, {"end", ea_hex(seg.end_ea)},
            {"size", (size_t)seg.size()},
        });
    }

    json top_funcs = json::array();
    std::vector<std::pair<size_t, ea_t>> func_sizes;
    for (size_t i = 0; i < func_count; i++)
    {
        func_entry_info_t fei;
        if (get_func_entry_info_by_num(&fei, i, 0))
            func_sizes.push_back({(size_t)fei.size(), fei.start_ea});
    }
    std::sort(func_sizes.rbegin(), func_sizes.rend());
    for (size_t i = 0; i < 15 && i < func_sizes.size(); i++)
    {
        top_funcs.push_back({
            {"ea", ea_hex(func_sizes[i].second)},
            {"name", func_name_of(func_sizes[i].second)},
            {"size", func_sizes[i].first},
        });
    }

    int import_modules = get_import_module_qty();

    json top_strings = json::array();
    string_info_ex_t si;
    for (size_t i = 0; get_strlist_item_ex(&si, i) && top_strings.size() < 15; i++)
    {
        if (si.length < 5) continue;
        qstring str = strlist_entry_text(si);
        top_strings.push_back({
            {"ea", ea_hex(si.ea)}, {"string", str.c_str()}, {"length", si.length},
        });
    }

    json entries = json::array();
    size_t entry_count = get_entry_qty();
    for (size_t i = 0; i < entry_count && entries.size() < 10; i++)
    {
        uval_t ord = get_entry_ordinal(i);
        ea_t entry_ea = get_entry(ord);
        qstring ename;
        get_entry_name(&ename, ord);
        json entry = {{"ea", ea_hex(entry_ea)}, {"name", ename.c_str()}};
        // On ELF, get_entry_ordinal() returns the entry EA itself, so the field
        // is emitted only when it is a real ordinal.
        if ((ea_t)ord != entry_ea)
            entry["ordinal"] = ord;
        entries.push_back(entry);
    }

    return {
        {"processor",       procname.c_str()},
        {"bits",            inf_is_64bit() ? 64 : 32},
        {"entry",           ea_hex(inf_get_start_ip())},
        {"min_ea",          ea_hex(inf_get_min_ea())},
        {"max_ea",          ea_hex(inf_get_max_ea())},
        {"function_count",  func_count},
        {"import_modules",  import_modules},
        {"segments",        segments},
        {"top_functions",   top_funcs},
        {"top_strings",     top_strings},
        {"entries",         entries},
    };
}

json cmd_trace_data_flow(const json &params)
{
    ea_t ea = require_ea(params);
    std::string direction = params.value("direction", std::string("forward"));
    int max_depth = params.value("depth", 5);
    bool forward = (direction != "backward");

    json nodes = json::array();
    json edges = json::array();
    std::set<ea_t> visited;

    struct Item { ea_t ea; int depth; };
    std::queue<Item> q;
    q.push({ea, 0});

    while (!q.empty() && nodes.size() < 200)
    {
        auto [cur, depth] = q.front();
        q.pop();

        if (visited.count(cur)) continue;
        visited.insert(cur);

        qstring name;
        get_ea_name(&name, cur);

        qstring disasm_line;
        generate_disasm_line(&disasm_line, cur, GENDSM_REMOVE_TAGS);

        nodes.push_back({
            {"ea", ea_hex(cur)}, {"name", name.c_str()},
            {"disasm", disasm_line.c_str()}, {"depth", depth},
        });

        if (depth >= max_depth) continue;

        xrefblk_t xb;
        if (forward)
        {
            for (bool ok = xb.first_from(cur, XREF_ALL); ok; ok = xb.next_from())
            {
                edges.push_back({{"from", ea_hex(cur)}, {"to", ea_hex(xb.to)}, {"type", xb.iscode ? "code" : "data"}});
                if (!visited.count(xb.to)) q.push({xb.to, depth + 1});
            }
        }
        else
        {
            for (bool ok = xb.first_to(cur, XREF_ALL); ok; ok = xb.next_to())
            {
                edges.push_back({{"from", ea_hex(xb.from)}, {"to", ea_hex(xb.to)}, {"type", xb.iscode ? "code" : "data"}});
                if (!visited.count(xb.from)) q.push({xb.from, depth + 1});
            }
        }
    }

    return {{"nodes", nodes}, {"edges", edges}};
}

json cmd_analyze_component(const json &params)
{
    auto addrs = params.at("addresses");

    json func_summaries = json::array();
    json internal_edges = json::array();
    std::set<ea_t> component_eas;

    for (auto& a : addrs)
    {
        ea_t ea = parse_ea(a);
        ea_t start = get_func_start(ea);
        if (start != BADADDR) component_eas.insert(start);
    }

    for (ea_t fea : component_eas)
    {
        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, fea, GFI_NAME))
            continue;

        int internal_callers = 0, external_callers = 0;
        json callees_list = json::array();

        xrefblk_t xb;
        for (bool ok = xb.first_to(fei.start_ea, XREF_ALL); ok; ok = xb.next_to())
        {
            if (!xb.iscode) continue;
            const ea_t caller_ea = get_func_start(xb.from);
            if (caller_ea == BADADDR) continue;
            if (component_eas.count(caller_ea))
                internal_callers++;
            else
                external_callers++;
        }

        for (const call_edge_t &e : collect_callees(fei.start_ea))
        {
            const bool is_internal = component_eas.count(e.callee_ea) > 0;
            callees_list.push_back({
                {"ea",       ea_hex(e.callee_ea)},
                {"name",     func_name_of(e.callee_ea)},
                {"internal", is_internal},
            });
            if (is_internal)
                internal_edges.push_back({
                    {"from", ea_hex(fei.start_ea)},
                    {"to",   ea_hex(e.callee_ea)},
                });
        }

        func_summaries.push_back({
            {"ea", ea_hex(fei.start_ea)},
            {"name", fei.get_name()},
            {"size", (size_t)fei.size()},
            {"internal_callers", internal_callers},
            {"external_callers", external_callers},
            {"callees", callees_list},
        });
    }

    return {
        {"functions", func_summaries},
        {"internal_call_graph", internal_edges},
        {"component_size", component_eas.size()},
    };
}

json cmd_diff_before_after(const json &params)
{
    ea_t ea = require_ea(params);
    std::string action = params.at("action").get<std::string>();
    std::string value = params.at("value").get<std::string>();

    const ea_t func_ea = get_func_start(ea);
    if (func_ea == BADADDR)
        throw std::runtime_error("No function containing address");

    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays required for diff");

    auto decompile_to_string = [](ea_t target_ea) -> std::string {
        hexrays_failure_t hf;
        cfuncptr_t cfunc = decompile_function(target_ea, &hf);
        if (!cfunc) return "(decompile failed)";
        return extract_pseudocode(*cfunc);
    };

    std::string before = decompile_to_string(func_ea);

    bool applied = false;
    if (action == "rename")
    {
        applied = set_name(ea, value.c_str(), SN_CHECK);
    }
    else if (action == "set_type")
    {
        tinfo_t tif;
        if (parse_decl(&tif, nullptr, nullptr, value.c_str(), PT_SIL))
            applied = apply_tinfo(ea, tif, TINFO_DEFINITE);
    }
    else if (action == "set_comment")
    {
        applied = set_cmt(ea, value.c_str(), false);
    }
    else
    {
        throw std::runtime_error("Unknown action: " + action);
    }

    // Without this the AFTER pass returns the cached pre-edit pseudocode.
    mark_cfunc_dirty(func_ea);

    std::string after = decompile_to_string(func_ea);

    return {
        {"ea", ea_hex(ea)},
        {"action", action},
        {"value", value},
        {"applied", applied},
        {"before", before},
        {"after", after},
        {"changed", before != after},
    };
}

const command_entry_t kCommands[] = {
    { "analyze_function",  cmd_analyze_function },
    { "survey_binary",     cmd_survey_binary },
    { "trace_data_flow",   cmd_trace_data_flow },
    { "analyze_component", cmd_analyze_component },
    { "diff_before_after", cmd_diff_before_after },
};

}  // namespace

void register_composite_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
