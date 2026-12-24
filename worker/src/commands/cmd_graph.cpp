#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <bytes.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <gdl.hpp>
#include <lines.hpp>
#include <range.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"
#include "ida_hive/xrefs.hpp"

#include <queue>
#include <set>

namespace ida_hive {
namespace {

json cmd_basic_blocks(const json &params)
{
    const func_entry_info_t fei = require_func(params, "ea", GFI_NAME);

    qflow_chart_ea_t fc;
    fc.create("", fei.start_ea, BADADDR, BADADDR, FC_NOEXT);

    json blocks = json::array();
    for (int i = 0; i < fc.size(); i++)
    {
        const qbasic_block_t& bb = fc.blocks[i];
        json succs = json::array();
        for (int j = 0; j < fc.nsucc(i); j++)
            succs.push_back(fc.succ(i, j));

        json preds = json::array();
        for (int j = 0; j < fc.npred(i); j++)
            preds.push_back(fc.pred(i, j));

        blocks.push_back({
            {"id",     i},
            {"start",  ea_hex(bb.start_ea)},
            {"end",    ea_hex(bb.end_ea)},
            {"size",   (size_t)(bb.end_ea - bb.start_ea)},
            {"succs",  succs},
            {"preds",  preds},
        });
    }

    return {
        {"ea",     ea_hex(fei.start_ea)},
        {"name",   fei.get_name()},
        {"blocks", blocks},
        {"count",  fc.size()},
    };
}

json cmd_callgraph(const json &params)
{
    auto roots = params.at("roots");
    int max_depth = params.value("depth", 3);

    json nodes = json::array();
    json edges = json::array();
    std::set<ea_t> visited;

    // Breadth-first so the depth cap trims whole levels, not arbitrary paths.
    struct QueueItem { ea_t ea; int depth; };
    std::queue<QueueItem> q;

    for (auto& r : roots)
    {
        ea_t ea = parse_ea(r);
        ea_t start = get_func_start(ea);
        if (start != BADADDR) q.push({start, 0});
    }

    while (!q.empty() && nodes.size() < 200)
    {
        auto [ea, depth] = q.front();
        q.pop();

        if (visited.count(ea)) continue;
        visited.insert(ea);

        func_entry_info_t fei;
        if (!get_func_entry_info(&fei, ea, GFI_NAME)) continue;

        nodes.push_back({
            {"ea",    ea_hex(fei.start_ea)},
            {"name",  fei.get_name()},
            {"depth", depth},
        });

        if (depth >= max_depth) continue;

        std::set<ea_t> seen;
        for (const call_edge_t &e : collect_callees(fei.start_ea))
        {
            if (!seen.insert(e.callee_ea).second)
                continue;
            edges.push_back({
                {"from", ea_hex(fei.start_ea)},
                {"to",   ea_hex(e.callee_ea)},
            });
            if (!visited.count(e.callee_ea))
                q.push({e.callee_ea, depth + 1});
        }
    }

    return {{"nodes", nodes}, {"edges", edges}};
}

json cmd_insn_query(const json &params)
{
    std::string mnemonic = params.value("mnemonic", std::string{});
    size_t limit = opt_limit(params, 50);

    rangeset_t ranges;
    if (params.contains("ea"))
    {
        ea_t ea = parse_ea(params["ea"]);
        ea_t start = get_func_start(ea);
        if (start == BADADDR || get_func_ranges_ea(&ranges, start) == BADADDR)
            throw std::runtime_error("No function at address");
    }
    else
    {
        ranges.add(inf_get_min_ea(), inf_get_max_ea());
    }

    json results = json::array();
    insn_t insn;

    for (const range_t &r : ranges)
    {
        if (results.size() >= limit)
            break;

        ea_t curr = r.start_ea;
        while (curr < r.end_ea && curr != BADADDR && results.size() < limit)
        {
            int len = decode_insn(&insn, curr);
            if (len <= 0) { curr = next_head(curr, r.end_ea); continue; }

            qstring mnem;
            print_insn_mnem(&mnem, curr);

            bool match = mnemonic.empty() ||
                         std::string(mnem.c_str()).find(mnemonic) != std::string::npos;

            if (match)
            {
                qstring disasm_line;
                generate_disasm_line(&disasm_line, curr, GENDSM_REMOVE_TAGS);

                results.push_back({
                    {"ea",       ea_hex(curr)},
                    {"mnemonic", mnem.c_str()},
                    {"text",     disasm_line.c_str()},
                    {"size",     len},
                });
            }

            curr += len;
        }
    }

    return {{"instructions", results}, {"count", results.size()}};
}

json cmd_func_profile(const json &params)
{
    const func_entry_info_t fei = require_func(params, "ea", GFI_NAME);

    int caller_count = count_callers(fei.start_ea);

    json callees = json::array();
    for (const call_edge_t &e : collect_callees(fei.start_ea))
        callees.push_back({{"ea", ea_hex(e.callee_ea)}, {"name", func_name_of(e.callee_ea)}});

    json strings = json::array();
    for (const string_ref_t &s : collect_string_refs(fei.start_ea, 20))
        strings.push_back({{"ea", ea_hex(s.ea)}, {"string", s.text}});

    return {
        {"ea",       ea_hex(fei.start_ea)},
        {"name",     fei.get_name()},
        {"size",     (size_t)fei.size()},
        {"callers",  caller_count},
        {"callees",  callees},
        {"strings",  strings},
    };
}

const command_entry_t kCommands[] = {
    { "basic_blocks", cmd_basic_blocks },
    { "callgraph",    cmd_callgraph },
    { "insn_query",   cmd_insn_query },
    { "func_profile", cmd_func_profile },
};

}  // namespace

void register_graph_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
