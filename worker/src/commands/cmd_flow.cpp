#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <bytes.hpp>
#include <nalt.hpp>
#include <range.hpp>
#include <tryblks.hpp>
#include <regfinder.hpp>
#include <problems.hpp>
#include <fixup.hpp>
#include <segment.hpp>
#include <segregs.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

// Reads one jump-table slot. Entries are stored at the table's element width, not
// always pointer width, and SWI_SIGNED decides how a narrow entry extends.
//
// Sign extension is not cosmetic: a compiler emitting `movsxd` stores negative
// displacements, and reading 0xFFFFF1BC as unsigned puts every target 4 GiB above
// where it belongs.
int64 read_table_slot(ea_t slot, int element_size, bool is_signed)
{
    switch (element_size)
    {
        case 1:  return is_signed ? (int64)(int8)get_byte(slot)   : (int64)get_byte(slot);
        case 2:  return is_signed ? (int64)(int16)get_word(slot)  : (int64)get_word(slot);
        case 4:  return is_signed ? (int64)(int32)get_dword(slot) : (int64)get_dword(slot);
        default: return (int64)get_qword(slot);
    }
}

// Turns a table entry into the address it denotes.
//
// Three flags decide the arithmetic, and getting any of them wrong yields a
// plausible-looking address that points nowhere:
//   SWI_SELFREL  the entry is relative to its own slot, not to elbase
//   SWI_ELBASE   elbase is meaningful; without it the switch segment's base applies
//   SWI_SUBTRACT the entry is subtracted from the base instead of added
ea_t decode_target(const switch_info_t &si, ea_t slot, int64 raw)
{
    const ea_t base = (si.flags & SWI_SELFREL) != 0 ? slot
                    : (si.flags & SWI_ELBASE)  != 0 ? si.elbase
                                                    : get_segment_base(si.startea);
    const int64 off = raw << si.get_shift();
    // Wrapping is intentional: the sum is an address, and a negative displacement
    // is normal for a self-relative or elbase-relative table.
    return si.is_subtract() ? (ea_t)((int64)base - off)
                            : (ea_t)((int64)base + off);
}

json switch_targets(const switch_info_t &si)
{
    json targets = json::array();
    const int count = si.get_jtable_size();
    if (si.jumps == BADADDR || count <= 0)
        return targets;

    const int esize = si.get_jtable_element_size();
    const bool is_signed = (si.flags & SWI_SIGNED) != 0;
    for (int i = 0; i < count && targets.size() < 4096; i++)
    {
        const ea_t slot = si.jumps + (ea_t)i * esize;
        const ea_t tgt = decode_target(si, slot, read_table_slot(slot, esize, is_signed));

        // A target outside the database means the decode was wrong, not that the
        // switch has an exotic case. Saying so beats emitting an address that looks
        // real and resolves to nothing.
        const bool mapped = tgt >= inf_get_min_ea() && tgt < inf_get_max_ea();
        qstring nm;
        if (mapped)
            get_func_name(&nm, tgt);

        json entry = {
            { "index",  i },
            { "target", ea_hex(tgt) },
            { "func",   nm.empty() ? json(nullptr) : json(nm.c_str()) },
        };
        if (!mapped)
            entry["out_of_range"] = true;
        targets.push_back(entry);
    }
    return targets;
}

// The address holding the switch info, for any address in the idiom.
//
// get_switch_info answers only at the indirect jump. get_switch_parent extends that
// to the jump targets and no further — the SDK documents it as "Used at the jump
// targets". The idiom's own body, the bounds check and the table load, resolves
// through neither, so it is found by walking forward to the jump the idiom ends at.
ea_t find_switch(switch_info_t *si, ea_t ea)
{
    if (get_switch_info(si, ea) > 0)
        return ea;

    const ea_t parent = get_switch_parent(ea);
    if (parent != BADADDR && get_switch_info(si, parent) > 0)
        return parent;

    // Bounded by the containing function's ranges (including tail chunks).
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, ea) == BADADDR)
        return BADADDR;

    for (const range_t &r : ranges)
    {
        if (r.end_ea <= ea)
            continue;
        ea_t start = r.start_ea > ea ? r.start_ea : ea;
        for (ea_t cur = start; cur < r.end_ea; cur = next_head(cur, r.end_ea))
            if (get_switch_info(si, cur) > 0 && si->startea <= ea)
                return cur;
    }

    return BADADDR;
}

// Resolves the indirect branch IDA's analysis already recovered, so a switch reads
// as its case targets instead of an unresolved jump.
json cmd_switch_info(const json &params)
{
    const ea_t query = require_ea(params);

    switch_info_t si;
    const ea_t ea = find_switch(&si, query);
    if (ea == BADADDR)
        return { { "ea", ea_hex(query) }, { "is_switch", false } };

    return {
        { "ea",            ea_hex(ea) },
        { "is_switch",     true },
        { "start_ea",      ea_hex(si.startea) },
        { "jump_table",    ea_hex(si.jumps) },
        { "element_size",  si.get_jtable_element_size() },
        { "cases",         (int)si.ncases },
        { "table_entries", si.get_jtable_size() },
        { "lowest_case",   (int64_t)si.get_lowcase() },
        { "default_jump",  si.defjump == BADADDR ? json(nullptr) : json(ea_hex(si.defjump)) },
        { "reg",           si.regnum },
        { "sparse",        si.is_sparse() },
        { "indirect",      si.is_indirect() },
        { "targets",       switch_targets(si) },
    };
}

// A handler body is itself a set of ranges; the first one is its entry.
json handler_ranges(const rangevec_t &rv, const char *kind)
{
    json out = json::array();
    for (size_t i = 0; i < rv.size(); i++)
        out.push_back({
            { "start", ea_hex(rv[i].start_ea) },
            { "end",   ea_hex(rv[i].end_ea) },
            { "kind",  kind },
        });
    return out;
}

// C++ and SEH exception structure, which is invisible in both the disassembly and
// the pseudocode.
json cmd_try_blocks(const json &params)
{
    const func_entry_info_t fei = require_func(params);

    tryblks_t tbv;
    get_tryblks(&tbv, range_t(fei.start_ea, fei.end_ea));

    json blocks = json::array();
    for (size_t i = 0; i < tbv.size(); i++)
    {
        const tryblk_t &tb = tbv[i];

        json handlers = json::array();
        if (tb.is_cpp())
        {
            const catchvec_t &cv = tb.cpp();
            for (size_t j = 0; j < cv.size(); j++)
            {
                json h = handler_ranges(cv[j], "catch");
                for (auto &e : h)
                {
                    e["type_id"] = (int64_t)cv[j].type_id;   // -1 means catch(...)
                    handlers.push_back(e);
                }
            }
        }
        else if (tb.is_seh())
        {
            for (auto &e : handler_ranges(tb.seh(), "seh_handler"))
                handlers.push_back(e);
            for (auto &e : handler_ranges(tb.seh().filter, "seh_filter"))
                handlers.push_back(e);
        }

        json guarded = json::array();
        for (size_t j = 0; j < tb.size(); j++)
            guarded.push_back({
                { "start", ea_hex(tb[j].start_ea) },
                { "end",   ea_hex(tb[j].end_ea) },
            });

        blocks.push_back({
            { "kind",     tb.is_cpp() ? "cpp" : "seh" },
            { "level",    (int)tb.level },
            { "guarded",  guarded },
            { "handlers", handlers },
        });
    }

    return { { "ea", ea_hex(fei.start_ea) }, { "count", (int)tbv.size() }, { "blocks", blocks } };
}

// IDA 9.5 value propagation using find_regname_value_info(), exposing loop
// strides, SP deltas, and dead-end/aborted states in addition to constants.
json cmd_reg_value(const json &params)
{
    ea_t ea = require_ea(params);
    std::string regname = require_str(params, "reg");

    int regnum = str2reg(regname.c_str());
    if (regnum < 0)
        throw std::runtime_error("unknown register: " + regname);

    reg_value_info_t rvi;
    if (find_regname_value_info(&rvi, ea, regname.c_str()))
    {
        uint64 val = 0;
        if (rvi.get_num(&val))
        {
            return {
                { "ea",       ea_hex(ea) },
                { "reg",      regname },
                { "resolved", true },
                { "value",    val },
                { "status",   "constant" },
            };
        }

        if (rvi.is_numloop())
        {
            json init_vals = json::array();
            for (const reg_value_def_t *v = rvi.vals_begin(); v != rvi.vals_end(); ++v)
                init_vals.push_back(v->val);

            return {
                { "ea",       ea_hex(ea) },
                { "reg",      regname },
                { "resolved", false },
                { "value",    nullptr },
                { "status",   "numloop" },
                { "loop",     {
                    { "stride",         rvi.get_stride() },
                    { "initial_values", init_vals },
                } },
            };
        }

        if (rvi.is_spd())
        {
            sval_t spd = 0;
            rvi.get_spd(&spd);
            return {
                { "ea",       ea_hex(ea) },
                { "reg",      regname },
                { "resolved", false },
                { "value",    nullptr },
                { "status",   "sp_delta" },
                { "sp_delta", (int64_t)spd },
            };
        }

        if (rvi.is_dead_end() || rvi.aborted())
        {
            return {
                { "ea",       ea_hex(ea) },
                { "reg",      regname },
                { "resolved", false },
                { "value",    nullptr },
                { "status",   rvi.is_dead_end() ? "dead_end" : "aborted" },
            };
        }

        json out = {
            { "ea",       ea_hex(ea) },
            { "reg",      regname },
            { "resolved", false },
            { "value",    nullptr },
            { "status",   "not_constant" },
        };
        if (rvi.vals_size() > 0)
        {
            json vals = json::array();
            for (const reg_value_def_t *v = rvi.vals_begin(); v != rvi.vals_end(); ++v)
                vals.push_back(v->val);
            out["values"] = vals;
        }
        return out;
    }

    uint64 val = 0;
    int rc = find_reg_value(&val, ea, regnum);

    // 1 resolved to a constant, 0 not constant here, negative means analysis failed.
    const char *status = rc == 1 ? "constant" : (rc == 0 ? "not_constant" : "failed");
    return {
        { "ea",       ea_hex(ea) },
        { "reg",      regname },
        { "resolved", rc == 1 },
        { "value",    rc == 1 ? json(val) : json(nullptr) },
        { "status",   status },
    };
}

// Everything IDA flagged as questionable during analysis.
json cmd_problems(const json &params)
{
    const size_t limit = opt_limit(params, 100);

    static const struct { problist_id_t id; const char *name; } kinds[] = {
        { PR_NOBASE,    "no_base"    }, { PR_NONAME,     "no_name"    },
        { PR_NOFOP,     "no_fop"     }, { PR_NOCMT,      "no_comment" },
        { PR_NOXREFS,   "no_xrefs"   }, { PR_JUMP,       "jump"       },
        { PR_DISASM,    "disasm"     }, { PR_HEAD,       "head"       },
        { PR_ILLADDR,   "bad_addr"   }, { PR_MANYLINES,  "many_lines" },
        { PR_BADSTACK,  "bad_stack"  }, { PR_ATTN,       "attention"  },
        { PR_FINAL,     "final"      }, { PR_ROLLED,     "rolled"     },
        { PR_COLLISION, "collision"  }, { PR_DECIMP,     "decimp"     },
    };

    json items = json::array();
    for (const auto &k : kinds)
    {
        for (ea_t p = get_problem(k.id, 0);
             p != BADADDR && items.size() < limit;
             p = get_problem(k.id, p + 1))
        {
            qstring desc;
            get_problem_desc(&desc, k.id, p);
            items.push_back({
                { "ea",          ea_hex(p) },
                { "kind",        k.name },
                { "description", desc.c_str() },
            });
        }
    }
    return { { "count", (int)items.size() }, { "problems", items } };
}

// Relocations, which reveal the operands the loader rewrote.
json cmd_fixups(const json &params)
{
    const size_t limit = opt_limit(params, 200);
    const ea_t start = params.contains("start") ? require_ea(params, "start") : 0;

    json items = json::array();
    for (ea_t p = get_first_fixup_ea(); p != BADADDR && items.size() < limit;
         p = get_next_fixup_ea(p))
    {
        if (p < start)
            continue;

        fixup_data_t fd;
        if (!fd.get(p))
            continue;

        items.push_back({
            { "ea",     ea_hex(p) },
            { "type",   (int)fd.get_type() },
            { "base",   ea_hex(fd.get_base()) },
            { "target", ea_hex(fd.get_base() + fd.off) },
        });
    }
    return { { "count", (int)items.size() }, { "fixups", items } };
}

// Segment register values, which decide addressing on segmented targets.
json cmd_seg_regs(const json &params)
{
    ea_t ea = require_ea(params);

    json regs = json::array();
    for (int r = PH.reg_first_sreg; r <= PH.reg_last_sreg; r++)
    {
        sel_t v = get_sreg(ea, r);
        if (v == BADSEL)
            continue;
        regs.push_back({
            { "reg",   PH.reg_names[r] },
            { "value", ea_hex((ea_t)v) },
        });
    }
    return { { "ea", ea_hex(ea) }, { "registers", regs } };
}

const command_entry_t kCommands[] = {
    { "switch_info", cmd_switch_info },
    { "try_blocks",  cmd_try_blocks  },
    { "reg_value",   cmd_reg_value   },
    { "problems",    cmd_problems    },
    { "fixups",      cmd_fixups      },
    { "seg_regs",    cmd_seg_regs    },
};

}  // namespace

void register_flow_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
