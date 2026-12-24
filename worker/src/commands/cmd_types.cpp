#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <typeinf.hpp>
#include <name.hpp>
#include <funcs.hpp>
#include <bytes.hpp>
#include <hexrays.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

bool apply_type_string(ea_t ea, const std::string &type_str, bool quoted_names)
{
    // apply_cdecl needs the trailing ';' that the documented examples omit.
    std::string cdecl_str = type_str;
    size_t last = cdecl_str.find_last_not_of(" \t\r\n");
    if (last == std::string::npos || cdecl_str[last] != ';')
        cdecl_str += ';';

    bool ok = false;
    if (!quoted_names)
        ok = apply_cdecl(nullptr, ea, cdecl_str.c_str());

    if (!ok)
    {
        tinfo_t tif;
        const int pt_flags = PT_SIL | (quoted_names ? PT_QUOTED_NAMES : 0);
        if (parse_decl(&tif, nullptr, nullptr, type_str.c_str(), pt_flags))
            ok = apply_tinfo(ea, tif, TINFO_DEFINITE);
    }

    return ok;
}

json cmd_set_type(const json &params)
{
    ea_t ea = require_ea(params);
    std::string type_str = params.at("type").get<std::string>();
    const bool quoted_names = params.value("quoted_names", false);

    if (!apply_type_string(ea, type_str, quoted_names))
        throw std::runtime_error("Failed to apply type: " + type_str);

    tinfo_t result_tif;
    qstring applied;
    if (get_tinfo(&result_tif, ea))
        result_tif.print(&applied);

    return {{"ea", ea_hex(ea)}, {"type", applied.c_str()}, {"success", true}};
}

// The reported size of a type, or null when it has none.
//
// get_size() answers BADSIZE for a function and for an incomplete struct. Passed
// through, that renders as 18446744073709551615 — a number no type can have, which
// reads as a real answer rather than as "no size".
json type_size(const tinfo_t &tif)
{
    const asize_t n = tif.get_size();
    return (tif.is_func() || n == BADSIZE) ? json(nullptr) : json((size_t)n);
}

json cmd_type_inspect(const json &params)
{
    tinfo_t tif;

    if (params.contains("ea"))
    {
        ea_t ea = parse_ea(params["ea"]);
        if (!get_tinfo(&tif, ea))
            throw std::runtime_error("No type at address");
    }
    else if (params.contains("name"))
    {
        std::string name = params["name"].get<std::string>();
        if (!tif.get_named_type(nullptr, name.c_str()))
            throw std::runtime_error("Type not found: " + name);
    }
    else
    {
        throw std::runtime_error("Must specify 'ea' or 'name'");
    }

    qstring type_str;
    tif.print(&type_str);

    return {
        {"type",   type_str.c_str()},
        {"size",   type_size(tif)},
        {"is_ptr", tif.is_ptr()},
        {"is_func", tif.is_func()},
        {"is_struct", tif.is_struct()},
        {"is_enum", tif.is_enum()},
        {"is_array", tif.is_array()},
    };
}

json cmd_declare_type(const json &params)
{
    std::string decl = params.at("decl").get<std::string>();
    const bool quoted_names = params.value("quoted_names", false);
    const int hti_flags = HTI_DCL | (quoted_names ? HTI_QUOTED_NAMES : 0);

    // parse_decls returns an error count, negative on hard failure — never a
    // count of parsed types.
    int count = parse_decls(nullptr, decl.c_str(), nullptr, hti_flags);
    if (count < 0)
        throw std::runtime_error("Failed to parse declaration");

    return {{"errors", count}, {"parsed", count == 0}, {"success", true}};
}

json cmd_type_query(const json &params)
{
    std::string filter = params.value("filter", std::string{});
    size_t limit = opt_limit(params, 50);

    json types = json::array();
    til_t* ti = get_idati();
    if (!ti) return {{"types", types}};

    uint32_t count = get_ordinal_count(ti);
    for (uint32_t ord = 1; ord <= count && types.size() < limit; ord++)
    {
        const char* name = get_numbered_type_name(ti, ord);
        if (!name) continue;

        if (!filter.empty() && std::string(name).find(filter) == std::string::npos)
            continue;

        tinfo_t tif;
        if (tif.get_numbered_type(ti, ord))
        {
            qstring type_str;
            tif.print(&type_str);

            types.push_back({
                {"ordinal", ord},
                {"name",    name},
                {"type",    type_str.c_str()},
                {"size",    type_size(tif)},
            });
        }
    }

    return {{"types", types}, {"total", count}};
}

json cmd_search_structs(const json &params)
{
    std::string filter = params.value("filter", std::string{});
    size_t limit = opt_limit(params, 50);

    json structs = json::array();
    til_t* ti = get_idati();
    if (!ti) return {{"structs", structs}};

    uint32_t count = get_ordinal_count(ti);
    for (uint32_t ord = 1; ord <= count && structs.size() < limit; ord++)
    {
        const char* name = get_numbered_type_name(ti, ord);
        if (!name) continue;

        tinfo_t tif;
        if (!tif.get_numbered_type(ti, ord)) continue;
        if (!tif.is_struct() && !tif.is_union()) continue;

        if (!filter.empty() && std::string(name).find(filter) == std::string::npos)
            continue;

        qstring type_str;
        tif.print(&type_str);

        structs.push_back({
            {"name", name},
            {"type", type_str.c_str()},
            {"size", type_size(tif)},
            {"is_union", tif.is_union()},
        });
    }

    return {{"structs", structs}};
}

json cmd_infer_types(const json &params)
{
    const ea_t func_ea = require_func_ea(params);
    cfuncptr_t cfunc = require_decompiled(func_ea);

    json vars = json::array();
    lvars_t* lvars = cfunc->get_lvars();
    if (lvars)
    {
        for (size_t i = 0; i < lvars->size(); i++)
        {
            lvar_t& lv = (*lvars)[i];
            qstring type_str;
            lv.type().print(&type_str);

            vars.push_back({
                {"name",    lv.name.c_str()},
                {"type",    type_str.c_str()},
                {"is_arg",  lv.is_arg_var()},
            });
        }
    }

    return {{"ea", ea_hex(func_ea)}, {"variables", vars}};
}

json cmd_enum_upsert(const json &params)
{
    std::string ename = params.at("name").get<std::string>();
    auto members = params.at("members");
    bool bitfield = params.value("bitfield", false);

    std::string decl = "enum " + ename + " { ";
    for (size_t i = 0; i < members.size(); i++)
    {
        std::string mname = members[i].at("name").get<std::string>();
        int64_t mval = members[i].at("value").get<int64_t>();
        if (i > 0) decl += ", ";
        char buf[64];
        qsnprintf(buf, sizeof(buf), "%s = %lld", mname.c_str(), (long long)mval);
        decl += buf;
    }
    decl += " };";

    int count = parse_decls(nullptr, decl.c_str(), nullptr, HTI_DCL);
    if (count < 0)
        throw std::runtime_error("Failed to create enum: " + ename);

    tinfo_t tif;
    if (!tif.get_named_type(nullptr, ename.c_str()) || !tif.is_enum())
        throw std::runtime_error("Created enum could not be reloaded: " + ename);

    const tinfo_t::bitmask_cvt_stance_t stance =
        bitfield ? tinfo_t::ENUMBM_ON : tinfo_t::ENUMBM_OFF;
    tinfo_code_t rc = tif.set_enum_is_bitmask(stance);
    if (bitfield && rc != TERR_OK)
        throw std::runtime_error("Failed to set enum as bitmask: " + ename);

    if (rc == TERR_OK)
    {
        tinfo_code_t save_rc = tif.set_named_type(nullptr, ename.c_str(), NTF_TYPE | NTF_REPLACE);
        if (bitfield && save_rc != TERR_OK)
            throw std::runtime_error("Failed to persist bitmask enum: " + ename);
    }

    tinfo_t verified;
    const bool is_bitmask = verified.get_named_type(nullptr, ename.c_str())
                         && verified.is_bitmask_enum();

    return {
        {"name",     ename},
        {"members",  members.size()},
        {"bitfield", is_bitmask},
        {"success",  true},
    };
}

json cmd_read_struct(const json &params)
{
    ea_t ea = require_ea(params);
    std::string sname = params.at("struct_name").get<std::string>();

    tinfo_t tif;
    if (!tif.get_named_type(nullptr, sname.c_str()))
        throw std::runtime_error("Struct not found: " + sname);

    if (!tif.is_struct() && !tif.is_union())
        throw std::runtime_error("Not a struct/union: " + sname);

    asize_t ssize = tif.get_size();
    if (ssize == 0 || ssize == BADSIZE)
        throw std::runtime_error("Cannot determine struct size");

    std::vector<uint8_t> data(ssize);
    const size_t stored = read_available(data.data(), ssize, ea);

    udt_type_data_t udt;
    if (!tif.get_udt_details(&udt))
        throw std::runtime_error("Cannot get struct details");

    // In IDA 9.5, bitfield allocation order can differ from byte endianness
    // (per-UDT TAUDT_INVBF / inf_get_bf_order()). Keep byte assembly on inf_is_be().
    const bf_order_t bf_order = tif.get_bf_order();
    const bool bf_msb_first = (bf_order == BFO_MSB_TO_LSB);
    bool has_bitfields = false;

    json fields = json::array();
    for (size_t i = 0; i < udt.size(); i++)
    {
        udm_t& m = udt[i];
        qstring mname = m.name;

        qstring mtype;
        m.type.print(&mtype);

        json field = {
            {"name", mname.c_str()},
            {"type", mtype.c_str()},
        };

        // udm_t::offset and ::size are in bits. Dividing both by 8 collapses any
        // field narrower than a byte to size 0, and loses the bit position of the
        // rest, so a bitfield has to be read out of its storage unit by hand.
        if (m.is_bitfield())
        {
            has_bitfields = true;
            bitfield_type_data_t bi;
            if (!m.type.get_bitfield_details(&bi) || bi.nbytes == 0 || bi.width == 0)
            {
                // A zero-width bitfield is an alignment directive and holds nothing.
                // Dropping it would leave the field list disagreeing with the type.
                field["offset"]    = m.offset / 8;
                field["size"]      = nullptr;
                field["bit_width"] = bi.width;
                field["hex"]       = nullptr;
                field["value"]     = nullptr;
                fields.push_back(field);
                continue;
            }

            const uint64 unit_bits = (uint64)bi.nbytes * 8;
            const uint64 unit_off  = (m.offset / unit_bits) * bi.nbytes;
            const uint64 bit_in    = m.offset % unit_bits;

            field["offset"]     = unit_off;
            field["size"]       = nullptr;   // Not a whole number of bytes.
            field["bit_offset"] = m.offset;
            field["bit_width"]  = bi.width;

            if (unit_off + bi.nbytes > stored)
            {
                field["hex"]      = nullptr;
                field["value"]    = nullptr;
                field["no_data"]  = true;
                fields.push_back(field);
                continue;
            }

            // Byte assembly follows target endianness; bit extraction follows
            // the UDT's resolved bitfield allocation order.
            uint64 unit = 0;
            for (uint64 b = 0; b < bi.nbytes; b++)
                unit |= (uint64)data[unit_off + b] << (inf_is_be() ? (unit_bits - 8 - b * 8) : (b * 8));

            const uint64 shift = bf_msb_first ? (unit_bits - bit_in - bi.width) : bit_in;
            const uint64 mask  = bi.width >= 64 ? ~0ULL : ((1ULL << bi.width) - 1);
            uint64 raw = (unit >> shift) & mask;

            if (!bi.is_unsigned && bi.width < 64 && ((raw >> (bi.width - 1)) & 1) != 0)
                field["value"] = (int64)(raw | ~mask);   // Sign-extend from the field's width.
            else
                field["value"] = raw;

            char h[24];
            qsnprintf(h, sizeof(h), "%llX", (unsigned long long)raw);
            field["hex"] = h;    // The field's own bits, not the bytes around them.

            fields.push_back(field);
            continue;
        }

        const asize_t moff  = m.offset / 8;
        const asize_t msize = m.size / 8;
        const asize_t avail = moff < stored ? qmin(msize, (asize_t)(stored - moff)) : 0;

        field["offset"] = moff;
        field["size"]   = msize;
        field["hex"]    = avail > 0 ? json(to_hex(data.data() + moff, avail)) : json(nullptr);
        // A zero-filled buffer would report an unstored field as a stored zero.
        if (avail < msize)
            field[avail == 0 ? "no_data" : "partial"] = true;

        fields.push_back(field);
    }

    json out = {{"ea", ea_hex(ea)}, {"struct", sname}, {"size", ssize}, {"fields", fields}};
    if (has_bitfields)
        out["bitfield_order"] = bf_msb_first ? "msb_to_lsb" : "lsb_to_msb";
    if (stored < (size_t)ssize)
    {
        out["stored"]    = stored;
        out["truncated"] = true;
    }
    return out;
}

json cmd_type_apply_batch(const json &params)
{
    auto items = params.at("items");
    const bool quoted_names = params.value("quoted_names", false);
    json results = json::array();
    int success_count = 0;

    for (auto& item : items)
    {
        ea_t ea = parse_ea(item.at("ea"));
        std::string type_str = item.at("type").get<std::string>();

        const bool ok = apply_type_string(ea, type_str, quoted_names);
        if (ok) success_count++;

        qstring applied;
        if (ok)
        {
            tinfo_t result_tif;
            if (get_tinfo(&result_tif, ea))
                result_tif.print(&applied);
        }

        results.push_back({
            {"ea", ea_hex(ea)},
            {"success", ok},
            {"type", ok ? applied.c_str() : type_str.c_str()},
        });
    }

    return {{"results", results}, {"success_count", success_count}, {"total", items.size()}};
}

const command_entry_t kCommands[] = {
    { "set_type",         cmd_set_type },
    { "type_inspect",     cmd_type_inspect },
    { "declare_type",     cmd_declare_type },
    { "type_query",       cmd_type_query },
    { "search_structs",   cmd_search_structs },
    { "infer_types",      cmd_infer_types },
    { "enum_upsert",      cmd_enum_upsert },
    { "read_struct",      cmd_read_struct },
    { "type_apply_batch", cmd_type_apply_batch },
};

}  // namespace

void register_type_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
