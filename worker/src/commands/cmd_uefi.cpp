#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <uefi.h>

#include <algorithm>
#include <cctype>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

bool icontains(const char *haystack, const std::string &needle)
{
    if (needle.empty())
        return true;
    std::string h = haystack ? haystack : "";
    std::string n = needle;
    auto to_low = [](unsigned char c) { return (char)std::tolower(c); };
    std::transform(h.begin(), h.end(), h.begin(), to_low);
    std::transform(n.begin(), n.end(), n.begin(), to_low);
    return h.find(n) != std::string::npos;
}

uefi_svc_t &require_uefi()
{
    uefi_svc_t *svc = get_uefi_svc();
    if (svc == nullptr)
        throw std::runtime_error(
            "not a UEFI database (uefi services unavailable)");
    return *svc;
}

const char *proto_kind_name(uefi_proto_kind_t k)
{
    switch (k)
    {
        case UEFI_PK_INSTALL:   return "install";
        case UEFI_PK_UNINSTALL: return "uninstall";
        case UEFI_PK_LOCATE:    return "locate";
        case UEFI_PK_NOTIFY:    return "notify";
    }
    return "unknown";
}

const char *guid_state_name(uefi_guid_state_t s)
{
    switch (s)
    {
        case UEFI_GS_UNKNOWN: return "unknown";
        case UEFI_GS_KNOWN:   return "known";
        case UEFI_GS_NULL:    return "null";
    }
    return "unknown";
}

json guid_json(const uefi_guid_t &g)
{
    return g.empty() ? json(nullptr) : json(g.to_str().c_str());
}

json cmd_uefi_status(const json &)
{
    uefi_svc_t *svc = get_uefi_svc();
    if (svc == nullptr)
        return { { "is_uefi", false } };

    return {
        { "is_uefi",       true },
        { "api_version",   svc->get_version() },
        { "analyzed",      svc->is_analyzed() },
        { "modules_count", svc->get_modules_count() },
    };
}

json cmd_uefi_modules(const json &params)
{
    uefi_svc_t &svc = require_uefi();
    const size_t limit = opt_limit(params, 200);
    const std::string filter = opt_str(params, "filter");

    uefi_module_vec_t mods;
    svc.get_modules(&mods);

    json items = json::array();
    for (size_t i = 0; i < mods.size() && items.size() < limit; i++)
    {
        const uefi_module_t &m = mods[i];
        if (!filter.empty() && qstrstr(m.name.c_str(), filter.c_str()) == nullptr)
            continue;

        items.push_back({
            { "index",    (int)i },
            { "name",     m.name.c_str() },
            { "guid",     guid_json(m.guid) },
            { "kind",     m.kind.c_str() },
            { "start",    m.start == BADADDR ? json(nullptr) : json(ea_hex(m.start)) },
            { "end",      m.end == BADADDR ? json(nullptr) : json(ea_hex(m.end)) },
            { "entry",    m.entry == BADADDR ? json(nullptr) : json(ea_hex(m.entry)) },
            { "ffs_type", m.ffs_type },
            { "is_64bit", m.is64() },
        });
    }

    return {
        { "total",    mods.size() },
        { "returned", items.size() },
        { "modules",  items },
    };
}

json cmd_uefi_protocols(const json &params)
{
    uefi_svc_t &svc = require_uefi();
    const size_t limit = opt_limit(params, 200);
    const std::string kind_filter = opt_str(params, "kind");
    const std::string guid_filter = opt_str(params, "guid");
    const std::string name_filter = opt_str(params, "name");
    const bool has_mod_filter = params.contains("module") && !params["module"].is_null();
    const int mod_filter = has_mod_filter ? params["module"].get<int>() : -1;

    uefi_protocol_vec_t protos;
    svc.get_protocols(&protos);

    json items = json::array();
    for (const uefi_protocol_t &p : protos)
    {
        if (items.size() >= limit)
            break;

        const char *kname = proto_kind_name(p.kind);
        if (!kind_filter.empty() && kind_filter != kname)
            continue;
        if (has_mod_filter && p.module != mod_filter)
            continue;
        if (!name_filter.empty() && qstrstr(p.name.c_str(), name_filter.c_str()) == nullptr)
            continue;

        const qstring gstr = p.guid_state == UEFI_GS_KNOWN ? p.guid.to_str() : qstring();
        if (!guid_filter.empty() && !icontains(gstr.c_str(), guid_filter))
            continue;

        items.push_back({
            { "call_ea",    p.call_ea == BADADDR ? json(nullptr) : json(ea_hex(p.call_ea)) },
            { "iface",      p.iface == BADADDR ? json(nullptr) : json(ea_hex(p.iface)) },
            { "kind",       kname },
            { "guid_state", guid_state_name(p.guid_state) },
            { "guid",       p.guid_state == UEFI_GS_KNOWN ? json(gstr.c_str()) : json(nullptr) },
            { "name",       p.name.c_str() },
            { "service",    p.service.c_str() },
            { "module",     p.module },
        });
    }

    return {
        { "total",     protos.size() },
        { "returned",  items.size() },
        { "protocols", items },
    };
}

json cmd_uefi_interfaces(const json &params)
{
    uefi_svc_t &svc = require_uefi();
    const size_t limit = opt_limit(params, 200);
    const std::string struct_filter = opt_str(params, "struct_name");
    const bool has_mod_filter = params.contains("module") && !params["module"].is_null();
    const int mod_filter = has_mod_filter ? params["module"].get<int>() : -1;

    uefi_interface_vec_t ifaces;
    svc.get_interfaces(&ifaces);

    json items = json::array();
    for (const uefi_interface_t &ifc : ifaces)
    {
        if (items.size() >= limit)
            break;
        if (has_mod_filter && ifc.module != mod_filter)
            continue;
        if (!struct_filter.empty()
            && qstrstr(ifc.struct_name.c_str(), struct_filter.c_str()) == nullptr)
            continue;

        items.push_back({
            { "ea",                  ifc.ea == BADADDR ? json(nullptr) : json(ea_hex(ifc.ea)) },
            { "struct_name",         ifc.struct_name.c_str() },
            { "guid",                guid_json(ifc.guid) },
            { "module",              ifc.module },
            { "synthesized",         ifc.is_synthesized() },
            { "no_type_propagation", ifc.no_type_propagation() },
        });
    }

    return {
        { "total",      ifaces.size() },
        { "returned",   items.size() },
        { "interfaces", items },
    };
}

json cmd_uefi_member_xrefs(const json &params)
{
    uefi_svc_t &svc = require_uefi();
    const std::string struct_name = require_str(params, "struct_name");

    uint64 offset = 0;
    std::string member;
    if (params.contains("member") && !params["member"].is_null())
    {
        member = params["member"].get<std::string>();
        if (!svc.get_member_offset(&offset, struct_name.c_str(), member.c_str()))
            throw std::runtime_error("member '" + member + "' not found in '" + struct_name + "'");
    }
    else if (params.contains("offset") && !params["offset"].is_null())
    {
        offset = params["offset"].get<uint64>();
    }
    else
    {
        throw std::runtime_error("must specify either 'member' or 'offset'");
    }

    eavec_t calls;
    svc.get_member_calls(&calls, struct_name.c_str(), offset);
    json calls_json = json::array();
    for (ea_t c : calls)
        calls_json.push_back(ea_hex(c));

    uefi_member_impl_vec_t impls;
    svc.get_member_impls(&impls, struct_name.c_str(), offset);
    json impls_json = json::array();
    for (const uefi_member_impl_t &im : impls)
    {
        impls_json.push_back({
            { "func",   im.func == BADADDR ? json(nullptr) : json(ea_hex(im.func)) },
            { "iface",  im.iface == BADADDR ? json(nullptr) : json(ea_hex(im.iface)) },
            { "module", im.module },
        });
    }

    return {
        { "struct_name", struct_name },
        { "member",      member.empty() ? json(nullptr) : json(member) },
        { "offset",      offset },
        { "calls",       calls_json },
        { "impls",       impls_json },
    };
}

json cmd_uefi_guid(const json &params)
{
    uefi_svc_t &svc = require_uefi();

    if (params.contains("guid") && !params["guid"].is_null())
    {
        const std::string text = params["guid"].get<std::string>();
        uefi_guid_t g;
        if (!g.from_str(text.c_str()))
            throw std::runtime_error("invalid GUID format: " + text);

        qstring name;
        const bool found = svc.get_guid_name(&name, g);
        qstring proto_struct;
        const bool has_struct = svc.get_protocol_struct(&proto_struct, g);
        return {
            { "found",           found },
            { "guid",            g.to_str().c_str() },
            { "name",            found ? json(name.c_str()) : json(nullptr) },
            { "protocol_struct", has_struct ? json(proto_struct.c_str()) : json(nullptr) },
        };
    }

    if (params.contains("name") && !params["name"].is_null())
    {
        const std::string name = params["name"].get<std::string>();
        uefi_guid_t g;
        if (!svc.find_guid(&g, name.c_str()))
            return { { "found", false }, { "name", name }, { "guid", nullptr } };

        qstring proto_struct;
        const bool has_struct = svc.get_protocol_struct(&proto_struct, g);
        return {
            { "found",           true },
            { "name",            name },
            { "guid",            g.to_str().c_str() },
            { "protocol_struct", has_struct ? json(proto_struct.c_str()) : json(nullptr) },
        };
    }

    if (params.contains("ea") && !params["ea"].is_null())
    {
        const ea_t ea = require_ea(params, "ea");
        uefi_guid_t g;
        if (!svc.read_guid(&g, ea))
            throw std::runtime_error("could not read GUID at " + ea_hex(ea));

        qstring name;
        const bool found = svc.get_guid_name(&name, g);
        qstring proto_struct;
        const bool has_struct = svc.get_protocol_struct(&proto_struct, g);
        return {
            { "ea",              ea_hex(ea) },
            { "found",           found },
            { "guid",            g.to_str().c_str() },
            { "name",            found ? json(name.c_str()) : json(nullptr) },
            { "protocol_struct", has_struct ? json(proto_struct.c_str()) : json(nullptr) },
        };
    }

    throw std::runtime_error("must specify one of 'guid', 'name', or 'ea'");
}

const command_entry_t kCommands[] = {
    { "uefi_status",       cmd_uefi_status },
    { "uefi_modules",      cmd_uefi_modules },
    { "uefi_protocols",    cmd_uefi_protocols },
    { "uefi_interfaces",   cmd_uefi_interfaces },
    { "uefi_member_xrefs", cmd_uefi_member_xrefs },
    { "uefi_guid",         cmd_uefi_guid },
};

}  // namespace

void register_uefi_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
