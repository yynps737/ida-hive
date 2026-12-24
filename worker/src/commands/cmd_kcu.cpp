#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <kcu.h>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

kcu_svc_t &require_kcu()
{
    kcu_svc_t *svc = get_kcu_svc();
    if (svc == nullptr)
        throw std::runtime_error(
            "not an Apple kernelcache database (kcu services unavailable)");
    return *svc;
}

kc_type_t parse_kc_type(const std::string &s)
{
    if (s == "boot")   return kc_boot;
    if (s == "system") return kc_system;
    if (s == "aux")    return kc_aux;
    throw std::runtime_error("unknown collection '" + s + "' (use: boot/system/aux)");
}

std::string format_uuid(const uchar uuid[16])
{
    char buf[40];
    qsnprintf(buf, sizeof(buf),
              "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
              uuid[0], uuid[1], uuid[2], uuid[3],
              uuid[4], uuid[5], uuid[6], uuid[7],
              uuid[8], uuid[9], uuid[10], uuid[11],
              uuid[12], uuid[13], uuid[14], uuid[15]);
    return buf;
}

json serialize_region(const kcu_region_info_t &r)
{
    return {
        { "type",     kcu_region_type_name(r.type) },
        { "start",    ea_hex(r.start) },
        { "size",     (uint64)r.size },
        { "segname",  r.segname.c_str() },
        { "sectname", r.sectname.c_str() },
    };
}

json serialize_kext_ref(const kcu_svc_t &svc, kext_coords_t kext)
{
    if (!kext.is_valid())
        return json(nullptr);

    qstring name;
    svc.get_kext_name(&name, kext);
    return {
        { "kc",     kc_type_name(kext.get_kc()) },
        { "index",  kext.get_index() },
        { "packed", kext.packed },
        { "name",   name.c_str() },
    };
}

json serialize_kalloc_view(const kcu_kalloc_view_t &v)
{
    return {
        { "ea",        ea_hex(v.ea) },
        { "site_name", v.site_name.c_str() },
        { "type",      v.type.c_str() },
        { "sig",       v.sig.c_str() },
        { "sig_hdr",   v.sig_hdr.c_str() },
        { "size",      v.size },
        { "size_hdr",  v.size_hdr },
        { "flags",     v.flags },
        { "ptr_depth", v.ptr_depth },
        { "var_view",  v.var_view },
    };
}

json cmd_kc_status(const json &)
{
    kcu_svc_t *svc = get_kcu_svc();
    if (svc == nullptr)
        return { { "is_kernelcache", false } };

    kcu_linked_kc_info_vec_t linked;
    svc->get_linked_kcs(&linked);
    json linked_json = json::array();
    for (const kcu_linked_kc_info_t &lk : linked)
    {
        linked_json.push_back({
            { "kc",     kc_type_name(lk.kc) },
            { "loaded", lk.loaded },
            { "base",   lk.base == BADADDR ? json(nullptr) : json(ea_hex(lk.base)) },
            { "path",   lk.path.c_str() },
        });
    }

    return {
        { "is_kernelcache",           true },
        { "collections",              svc->get_kcs_count() },
        { "regions",                  svc->get_regions_count() },
        { "extrefs",                  svc->get_extrefs_count() },
        { "has_symbols",              svc->has_symbols() },
        { "load_kexts_requests_count", svc->get_load_kexts_requests_count() },
        { "linked_kcs",               linked_json },
    };
}

json cmd_kc_kexts(const json &params)
{
    kcu_svc_t &svc = require_kcu();
    const size_t limit = opt_limit(params, 200);
    const std::string filter = opt_str(params, "filter");
    const bool loaded_only = params.value("loaded_only", false);
    const std::string kc_filter = opt_str(params, "kc");

    std::vector<kc_type_t> collections;
    if (!kc_filter.empty())
        collections.push_back(parse_kc_type(kc_filter));
    else
        collections = { kc_boot, kc_system, kc_aux };

    size_t total = 0;
    json items = json::array();
    for (kc_type_t kc : collections)
    {
        qstrvec_t names;
        svc.get_kc_kexts_names(&names, kc);
        total += names.size();

        for (size_t i = 0; i < names.size() && items.size() < limit; i++)
        {
            const qstring &nm = names[i];
            if (!filter.empty() && qstrstr(nm.c_str(), filter.c_str()) == nullptr)
                continue;

            const kext_coords_t coords(kc, (uint32)i);
            const bool loaded = svc.is_kext_loaded(coords);
            if (loaded_only && !loaded)
                continue;

            items.push_back({
                { "kc",            kc_type_name(kc) },
                { "index",         (uint32)i },
                { "name",          nm.c_str() },
                { "loaded",        loaded },
                { "size",          (uint64)svc.get_kext_total_size(coords) },
                { "symbols_count", svc.get_kext_symbols_count(coords) },
            });
        }
    }

    return {
        { "total",    total },
        { "returned", items.size() },
        { "kexts",    items },
    };
}

json cmd_kc_locate(const json &params)
{
    kcu_svc_t &svc = require_kcu();
    const ea_t ea = require_ea(params);

    const kcu_address_info_t info = svc.locate_address(ea);
    if (!info.valid())
        return { { "ea", ea_hex(ea) }, { "found", false } };

    return {
        { "ea",          ea_hex(ea) },
        { "found",       true },
        { "kc",          kc_type_name(info.kc) },
        { "file_offset", info.file_offset },
        { "region",      serialize_region(info.region) },
        { "kext",        serialize_kext_ref(svc, info.kext) },
    };
}

json cmd_kc_kext_info(const json &params)
{
    kcu_svc_t &svc = require_kcu();
    const std::string bundle_id = require_str(params, "name");

    const kext_coords_t coords = svc.get_kext_coords(bundle_id.c_str());
    if (!coords.is_valid())
        throw std::runtime_error("no such KEXT in kernelcache: " + bundle_id);

    kcu_kext_info_t info;
    const bool has_info = svc.get_kext_info(&info, coords);

    json deps = json::array();
    json iokit = json::array();
    if (has_info)
    {
        for (const kcu_kext_dep_t &d : info.deps)
            deps.push_back({ { "id", d.id.c_str() }, { "version", d.version.c_str() } });
        for (const qstring &c : info.iokit_classes)
            iokit.push_back(c.c_str());
    }

    kcu_region_info_vec_t regions;
    svc.get_kext_regions(&regions, coords, true);
    json regions_json = json::array();
    for (const kcu_region_info_t &r : regions)
        regions_json.push_back(serialize_region(r));

    return {
        { "id",              has_info ? info.id.c_str() : bundle_id.c_str() },
        { "name",            has_info ? info.name.c_str() : "" },
        { "version",         has_info ? info.version.c_str() : "" },
        { "path",            has_info ? info.path.c_str() : "" },
        { "executable",      has_info ? info.executable.c_str() : "" },
        { "kc",              kc_type_name(coords.get_kc()) },
        { "index",           coords.get_index() },
        { "loaded",          svc.is_kext_loaded(coords) },
        { "total_size",      (uint64)svc.get_kext_total_size(coords) },
        { "symbols_count",   svc.get_kext_symbols_count(coords) },
        { "kinfo_ea",        has_info && info.kinfo_ea ? json(ea_hex((ea_t)info.kinfo_ea)) : json(nullptr) },
        { "loadaddr",        has_info && info.loadaddr ? json(ea_hex((ea_t)info.loadaddr)) : json(nullptr) },
        { "execsize",        has_info ? info.execsize : 0 },
        { "kernel_resource", has_info ? info.kernel_resource : false },
        { "uuid",            has_info && info.has_uuid() ? json(format_uuid(info.uuid)) : json(nullptr) },
        { "deps",            deps },
        { "iokit_classes",   iokit },
        { "regions",         regions_json },
    };
}

json cmd_kc_find(const json &params)
{
    kcu_svc_t &svc = require_kcu();
    const std::string query = require_str(params, "query");
    const std::string kind = opt_str(params, "kind", "symbol");
    const size_t limit = opt_limit(params, 100);

    uint32 flags = 0;
    if (params.value("loaded_only", false))      flags |= KFSF_LOADED_KEXTS_ONLY;
    if (params.value("case_insensitive", false)) flags |= KFSF_CASE_INSENSITIVE;
    if (params.value("scope_linked", false))     flags |= KFSF_SCOPE_LINKED;
    if (params.value("all_sections", false))     flags |= KFSF_ALL_SECTIONS;

    json matches = json::array();
    if (kind == "symbol")
    {
        kcu_symbol_match_vec_t out;
        svc.find_symbol(&out, query.c_str(), flags, limit);
        for (const kcu_symbol_match_t &m : out)
        {
            matches.push_back({
                { "symbol", std::string(m.symbol) },
                { "ea",     ea_hex(m.ea) },
                { "kext",   serialize_kext_ref(svc, m.kext) },
            });
        }
        return {
            { "kind",        kind },
            { "query",       query },
            { "has_symbols", svc.has_symbols() },
            { "count",       matches.size() },
            { "matches",     matches },
        };
    }

    if (kind == "string")
    {
        kcu_string_match_vec_t out;
        svc.find_string(&out, query.c_str(), flags, limit);
        for (const kcu_string_match_t &m : out)
        {
            matches.push_back({
                { "ea",          ea_hex(m.ea) },
                { "file_offset", m.file_offset },
                { "context",     m.context.c_str() },
                { "kext",        serialize_kext_ref(svc, m.kext) },
            });
        }
        return {
            { "kind",    kind },
            { "query",   query },
            { "count",   matches.size() },
            { "matches", matches },
        };
    }

    throw std::runtime_error("kind must be 'symbol' or 'string', got '" + kind + "'");
}

json cmd_kc_kalloc_views(const json &params)
{
    kcu_svc_t &svc = require_kcu();
    const size_t limit = opt_limit(params, 200);

    if (params.contains("ea") && !params["ea"].is_null())
    {
        const ea_t ea = require_ea(params, "ea");
        kcu_kalloc_view_t view;
        if (!svc.get_kalloc_view(&view, ea))
            return { { "ea", ea_hex(ea) }, { "found", false }, { "views", json::array() } };

        return {
            { "ea",    ea_hex(ea) },
            { "found", true },
            { "views", json::array({ serialize_kalloc_view(view) }) },
        };
    }

    const char *type_name = nullptr;
    std::string type_buf;
    if (params.contains("type_name") && !params["type_name"].is_null())
    {
        type_buf = params["type_name"].get<std::string>();
        type_name = type_buf.c_str();
    }

    kcu_kalloc_view_vec_t views;
    svc.get_kalloc_views(&views, type_name);

    json out = json::array();
    for (size_t i = 0; i < views.size() && out.size() < limit; i++)
        out.push_back(serialize_kalloc_view(views[i]));

    return {
        { "total",    views.size() },
        { "returned", out.size() },
        { "views",    out },
    };
}

const command_entry_t kCommands[] = {
    { "kc_status",       cmd_kc_status },
    { "kc_kexts",        cmd_kc_kexts },
    { "kc_locate",       cmd_kc_locate },
    { "kc_kext_info",    cmd_kc_kext_info },
    { "kc_find",         cmd_kc_find },
    { "kc_kalloc_views", cmd_kc_kalloc_views },
};

}  // namespace

void register_kcu_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
