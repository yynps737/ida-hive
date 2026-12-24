#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <license.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

json qstrvec_to_json(const qstrvec_t &v)
{
    json out = json::array();
    for (const qstring &s : v)
        out.push_back(s.c_str());
    return out;
}

json cmd_license_info(const json &)
{
    License lic;
    const qstrvec_t addons = lic.add_ons();
    const qstrvec_t features = lic.features();
    const qstrvec_t src_ids = lic.source_ids();

    return {
        { "valid",                lic.valid() },
        { "id",                   lic.id().c_str() },
        { "product",              lic.product().c_str() },
        { "edition",              lic.edition().c_str() },
        { "description",          lic.description().c_str() },
        { "product_version",      lic.product_version() },
        { "floating",             lic.floating() },
        { "start",                lic.start() },
        { "end",                  lic.end() },
        { "issued_on",            lic.issued_on() },
        { "decompiler_available", lic.decompiler_available() },
        { "decompiler_usable",    hexrays_available() },
        { "add_ons",              qstrvec_to_json(addons) },
        { "features",             qstrvec_to_json(features) },
        { "source_ids",           qstrvec_to_json(src_ids) },
        { "ida_version",          ida_library_version_str() },
        { "sdk_version",          IDA_SDK_VERSION },
    };
}

const command_entry_t kCommands[] = {
    { "license_info", cmd_license_info },
};

}  // namespace

void register_license_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
