#include "ida_hive/pch.hpp"

#include <ida.hpp>
#include <hexrays.hpp>

#include "ida_hive/commands.hpp"
#include "ida_hive/util.hpp"
#include "ida_hive/params.hpp"

namespace ida_hive {
namespace {

const char *class_kind_name(class_kind_t kind)
{
    switch (kind)
    {
        case CK_CLASS:      return "class";
        case CK_STRUCT:     return "struct";
        case CK_INTERFACE:  return "interface";
        case CK_ENUM:       return "enum";
        case CK_UNION:      return "union";
        case CK_ANNOTATION: return "annotation";
    }
    return "unknown";
}

json class_flags_json(uint32 flags)
{
    static const struct { uint32 bit; const char *name; } kFlags[] = {
        { CLF_PUBLIC,     "public"     },
        { CLF_PROTECTED,  "protected"  },
        { CLF_PRIVATE,    "private"    },
        { CLF_INTERNAL,   "internal"   },
        { CLF_STATIC,     "static"     },
        { CLF_FINAL,      "final"      },
        { CLF_ABSTRACT,   "abstract"   },
        { CLF_SYNTHETIC,  "synthetic"  },
        { CLF_EXTERNAL,   "external"   },
        { CLF_HIDDEN,     "hidden"     },
        { CLF_METHOD,     "method"     },
        { CLF_CTOR,       "ctor"       },
        { CLF_CLASS_INIT, "class_init" },
        { CLF_ENUM_CONST, "enum_const" },
    };
    json out = json::array();
    for (const auto &f : kFlags)
        if ((flags & f.bit) != 0)
            out.push_back(f.name);
    return out;
}

json qstrvec_json(const qstrvec_t &v)
{
    json out = json::array();
    for (const qstring &s : v)
        out.push_back(s.c_str());
    return out;
}

std::string join_lines(const qstrvec_t &lines)
{
    std::string out;
    for (size_t i = 0; i < lines.size(); i++)
    {
        if (i > 0)
            out += '\n';
        out += lines[i].c_str();
    }
    return out;
}

int parse_render_flags(const json &params)
{
    int flags = 0;
    if (params.value("no_bodies", false)) flags |= RCF_NO_BODIES;
    if (params.value("no_nested", false)) flags |= RCF_NO_NESTED;
    if (params.value("no_attrs", false))  flags |= RCF_NO_ATTRS;
    return flags;
}

class_t make_class_key(const json &params)
{
    class_t cls;
    cls.name = require_str(params, "name").c_str();
    if (params.contains("ea") && !params["ea"].is_null())
        cls.ea = require_ea(params, "ea");
    return cls;
}

json serialize_member(const class_member_t &m)
{
    qstring type_str;
    if (!m.type.empty())
        m.type.print(&type_str);

    return {
        { "name",    m.name.c_str() },
        { "typestr", m.typestr.c_str() },
        { "type",    type_str.c_str() },
        { "value",   m.value.c_str() },
        { "decl",    m.decl.c_str() },
        { "attrs",   qstrvec_json(m.attrs) },
        { "ea",      m.ea == BADADDR ? json(nullptr) : json(ea_hex(m.ea)) },
        { "flags",   class_flags_json(m.flags) },
    };
}

json cmd_class_list(const json &params)
{
    if (!hexrays_available())
    {
        return {
            { "supported", false },
            { "reason",    "Hex-Rays decompiler is not available" },
            { "total",     0 },
            { "classes",   json::array() },
        };
    }

    class_filter_t filter;
    filter.name = opt_str(params, "filter").c_str();
    if (params.contains("ea") && !params["ea"].is_null())
        filter.ea = require_ea(params, "ea");
    if (params.value("toplevel_only", false))
        filter.flags |= GCL_TOPLEVEL_ONLY;
    if (params.value("include_hidden", false))
        filter.flags |= GCL_INCLUDE_HIDDEN;

    const size_t limit = opt_limit(params, 200);

    classes_t classes;
    if (!get_classes(&classes, &filter))
    {
        return {
            { "supported", false },
            { "reason",    "current decompiler/language has no class model" },
            { "total",     0 },
            { "classes",   json::array() },
        };
    }

    json items = json::array();
    for (size_t i = 0; i < classes.size() && items.size() < limit; i++)
    {
        const class_t &c = classes[i];
        items.push_back({
            { "name",  c.name.c_str() },
            { "outer", c.outer.c_str() },
            { "kind",  class_kind_name(c.kind) },
            { "ea",    c.ea == BADADDR ? json(nullptr) : json(ea_hex(c.ea)) },
            { "flags", class_flags_json(c.flags) },
        });
    }

    return {
        { "supported", true },
        { "total",     classes.size() },
        { "returned",  items.size() },
        { "classes",   items },
    };
}

json cmd_class_info(const json &params)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler is not available");

    const class_t key = make_class_key(params);
    const int flags = params.value("no_text", false) ? GCI_NO_TEXT : 0;

    class_info_t info;
    if (!get_class_info(&info, key, flags))
        throw std::runtime_error("class not found or no class model available: " + std::string(key.name.c_str()));

    json fields = json::array();
    for (const class_member_t &m : info.fields)
        fields.push_back(serialize_member(m));

    json methods = json::array();
    for (const class_member_t &m : info.methods)
        methods.push_back(serialize_member(m));

    return {
        { "name",             info.cls.name.c_str() },
        { "outer",            info.cls.outer.c_str() },
        { "kind",             class_kind_name(info.cls.kind) },
        { "ea",               info.cls.ea == BADADDR ? json(nullptr) : json(ea_hex(info.cls.ea)) },
        { "flags",            class_flags_json(info.cls.flags) },
        { "source_file",      info.source_file.c_str() },
        { "type_params",      info.type_params.c_str() },
        { "enclosing_method", info.enclosing_method.c_str() },
        { "supertypes",       qstrvec_json(info.supertypes) },
        { "interfaces",       qstrvec_json(info.interfaces) },
        { "attrs",            qstrvec_json(info.attrs) },
        { "nested",           qstrvec_json(info.nested) },
        { "decl",             qstrvec_json(info.decl) },
        { "fields",           fields },
        { "methods",          methods },
    };
}

json cmd_class_render(const json &params)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler is not available");

    const class_t key = make_class_key(params);
    const int flags = parse_render_flags(params);

    qstrvec_t lines;
    if (!render_class(&lines, key, flags))
        throw std::runtime_error("failed to render class (unknown, hidden, or no class model): "
                                 + std::string(key.name.c_str()));

    return {
        { "name",  key.name.c_str() },
        { "lines", lines.size() },
        { "text",  join_lines(lines) },
    };
}

json cmd_class_render_member(const json &params)
{
    if (!hexrays_available())
        throw std::runtime_error("Hex-Rays decompiler is not available");

    const ea_t ea = require_ea(params);
    const int flags = parse_render_flags(params);

    qstrvec_t lines;
    if (!render_member(&lines, ea, flags))
        throw std::runtime_error("address is not a class member or no class model available: " + ea_hex(ea));

    return {
        { "ea",    ea_hex(ea) },
        { "lines", lines.size() },
        { "text",  join_lines(lines) },
    };
}

const command_entry_t kCommands[] = {
    { "class_list",          cmd_class_list },
    { "class_info",          cmd_class_info },
    { "class_render",        cmd_class_render },
    { "class_render_member", cmd_class_render_member },
};

}  // namespace

void register_class_commands(CommandDispatcher &dispatcher)
{
    dispatcher.register_table(kCommands);
}

}  // namespace ida_hive
