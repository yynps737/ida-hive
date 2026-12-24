//! Compact, declarative MCP tool catalog (102 orthogonal IDA 9.5 tools).

use crate::json::Value;

pub enum PType {
    Str,
    Int,
    Bool,
    Ea,
    StrArr,
    EaArr,
    ObjArr,
}

pub struct Prop {
    pub name: &'static str,
    pub ty: PType,
    pub required: bool,
    pub desc: &'static str,
}

pub struct ToolSpec {
    pub name: &'static str,
    pub desc: &'static str,
    pub props: &'static [Prop],
    pub session: bool,
}

const fn req(name: &'static str, ty: PType, desc: &'static str) -> Prop {
    Prop { name, ty, required: true, desc }
}
const fn opt(name: &'static str, ty: PType, desc: &'static str) -> Prop {
    Prop { name, ty, required: false, desc }
}

const S: Prop = req("session_id", PType::Str, "");

pub static TOOLS: &[ToolSpec] = &[
    // Pool (5)
    ToolSpec { name: "open_file", desc: "Open binary or .i64/.idb in a headless IDA 9.5 worker", session: false, props: &[
        req("path", PType::Str, "Binary or DB path"),
        opt("session_id", PType::Str, "Optional session ID"),
    ]},
    ToolSpec { name: "close_session", desc: "Close session (stops worker when last ref)", session: false, props: &[S] },
    ToolSpec { name: "list_instances", desc: "List active worker slots", session: false, props: &[] },
    ToolSpec { name: "batch_convert", desc: "Batch-convert binaries to .i64 (no overwrite)", session: false, props: &[
        req("paths", PType::StrArr, "Input binary paths"),
        opt("output_dir", PType::Str, "Output directory"),
        opt("concurrency", PType::Int, "Max parallel workers"),
        opt("max_analysis_seconds", PType::Int, "Per-binary timeout (s)"),
    ]},
    ToolSpec { name: "server_health", desc: "Coordinator health and slot capacity", session: false, props: &[] },

    // Lifecycle (5)
    ToolSpec { name: "get_info", desc: "Database metadata and IDA 9.5 version", session: true, props: &[S] },
    ToolSpec { name: "analysis_status", desc: "Current auto-analysis queue status", session: true, props: &[S] },
    ToolSpec { name: "wait_analysis", desc: "Wait for auto-analysis to settle", session: true, props: &[
        S, opt("max_seconds", PType::Int, "Max wait seconds (1..3600)"),
    ]},
    ToolSpec { name: "save_idb", desc: "Atomically save database (.i64)", session: true, props: &[
        S, opt("output_path", PType::Str, "Target .i64 path"),
    ]},
    ToolSpec { name: "license_info", desc: "Active IDA license info (IDs redacted by default)", session: true, props: &[
        S, opt("include_sensitive", PType::Bool, "Include raw license/source IDs"),
    ]},

    // Nav & Search (12)
    ToolSpec { name: "list_funcs", desc: "List/filter functions by name, size, or origin", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("min_size", PType::Int, "Min bytes"),
        opt("max_size", PType::Int, "Max bytes"), opt("kind", PType::Str, "all|user|library|thunk"),
        opt("offset", PType::Int, "Skip count"), opt("limit", PType::Int, "Max results"),
        opt("include_flags", PType::Bool, "Include flag names"),
    ]},
    ToolSpec { name: "lookup_func", desc: "Resolve function by address or symbol name", session: true, props: &[
        S, req("target", PType::Ea, "Address or symbol"),
    ]},
    ToolSpec { name: "list_segments", desc: "List memory segments", session: true, props: &[S] },
    ToolSpec { name: "exports", desc: "List exported entry points", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("offset", PType::Int, "Skip count"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "imports", desc: "List/filter imported symbols", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("module", PType::Str, "Module substring"),
        opt("offset", PType::Int, "Skip count"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "list_globals", desc: "List global data symbols", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("offset", PType::Int, "Skip count"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "strings", desc: "List/filter/regex strings (raw & synthetic)", session: true, props: &[
        S, opt("filter", PType::Str, "Substring"), opt("regex", PType::Str, "Linear-time NFA regex"),
        opt("min_length", PType::Int, "Min length"), opt("offset", PType::Int, "Skip count"),
        opt("limit", PType::Int, "Max results"), opt("source", PType::Str, "all|raw|decompiler|synthetic"),
    ]},
    ToolSpec { name: "strings_synthetic", desc: "Query IDA 9.5 synthetic string store", session: true, props: &[
        S, opt("ea", PType::Ea, "Address"), opt("start", PType::Ea, "Range start"),
        opt("end", PType::Ea, "Range end"), opt("provider", PType::Str, "Provider name"),
        opt("related", PType::Bool, "Use SYNTHREL_ALL"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "synth_string_set", desc: "Store synthetic string with optional use/part EAs", session: true, props: &[
        S, req("ea", PType::Ea, "Target address"), req("text", PType::Str, "String text"),
        opt("provider", PType::Int, "Custom provider ID (>=128)"), opt("flags", PType::Int, "SYNTHSTR_ flags"),
        opt("uses", PType::EaArr, "Use instruction EAs"), opt("parts", PType::EaArr, "Part instruction EAs"),
    ]},
    ToolSpec { name: "strings_rebuild", desc: "Rebuild database string list", session: true, props: &[S] },
    ToolSpec { name: "find_bytes", desc: "Search masked hex byte pattern (supports ??)", session: true, props: &[
        S, req("hex", PType::Str, "Hex pattern"), opt("start", PType::Ea, "Start EA"),
        opt("end", PType::Ea, "End EA"), opt("limit", PType::Int, "Max matches"),
    ]},
    ToolSpec { name: "index_search", desc: "Query IDA Jump-Anywhere indexer (omit query for status)", session: true, props: &[
        S, opt("query", PType::Str, "Search text"), opt("index", PType::Str, "Subindex name"),
        opt("mode", PType::Str, "substring|fuzzy"), opt("score_cutoff", PType::Int, "Min fuzzy score"),
        opt("limit", PType::Int, "Max results"),
    ]},

    // Disasm / Decomp / Graph (15)
    ToolSpec { name: "decompile", desc: "Decompile function (single or bounded BFS recursive)", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), opt("max_depth", PType::Int, "BFS depth (0=single)"),
        opt("max_funcs", PType::Int, "Max funcs (1..50)"), opt("skip_library", PType::Bool, "Skip lib callees"),
        opt("include_pseudocode", PType::Bool, "Include C text"), opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "disasm", desc: "Disassemble instructions across function chunks", session: true, props: &[
        S, req("ea", PType::Ea, "Start EA/name"), opt("count", PType::Int, "Instruction count"),
    ]},
    ToolSpec { name: "xrefs", desc: "Cross-references to/from/both", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), opt("direction", PType::Str, "to|from|both"),
        opt("kind", PType::Str, "all|code|data"), opt("limit", PType::Int, "Max xrefs"),
    ]},
    ToolSpec { name: "xrefs_to_field", desc: "Cross-references to a struct field", session: true, props: &[
        S, req("struct_name", PType::Str, "Struct name"), req("field_name", PType::Str, "Field name"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "callees", desc: "Functions called from target (incl. tail calls)", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"),
    ]},
    ToolSpec { name: "basic_blocks", desc: "Control-flow basic blocks of a function", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"),
    ]},
    ToolSpec { name: "callgraph", desc: "BFS callgraph from root functions", session: true, props: &[
        S, req("roots", PType::EaArr, "Root EAs/names"), opt("depth", PType::Int, "Max depth"),
    ]},
    ToolSpec { name: "insn_query", desc: "Search instructions by mnemonic", session: true, props: &[
        S, opt("ea", PType::Ea, "Restrict to function"), opt("mnemonic", PType::Str, "Mnemonic substring"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "analyze_function", desc: "Composite function profile (callers/callees/strings/blocks/C)", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), opt("include_pseudocode", PType::Bool, "Include C"),
        opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "survey_binary", desc: "Overview of segments, top funcs, strings, entries", session: true, props: &[S] },
    ToolSpec { name: "trace_data_flow", desc: "Bounded forward/backward xref graph trace", session: true, props: &[
        S, req("ea", PType::Ea, "Start EA/name"), opt("direction", PType::Str, "forward|backward"),
        opt("depth", PType::Int, "Max depth"), opt("max_edges", PType::Int, "Max edges"),
    ]},
    ToolSpec { name: "analyze_component", desc: "Summarize a group of cooperating functions", session: true, props: &[
        S, req("addresses", PType::EaArr, "Function EAs/names"),
    ]},
    ToolSpec { name: "diff_before_after", desc: "Decompile before/after rename, set_type, or set_comment", session: true, props: &[
        S, req("ea", PType::Ea, "Target EA/name"), req("action", PType::Str, "rename|set_type|set_comment"),
        req("value", PType::Str, "New value"), opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "microcode", desc: "Hex-Rays microcode listing or stats", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), opt("maturity", PType::Str, "Maturity level"),
        opt("stats_only", PType::Bool, "Return counts only"), opt("limit", PType::Int, "Max instructions"),
        opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "export_listing", desc: "Export listing/pseudocode/types (plain/tagged/HTML)", session: true, props: &[
        S, req("kind", PType::Str, "function|pseudocode|disasm_range|whole_disassembly|item|type|all_types"),
        opt("ea", PType::Ea, "Target EA"), opt("addresses", PType::EaArr, "Multiple EAs"),
        opt("start", PType::Ea, "Range start"), opt("end", PType::Ea, "Range end"),
        opt("ordinal", PType::Int, "Type ordinal"), opt("name", PType::Str, "Type name"),
        opt("format", PType::Str, "plain|tagged|html_inline|html_classes"), opt("links", PType::Bool, "Hyperlinks"),
        opt("expand", PType::Bool, "Expand collapsed"), opt("title", PType::Str, "Document title"),
        opt("output_path", PType::Str, "Write HTML to file"), opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},

    // Memory & Values (6)
    ToolSpec { name: "get_bytes", desc: "Read bytes as uppercase hex (max 64KB)", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), req("size", PType::Int, "Byte count"),
    ]},
    ToolSpec { name: "patch_bytes", desc: "Patch bytes from strictly validated hex", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), req("hex", PType::Str, "Hex bytes"),
    ]},
    ToolSpec { name: "get_string", desc: "Read string literal (auto/utf8/utf16/utf32)", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), opt("encoding", PType::Str, "auto|utf8|utf16|utf32"),
    ]},
    ToolSpec { name: "get_int", desc: "Read 1/2/4/8-byte integer", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), opt("size", PType::Int, "1|2|4|8"),
    ]},
    ToolSpec { name: "put_int", desc: "Patch 1/2/4/8-byte integer", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), req("value", PType::Ea, "Integer value"),
        opt("size", PType::Int, "1|2|4|8"),
    ]},
    ToolSpec { name: "get_global_value", desc: "Read typed global respecting DB endianness", session: true, props: &[
        S, req("target", PType::Ea, "Global EA/name"),
    ]},

    // Modify & Annotate (7)
    ToolSpec { name: "get_name", desc: "Get symbol name at address", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"),
    ]},
    ToolSpec { name: "rename", desc: "Rename address/function/data", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), req("name", PType::Str, "New symbol name"),
    ]},
    ToolSpec { name: "get_comment", desc: "Read regular, repeatable, or pseudocode comment", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), opt("repeatable", PType::Bool, "Repeatable comment"),
        opt("pseudocode", PType::Bool, "Hex-Rays user comment"), opt("func_ea", PType::Ea, "Function EA"),
    ]},
    ToolSpec { name: "set_comment", desc: "Set/append regular, repeatable, or pseudocode comment", session: true, props: &[
        S, req("ea", PType::Ea, "Address/name"), req("comment", PType::Str, "Comment text"),
        opt("repeatable", PType::Bool, "Repeatable"), opt("append", PType::Bool, "Append with ' | '"),
        opt("pseudocode", PType::Bool, "Hex-Rays user comment"), opt("func_ea", PType::Ea, "Function EA"),
    ]},
    ToolSpec { name: "define_func", desc: "Create function at address", session: true, props: &[
        S, req("ea", PType::Ea, "Start EA"), opt("end", PType::Ea, "End EA"),
    ]},
    ToolSpec { name: "define_code", desc: "Decode instruction at address", session: true, props: &[
        S, req("ea", PType::Ea, "Address"),
    ]},
    ToolSpec { name: "undefine", desc: "Undefine items at address", session: true, props: &[
        S, req("ea", PType::Ea, "Address"), opt("size", PType::Int, "Byte count"),
    ]},

    // Types & Stack (9)
    ToolSpec { name: "type_inspect", desc: "Inspect type at address or by name", session: true, props: &[
        S, opt("ea", PType::Ea, "Address"), opt("name", PType::Str, "Type name"),
    ]},
    ToolSpec { name: "set_type", desc: "Apply C type to one EA or batch items", session: true, props: &[
        S, opt("ea", PType::Ea, "Address"), opt("type", PType::Str, "C declaration"),
        opt("items", PType::ObjArr, "Batch [{ea,type}]"), opt("quoted_names", PType::Bool, "PT_QUOTED_NAMES"),
    ]},
    ToolSpec { name: "declare_type", desc: "Declare local type(s) in C or srclang", session: true, props: &[
        S, req("decl", PType::Str, "Declaration text"), opt("language", PType::Str, "c|cpp|objc|swift|go|objcpp"),
        opt("quoted_names", PType::Bool, "HTI_QUOTED_NAMES"),
    ]},
    ToolSpec { name: "type_query", desc: "Query local types/structs/unions/enums", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("kind", PType::Str, "all|struct|union|enum|func"),
        opt("offset", PType::Int, "Skip count"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "enum_upsert", desc: "Create/replace enum or bitmask enum", session: true, props: &[
        S, req("name", PType::Str, "Enum name"), req("members", PType::ObjArr, "[{name,value}]"),
        opt("bitfield", PType::Bool, "Bitmask enum"),
    ]},
    ToolSpec { name: "infer_types", desc: "List decompiler-inferred local variable types", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "stack_frame", desc: "Inspect function stack frame and lvars", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "declare_stack", desc: "Rename/retype a Hex-Rays local variable", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), req("old_name", PType::Str, "Current name"),
        opt("new_name", PType::Str, "New name"), opt("type", PType::Str, "New C type"),
        opt("timeout_ms", PType::Int, "Hex-Rays timeout ms"),
    ]},
    ToolSpec { name: "delete_stack", desc: "Reset a Hex-Rays local variable name", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), req("name", PType::Str, "Variable name"),
    ]},

    // Flow & Metadata (6)
    ToolSpec { name: "switch_info", desc: "Recover switch jump table cases and targets", session: true, props: &[
        S, req("ea", PType::Ea, "Switch/jump EA"),
    ]},
    ToolSpec { name: "try_blocks", desc: "List C++/SEH try/catch blocks across all chunks", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"),
    ]},
    ToolSpec { name: "reg_value", desc: "Track register or operand value via regfinder", session: true, props: &[
        S, req("ea", PType::Ea, "Instruction EA"), opt("reg", PType::Str, "Register name or id"),
        opt("operand", PType::Int, "Operand index (overrides reg)"), opt("max_depth", PType::Int, "Search depth"),
        opt("kind", PType::Str, "value|sp"),
    ]},
    ToolSpec { name: "problems", desc: "List IDA auto-analysis problems", session: true, props: &[
        S, opt("kind", PType::Str, "Problem queue name"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "fixups", desc: "List relocations/fixups in range", session: true, props: &[
        S, opt("start", PType::Ea, "Start EA"), opt("end", PType::Ea, "End EA"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "seg_regs", desc: "Read segment register value at EA", session: true, props: &[
        S, req("ea", PType::Ea, "Address"), opt("reg", PType::Str, "Segment reg name"),
    ]},

    // Sig / Offset / DB (13)
    ToolSpec { name: "signatures", desc: "List loaded FLIRT signatures", session: true, props: &[S] },
    ToolSpec { name: "apply_signature", desc: "Plan application of a FLIRT signature", session: true, props: &[
        S, req("name", PType::Str, "Signature name"),
    ]},
    ToolSpec { name: "func_flags", desc: "Read named flags of a function", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"),
    ]},
    ToolSpec { name: "set_func_flag", desc: "Set or clear a named function flag", session: true, props: &[
        S, req("ea", PType::Ea, "Function EA/name"), req("flag", PType::Str, "Flag name"),
        opt("on", PType::Bool, "Enable/disable"),
    ]},
    ToolSpec { name: "get_offset", desc: "Inspect operand offset reference info", session: true, props: &[
        S, req("ea", PType::Ea, "Address"), opt("operand", PType::Int, "Operand index"),
    ]},
    ToolSpec { name: "set_offset", desc: "Mark operand as address offset reference", session: true, props: &[
        S, req("ea", PType::Ea, "Address"), opt("operand", PType::Int, "Operand index"),
        opt("type", PType::Str, "off8..off64/low/high"), opt("base", PType::Ea, "Base EA"),
        opt("target", PType::Ea, "Target EA"),
    ]},
    ToolSpec { name: "clear_offset", desc: "Remove offset reference from operand", session: true, props: &[
        S, req("ea", PType::Ea, "Address"), opt("operand", PType::Int, "Operand index"),
    ]},
    ToolSpec { name: "offset_candidates", desc: "Find unmarked address-like immediates", session: true, props: &[
        S, req("start", PType::Ea, "Start EA"), opt("end", PType::Ea, "End EA"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "netnode_list", desc: "List named netnodes", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("include_reserved", PType::Bool, "Include '$ ' nodes"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "netnode_get", desc: "Read contents of a named netnode", session: true, props: &[
        S, req("name", PType::Str, "Node name"), opt("limit", PType::Int, "Max entries"),
    ]},
    ToolSpec { name: "netnode_set", desc: "Write value/alt to a user netnode", session: true, props: &[
        S, req("name", PType::Str, "Node name"), opt("value", PType::Str, "String value"),
        opt("index", PType::Int, "Alt index"), opt("alt", PType::Int, "Alt value"),
    ]},
    ToolSpec { name: "parser_config", desc: "Query or select srclang declaration parser", session: true, props: &[
        S, opt("language", PType::Str, "c|cpp|objc|swift|go|objcpp"), opt("parser", PType::Str, "Parser name"),
    ]},
    ToolSpec { name: "undo_control", desc: "Undo/redo status, point, undo, or redo", session: true, props: &[
        S, opt("action", PType::Str, "status|point|undo|redo"), opt("tag", PType::Str, "Point tag"),
    ]},

    // Class model (3)
    ToolSpec { name: "class_list", desc: "List decompiler class model entries (DEX/JVM/etc.)", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("ea", PType::Ea, "Filter EA"),
        opt("toplevel_only", PType::Bool, "Top-level only"), opt("include_hidden", PType::Bool, "Include hidden"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "class_info", desc: "Inspect class fields, methods, supertypes", session: true, props: &[
        S, req("name", PType::Str, "Class name"), opt("ea", PType::Ea, "Class EA"),
        opt("no_text", PType::Bool, "Omit declaration text"),
    ]},
    ToolSpec { name: "class_render", desc: "Render class or member source text", session: true, props: &[
        S, opt("name", PType::Str, "Class name"), opt("ea", PType::Ea, "Class or member EA"),
        opt("member", PType::Bool, "Render member at EA"), opt("no_bodies", PType::Bool, "No bodies"),
        opt("no_nested", PType::Bool, "No nested"), opt("no_attrs", PType::Bool, "No attrs"),
    ]},

    // Kernelcache (7)
    ToolSpec { name: "kc_status", desc: "Apple kernelcache status & linked collections", session: true, props: &[S] },
    ToolSpec { name: "kc_kexts", desc: "List KEXTs in kernelcache", session: true, props: &[
        S, opt("filter", PType::Str, "Substring"), opt("kc", PType::Str, "boot|system|aux"),
        opt("loaded_only", PType::Bool, "Loaded only"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "kc_locate", desc: "Locate EA within kernelcache", session: true, props: &[
        S, req("ea", PType::Ea, "Address"),
    ]},
    ToolSpec { name: "kc_kext_info", desc: "Detailed KEXT info, deps, IOKit classes, regions", session: true, props: &[
        S, req("name", PType::Str, "Bundle ID"),
    ]},
    ToolSpec { name: "kc_find", desc: "Search symbols or strings across kernelcache", session: true, props: &[
        S, req("query", PType::Str, "Query text"), opt("kind", PType::Str, "symbol|string"),
        opt("loaded_only", PType::Bool, "Loaded only"), opt("case_insensitive", PType::Bool, "Ignore case"),
        opt("scope_linked", PType::Bool, "Linked KCs"), opt("all_sections", PType::Bool, "All sections"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "kc_kalloc_views", desc: "Inspect kalloc_type views", session: true, props: &[
        S, opt("ea", PType::Ea, "Site EA"), opt("type_name", PType::Str, "Type name"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "kc_load", desc: "On-demand load KEXT(s) into DB", session: true, props: &[
        S, req("names", PType::StrArr, "KEXT bundle IDs"), opt("kc", PType::Str, "boot|system|aux"),
        opt("flags", PType::Int, "Loader flags"),
    ]},

    // Dyld Shared Cache (7)
    ToolSpec { name: "dsc_status", desc: "Apple DSC status & slide", session: true, props: &[S] },
    ToolSpec { name: "dsc_images", desc: "List images in dyld shared cache", session: true, props: &[
        S, opt("filter", PType::Str, "Substring"), opt("loaded_only", PType::Bool, "Loaded only"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "dsc_locate", desc: "Locate EA inside dyld shared cache", session: true, props: &[
        S, req("ea", PType::Ea, "Address"),
    ]},
    ToolSpec { name: "dsc_dependencies", desc: "List image dependencies in DSC", session: true, props: &[
        S, req("image", PType::Str, "Image path/name"), opt("depth", PType::Int, "Depth"),
    ]},
    ToolSpec { name: "dsc_regions", desc: "List image regions in DSC", session: true, props: &[
        S, req("image", PType::Str, "Image path/name"),
    ]},
    ToolSpec { name: "dsc_load", desc: "On-demand load DSC image into DB", session: true, props: &[
        S, req("image", PType::Str, "Image path/name"), opt("flags", PType::Int, "DLRF flags"),
    ]},
    ToolSpec { name: "dsc_find", desc: "Search symbols or strings across DSC", session: true, props: &[
        S, req("query", PType::Str, "Query text"), opt("kind", PType::Str, "symbol|string"),
        opt("limit", PType::Int, "Max results"),
    ]},

    // UEFI (7)
    ToolSpec { name: "uefi_status", desc: "UEFI plugin status & module count", session: true, props: &[S] },
    ToolSpec { name: "uefi_modules", desc: "List UEFI modules", session: true, props: &[
        S, opt("filter", PType::Str, "Name substring"), opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "uefi_protocols", desc: "List UEFI protocol events", session: true, props: &[
        S, opt("kind", PType::Str, "install|uninstall|locate|notify"), opt("guid", PType::Str, "GUID substring"),
        opt("name", PType::Str, "Protocol name"), opt("module", PType::Int, "Module index"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "uefi_interfaces", desc: "List UEFI protocol interfaces", session: true, props: &[
        S, opt("struct_name", PType::Str, "Struct substring"), opt("module", PType::Int, "Module index"),
        opt("limit", PType::Int, "Max results"),
    ]},
    ToolSpec { name: "uefi_member_xrefs", desc: "Calls/impls for UEFI protocol member", session: true, props: &[
        S, req("struct_name", PType::Str, "Protocol struct"), opt("member", PType::Str, "Member name"),
        opt("offset", PType::Int, "Byte offset"),
    ]},
    ToolSpec { name: "uefi_guid", desc: "Lookup/read UEFI GUID by guid, name, or EA", session: true, props: &[
        S, opt("guid", PType::Str, "GUID string"), opt("name", PType::Str, "GUID name"),
        opt("ea", PType::Ea, "Address"),
    ]},
    ToolSpec { name: "uefi_analyze", desc: "Re-analyze UEFI, link calls, or bind protocol struct", session: true, props: &[
        S, req("action", PType::Str, "analyze|link_calls|set_struct"), opt("flags", PType::Int, "Analyze flags"),
        opt("guid", PType::Str, "GUID for set_struct"), opt("struct_name", PType::Str, "Struct for set_struct"),
    ]},
];

pub fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

fn prop_schema(p: &Prop) -> Value {
    let mut obj = Vec::with_capacity(3);
    match p.ty {
        PType::Str => obj.push(("type".to_string(), Value::String("string".to_string()))),
        PType::Int => obj.push(("type".to_string(), Value::String("integer".to_string()))),
        PType::Bool => obj.push(("type".to_string(), Value::String("boolean".to_string()))),
        PType::Ea => {} // accepts integer or string (hex/symbol)
        PType::StrArr => {
            obj.push(("type".to_string(), Value::String("array".to_string())));
            obj.push((
                "items".to_string(),
                Value::from_pairs(vec![("type", Value::String("string".to_string()))]),
            ));
        }
        PType::EaArr => {
            obj.push(("type".to_string(), Value::String("array".to_string())));
            obj.push(("items".to_string(), Value::empty_obj()));
        }
        PType::ObjArr => {
            obj.push(("type".to_string(), Value::String("array".to_string())));
            obj.push((
                "items".to_string(),
                Value::from_pairs(vec![("type", Value::String("object".to_string()))]),
            ));
        }
    }
    if !p.desc.is_empty() {
        obj.push(("description".to_string(), Value::String(p.desc.to_string())));
    }
    Value::Object(obj)
}

pub fn build_tools_list_json() -> String {
    let mut tools = Vec::with_capacity(TOOLS.len());
    for t in TOOLS {
        let mut props = Vec::with_capacity(t.props.len());
        let mut required = Vec::new();
        for p in t.props {
            props.push((p.name.to_string(), prop_schema(p)));
            if p.required {
                required.push(Value::String(p.name.to_string()));
            }
        }
        let mut schema = vec![
            ("type".to_string(), Value::String("object".to_string())),
            ("properties".to_string(), Value::Object(props)),
        ];
        if !required.is_empty() {
            schema.push(("required".to_string(), Value::Array(required)));
        }
        tools.push(Value::from_pairs(vec![
            ("name", Value::String(t.name.to_string())),
            ("description", Value::String(t.desc.to_string())),
            ("inputSchema", Value::Object(schema)),
        ]));
    }
    Value::from_pairs(vec![("tools", Value::Array(tools))]).to_json_string()
}

pub fn validate_args(spec: &ToolSpec, args: &Value) -> Result<(), String> {
    for p in spec.props {
        let Some(v) = args.get(p.name) else {
            if p.required {
                return Err(format!("Missing required parameter '{}' for {}", p.name, spec.name));
            }
            continue;
        };
        if v.is_null() {
            if p.required {
                return Err(format!("Parameter '{}' cannot be null for {}", p.name, spec.name));
            }
            continue;
        }
        let ok = match p.ty {
            PType::Str => v.as_str().is_some(),
            PType::Int => v.as_i64().is_some() || v.as_u64().is_some(),
            PType::Bool => v.as_bool().is_some(),
            PType::Ea => v.as_str().is_some() || v.as_u64().is_some() || v.as_i64().is_some(),
            PType::StrArr => v.as_array().is_some_and(|a| a.iter().all(|x| x.as_str().is_some())),
            PType::EaArr => v
                .as_array()
                .is_some_and(|a| a.iter().all(|x| x.as_str().is_some() || x.as_u64().is_some() || x.as_i64().is_some())),
            PType::ObjArr => v.as_array().is_some_and(|a| a.iter().all(Value::is_object)),
        };
        if !ok {
            return Err(format!("Invalid type for parameter '{}' in {}", p.name, spec.name));
        }
    }
    Ok(())
}
