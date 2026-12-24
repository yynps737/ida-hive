/* Flat pure-C11 ABI boundary between the C11 worker core and the minimal
 * extern "C" IDA Pro 9.5 SDK C++17 shim.
 *
 * ZERO C++ types, ZERO STL, ZERO JSON parsing in the shim: every adapter
 * function writes its structured response fields directly through ih_jw_*
 * callbacks and catches all C++ exceptions internally. */

#ifndef IH_IDA_ABI_H
#define IH_IDA_ABI_H

#include "ih_arena.h"
#include "ih_json.h"
#include "ih_validate.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared database lifecycle state */
typedef struct ih_db_ctx {
    const char *original_input;
    const char *db_dir;
} ih_db_ctx_t;

/* Core / lifecycle (abi_core.cpp) */
int ih_abi_init_library(void);
void ih_abi_enable_console(int on);
int ih_abi_copy_file(const char *src, const char *dst);
int ih_abi_chdir(const char *dir);
int ih_abi_open_database(const char *path, int auto_analyze, int private_binary);
void ih_abi_close_database(int save);
void ih_abi_set_ctx(const char *original_input, const char *db_dir);
int ih_abi_get_version_info(char *ver_buf, size_t ver_cap, int *sdk_ver);
int ih_abi_get_ready_info(char *proc_buf, size_t proc_cap, uint64_t *funcs, int *segs);
int ih_abi_resolve_ea(uint64_t ea_in, const char *sym, uint64_t *out_ea, ih_err_t *err);

int ih_abi_get_info(ih_jw_t *w, ih_err_t *err);
int ih_abi_analysis_status(ih_jw_t *w, ih_err_t *err);
int ih_abi_wait_analysis(int max_seconds, ih_jw_t *w, ih_err_t *err);
int ih_abi_save_idb(const char *output_path, ih_jw_t *w, ih_err_t *err);
int ih_abi_license_info(int include_sensitive, ih_jw_t *w, ih_err_t *err);

/* Nav / search (abi_core.cpp) */
int ih_abi_list_funcs(const char *filter, size_t min_size, size_t max_size,
                      const char *kind, size_t offset, size_t limit,
                      int include_flags, ih_jw_t *w, ih_err_t *err);
int ih_abi_lookup_func(uint64_t ea_in, const char *sym, ih_jw_t *w, ih_err_t *err);
int ih_abi_list_segments(ih_jw_t *w, ih_err_t *err);
int ih_abi_exports(const char *filter, size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_imports(const char *filter, const char *mod_filter,
                   size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_list_globals(const char *filter, size_t offset, size_t limit, ih_jw_t *w, ih_err_t *err);

/* Strings & bytes search (abi_data.cpp) */
typedef int (*ih_regex_match_fn)(void *ctx, const char *text, size_t len);
int ih_abi_strings(const char *filter, ih_regex_match_fn rx_fn, void *rx_ctx,
                   size_t min_len, size_t offset, size_t limit,
                   const char *source, ih_jw_t *w, ih_err_t *err);
int ih_abi_strings_synthetic(int has_ea, uint64_t ea, int has_range,
                             uint64_t start, uint64_t end,
                             const char *provider, int related, size_t limit,
                             ih_jw_t *w, ih_err_t *err);
int ih_abi_synth_string_set(uint64_t ea, const char *text, uint8_t provider_id,
                            uint32_t flags, const uint64_t *uses, size_t nuses,
                            const uint64_t *parts, size_t nparts,
                            ih_jw_t *w, ih_err_t *err);
int ih_abi_strings_rebuild(ih_jw_t *w, ih_err_t *err);
int ih_abi_find_bytes(const uint8_t *pat, const uint8_t *mask, size_t pat_len,
                      int has_start, uint64_t start, int has_end, uint64_t end,
                      size_t limit, ih_jw_t *w, ih_err_t *err);

/* Memory & Modify (abi_data.cpp) */
int ih_abi_get_bytes(uint64_t ea, size_t size, ih_jw_t *w, ih_err_t *err);
int ih_abi_patch_bytes(uint64_t ea, const uint8_t *bytes, size_t len, ih_jw_t *w, ih_err_t *err);
int ih_abi_get_string(uint64_t ea, const char *encoding, ih_jw_t *w, ih_err_t *err);
int ih_abi_get_int(uint64_t ea, int size, ih_jw_t *w, ih_err_t *err);
int ih_abi_put_int(uint64_t ea, uint64_t value, int size, ih_jw_t *w, ih_err_t *err);
int ih_abi_get_global_value(uint64_t ea, ih_jw_t *w, ih_err_t *err);

int ih_abi_get_name(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_rename(uint64_t ea, const char *name, ih_jw_t *w, ih_err_t *err);
int ih_abi_get_comment(uint64_t ea, int repeatable, int pseudocode,
                       int has_func, uint64_t func_ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_set_comment(uint64_t ea, const char *comment, int repeatable, int append,
                       int pseudocode, int has_func, uint64_t func_ea,
                       ih_jw_t *w, ih_err_t *err);
int ih_abi_define_func(uint64_t ea, int has_end, uint64_t end, ih_jw_t *w, ih_err_t *err);
int ih_abi_define_code(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_undefine(uint64_t ea, uint64_t size, ih_jw_t *w, ih_err_t *err);

/* Analysis / decompiler / graph / export (abi_analysis.cpp) */
int ih_abi_decompile(uint64_t ea, int max_depth, size_t max_funcs,
                     int skip_library, int include_pseudocode, int timeout_ms,
                     ih_jw_t *w, ih_err_t *err);
int ih_abi_disasm(uint64_t ea, int count, ih_jw_t *w, ih_err_t *err);
int ih_abi_xrefs(uint64_t ea, const char *direction, const char *kind,
                 size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_xrefs_to_field(const char *struct_name, const char *field_name,
                          size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_callees(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_basic_blocks(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_callgraph(const uint64_t *roots, size_t nroots, int max_depth,
                     ih_jw_t *w, ih_err_t *err);
int ih_abi_insn_query(int has_ea, uint64_t ea, const char *mnemonic, size_t limit,
                      ih_jw_t *w, ih_err_t *err);
int ih_abi_analyze_function(uint64_t ea, int include_pseudocode, int timeout_ms,
                            ih_jw_t *w, ih_err_t *err);
int ih_abi_survey_binary(ih_jw_t *w, ih_err_t *err);
int ih_abi_trace_data_flow(uint64_t ea, int forward, int max_depth, size_t max_edges,
                           ih_jw_t *w, ih_err_t *err);
int ih_abi_analyze_component(const uint64_t *eas, size_t neas, ih_jw_t *w, ih_err_t *err);
int ih_abi_diff_before_after(uint64_t ea, const char *action, const char *value,
                             int timeout_ms, ih_jw_t *w, ih_err_t *err);
int ih_abi_microcode(uint64_t ea, const char *maturity, int stats_only,
                     size_t limit, int timeout_ms, ih_jw_t *w, ih_err_t *err);
int ih_abi_export_listing(const char *kind, const uint64_t *eas, size_t neas,
                          int has_start, uint64_t start, int has_end, uint64_t end,
                          int has_ord, uint32_t ord, const char *name,
                          const char *format, int links, int expand,
                          const char *title, const char *output_path,
                          int timeout_ms, ih_jw_t *w, ih_err_t *err);

/* Types / stack / flow / sigs / offsets / netnodes / undo (abi_types_flow.cpp) */
int ih_abi_type_inspect(int has_ea, uint64_t ea, const char *name, ih_jw_t *w, ih_err_t *err);
int ih_abi_set_type_one(uint64_t ea, const char *type_str, int quoted_names,
                        ih_jw_t *w, ih_err_t *err);
typedef struct ih_type_item {
    uint64_t ea;
    const char *type_str;
} ih_type_item_t;
int ih_abi_set_type_batch(const ih_type_item_t *items, size_t count, int quoted_names,
                          ih_jw_t *w, ih_err_t *err);
int ih_abi_declare_type(const char *decl, const char *language, int quoted_names,
                        ih_jw_t *w, ih_err_t *err);
int ih_abi_type_query(const char *filter, const char *kind, size_t offset, size_t limit,
                      ih_jw_t *w, ih_err_t *err);
typedef struct ih_enum_member {
    const char *name;
    int64_t value;
} ih_enum_member_t;
int ih_abi_enum_upsert(const char *name, const ih_enum_member_t *members, size_t count,
                       int bitfield, ih_jw_t *w, ih_err_t *err);
int ih_abi_infer_types(uint64_t ea, int timeout_ms, ih_jw_t *w, ih_err_t *err);
int ih_abi_stack_frame(uint64_t ea, int timeout_ms, ih_jw_t *w, ih_err_t *err);
int ih_abi_declare_stack(uint64_t ea, const char *old_name, const char *new_name,
                         const char *type_str, int timeout_ms, ih_jw_t *w, ih_err_t *err);
int ih_abi_delete_stack(uint64_t ea, const char *name, ih_jw_t *w, ih_err_t *err);

int ih_abi_switch_info(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_try_blocks(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_reg_value(uint64_t ea, const char *reg, int has_op, int operand,
                     int max_depth, const char *kind, ih_jw_t *w, ih_err_t *err);
int ih_abi_problems(const char *kind, size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_fixups(int has_start, uint64_t start, int has_end, uint64_t end,
                  size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_seg_regs(uint64_t ea, const char *reg, ih_jw_t *w, ih_err_t *err);

int ih_abi_signatures(ih_jw_t *w, ih_err_t *err);
int ih_abi_apply_signature(const char *name, ih_jw_t *w, ih_err_t *err);
int ih_abi_func_flags(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_set_func_flag(uint64_t ea, const char *flag_name, int on, ih_jw_t *w, ih_err_t *err);
int ih_abi_get_offset(uint64_t ea, int operand, ih_jw_t *w, ih_err_t *err);
int ih_abi_set_offset(uint64_t ea, int operand, const char *type_name,
                      int has_base, uint64_t base, int has_target, uint64_t target,
                      ih_jw_t *w, ih_err_t *err);
int ih_abi_clear_offset(uint64_t ea, int operand, ih_jw_t *w, ih_err_t *err);
int ih_abi_offset_candidates(uint64_t start, int has_end, uint64_t end,
                             size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_netnode_list(const char *filter, int include_reserved, size_t limit,
                        ih_jw_t *w, ih_err_t *err);
int ih_abi_netnode_get(const char *name, size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_netnode_set(const char *name, int has_val, const char *val,
                       int has_alt, uint64_t idx, uint64_t alt,
                       ih_jw_t *w, ih_err_t *err);
int ih_abi_parser_config(const char *language, const char *parser, ih_jw_t *w, ih_err_t *err);
int ih_abi_undo_control(const char *action, const char *tag, ih_jw_t *w, ih_err_t *err);

/* Plugins: indexer, classes, kcu, dscu, uefi (abi_plugins.cpp) */
int ih_abi_index_search(const char *query, const char *index_name,
                        const char *mode, int score_cutoff, size_t limit,
                        ih_jw_t *w, ih_err_t *err);
int ih_abi_class_list(const char *filter, int has_ea, uint64_t ea,
                      int toplevel_only, int include_hidden, size_t limit,
                      ih_jw_t *w, ih_err_t *err);
int ih_abi_class_info(const char *name, int has_ea, uint64_t ea, int no_text,
                      ih_jw_t *w, ih_err_t *err);
int ih_abi_class_render(const char *name, int has_ea, uint64_t ea, int is_member,
                        int no_bodies, int no_nested, int no_attrs,
                        ih_jw_t *w, ih_err_t *err);

int ih_abi_kc_status(ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_kexts(const char *filter, const char *kc, int loaded_only,
                    size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_locate(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_kext_info(const char *name, ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_find(const char *query, const char *kind, int loaded_only,
                   int case_insensitive, int scope_linked, int all_sections,
                   size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_kalloc_views(int has_ea, uint64_t ea, const char *type_name,
                           size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_kc_load(const char **names, size_t count, const char *kc, uint32_t flags,
                   ih_jw_t *w, ih_err_t *err);

int ih_abi_dsc_status(ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_images(const char *filter, int loaded_only, size_t limit,
                      ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_locate(uint64_t ea, ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_dependencies(const char *image, int depth, ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_regions(const char *image, ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_load(const char *image, uint32_t flags, ih_jw_t *w, ih_err_t *err);
int ih_abi_dsc_find(const char *query, const char *kind, size_t limit,
                    ih_jw_t *w, ih_err_t *err);

int ih_abi_uefi_status(ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_modules(const char *filter, size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_protocols(const char *kind, const char *guid, const char *name,
                          int has_mod, int module, size_t limit,
                          ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_interfaces(const char *struct_name, int has_mod, int module,
                           size_t limit, ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_member_xrefs(const char *struct_name, const char *member,
                             int has_off, uint64_t offset, ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_guid(const char *guid, const char *name, int has_ea, uint64_t ea,
                     ih_jw_t *w, ih_err_t *err);
int ih_abi_uefi_analyze(const char *action, uint32_t flags, const char *guid,
                        const char *struct_name, ih_jw_t *w, ih_err_t *err);

#ifdef __cplusplus
}
#endif

#endif /* IH_IDA_ABI_H */
