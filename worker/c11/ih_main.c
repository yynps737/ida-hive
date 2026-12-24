/* ida-hive v3.0.0 worker entry point (pure C11). */

#include "ih_arena.h"
#include "ih_buf.h"
#include "ih_commands.h"
#include "ih_ida_abi.h"
#include "ih_json.h"
#include "ih_proto.h"
#include "ih_validate.h"

#include <stdio.h>
#include <string.h>

static void emit_init_error(const char *stage, int has_code, int code, const char *msg, const char *path)
{
    ih_buf_t b;
    ih_buf_init(&b);
    ih_jw_t w;
    ih_jw_init(&w, &b);
    ih_jw_obj_begin(&w);
    ih_jw_kv_str(&w, "stage", stage);
    if (has_code) ih_jw_kv_i64(&w, "code", code);
    ih_jw_kv_str(&w, "message", msg);
    if (path && *path) ih_jw_kv_str(&w, "path", path);
    ih_jw_obj_end(&w);
    ih_send_event("init_error", b.data ? b.data : "{}");
    ih_buf_free(&b);
}

int main(int argc, char **argv)
{
    ih_proto_init_stdio();

    ih_arena_t boot;
    if (ih_arena_init(&boot, 16384) != 0) {
        ih_log("out of memory during startup");
        return 1;
    }

    int uargc = 0;
    char **uargv = ih_get_argv_utf8(&boot, argc, argv, &uargc);
    if (!uargv || uargc < 2) {
        fprintf(stderr, "Usage: %s <binary_or_idb_path> [private_db_dir]\n",
                (uargv && uargc > 0) ? uargv[0] : "ida_mcp_worker");
        ih_arena_destroy(&boot);
        return 1;
    }

    const char *input_path = uargv[1];
    const char *db_dir = (uargc >= 3) ? uargv[2] : "";
    ih_abi_set_ctx(input_path, db_dir);

    ih_log("Initializing idalib (C11+ASM worker v3.0.0)...");
    int rc = ih_abi_init_library();
    if (rc != 0) {
        emit_init_error("init_library", 1, rc,
                        "idalib init_library() failed (check IDA license/activation)", NULL);
        ih_log("init_library() failed: %d", rc);
        ih_arena_destroy(&boot);
        return 1;
    }
    ih_abi_enable_console(0);

    int is_idb = ih_has_db_ext(input_path);
    const char *open_path = input_path;
    int private_binary = (!is_idb && db_dir[0] != '\0');

    if (db_dir[0] != '\0') {
        if (is_idb) {
            size_t in_len = strlen(input_path);
            const char *ext = input_path + in_len - 4;
            ih_buf_t dest;
            ih_buf_init(&dest);
            ih_buf_printf(&dest, "%s/db%s", db_dir, ext);
            if (dest.oom) {
                ih_buf_free(&dest);
                emit_init_error("copy_database", 0, 0, "out of memory building private DB path", input_path);
                ih_arena_destroy(&boot);
                return 1;
            }
            int crc = ih_abi_copy_file(input_path, dest.data);
            if (crc != 0) {
                emit_init_error("copy_database", 1, crc,
                                "failed to copy database into private dir", input_path);
                ih_log("copy_file(%s -> %s) failed: %d", input_path, dest.data, crc);
                ih_buf_free(&dest);
                ih_arena_destroy(&boot);
                return 1;
            }
            open_path = ih_arena_strndup(&boot, dest.data, dest.len);
            ih_buf_free(&dest);
        } else {
            if (ih_abi_chdir(db_dir) != 0) {
                emit_init_error("chdir", 0, 0, "failed to chdir into private db dir", db_dir);
                ih_log("chdir(%s) failed", db_dir);
                ih_arena_destroy(&boot);
                return 1;
            }
        }
    }

    ih_log("Opening %s: %s%s", is_idb ? "database" : "binary", input_path,
           private_binary ? " (private database)" : "");

    const char *open_stage = private_binary ? "init_database" : "open_database";
    rc = ih_abi_open_database(open_path, !is_idb, private_binary);
    if (rc != 0) {
        emit_init_error(open_stage, 1, rc,
                        "failed to open database (file unreadable, locked, or unsupported)", input_path);
        ih_log("%s() failed: %d", open_stage, rc);
        ih_arena_destroy(&boot);
        return 1;
    }

    char proc[64] = {0};
    char ver[64] = {0};
    int sdk_ver = 0;
    uint64_t funcs = 0;
    int segs = 0;
    ih_abi_get_version_info(ver, sizeof(ver), &sdk_ver);
    ih_abi_get_ready_info(proc, sizeof(proc), &funcs, &segs);

    ih_buf_t rbuf;
    ih_buf_init(&rbuf);
    ih_jw_t rw;
    ih_jw_init(&rw, &rbuf);
    ih_jw_obj_begin(&rw);
    ih_jw_kv_str(&rw, "path", input_path);
    ih_jw_kv_str(&rw, "processor", proc);
    ih_jw_kv_u64(&rw, "functions", funcs);
    ih_jw_kv_i64(&rw, "segments", segs);
    ih_jw_kv_bool(&rw, "analyzing", !is_idb);
    ih_jw_kv_str_or_null(&rw, "ida_version", ver);
    ih_jw_kv_i64(&rw, "sdk_version", sdk_ver);
    ih_jw_obj_end(&rw);
    ih_send_event("ready", rbuf.data ? rbuf.data : "{}");
    ih_buf_free(&rbuf);

    ih_log("Ready. IDA %s (SDK %d), %llu functions, %d segments. Entering C11 command loop.",
           ver[0] ? ver : "?", sdk_ver, (unsigned long long)funcs, segs);

    size_t ncmds = 0;
    const ih_cmd_entry_t *cmds = ih_get_commands(&ncmds);
    ih_proto_run(cmds, ncmds);

    ih_log("Shutting down...");
    ih_abi_close_database(0);
    ih_arena_destroy(&boot);
    return 0;
}
