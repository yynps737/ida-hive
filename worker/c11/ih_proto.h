#ifndef IH_PROTO_H
#define IH_PROTO_H

#include "ih_arena.h"
#include "ih_json.h"
#include "ih_validate.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*ih_cmd_fn)(
    ih_arena_t *arena,
    const ih_jval_t *params,
    ih_jw_t *out,
    ih_err_t *err);

typedef struct ih_cmd_entry {
    const char *name;
    ih_cmd_fn fn;
} ih_cmd_entry_t;

void ih_proto_init_stdio(void);
void ih_log(const char *fmt, ...);
void ih_send_event(const char *event_name, const char *data_json_obj);

/* Returns UTF-8 argv array allocated in arena (Windows uses CommandLineToArgvW). */
char **ih_get_argv_utf8(ih_arena_t *arena, int argc, char **argv, int *out_argc);

/* Runs the JSON-Lines stdin/stdout command loop using binary-search dispatch. */
void ih_proto_run(const ih_cmd_entry_t *cmds, size_t ncmds);

/* Ask loop to exit cleanly after current response (used by shutdown command). */
void ih_proto_request_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* IH_PROTO_H */
