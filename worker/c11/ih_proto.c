#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "ih_proto.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#include <shellapi.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define IH_MAX_LINE_BYTES (16u * 1024u * 1024u)

static int g_stop_requested = 0;
static FILE *g_proto_out = NULL;

void ih_proto_init_stdio(void)
{
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    int proto_fd = _dup(_fileno(stdout));
    if (proto_fd >= 0) {
        _setmode(proto_fd, _O_BINARY);
        FILE *f = _fdopen(proto_fd, "wb");
        if (f) {
            fflush(stdout);
            _dup2(_fileno(stderr), _fileno(stdout));
            g_proto_out = f;
        } else {
            _close(proto_fd);
        }
    }
#else
    int proto_fd = dup(STDOUT_FILENO);
    if (proto_fd >= 0) {
        int fd_flags = fcntl(proto_fd, F_GETFD);
        if (fd_flags >= 0) {
            (void)fcntl(proto_fd, F_SETFD, fd_flags | FD_CLOEXEC);
        }
        FILE *f = fdopen(proto_fd, "wb");
        if (f) {
            fflush(stdout);
            if (dup2(STDERR_FILENO, STDOUT_FILENO) >= 0) {
                /* Stray stdout from IDA/idalib now lands on stderr. */
            }
            g_proto_out = f;
        } else {
            close(proto_fd);
        }
    }
#endif
    setvbuf(stdin, NULL, _IOFBF, 65536);
    setvbuf(g_proto_out ? g_proto_out : stdout, NULL, _IOFBF, 65536);
}

#ifdef _WIN32
#define IH_GETC(f) _fgetc_nolock(f)
#else
#define IH_GETC(f) fgetc(f)
#endif

void ih_log(const char *fmt, ...)
{
    fputs("[worker] ", stderr);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

void ih_proto_request_stop(void)
{
    g_stop_requested = 1;
}

static void write_stdout_line(const char *data, size_t len)
{
    FILE *out = g_proto_out ? g_proto_out : stdout;
    if (len > 0) {
        fwrite(data, 1, len, out);
    }
    fputc('\n', out);
    fflush(out);
}

void ih_send_event(const char *event_name, const char *data_json_obj)
{
    ih_buf_t b;
    ih_buf_init(&b);
    ih_jw_t w;
    ih_jw_init(&w, &b);
    ih_jw_obj_begin(&w);
    ih_jw_kv_str(&w, "event", event_name ? event_name : "");
    ih_jw_key(&w, "data");
    if (data_json_obj && *data_json_obj) {
        ih_jw_raw(&w, data_json_obj, strlen(data_json_obj));
    } else {
        ih_jw_raw(&w, "{}", 2);
    }
    ih_jw_obj_end(&w);
    if (!b.oom && b.data) {
        write_stdout_line(b.data, b.len);
    }
    ih_buf_free(&b);
}

char **ih_get_argv_utf8(ih_arena_t *arena, int argc, char **argv, int *out_argc)
{
#ifdef _WIN32
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv) {
        char **res = (char **)ih_arena_alloc(arena, (size_t)wargc * sizeof(char *));
        if (res) {
            for (int i = 0; i < wargc; i++) {
                int need = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
                if (need > 0) {
                    char *s = (char *)ih_arena_alloc(arena, (size_t)need);
                    if (s) {
                        WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s, need, NULL, NULL);
                        res[i] = s;
                    } else {
                        res[i] = ih_arena_strndup(arena, "", 0);
                    }
                } else {
                    res[i] = ih_arena_strndup(arena, "", 0);
                }
            }
            LocalFree(wargv);
            *out_argc = wargc;
            return res;
        }
        LocalFree(wargv);
    }
#endif
    char **res = (char **)ih_arena_alloc(arena, (size_t)(argc > 0 ? argc : 1) * sizeof(char *));
    if (!res) {
        *out_argc = 0;
        return NULL;
    }
    for (int i = 0; i < argc; i++) {
        res[i] = ih_arena_strndup(arena, argv[i], strlen(argv[i]));
    }
    *out_argc = argc;
    return res;
}

static int read_line_buf(ih_buf_t *line, int *too_long)
{
    ih_buf_clear(line);
    *too_long = 0;
    int ch;
    while ((ch = IH_GETC(stdin)) != EOF) {
        if (ch == '\n') {
            if (line->len > 0 && line->data[line->len - 1] == '\r') {
                line->len--;
                line->data[line->len] = '\0';
            }
            return 1;
        }
        if (line->len >= IH_MAX_LINE_BYTES) {
            *too_long = 1;
            /* Drain remainder of oversized line */
            while ((ch = IH_GETC(stdin)) != EOF && ch != '\n') {}
            return 1;
        }
        if (ih_buf_putc(line, (char)ch) != 0) {
            *too_long = 1;
            while ((ch = IH_GETC(stdin)) != EOF && ch != '\n') {}
            return 1;
        }
    }
    return line->len > 0 ? 1 : 0;
}

static int cmp_cmd_ptr(const void *key, const void *elem)
{
    const char *k = (const char *)key;
    const ih_cmd_entry_t *e = (const ih_cmd_entry_t *)elem;
    return strcmp(k, e->name);
}

static int cmp_cmd_sort(const void *a, const void *b)
{
    const ih_cmd_entry_t *ea = (const ih_cmd_entry_t *)a;
    const ih_cmd_entry_t *eb = (const ih_cmd_entry_t *)b;
    return strcmp(ea->name, eb->name);
}

static void emit_error_response(const ih_jval_t *id_val, int code, const char *msg)
{
    ih_buf_t b;
    ih_buf_init(&b);
    ih_jw_t w;
    ih_jw_init(&w, &b);
    ih_jw_obj_begin(&w);
    ih_jw_key(&w, "id");
    if (!id_val || id_val->type == IH_JNULL) ih_jw_null(&w);
    else if (id_val->type == IH_JUINT) ih_jw_u64(&w, id_val->v.u);
    else if (id_val->type == IH_JINT) ih_jw_i64(&w, id_val->v.i);
    else if (id_val->type == IH_JSTR) ih_jw_strn(&w, id_val->v.s.ptr, id_val->v.s.len);
    else ih_jw_null(&w);
    ih_jw_key(&w, "error");
    ih_jw_obj_begin(&w);
    ih_jw_kv_i64(&w, "code", code);
    ih_jw_kv_str(&w, "message", msg ? msg : "error");
    ih_jw_obj_end(&w);
    ih_jw_obj_end(&w);
    if (!b.oom && b.data) {
        write_stdout_line(b.data, b.len);
    }
    ih_buf_free(&b);
}

static void write_id(ih_jw_t *w, const ih_jval_t *id_val)
{
    ih_jw_key(w, "id");
    if (!id_val || id_val->type == IH_JNULL) ih_jw_null(w);
    else if (id_val->type == IH_JUINT) ih_jw_u64(w, id_val->v.u);
    else if (id_val->type == IH_JINT) ih_jw_i64(w, id_val->v.i);
    else if (id_val->type == IH_JSTR) ih_jw_strn(w, id_val->v.s.ptr, id_val->v.s.len);
    else ih_jw_null(w);
}

void ih_proto_run(const ih_cmd_entry_t *cmds, size_t ncmds)
{
    if (ncmds == 0) {
        return;
    }
    /* Copy and sort command table once for O(log N) bsearch dispatch. */
    ih_cmd_entry_t *sorted = (ih_cmd_entry_t *)malloc(ncmds * sizeof(ih_cmd_entry_t));
    if (!sorted) {
        ih_log("out of memory allocating command table");
        return;
    }
    memcpy(sorted, cmds, ncmds * sizeof(ih_cmd_entry_t));
    qsort(sorted, ncmds, sizeof(ih_cmd_entry_t), cmp_cmd_sort);

    ih_arena_t arena;
    if (ih_arena_init(&arena, 65536) != 0) {
        free(sorted);
        ih_log("out of memory initializing arena");
        return;
    }

    ih_buf_t line, res_buf, out_buf;
    ih_buf_init(&line);
    ih_buf_init(&res_buf);
    ih_buf_init(&out_buf);
    ih_buf_reserve(&line, 4096);
    ih_buf_reserve(&res_buf, 16384);
    ih_buf_reserve(&out_buf, 16384);

    g_stop_requested = 0;

    while (!g_stop_requested) {
        int too_long = 0;
        if (!read_line_buf(&line, &too_long)) {
            break;
        }
        if (too_long) {
            emit_error_response(NULL, -32600, "Request line exceeds 16 MiB limit");
            continue;
        }
        if (line.len == 0) {
            continue;
        }

        ih_arena_reset(&arena);
        ih_buf_clear(&res_buf);
        ih_buf_clear(&out_buf);

        ih_jval_t *req = NULL;
        char perr[256];
        if (ih_json_parse(&arena, line.data, line.len, &req, perr, sizeof(perr)) != 0) {
            emit_error_response(NULL, -32700, "Parse error");
            continue;
        }
        if (!req || req->type != IH_JOBJ) {
            emit_error_response(NULL, -32600, "Invalid request: expected JSON object");
            continue;
        }

        const ih_jval_t *id_val = ih_jobj_get(req, "id");
        const ih_jval_t *method_val = ih_jobj_get(req, "method");
        const ih_jval_t *params_val = ih_jobj_get(req, "params");

        if (!method_val || method_val->type != IH_JSTR || !method_val->v.s.ptr) {
            emit_error_response(id_val, -32600, "Invalid request: missing string 'method'");
            continue;
        }
        if (params_val && params_val->type != IH_JOBJ && params_val->type != IH_JNULL) {
            emit_error_response(id_val, -32602, "Invalid params: expected JSON object");
            continue;
        }

        ih_jval_t empty_obj;
        memset(&empty_obj, 0, sizeof(empty_obj));
        empty_obj.type = IH_JOBJ;
        const ih_jval_t *params = (params_val && params_val->type == IH_JOBJ) ? params_val : &empty_obj;

        const ih_cmd_entry_t *entry = (const ih_cmd_entry_t *)bsearch(
            method_val->v.s.ptr, sorted, ncmds, sizeof(ih_cmd_entry_t), cmp_cmd_ptr);
        if (!entry) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Unknown method: %s", method_val->v.s.ptr);
            emit_error_response(id_val, -32601, msg);
            continue;
        }

        ih_jw_t res_w;
        ih_jw_init(&res_w, &res_buf);
        ih_err_t err;
        err.msg[0] = '\0';

        int rc = entry->fn(&arena, params, &res_w, &err);
        if (rc != 0) {
            emit_error_response(id_val, -1, err.msg[0] ? err.msg : "command failed");
            continue;
        }
        if (res_buf.oom || res_w.error) {
            emit_error_response(id_val, -32603, "Response encoding failed (OOM or depth overflow)");
            continue;
        }

        ih_jw_t out_w;
        ih_jw_init(&out_w, &out_buf);
        ih_jw_obj_begin(&out_w);
        write_id(&out_w, id_val);
        ih_jw_key(&out_w, "result");
        if (res_buf.len > 0 && res_buf.data) {
            ih_jw_raw(&out_w, res_buf.data, res_buf.len);
        } else {
            ih_jw_null(&out_w);
        }
        ih_jw_obj_end(&out_w);
        if (!out_buf.oom && out_buf.data) {
            write_stdout_line(out_buf.data, out_buf.len);
        } else {
            emit_error_response(id_val, -32603, "Response encoding failed");
        }
    }

    ih_buf_free(&out_buf);
    ih_buf_free(&res_buf);
    ih_buf_free(&line);
    ih_arena_destroy(&arena);
    free(sorted);
}
