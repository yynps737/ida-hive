#include "ih_validate.h"
#include "ih_kernels.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ih_err_set(ih_err_t *e, const char *fmt, ...)
{
    if (!e) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->msg, sizeof(e->msg), fmt, ap);
    va_end(ap);
}

const char *ih_opt_str(const ih_jval_t *obj, const char *key, const char *dflt)
{
    const ih_jval_t *v = ih_jobj_get(obj, key);
    if (!v || v->type == IH_JNULL) return dflt;
    if (v->type != IH_JSTR) return dflt;
    return v->v.s.ptr ? v->v.s.ptr : dflt;
}

const char *ih_req_str(const ih_jval_t *obj, const char *key, ih_err_t *err)
{
    const ih_jval_t *v = ih_jobj_get(obj, key);
    if (!v || v->type != IH_JSTR || !v->v.s.ptr) {
        ih_err_set(err, "missing required string parameter '%s'", key);
        return NULL;
    }
    return v->v.s.ptr;
}

int ih_opt_bool(const ih_jval_t *obj, const char *key, int dflt)
{
    const ih_jval_t *v = ih_jobj_get(obj, key);
    if (!v || v->type != IH_JBOOL) return dflt;
    return v->v.b ? 1 : 0;
}

int64_t ih_opt_i64(const ih_jval_t *obj, const char *key, int64_t dflt)
{
    const ih_jval_t *v = ih_jobj_get(obj, key);
    if (!v) return dflt;
    if (v->type == IH_JINT) return v->v.i;
    if (v->type == IH_JUINT) {
        return v->v.u <= (uint64_t)INT64_MAX ? (int64_t)v->v.u : INT64_MAX;
    }
    return dflt;
}

uint64_t ih_opt_u64(const ih_jval_t *obj, const char *key, uint64_t dflt)
{
    const ih_jval_t *v = ih_jobj_get(obj, key);
    if (!v) return dflt;
    if (v->type == IH_JUINT) return v->v.u;
    if (v->type == IH_JINT && v->v.i >= 0) return (uint64_t)v->v.i;
    return dflt;
}

size_t ih_opt_limit(const ih_jval_t *obj, size_t dflt, size_t cap)
{
    const ih_jval_t *v = ih_jobj_get(obj, "limit");
    if (!v || v->type == IH_JNULL) return dflt;
    if (v->type == IH_JINT) {
        if (v->v.i < 0) return 0;
        size_t s = (size_t)v->v.i;
        return s > cap ? cap : s;
    }
    if (v->type == IH_JUINT) {
        return v->v.u > cap ? cap : (size_t)v->v.u;
    }
    return dflt;
}

int ih_opt_timeout_ms(const ih_jval_t *obj, ih_err_t *err)
{
    const ih_jval_t *v = ih_jobj_get(obj, "timeout_ms");
    if (!v || v->type == IH_JNULL) return -1;
    int64_t ms = -1;
    if (v->type == IH_JINT) ms = v->v.i;
    else if (v->type == IH_JUINT && v->v.u <= (uint64_t)INT64_MAX) ms = (int64_t)v->v.u;
    else {
        ih_err_set(err, "timeout_ms must be an integer");
        return -2;
    }
    if (ms < 0 || ms > 3600000) {
        ih_err_set(err, "timeout_ms must be between 0 and 3600000");
        return -2;
    }
    return (int)ms;
}

int ih_decode_hex_strict(
    ih_arena_t *arena,
    const char *hex,
    size_t hex_len,
    uint8_t **out_bytes,
    size_t *out_len,
    ih_err_t *err)
{
    /* Strip ASCII whitespace into clean buffer */
    char *clean = (char *)ih_arena_alloc(arena, hex_len + 1);
    if (!clean) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    size_t n = 0;
    for (size_t i = 0; i < hex_len; i++) {
        unsigned char c = (unsigned char)hex[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        clean[n++] = (char)c;
    }
    clean[n] = '\0';
    if ((n & 1u) != 0) {
        ih_err_set(err, "hex string must have even length (got %zu hex chars)", n);
        return -1;
    }
    if (n == 0) {
        *out_bytes = NULL;
        *out_len = 0;
        return 0;
    }
    uint8_t *buf = (uint8_t *)ih_arena_alloc(arena, n / 2);
    if (!buf) {
        ih_err_set(err, "out of memory");
        return -1;
    }
    if (ih_asm_hex_decode(clean, n, buf) != 0) {
        ih_err_set(err, "invalid hex character in byte string");
        return -1;
    }
    *out_bytes = buf;
    *out_len = n / 2;
    return 0;
}

int ih_extract_ea(
    const ih_jval_t *val,
    uint64_t *out_ea,
    const char **out_sym,
    ih_err_t *err)
{
    *out_ea = 0;
    *out_sym = NULL;
    if (!val || val->type == IH_JNULL) {
        ih_err_set(err, "missing required address parameter");
        return -1;
    }
    if (val->type == IH_JUINT) {
        *out_ea = val->v.u;
        return 0;
    }
    if (val->type == IH_JINT) {
        if (val->v.i < 0) {
            ih_err_set(err, "address must not be negative");
            return -1;
        }
        *out_ea = (uint64_t)val->v.i;
        return 0;
    }
    if (val->type == IH_JSTR && val->v.s.ptr) {
        const char *s = val->v.s.ptr;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '\0') {
            ih_err_set(err, "empty address string");
            return -1;
        }
        if (*s == '-') {
            ih_err_set(err, "address must not be negative");
            return -1;
        }
        errno = 0;
        char *end = NULL;
        unsigned long long parsed = strtoull(s, &end, 0);
        if (errno == 0 && end != s) {
            while (*end == ' ' || *end == '\t') end++;
            if (*end == '\0') {
                *out_ea = (uint64_t)parsed;
                return 0;
            }
        }
        *out_sym = val->v.s.ptr;
        return 0;
    }
    ih_err_set(err, "address must be an integer or string");
    return -1;
}

static int has_ext_ci4(const char *path, const char *ext4)
{
    if (!path) return 0;
    size_t len = strlen(path);
    if (len < 4) return 0;
    const char *p = path + len - 4;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c | 0x20u);
        if (c != (unsigned char)ext4[i]) return 0;
    }
    return 1;
}

int ih_has_db_ext(const char *path)
{
    return has_ext_ci4(path, ".i64") || has_ext_ci4(path, ".idb");
}

int ih_has_idb_ext(const char *path)
{
    return has_ext_ci4(path, ".idb");
}
