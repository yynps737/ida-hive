#ifndef IH_JSON_H
#define IH_JSON_H

#include "ih_arena.h"
#include "ih_buf.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IH_JSON_MAX_DEPTH 128

typedef enum ih_jtype {
    IH_JNULL = 0,
    IH_JBOOL,
    IH_JINT,
    IH_JUINT,
    IH_JFLOAT,
    IH_JSTR,
    IH_JARR,
    IH_JOBJ
} ih_jtype_t;

typedef struct ih_jval ih_jval_t;

typedef struct ih_jkv {
    const char *key;
    size_t key_len;
    ih_jval_t *val;
} ih_jkv_t;

struct ih_jval {
    ih_jtype_t type;
    union {
        int b;
        int64_t i;
        uint64_t u;
        double f;
        struct {
            const char *ptr;
            size_t len;
        } s;
        struct {
            ih_jval_t **items;
            size_t len;
        } arr;
        struct {
            ih_jkv_t *entries;
            size_t len;
        } obj;
    } v;
};

/* Parse strict RFC 8259 JSON into arena. Returns 0 on success, -1 on error. */
int ih_json_parse(
    ih_arena_t *arena,
    const char *src,
    size_t len,
    ih_jval_t **out,
    char *err,
    size_t err_cap);

const ih_jval_t *ih_jobj_get(const ih_jval_t *obj, const char *key);

/* Streaming JSON writer backed by ih_buf_t with SIMD plain-run scanning
 * and automatic UTF-8 validation (replacing invalid bytes with U+FFFD). */
typedef struct ih_jw {
    ih_buf_t *buf;
    unsigned char need_comma[IH_JSON_MAX_DEPTH];
    int depth;
    int error;
} ih_jw_t;

void ih_jw_init(ih_jw_t *w, ih_buf_t *buf);
void ih_jw_obj_begin(ih_jw_t *w);
void ih_jw_obj_end(ih_jw_t *w);
void ih_jw_arr_begin(ih_jw_t *w);
void ih_jw_arr_end(ih_jw_t *w);
void ih_jw_key(ih_jw_t *w, const char *key);
void ih_jw_null(ih_jw_t *w);
void ih_jw_bool(ih_jw_t *w, int b);
void ih_jw_i64(ih_jw_t *w, int64_t n);
void ih_jw_u64(ih_jw_t *w, uint64_t n);
void ih_jw_f64(ih_jw_t *w, double d);
void ih_jw_strn(ih_jw_t *w, const char *s, size_t len);
void ih_jw_str(ih_jw_t *w, const char *s);
void ih_jw_ea(ih_jw_t *w, uint64_t ea);
void ih_jw_raw(ih_jw_t *w, const char *raw, size_t len);

/* Convenience key+value helpers */
void ih_jw_kv_str(ih_jw_t *w, const char *key, const char *s);
void ih_jw_kv_strn(ih_jw_t *w, const char *key, const char *s, size_t len);
void ih_jw_kv_str_or_null(ih_jw_t *w, const char *key, const char *s);
void ih_jw_kv_bool(ih_jw_t *w, const char *key, int b);
void ih_jw_kv_i64(ih_jw_t *w, const char *key, int64_t n);
void ih_jw_kv_u64(ih_jw_t *w, const char *key, uint64_t n);
void ih_jw_kv_f64(ih_jw_t *w, const char *key, double d);
void ih_jw_kv_ea(ih_jw_t *w, const char *key, uint64_t ea);
void ih_jw_kv_null(ih_jw_t *w, const char *key);

#ifdef __cplusplus
}
#endif

#endif /* IH_JSON_H */
