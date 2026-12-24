#ifndef IH_VALIDATE_H
#define IH_VALIDATE_H

#include "ih_arena.h"
#include "ih_json.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ih_err {
    char msg[512];
} ih_err_t;

void ih_err_set(ih_err_t *e, const char *fmt, ...);

const char *ih_opt_str(const ih_jval_t *obj, const char *key, const char *dflt);
const char *ih_req_str(const ih_jval_t *obj, const char *key, ih_err_t *err);
int ih_opt_bool(const ih_jval_t *obj, const char *key, int dflt);
int64_t ih_opt_i64(const ih_jval_t *obj, const char *key, int64_t dflt);
uint64_t ih_opt_u64(const ih_jval_t *obj, const char *key, uint64_t dflt);
size_t ih_opt_limit(const ih_jval_t *obj, size_t dflt, size_t cap);
int ih_opt_timeout_ms(const ih_jval_t *obj, ih_err_t *err);

/* Parses strict hex (strips ASCII whitespace, rejects odd length or any non-hex char). */
int ih_decode_hex_strict(
    ih_arena_t *arena,
    const char *hex,
    size_t hex_len,
    uint8_t **out_bytes,
    size_t *out_len,
    ih_err_t *err);

/* Parse EA from JSON value (integer or numeric string). Sets *is_symbol=1 if non-numeric string. */
int ih_extract_ea(
    const ih_jval_t *val,
    uint64_t *out_ea,
    const char **out_sym,
    ih_err_t *err);

int ih_has_db_ext(const char *path);
int ih_has_idb_ext(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* IH_VALIDATE_H */
