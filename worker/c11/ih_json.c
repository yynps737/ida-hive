#include "ih_json.h"
#include "ih_kernels.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct parser {
    ih_arena_t *arena;
    const char *src;
    size_t len;
    size_t pos;
    char *err;
    size_t err_cap;
} parser_t;

static int set_err(parser_t *p, const char *msg)
{
    if (p->err && p->err_cap > 0) {
        snprintf(p->err, p->err_cap, "%s (at byte %zu)", msg, p->pos);
    }
    return -1;
}

static void skip_ws(parser_t *p)
{
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static ih_jval_t *new_val(parser_t *p, ih_jtype_t t)
{
    ih_jval_t *v = (ih_jval_t *)ih_arena_alloc(p->arena, sizeof(ih_jval_t));
    if (!v) {
        set_err(p, "out of memory");
        return NULL;
    }
    memset(v, 0, sizeof(*v));
    v->type = t;
    return v;
}

static int parse_hex4(parser_t *p, uint16_t *out)
{
    if (p->pos + 4 > p->len) {
        return set_err(p, "truncated \\uXXXX escape");
    }
    uint16_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)p->src[p->pos + (size_t)i];
        uint16_t d;
        if (c >= '0' && c <= '9') d = (uint16_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint16_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint16_t)(c - 'A' + 10);
        else return set_err(p, "invalid hex digit in \\uXXXX");
        v = (uint16_t)((v << 4) | d);
    }
    p->pos += 4;
    *out = v;
    return 0;
}

static void append_utf8(ih_buf_t *b, uint32_t cp)
{
    char tmp[4];
    if (cp <= 0x7Fu) {
        tmp[0] = (char)cp;
        ih_buf_append(b, tmp, 1);
    } else if (cp <= 0x7FFu) {
        tmp[0] = (char)(0xC0u | (cp >> 6));
        tmp[1] = (char)(0x80u | (cp & 0x3Fu));
        ih_buf_append(b, tmp, 2);
    } else if (cp <= 0xFFFFu) {
        tmp[0] = (char)(0xE0u | (cp >> 12));
        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[2] = (char)(0x80u | (cp & 0x3Fu));
        ih_buf_append(b, tmp, 3);
    } else {
        tmp[0] = (char)(0xF0u | (cp >> 18));
        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[3] = (char)(0x80u | (cp & 0x3Fu));
        ih_buf_append(b, tmp, 4);
    }
}

static int parse_raw_string(parser_t *p, const char **out_ptr, size_t *out_len)
{
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return set_err(p, "expected '\"'");
    }
    p->pos++;
    size_t start = p->pos;
    int has_escape = 0;

    /* Fast path: scan for closing quote or backslash/control using ASM kernel. */
    while (p->pos < p->len) {
        size_t run = ih_asm_json_scan_plain(p->src + p->pos, p->len - p->pos);
        p->pos += run;
        if (p->pos >= p->len) {
            return set_err(p, "unterminated string");
        }
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == '"') {
            if (!has_escape) {
                size_t slen = p->pos - start;
                char *copy = ih_arena_strndup(p->arena, p->src + start, slen);
                if (!copy) return set_err(p, "out of memory");
                p->pos++;
                *out_ptr = copy;
                *out_len = slen;
                return 0;
            }
            break;
        }
        if (c < 0x20u) {
            return set_err(p, "unescaped control character in string");
        }
        if (c == '\\') {
            has_escape = 1;
            break;
        }
        /* Valid high byte (>= 0x80): pass through on fast scan */
        p->pos++;
    }

    /* Slow path with escapes */
    ih_buf_t tmp;
    ih_buf_init(&tmp);
    ih_buf_append(&tmp, p->src + start, p->pos - start);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == '"') {
            p->pos++;
            if (tmp.oom) {
                ih_buf_free(&tmp);
                return set_err(p, "out of memory");
            }
            char *copy = ih_arena_strndup(p->arena, tmp.data ? tmp.data : "", tmp.len);
            size_t slen = tmp.len;
            ih_buf_free(&tmp);
            if (!copy) return set_err(p, "out of memory");
            *out_ptr = copy;
            *out_len = slen;
            return 0;
        }
        if (c < 0x20u) {
            ih_buf_free(&tmp);
            return set_err(p, "unescaped control character in string");
        }
        if (c == '\\') {
            p->pos++;
            if (p->pos >= p->len) {
                ih_buf_free(&tmp);
                return set_err(p, "truncated escape");
            }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  ih_buf_putc(&tmp, '"'); break;
                case '\\': ih_buf_putc(&tmp, '\\'); break;
                case '/':  ih_buf_putc(&tmp, '/'); break;
                case 'b':  ih_buf_putc(&tmp, '\b'); break;
                case 'f':  ih_buf_putc(&tmp, '\f'); break;
                case 'n':  ih_buf_putc(&tmp, '\n'); break;
                case 'r':  ih_buf_putc(&tmp, '\r'); break;
                case 't':  ih_buf_putc(&tmp, '\t'); break;
                case 'u': {
                    uint16_t hi = 0;
                    if (parse_hex4(p, &hi) != 0) {
                        ih_buf_free(&tmp);
                        return -1;
                    }
                    if (hi >= 0xD800u && hi <= 0xDBFFu) {
                        if (p->pos + 2 > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1] != 'u') {
                            ih_buf_free(&tmp);
                            return set_err(p, "missing low surrogate");
                        }
                        p->pos += 2;
                        uint16_t lo = 0;
                        if (parse_hex4(p, &lo) != 0) {
                            ih_buf_free(&tmp);
                            return -1;
                        }
                        if (lo < 0xDC00u || lo > 0xDFFFu) {
                            ih_buf_free(&tmp);
                            return set_err(p, "invalid low surrogate");
                        }
                        uint32_t cp = 0x10000u + (((uint32_t)(hi - 0xD800u) << 10) | (uint32_t)(lo - 0xDC00u));
                        append_utf8(&tmp, cp);
                    } else if (hi >= 0xDC00u && hi <= 0xDFFFu) {
                        ih_buf_free(&tmp);
                        return set_err(p, "lone low surrogate");
                    } else {
                        append_utf8(&tmp, hi);
                    }
                    break;
                }
                default:
                    ih_buf_free(&tmp);
                    return set_err(p, "invalid escape sequence");
            }
        } else {
            ih_buf_putc(&tmp, (char)c);
            p->pos++;
        }
    }
    ih_buf_free(&tmp);
    return set_err(p, "unterminated string");
}

static int parse_number(parser_t *p, ih_jval_t **out)
{
    size_t start = p->pos;
    int neg = 0;
    if (p->src[p->pos] == '-') {
        neg = 1;
        p->pos++;
    }
    if (p->pos >= p->len) {
        return set_err(p, "invalid number");
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            return set_err(p, "leading zero in JSON number");
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        p->pos++;
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    } else {
        return set_err(p, "invalid number");
    }

    int is_float = 0;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = 1;
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            return set_err(p, "expected digit after '.'");
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = 1;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            return set_err(p, "expected digit in exponent");
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    size_t nlen = p->pos - start;
    char stack_buf[64];
    char *z = (nlen < sizeof(stack_buf)) ? stack_buf : ih_arena_strndup(p->arena, p->src + start, nlen);
    if (!z) return set_err(p, "out of memory");
    if (z == stack_buf) {
        memcpy(stack_buf, p->src + start, nlen);
        stack_buf[nlen] = '\0';
    }

    if (!is_float) {
        errno = 0;
        char *end = NULL;
        if (neg) {
            long long iv = strtoll(z, &end, 10);
            if (errno == 0 && end == z + nlen) {
                ih_jval_t *v = new_val(p, IH_JINT);
                if (!v) return -1;
                v->v.i = (int64_t)iv;
                *out = v;
                return 0;
            }
        } else {
            unsigned long long uv = strtoull(z, &end, 10);
            if (errno == 0 && end == z + nlen) {
                ih_jval_t *v = new_val(p, IH_JUINT);
                if (!v) return -1;
                v->v.u = (uint64_t)uv;
                *out = v;
                return 0;
            }
        }
    }

    errno = 0;
    char *end = NULL;
    double dv = strtod(z, &end);
    if (errno != 0 || end != z + nlen || !isfinite(dv)) {
        return set_err(p, "number out of range");
    }
    ih_jval_t *v = new_val(p, IH_JFLOAT);
    if (!v) return -1;
    v->v.f = dv;
    *out = v;
    return 0;
}

static int parse_value(parser_t *p, int depth, ih_jval_t **out);

static int parse_array(parser_t *p, int depth, ih_jval_t **out)
{
    p->pos++; /* '[' */
    skip_ws(p);

    ih_jval_t **items = NULL;
    size_t len = 0, cap = 0;

    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        ih_jval_t *v = new_val(p, IH_JARR);
        if (!v) return -1;
        *out = v;
        return 0;
    }

    for (;;) {
        ih_jval_t *elem = NULL;
        if (parse_value(p, depth + 1, &elem) != 0) {
            return -1;
        }
        if (len == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            ih_jval_t **ni = (ih_jval_t **)ih_arena_alloc(p->arena, ncap * sizeof(ih_jval_t *));
            if (!ni) return set_err(p, "out of memory");
            if (len > 0) memcpy(ni, items, len * sizeof(ih_jval_t *));
            items = ni;
            cap = ncap;
        }
        items[len++] = elem;
        skip_ws(p);
        if (p->pos >= p->len) return set_err(p, "unterminated array");
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            break;
        }
        return set_err(p, "expected ',' or ']'");
    }

    ih_jval_t *v = new_val(p, IH_JARR);
    if (!v) return -1;
    v->v.arr.items = items;
    v->v.arr.len = len;
    *out = v;
    return 0;
}

static int parse_object(parser_t *p, int depth, ih_jval_t **out)
{
    p->pos++; /* '{' */
    skip_ws(p);

    ih_jkv_t *entries = NULL;
    size_t len = 0, cap = 0;

    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        ih_jval_t *v = new_val(p, IH_JOBJ);
        if (!v) return -1;
        *out = v;
        return 0;
    }

    for (;;) {
        skip_ws(p);
        const char *key = NULL;
        size_t key_len = 0;
        if (parse_raw_string(p, &key, &key_len) != 0) {
            return -1;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            return set_err(p, "expected ':' after key");
        }
        p->pos++;
        ih_jval_t *val = NULL;
        if (parse_value(p, depth + 1, &val) != 0) {
            return -1;
        }

        /* Overwrite duplicate key if already present */
        int replaced = 0;
        for (size_t i = 0; i < len; i++) {
            if (entries[i].key_len == key_len && memcmp(entries[i].key, key, key_len) == 0) {
                entries[i].val = val;
                replaced = 1;
                break;
            }
        }
        if (!replaced) {
            if (len == cap) {
                size_t ncap = cap ? cap * 2 : 8;
                ih_jkv_t *ne = (ih_jkv_t *)ih_arena_alloc(p->arena, ncap * sizeof(ih_jkv_t));
                if (!ne) return set_err(p, "out of memory");
                if (len > 0) memcpy(ne, entries, len * sizeof(ih_jkv_t));
                entries = ne;
                cap = ncap;
            }
            entries[len].key = key;
            entries[len].key_len = key_len;
            entries[len].val = val;
            len++;
        }

        skip_ws(p);
        if (p->pos >= p->len) return set_err(p, "unterminated object");
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            break;
        }
        return set_err(p, "expected ',' or '}'");
    }

    ih_jval_t *v = new_val(p, IH_JOBJ);
    if (!v) return -1;
    v->v.obj.entries = entries;
    v->v.obj.len = len;
    *out = v;
    return 0;
}

static int parse_value(parser_t *p, int depth, ih_jval_t **out)
{
    if (depth > IH_JSON_MAX_DEPTH) {
        return set_err(p, "nesting depth exceeded");
    }
    skip_ws(p);
    if (p->pos >= p->len) {
        return set_err(p, "unexpected end of input");
    }
    char c = p->src[p->pos];
    if (c == 'n') {
        if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
            p->pos += 4;
            ih_jval_t *v = new_val(p, IH_JNULL);
            if (!v) return -1;
            *out = v;
            return 0;
        }
        return set_err(p, "invalid literal");
    }
    if (c == 't') {
        if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
            p->pos += 4;
            ih_jval_t *v = new_val(p, IH_JBOOL);
            if (!v) return -1;
            v->v.b = 1;
            *out = v;
            return 0;
        }
        return set_err(p, "invalid literal");
    }
    if (c == 'f') {
        if (p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
            p->pos += 5;
            ih_jval_t *v = new_val(p, IH_JBOOL);
            if (!v) return -1;
            v->v.b = 0;
            *out = v;
            return 0;
        }
        return set_err(p, "invalid literal");
    }
    if (c == '"') {
        const char *ptr = NULL;
        size_t slen = 0;
        if (parse_raw_string(p, &ptr, &slen) != 0) return -1;
        ih_jval_t *v = new_val(p, IH_JSTR);
        if (!v) return -1;
        v->v.s.ptr = ptr;
        v->v.s.len = slen;
        *out = v;
        return 0;
    }
    if (c == '[') return parse_array(p, depth, out);
    if (c == '{') return parse_object(p, depth, out);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p, out);
    return set_err(p, "unexpected token");
}

int ih_json_parse(
    ih_arena_t *arena,
    const char *src,
    size_t len,
    ih_jval_t **out,
    char *err,
    size_t err_cap)
{
    parser_t p;
    p.arena = arena;
    p.src = src;
    p.len = len;
    p.pos = 0;
    p.err = err;
    p.err_cap = err_cap;
    if (parse_value(&p, 0, out) != 0) {
        return -1;
    }
    skip_ws(&p);
    if (p.pos != p.len) {
        return set_err(&p, "trailing characters");
    }
    return 0;
}

const ih_jval_t *ih_jobj_get(const ih_jval_t *obj, const char *key)
{
    if (!obj || obj->type != IH_JOBJ || !key) {
        return NULL;
    }
    size_t klen = strlen(key);
    for (size_t i = 0; i < obj->v.obj.len; i++) {
        if (obj->v.obj.entries[i].key_len == klen &&
            memcmp(obj->v.obj.entries[i].key, key, klen) == 0) {
            return obj->v.obj.entries[i].val;
        }
    }
    return NULL;
}

/* ---- Streaming JSON Writer ---- */

static void jw_sep(ih_jw_t *w)
{
    if (w->depth >= 0 && w->depth < IH_JSON_MAX_DEPTH) {
        if (w->need_comma[w->depth]) {
            ih_buf_putc(w->buf, ',');
        } else {
            w->need_comma[w->depth] = 1;
        }
    }
}

void ih_jw_init(ih_jw_t *w, ih_buf_t *buf)
{
    w->buf = buf;
    memset(w->need_comma, 0, sizeof(w->need_comma));
    w->depth = -1;
    w->error = 0;
}

void ih_jw_obj_begin(ih_jw_t *w)
{
    jw_sep(w);
    ih_buf_putc(w->buf, '{');
    if (w->depth + 1 < IH_JSON_MAX_DEPTH) {
        w->depth++;
        w->need_comma[w->depth] = 0;
    } else {
        w->error = 1;
    }
}

void ih_jw_obj_end(ih_jw_t *w)
{
    ih_buf_putc(w->buf, '}');
    if (w->depth >= 0) w->depth--;
}

void ih_jw_arr_begin(ih_jw_t *w)
{
    jw_sep(w);
    ih_buf_putc(w->buf, '[');
    if (w->depth + 1 < IH_JSON_MAX_DEPTH) {
        w->depth++;
        w->need_comma[w->depth] = 0;
    } else {
        w->error = 1;
    }
}

void ih_jw_arr_end(ih_jw_t *w)
{
    ih_buf_putc(w->buf, ']');
    if (w->depth >= 0) w->depth--;
}

static void jw_write_escaped_bytes(ih_buf_t *buf, const char *s, size_t len)
{
    static const unsigned char REPL[3] = { 0xEFu, 0xBFu, 0xBDu }; /* U+FFFD */
    ih_buf_putc(buf, '"');
    size_t i = 0;
    while (i < len) {
        size_t run = ih_asm_json_scan_plain(s + i, len - i);
        if (run > 0) {
            ih_buf_append(buf, s + i, run);
            i += run;
            if (i >= len) break;
        }
        unsigned char c = (unsigned char)s[i];
        if (c == '"') { ih_buf_append(buf, "\\\"", 2); i++; }
        else if (c == '\\') { ih_buf_append(buf, "\\\\", 2); i++; }
        else if (c == '\b') { ih_buf_append(buf, "\\b", 2); i++; }
        else if (c == '\f') { ih_buf_append(buf, "\\f", 2); i++; }
        else if (c == '\n') { ih_buf_append(buf, "\\n", 2); i++; }
        else if (c == '\r') { ih_buf_append(buf, "\\r", 2); i++; }
        else if (c == '\t') { ih_buf_append(buf, "\\t", 2); i++; }
        else if (c < 0x20u) {
            char esc[8];
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
            ih_buf_append(buf, esc, 6);
            i++;
        } else {
            /* Validate UTF-8 multibyte sequence; replace invalid byte with U+FFFD. */
            if ((c & 0xE0u) == 0xC0u && i + 1 < len) {
                unsigned char c1 = (unsigned char)s[i + 1];
                if (c >= 0xC2u && (c1 & 0xC0u) == 0x80u) {
                    ih_buf_append(buf, s + i, 2);
                    i += 2;
                    continue;
                }
            } else if ((c & 0xF0u) == 0xE0u && i + 2 < len) {
                unsigned char c1 = (unsigned char)s[i + 1];
                unsigned char c2 = (unsigned char)s[i + 2];
                int ok = ((c1 & 0xC0u) == 0x80u) && ((c2 & 0xC0u) == 0x80u);
                if (c == 0xE0u && c1 < 0xA0u) ok = 0; /* overlong */
                if (c == 0xEDu && c1 >= 0xA0u) ok = 0; /* UTF-16 surrogate */
                if (ok) {
                    ih_buf_append(buf, s + i, 3);
                    i += 3;
                    continue;
                }
            } else if ((c & 0xF8u) == 0xF0u && i + 3 < len) {
                unsigned char c1 = (unsigned char)s[i + 1];
                unsigned char c2 = (unsigned char)s[i + 2];
                unsigned char c3 = (unsigned char)s[i + 3];
                int ok = ((c1 & 0xC0u) == 0x80u) && ((c2 & 0xC0u) == 0x80u) && ((c3 & 0xC0u) == 0x80u);
                if (c == 0xF0u && c1 < 0x90u) ok = 0;
                if (c == 0xF4u && c1 >= 0x90u) ok = 0;
                if (c > 0xF4u) ok = 0;
                if (ok) {
                    ih_buf_append(buf, s + i, 4);
                    i += 4;
                    continue;
                }
            }
            ih_buf_append(buf, (const char *)REPL, 3);
            i++;
        }
    }
    ih_buf_putc(buf, '"');
}

void ih_jw_key(ih_jw_t *w, const char *key)
{
    jw_sep(w);
    jw_write_escaped_bytes(w->buf, key, strlen(key));
    ih_buf_putc(w->buf, ':');
    /* The value following this key must not emit another comma. */
    if (w->depth >= 0 && w->depth < IH_JSON_MAX_DEPTH) {
        w->need_comma[w->depth] = 0;
    }
}

void ih_jw_null(ih_jw_t *w) { jw_sep(w); ih_buf_append(w->buf, "null", 4); }
void ih_jw_bool(ih_jw_t *w, int b)
{
    jw_sep(w);
    if (b) ih_buf_append(w->buf, "true", 4);
    else   ih_buf_append(w->buf, "false", 5);
}

void ih_jw_i64(ih_jw_t *w, int64_t n)
{
    jw_sep(w);
    char tmp[32];
    int k = snprintf(tmp, sizeof(tmp), "%lld", (long long)n);
    if (k > 0) ih_buf_append(w->buf, tmp, (size_t)k);
}

void ih_jw_u64(ih_jw_t *w, uint64_t n)
{
    jw_sep(w);
    char tmp[32];
    int k = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)n);
    if (k > 0) ih_buf_append(w->buf, tmp, (size_t)k);
}

void ih_jw_f64(ih_jw_t *w, double d)
{
    jw_sep(w);
    if (!isfinite(d)) {
        ih_buf_append(w->buf, "null", 4);
        return;
    }
    char tmp[64];
    int k = snprintf(tmp, sizeof(tmp), "%.17g", d);
    if (k > 0) ih_buf_append(w->buf, tmp, (size_t)k);
}

void ih_jw_strn(ih_jw_t *w, const char *s, size_t len)
{
    jw_sep(w);
    if (!s) s = "";
    jw_write_escaped_bytes(w->buf, s, len);
}

void ih_jw_str(ih_jw_t *w, const char *s)
{
    if (!s) s = "";
    ih_jw_strn(w, s, strlen(s));
}

void ih_jw_ea(ih_jw_t *w, uint64_t ea)
{
    jw_sep(w);
    char tmp[32];
    int k = snprintf(tmp, sizeof(tmp), "\"0x%llX\"", (unsigned long long)ea);
    if (k > 0) ih_buf_append(w->buf, tmp, (size_t)k);
}

void ih_jw_raw(ih_jw_t *w, const char *raw, size_t len)
{
    jw_sep(w);
    ih_buf_append(w->buf, raw, len);
}

void ih_jw_kv_str(ih_jw_t *w, const char *key, const char *s) { ih_jw_key(w, key); ih_jw_str(w, s); }
void ih_jw_kv_strn(ih_jw_t *w, const char *key, const char *s, size_t len) { ih_jw_key(w, key); ih_jw_strn(w, s, len); }
void ih_jw_kv_str_or_null(ih_jw_t *w, const char *key, const char *s)
{
    ih_jw_key(w, key);
    if (s && *s) ih_jw_str(w, s);
    else ih_jw_null(w);
}
void ih_jw_kv_bool(ih_jw_t *w, const char *key, int b) { ih_jw_key(w, key); ih_jw_bool(w, b); }
void ih_jw_kv_i64(ih_jw_t *w, const char *key, int64_t n) { ih_jw_key(w, key); ih_jw_i64(w, n); }
void ih_jw_kv_u64(ih_jw_t *w, const char *key, uint64_t n) { ih_jw_key(w, key); ih_jw_u64(w, n); }
void ih_jw_kv_f64(ih_jw_t *w, const char *key, double d) { ih_jw_key(w, key); ih_jw_f64(w, d); }
void ih_jw_kv_ea(ih_jw_t *w, const char *key, uint64_t ea) { ih_jw_key(w, key); ih_jw_ea(w, ea); }
void ih_jw_kv_null(ih_jw_t *w, const char *key) { ih_jw_key(w, key); ih_jw_null(w); }
