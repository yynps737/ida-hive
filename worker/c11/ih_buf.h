#ifndef IH_BUF_H
#define IH_BUF_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ih_buf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} ih_buf_t;

void ih_buf_init(ih_buf_t *b);
int ih_buf_reserve(ih_buf_t *b, size_t extra);
int ih_buf_append(ih_buf_t *b, const char *s, size_t n);
int ih_buf_cstr(ih_buf_t *b, const char *s);
int ih_buf_putc(ih_buf_t *b, char c);
int ih_buf_printf(ih_buf_t *b, const char *fmt, ...);
void ih_buf_clear(ih_buf_t *b);
void ih_buf_free(ih_buf_t *b);

#ifdef __cplusplus
}
#endif

#endif /* IH_BUF_H */
