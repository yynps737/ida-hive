#include "ih_buf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ih_buf_init(ih_buf_t *b)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

int ih_buf_reserve(ih_buf_t *b, size_t extra)
{
    if (b->oom) {
        return -1;
    }
    if (extra > SIZE_MAX - b->len - 1) {
        b->oom = 1;
        return -1;
    }
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return 0;
    }
    size_t new_cap = b->cap ? b->cap : 256;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    char *p = (char *)realloc(b->data, new_cap);
    if (!p) {
        b->oom = 1;
        return -1;
    }
    b->data = p;
    b->cap = new_cap;
    return 0;
}

int ih_buf_append(ih_buf_t *b, const char *s, size_t n)
{
    if (n == 0) {
        return b->oom ? -1 : 0;
    }
    if (ih_buf_reserve(b, n) != 0) {
        return -1;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

int ih_buf_cstr(ih_buf_t *b, const char *s)
{
    if (!s) {
        return 0;
    }
    return ih_buf_append(b, s, strlen(s));
}

int ih_buf_putc(ih_buf_t *b, char c)
{
    if (ih_buf_reserve(b, 1) != 0) {
        return -1;
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return 0;
}

int ih_buf_printf(ih_buf_t *b, const char *fmt, ...)
{
    if (b->oom) {
        return -1;
    }
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        return -1;
    }
    if (ih_buf_reserve(b, (size_t)need) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)need;
    return 0;
}

void ih_buf_clear(ih_buf_t *b)
{
    b->len = 0;
    b->oom = 0;
    if (b->data && b->cap > 0) {
        b->data[0] = '\0';
    }
}

void ih_buf_free(ih_buf_t *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}
