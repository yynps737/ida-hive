#include "ih_arena.h"

#include <stdlib.h>
#include <string.h>

static ih_arena_block_t *alloc_block(size_t cap)
{
    if (cap > SIZE_MAX - sizeof(ih_arena_block_t)) {
        return NULL;
    }
    ih_arena_block_t *b = (ih_arena_block_t *)malloc(sizeof(ih_arena_block_t) + cap);
    if (!b) {
        return NULL;
    }
    b->next = NULL;
    b->cap = cap;
    b->used = 0;
    return b;
}

int ih_arena_init(ih_arena_t *a, size_t default_cap)
{
    if (default_cap < 4096) {
        default_cap = 65536;
    }
    ih_arena_block_t *b = alloc_block(default_cap);
    if (!b) {
        a->head = NULL;
        a->cur = NULL;
        a->default_cap = default_cap;
        return -1;
    }
    a->head = b;
    a->cur = b;
    a->default_cap = default_cap;
    return 0;
}

void *ih_arena_alloc(ih_arena_t *a, size_t size)
{
    if (size == 0) {
        size = 1;
    }
    /* 8-byte alignment with overflow check */
    if (size > SIZE_MAX - 7) {
        return NULL;
    }
    size_t aligned = (size + 7u) & ~(size_t)7u;

    ih_arena_block_t *b = a->cur;
    if (b && aligned <= b->cap - b->used) {
        void *p = b->data + b->used;
        b->used += aligned;
        return p;
    }

    size_t new_cap = a->default_cap;
    if (aligned > new_cap) {
        new_cap = aligned;
    }
    /* Reuse next block if present after reset */
    if (b && b->next && b->next->cap >= aligned) {
        b = b->next;
        b->used = aligned;
        a->cur = b;
        return b->data;
    }

    ih_arena_block_t *nb = alloc_block(new_cap);
    if (!nb) {
        return NULL;
    }
    nb->used = aligned;
    if (b) {
        nb->next = b->next;
        b->next = nb;
    } else {
        a->head = nb;
    }
    a->cur = nb;
    return nb->data;
}

void *ih_arena_calloc(ih_arena_t *a, size_t count, size_t size)
{
    if (size != 0 && count > SIZE_MAX / size) {
        return NULL;
    }
    size_t total = count * size;
    void *p = ih_arena_alloc(a, total);
    if (p && total > 0) {
        memset(p, 0, total);
    }
    return p;
}

char *ih_arena_strndup(ih_arena_t *a, const char *s, size_t len)
{
    if (len == SIZE_MAX) {
        return NULL;
    }
    char *p = (char *)ih_arena_alloc(a, len + 1);
    if (!p) {
        return NULL;
    }
    if (len > 0) {
        memcpy(p, s, len);
    }
    p[len] = '\0';
    return p;
}

void ih_arena_reset(ih_arena_t *a)
{
    if (!a->head) {
        return;
    }
    /* Free oversized secondary blocks; keep primary block for zero-syscall reuse. */
    ih_arena_block_t *b = a->head->next;
    while (b) {
        ih_arena_block_t *next = b->next;
        free(b);
        b = next;
    }
    a->head->next = NULL;
    a->head->used = 0;
    a->cur = a->head;
}

void ih_arena_destroy(ih_arena_t *a)
{
    ih_arena_block_t *b = a->head;
    while (b) {
        ih_arena_block_t *next = b->next;
        free(b);
        b = next;
    }
    a->head = NULL;
    a->cur = NULL;
}
