#ifndef IH_ARENA_H
#define IH_ARENA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __cplusplus
typedef struct ih_arena_block ih_arena_block_t;
#else
typedef struct ih_arena_block {
    struct ih_arena_block *next;
    size_t cap;
    size_t used;
    unsigned char data[];
} ih_arena_block_t;
#endif

typedef struct ih_arena {
    ih_arena_block_t *head;
    ih_arena_block_t *cur;
    size_t default_cap;
} ih_arena_t;

int ih_arena_init(ih_arena_t *a, size_t default_cap);
void *ih_arena_alloc(ih_arena_t *a, size_t size);
void *ih_arena_calloc(ih_arena_t *a, size_t count, size_t size);
char *ih_arena_strndup(ih_arena_t *a, const char *s, size_t len);
void ih_arena_reset(ih_arena_t *a);
void ih_arena_destroy(ih_arena_t *a);

#ifdef __cplusplus
}
#endif

#endif /* IH_ARENA_H */
