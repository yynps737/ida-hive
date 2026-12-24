#ifndef IH_REGEX_H
#define IH_REGEX_H

#include "ih_arena.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linear-time O(N*M) Thompson NFA regex engine (100% immune to ReDoS).
 * Supports: . * + ? | (...) [abc0-9^] \d \w \s \D \W \S ^ $ \x escapes. */
typedef struct ih_regex ih_regex_t;

int ih_regex_compile(
    ih_arena_t *arena,
    const char *pattern,
    int case_insensitive,
    ih_regex_t **out,
    char *err,
    size_t err_cap);

int ih_regex_search(const ih_regex_t *re, const char *text, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* IH_REGEX_H */
