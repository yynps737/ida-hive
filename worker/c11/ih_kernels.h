#ifndef IH_KERNELS_H
#define IH_KERNELS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pure C11 reference implementations (always compiled for testing/benchmarking). */
size_t ih_ref_json_scan_plain(const char *s, size_t len);
void ih_ref_hex_encode(const uint8_t *src, size_t n, char *dst);
int ih_ref_hex_decode(const char *src, size_t len, uint8_t *dst);
ptrdiff_t ih_ref_find_substr_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len);
ptrdiff_t ih_ref_scan_masked(const uint8_t *buf, size_t buf_len, const uint8_t *pat, const uint8_t *mask, size_t pat_len);

/* Active SIMD assembly kernels (fall back to ih_ref_* if IH_NO_ASM is defined). */
#ifdef IH_NO_ASM
#define ih_asm_json_scan_plain ih_ref_json_scan_plain
#define ih_asm_hex_encode      ih_ref_hex_encode
#define ih_asm_hex_decode      ih_ref_hex_decode
#define ih_asm_find_substr_ci  ih_ref_find_substr_ci
#define ih_asm_scan_masked     ih_ref_scan_masked
#else
size_t ih_asm_json_scan_plain(const char *s, size_t len);
void ih_asm_hex_encode(const uint8_t *src, size_t n, char *dst);
int ih_asm_hex_decode(const char *src, size_t len, uint8_t *dst);
ptrdiff_t ih_asm_find_substr_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len);
ptrdiff_t ih_asm_scan_masked(const uint8_t *buf, size_t buf_len, const uint8_t *pat, const uint8_t *mask, size_t pat_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* IH_KERNELS_H */
