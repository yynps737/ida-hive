#include "ih_kernels.h"

static const char IH_HEX_UPPER[17] = "0123456789ABCDEF";

static int ih_hex_nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static unsigned char ih_ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c | 0x20u) : c;
}

size_t ih_ref_json_scan_plain(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c >= 0x80u || c == '"' || c == '\\') {
            return i;
        }
    }
    return len;
}

void ih_ref_hex_encode(const uint8_t *src, size_t n, char *dst)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t b = src[i];
        dst[i * 2] = IH_HEX_UPPER[b >> 4];
        dst[i * 2 + 1] = IH_HEX_UPPER[b & 0x0Fu];
    }
}

int ih_ref_hex_decode(const char *src, size_t len, uint8_t *dst)
{
    if ((len & 1u) != 0) {
        return -1;
    }
    size_t out_len = len / 2;
    for (size_t i = 0; i < out_len; i++) {
        int hi = ih_hex_nibble((unsigned char)src[i * 2]);
        int lo = ih_hex_nibble((unsigned char)src[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        dst[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

ptrdiff_t ih_ref_find_substr_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len)
{
    if (needle_len == 0) {
        return 0;
    }
    if (hay_len < needle_len) {
        return -1;
    }
    size_t limit = hay_len - needle_len + 1;
    unsigned char first = ih_ascii_lower((unsigned char)needle[0]);
    for (size_t i = 0; i < limit; i++) {
        if (ih_ascii_lower((unsigned char)hay[i]) != first) {
            continue;
        }
        size_t j = 1;
        for (; j < needle_len; j++) {
            if (ih_ascii_lower((unsigned char)hay[i + j]) != ih_ascii_lower((unsigned char)needle[j])) {
                break;
            }
        }
        if (j == needle_len) {
            return (ptrdiff_t)i;
        }
    }
    return -1;
}

ptrdiff_t ih_ref_scan_masked(
    const uint8_t *buf,
    size_t buf_len,
    const uint8_t *pat,
    const uint8_t *mask,
    size_t pat_len)
{
    if (pat_len == 0) {
        return 0;
    }
    if (buf_len < pat_len) {
        return -1;
    }
    size_t limit = buf_len - pat_len + 1;
    for (size_t i = 0; i < limit; i++) {
        size_t j = 0;
        for (; j < pat_len; j++) {
            if ((buf[i + j] & mask[j]) != (pat[j] & mask[j])) {
                break;
            }
        }
        if (j == pat_len) {
            return (ptrdiff_t)i;
        }
    }
    return -1;
}
