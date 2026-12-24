/* Standalone unit tests & microbenchmarks for pure C11 core + SIMD ASM kernels.
 * Compiles and runs WITHOUT IDA SDK or third-party libraries. */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "ih_arena.h"
#include "ih_buf.h"
#include "ih_json.h"
#include "ih_kernels.h"
#include "ih_regex.h"
#include "ih_validate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static double now_sec(void)
{
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)freq.QuadPart;
}
#else
static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static void test_json_scan_equivalence(void)
{
    static unsigned char buf[4200];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)('a' + (i % 26));
    }
    int ok = 1;
    for (size_t off = 0; off < 16; off++) {
        for (size_t len = 0; len <= 128; len++) {
            size_t r = ih_ref_json_scan_plain((const char *)(buf + off), len);
            size_t a = ih_asm_json_scan_plain((const char *)(buf + off), len);
            if (r != a || r != len) ok = 0;
        }
    }
    const unsigned char specials[] = { 0x00, 0x01, 0x0A, 0x1F, '"', '\\', 0x80, 0xC3, 0xFF };
    for (size_t s = 0; s < sizeof(specials); s++) {
        for (size_t pos = 0; pos <= 65; pos++) {
            buf[pos] = specials[s];
            size_t r = ih_ref_json_scan_plain((const char *)buf, 96);
            size_t a = ih_asm_json_scan_plain((const char *)buf, 96);
            if (r != a || r != pos) ok = 0;
            buf[pos] = 'x';
        }
    }
    CHECK(ok, "ih_asm_json_scan_plain matches ref across offsets, lengths, and specials");
}

static void test_hex_equivalence(void)
{
    static uint8_t src[4100];
    static char enc_ref[8200], enc_asm[8200];
    static uint8_t dec_ref[4100], dec_asm[4100];
    for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(i * 37u + 13u);

    int ok_enc = 1, ok_dec = 1;
    for (size_t off = 0; off < 16; off++) {
        for (size_t n = 0; n <= 96; n++) {
            ih_ref_hex_encode(src + off, n, enc_ref);
            ih_asm_hex_encode(src + off, n, enc_asm);
            if (n > 0 && memcmp(enc_ref, enc_asm, n * 2) != 0) ok_enc = 0;
            /* Lowercase toggle on odd bytes */
            for (size_t k = 0; k < n * 2; k++) {
                if ((k & 3u) == 1u && enc_asm[k] >= 'A' && enc_asm[k] <= 'F') {
                    enc_asm[k] = (char)(enc_asm[k] | 0x20);
                }
            }
            int rc_r = ih_ref_hex_decode(enc_asm, n * 2, dec_ref);
            int rc_a = ih_asm_hex_decode(enc_asm, n * 2, dec_asm);
            if (rc_r != 0 || rc_a != 0) ok_dec = 0;
            if (n > 0 && (memcmp(dec_ref, src + off, n) != 0 || memcmp(dec_asm, src + off, n) != 0)) ok_dec = 0;
        }
    }
    CHECK(ok_enc, "ih_asm_hex_encode matches ref");
    CHECK(ok_dec, "ih_asm_hex_decode round-trips upper/lowercase hex");

    /* Invalid hex checks across every lane position */
    char bad[65];
    memset(bad, 'A', 64);
    bad[64] = '\0';
    int ok_bad = (ih_asm_hex_decode("0", 1, dec_asm) == -1);
    ok_bad &= (ih_asm_hex_decode("ZZZZ", 4, dec_asm) == -1);
    const unsigned char bad_chars[] = { '/', ':', '@', 'G', '`', 'g', ' ', 0x80u, 0xFFu };
    for (size_t c = 0; c < sizeof(bad_chars); c++) {
        for (size_t pos = 0; pos < 64; pos++) {
            bad[pos] = (char)bad_chars[c];
            if (ih_asm_hex_decode(bad, 64, dec_asm) != -1) ok_bad = 0;
            bad[pos] = 'A';
        }
    }
    CHECK(ok_bad, "ih_asm_hex_decode strictly rejects odd lengths and invalid bytes");
}

static void test_substr_and_masked_equivalence(void)
{
    static char hay[4096];
    memset(hay, 'x', sizeof(hay));
    memcpy(hay + 37, "HeLLo_WoRLd", 11);
    memcpy(hay + 2055, "TARGET_123!", 11);

    int ok_sub = 1;
    const char *needles[] = { "", "hello_world", "HELLO_WORLD", "target_123!", "123!", "missing", "x" };
    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        ptrdiff_t r = ih_ref_find_substr_ci(hay, sizeof(hay), needles[i], strlen(needles[i]));
        ptrdiff_t a = ih_asm_find_substr_ci(hay, sizeof(hay), needles[i], strlen(needles[i]));
        if (r != a) ok_sub = 0;
    }
    for (size_t len = 0; len <= 64; len++) {
        ptrdiff_t r = ih_ref_find_substr_ci(hay + 30, len, "hello_world", 11);
        ptrdiff_t a = ih_asm_find_substr_ci(hay + 30, len, "hello_world", 11);
        if (r != a) ok_sub = 0;
    }
    CHECK(ok_sub, "ih_asm_find_substr_ci matches ref");

    static uint8_t bin[2048];
    for (size_t i = 0; i < sizeof(bin); i++) bin[i] = (uint8_t)(i & 0xFF);
    bin[1337] = 0xDE; bin[1338] = 0x42; bin[1339] = 0xBE; bin[1340] = 0xEF;
    uint8_t pat1[] = { 0xDE, 0x00, 0xBE, 0xEF };
    uint8_t msk1[] = { 0xFF, 0x00, 0xFF, 0xFF };
    uint8_t pat2[] = { 0x00, 0x42, 0x00, 0xEF };
    uint8_t msk2[] = { 0x00, 0xFF, 0x00, 0x0F };
    uint8_t pat3[] = { 0x11, 0x22 };
    uint8_t msk3[] = { 0x00, 0x00 };
    uint8_t pat4[] = { 0xAA, 0xBB, 0xCC };
    uint8_t msk4[] = { 0xFF, 0xFF, 0xFF };

    int ok_sm = 1;
    ok_sm &= (ih_asm_scan_masked(bin, sizeof(bin), pat1, msk1, 4) == ih_ref_scan_masked(bin, sizeof(bin), pat1, msk1, 4));
    ok_sm &= (ih_asm_scan_masked(bin, sizeof(bin), pat2, msk2, 4) == ih_ref_scan_masked(bin, sizeof(bin), pat2, msk2, 4));
    ok_sm &= (ih_asm_scan_masked(bin, sizeof(bin), pat3, msk3, 2) == ih_ref_scan_masked(bin, sizeof(bin), pat3, msk3, 2));
    ok_sm &= (ih_asm_scan_masked(bin, sizeof(bin), pat4, msk4, 3) == ih_ref_scan_masked(bin, sizeof(bin), pat4, msk4, 3));
    ok_sm &= (ih_asm_scan_masked(bin, 2, pat1, msk1, 4) == -1);
    ok_sm &= (ih_asm_scan_masked(bin, sizeof(bin), pat1, msk1, 0) == 0);
    CHECK(ok_sm, "ih_asm_scan_masked matches ref across wildcards and edge cases");
}

static void test_json_and_regex(void)
{
    ih_arena_t a;
    CHECK(ih_arena_init(&a, 16384) == 0, "arena init");

    ih_jval_t *v = NULL;
    char err[128];
    const char *sample = "{\"u64\":18446744073709551615,\"i64\":-9223372036854775808,\"s\":\"a\\n\\uD83D\\uDE00\",\"arr\":[true,false,null]}";
    CHECK(ih_json_parse(&a, sample, strlen(sample), &v, err, sizeof(err)) == 0, "json parse valid");
    CHECK(v && ih_jobj_get(v, "u64")->v.u == UINT64_MAX, "json u64 max");
    CHECK(v && ih_jobj_get(v, "i64")->v.i == INT64_MIN, "json i64 min");
    CHECK(ih_json_parse(&a, "01", 2, &v, err, sizeof(err)) == -1, "json reject leading zero");
    CHECK(ih_json_parse(&a, "\"\\uD800\"", 8, &v, err, sizeof(err)) == -1, "json reject lone surrogate");

    /* Invalid UTF-8 writer sanitization */
    ih_buf_t b;
    ih_buf_init(&b);
    ih_jw_t w;
    ih_jw_init(&w, &b);
    const unsigned char bad_utf8[] = { 'o', 'k', 0xFFu, 0xFEu, '!' };
    ih_jw_strn(&w, (const char *)bad_utf8, sizeof(bad_utf8));
    CHECK(strstr(b.data, "\xEF\xBF\xBD") != NULL, "json writer replaces invalid UTF-8 with U+FFFD");
    CHECK(ih_json_parse(&a, b.data, b.len, &v, err, sizeof(err)) == 0, "sanitized JSON re-parses cleanly");
    ih_buf_free(&b);

    /* Strict hex validation helper */
    ih_err_t ierr;
    uint8_t *out = NULL;
    size_t olen = 0;
    CHECK(ih_decode_hex_strict(&a, "de ad\tbe\nef", 11, &out, &olen, &ierr) == 0 && olen == 4 && out[0] == 0xDE && out[3] == 0xEF, "strict hex strips whitespace");
    CHECK(ih_decode_hex_strict(&a, "ZZZZ", 4, &out, &olen, &ierr) == -1, "strict hex rejects ZZZZ");

    /* Thompson NFA regex + ReDoS immunity */
    ih_regex_t *re = NULL;
    CHECK(ih_regex_compile(&a, "^foo[0-9]+|bar_\\w+$", 1, &re, err, sizeof(err)) == 0, "regex compile");
    CHECK(ih_regex_search(re, "FOO42", 5) == 1, "regex match ci");
    CHECK(ih_regex_search(re, "xxxbar_abc", 10) == 1, "regex match alt anchored end");
    CHECK(ih_regex_search(re, "nope", 4) == 0, "regex non-match");

    ih_regex_t *redos = NULL;
    CHECK(ih_regex_compile(&a, "^(a+)+b$", 0, &redos, err, sizeof(err)) == 0, "redos regex compile");
    static char aaa[200];
    memset(aaa, 'a', 199);
    aaa[199] = '\0';
    double t0 = now_sec();
    int hit = ih_regex_search(redos, aaa, 199);
    double dt = (now_sec() - t0) * 1000.0;
    CHECK(hit == 0 && dt < 25.0, "ReDoS pattern completes in linear time (<25ms)");
    printf("  regex ReDoS ^(a+)+b$ on 199 'a's: %.3f ms\n", dt);

    ih_arena_destroy(&a);
}

static void run_benchmarks(void)
{
    const size_t N = 16u * 1024u * 1024u;
    uint8_t *src = (uint8_t *)malloc(N);
    char *dst = (char *)malloc(N * 2 + 1);
    uint8_t *dec = (uint8_t *)malloc(N);
    if (!src || !dst || !dec) { free(src); free(dst); free(dec); return; }

    memset(src, 'A', N);
    src[N - 1] = '"';

    double t0 = now_sec();
    volatile size_t r1 = ih_ref_json_scan_plain((const char *)src, N);
    double dt_ref_scan = now_sec() - t0;
    t0 = now_sec();
    volatile size_t a1 = ih_asm_json_scan_plain((const char *)src, N);
    double dt_asm_scan = now_sec() - t0;
    (void)r1; (void)a1;

    for (size_t i = 0; i < N; i++) src[i] = (uint8_t)(i & 0xFF);
    const size_t HN = 4u * 1024u * 1024u;
    t0 = now_sec();
    ih_ref_hex_encode(src, HN, dst);
    double dt_ref_enc = now_sec() - t0;
    t0 = now_sec();
    ih_asm_hex_encode(src, HN, dst);
    double dt_asm_enc = now_sec() - t0;

    t0 = now_sec();
    volatile int dr = ih_ref_hex_decode(dst, HN * 2, dec);
    double dt_ref_dec = now_sec() - t0;
    t0 = now_sec();
    volatile int da = ih_asm_hex_decode(dst, HN * 2, dec);
    double dt_asm_dec = now_sec() - t0;
    (void)dr; (void)da;

    printf("  [BENCH] json_scan_plain: C11=%7.0f MB/s  ASM=%7.0f MB/s  (%.2fx)\n",
           (N / 1048576.0) / dt_ref_scan, (N / 1048576.0) / dt_asm_scan, dt_ref_scan / dt_asm_scan);
    printf("  [BENCH] hex_encode:      C11=%7.0f MB/s  ASM=%7.0f MB/s  (%.2fx)\n",
           (HN / 1048576.0) / dt_ref_enc, (HN / 1048576.0) / dt_asm_enc, dt_ref_enc / dt_asm_enc);
    printf("  [BENCH] hex_decode:      C11=%7.0f MB/s  ASM=%7.0f MB/s  (%.2fx)\n",
           (HN * 2 / 1048576.0) / dt_ref_dec, (HN * 2 / 1048576.0) / dt_asm_dec, dt_ref_dec / dt_asm_dec);

    free(src); free(dst); free(dec);
}

int main(void)
{
    printf("Running ida-hive v3.0.0 C11 + ASM unit tests...\n");
    test_json_scan_equivalence();
    test_hex_equivalence();
    test_substr_and_masked_equivalence();
    test_json_and_regex();
    run_benchmarks();
    printf("Result: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
