/* ida-hive v3.0.0 — AArch64 NEON hot kernels for Linux/macOS (GAS) */

#ifdef __APPLE__
#define SYM(name) _##name
#else
#define SYM(name) name
#endif

#ifdef __APPLE__
.section __TEXT,__const
#else
.section .rodata
#endif
.balign 16
hex_lut: .ascii "0123456789ABCDEF"

.text

/* size_t ih_asm_json_scan_plain(const char *s, size_t len) */
.globl SYM(ih_asm_json_scan_plain)
.balign 4
SYM(ih_asm_json_scan_plain):
    mov     x2, #0
    cmp     x1, #16
    b.lo    .Ljscan_tail

    movi    v1.16b, #0x20
    movi    v2.16b, #0x22
    movi    v3.16b, #0x5c
    movi    v4.16b, #0x80

.Ljscan_loop:
    add     x3, x0, x2
    ld1     {v0.16b}, [x3]
    cmhi    v5.16b, v1.16b, v0.16b   /* b < 0x20 */
    cmhs    v6.16b, v0.16b, v4.16b   /* b >= 0x80 */
    orr     v5.16b, v5.16b, v6.16b
    cmeq    v6.16b, v0.16b, v2.16b   /* b == '"' */
    orr     v5.16b, v5.16b, v6.16b
    cmeq    v6.16b, v0.16b, v3.16b   /* b == '\\' */
    orr     v5.16b, v5.16b, v6.16b
    umaxv   b7, v5.16b
    fmov    w4, s7
    cbnz    w4, .Ljscan_tail
    add     x2, x2, #16
    sub     x5, x1, x2
    cmp     x5, #16
    b.hs    .Ljscan_loop

.Ljscan_tail:
    cmp     x2, x1
    b.hs    .Ljscan_done
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.lo    .Ljscan_done
    cmp     w3, #0x80
    b.hs    .Ljscan_done
    cmp     w3, #0x22
    b.eq    .Ljscan_done
    cmp     w3, #0x5c
    b.eq    .Ljscan_done
    add     x2, x2, #1
    b       .Ljscan_tail

.Ljscan_done:
    mov     x0, x2
    ret

/* void ih_asm_hex_encode(const uint8_t *src, size_t n, char *dst) */
.globl SYM(ih_asm_hex_encode)
.balign 4
SYM(ih_asm_hex_encode):
    cbz     x1, .Lhexenc_done
    cmp     x1, #16
    b.lo    .Lhexenc_tail

    movi    v3.16b, #0x0f
    movi    v4.16b, #0x09
    movi    v5.16b, #0x30
    movi    v6.16b, #0x07

.Lhexenc_loop:
    ld1     {v0.16b}, [x0], #16
    and     v1.16b, v0.16b, v3.16b   /* lo */
    ushr    v0.16b, v0.16b, #4       /* hi */

    cmhi    v2.16b, v0.16b, v4.16b
    and     v2.16b, v2.16b, v6.16b
    add     v0.16b, v0.16b, v5.16b
    add     v0.16b, v0.16b, v2.16b

    cmhi    v2.16b, v1.16b, v4.16b
    and     v2.16b, v2.16b, v6.16b
    add     v1.16b, v1.16b, v5.16b
    add     v1.16b, v1.16b, v2.16b

    st2     {v0.16b, v1.16b}, [x2], #32
    sub     x1, x1, #16
    cmp     x1, #16
    b.hs    .Lhexenc_loop

.Lhexenc_tail:
    cbz     x1, .Lhexenc_done
#ifdef __APPLE__
    adrp    x3, hex_lut@PAGE
    add     x3, x3, hex_lut@PAGEOFF
#else
    adrp    x3, hex_lut
    add     x3, x3, :lo12:hex_lut
#endif
.Lhexenc_scalar:
    ldrb    w4, [x0], #1
    lsr     w5, w4, #4
    and     w4, w4, #0x0f
    ldrb    w5, [x3, x5]
    ldrb    w4, [x3, x4]
    strb    w5, [x2], #1
    strb    w4, [x2], #1
    subs    x1, x1, #1
    b.ne    .Lhexenc_scalar
.Lhexenc_done:
    ret

/* int ih_asm_hex_decode(const char *src, size_t len, uint8_t *dst) */
.globl SYM(ih_asm_hex_decode)
.balign 4
SYM(ih_asm_hex_decode):
    tst     x1, #1
    b.ne    .Lhexdec_fail
    cbz     x1, .Lhexdec_ok
    cmp     x1, #32
    b.lo    .Lhexdec_tail

    movi    v4.16b, #0x20
    movi    v5.16b, #0x30
    movi    v6.16b, #0x09
    movi    v7.16b, #0x61
    movi    v16.16b, #0x05
    movi    v17.16b, #0x0a

.Lhexdec_loop:
    ld2     {v0.16b, v1.16b}, [x0]   /* v0 = hi chars, v1 = lo chars */
    /* hi nibble validation & decode */
    sub     v2.16b, v0.16b, v5.16b   /* c - '0' */
    cmhs    v18.16b, v6.16b, v2.16b  /* is_dig = (unsigned)(c - '0') <= 9 */
    orr     v3.16b, v0.16b, v4.16b   /* c | 0x20 */
    sub     v3.16b, v3.16b, v7.16b   /* cl - 'a' */
    cmhs    v19.16b, v16.16b, v3.16b /* is_hex = (unsigned)(cl - 'a') <= 5 */
    orr     v20.16b, v18.16b, v19.16b
    uminv   b21, v20.16b
    fmov    w3, s21
    cbz     w3, .Lhexdec_fail
    add     v3.16b, v3.16b, v17.16b  /* hex val 10..15 */
    bsl     v18.16b, v2.16b, v3.16b  /* v18 = hi nibbles */

    /* lo nibble validation & decode */
    sub     v2.16b, v1.16b, v5.16b
    cmhs    v20.16b, v6.16b, v2.16b  /* is_dig */
    orr     v3.16b, v1.16b, v4.16b
    sub     v3.16b, v3.16b, v7.16b
    cmhs    v19.16b, v16.16b, v3.16b /* is_hex */
    orr     v22.16b, v20.16b, v19.16b
    uminv   b21, v22.16b
    fmov    w3, s21
    cbz     w3, .Lhexdec_fail
    add     v3.16b, v3.16b, v17.16b
    bsl     v20.16b, v2.16b, v3.16b  /* v20 = lo nibbles */

    shl     v18.16b, v18.16b, #4
    orr     v18.16b, v18.16b, v20.16b
    st1     {v18.16b}, [x2], #16

    add     x0, x0, #32
    sub     x1, x1, #32
    cmp     x1, #32
    b.hs    .Lhexdec_loop

.Lhexdec_tail:
    cbz     x1, .Lhexdec_ok
    ldrb    w3, [x0], #1
    cmp     w3, #'0'
    b.lo    .Lhexdec_fail
    cmp     w3, #'9'
    b.ls    .Lhd_hi_dig
    orr     w3, w3, #0x20
    cmp     w3, #'a'
    b.lo    .Lhexdec_fail
    cmp     w3, #'f'
    b.hi    .Lhexdec_fail
    sub     w3, w3, #('a' - 10)
    b       .Lhd_lo
.Lhd_hi_dig:
    sub     w3, w3, #'0'
.Lhd_lo:
    lsl     w3, w3, #4
    ldrb    w4, [x0], #1
    cmp     w4, #'0'
    b.lo    .Lhexdec_fail
    cmp     w4, #'9'
    b.ls    .Lhd_lo_dig
    orr     w4, w4, #0x20
    cmp     w4, #'a'
    b.lo    .Lhexdec_fail
    cmp     w4, #'f'
    b.hi    .Lhexdec_fail
    sub     w4, w4, #('a' - 10)
    b       .Lhd_store
.Lhd_lo_dig:
    sub     w4, w4, #'0'
.Lhd_store:
    orr     w3, w3, w4
    strb    w3, [x2], #1
    sub     x1, x1, #2
    b       .Lhexdec_tail
.Lhexdec_ok:
    mov     w0, #0
    ret
.Lhexdec_fail:
    mov     w0, #-1
    ret

/* ptrdiff_t ih_asm_find_substr_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len) */
.globl SYM(ih_asm_find_substr_ci)
.balign 4
SYM(ih_asm_find_substr_ci):
    cbz     x3, .Lfsci_zero
    cmp     x1, x3
    b.lo    .Lfsci_miss
    sub     x4, x1, x3
    add     x4, x4, #1          /* limit */
    ldrb    w5, [x2]
    orr     w6, w5, #0x20
    cmp     w6, #'a'
    b.lo    .Lfsci_na
    cmp     w6, #'z'
    b.hi    .Lfsci_na
    mov     w5, w6
    mov     w7, #1              /* is_alpha */
    b       .Lfsci_start
.Lfsci_na:
    mov     w7, #0
.Lfsci_start:
    dup     v1.16b, w5
    movi    v2.16b, #0x20
    mov     x8, #0              /* pos */

.Lfsci_simd:
    sub     x9, x4, x8
    cmp     x9, #16
    b.lo    .Lfsci_scalar
    add     x10, x0, x8
    ld1     {v0.16b}, [x10]
    cbz     w7, .Lfsci_cmp
    orr     v0.16b, v0.16b, v2.16b
.Lfsci_cmp:
    cmeq    v0.16b, v0.16b, v1.16b
    umaxv   b3, v0.16b
    fmov    w11, s3
    cbz     w11, .Lfsci_next16
    /* hit in 16-byte window: verify positions pos..pos+15 */
    mov     x12, #0
.Lfsci_win:
    cmp     x12, #16
    b.hs    .Lfsci_next16
    add     x13, x8, x12
    ldrb    w14, [x0, x13]
    cbz     w7, .Lfsci_wc
    orr     w14, w14, #0x20
.Lfsci_wc:
    cmp     w14, w5
    b.ne    .Lfsci_wnext
    mov     x15, #1
.Lfsci_wver:
    cmp     x15, x3
    b.hs    .Lfsci_found_x13
    add     x16, x13, x15
    ldrb    w14, [x0, x16]
    ldrb    w17, [x2, x15]
    sub     w9, w14, #'A'
    cmp     w9, #25
    b.hi    .Lfsci_v1
    orr     w14, w14, #0x20
.Lfsci_v1:
    sub     w9, w17, #'A'
    cmp     w9, #25
    b.hi    .Lfsci_v2
    orr     w17, w17, #0x20
.Lfsci_v2:
    cmp     w14, w17
    b.ne    .Lfsci_wnext
    add     x15, x15, #1
    b       .Lfsci_wver
.Lfsci_wnext:
    add     x12, x12, #1
    b       .Lfsci_win
.Lfsci_next16:
    add     x8, x8, #16
    b       .Lfsci_simd

.Lfsci_scalar:
    cmp     x8, x4
    b.hs    .Lfsci_miss
    ldrb    w14, [x0, x8]
    cbz     w7, .Lfsci_sc_cmp
    orr     w14, w14, #0x20
.Lfsci_sc_cmp:
    cmp     w14, w5
    b.ne    .Lfsci_sc_next
    mov     x15, #1
.Lfsci_sc_ver:
    cmp     x15, x3
    b.hs    .Lfsci_found_x8
    add     x16, x8, x15
    ldrb    w14, [x0, x16]
    ldrb    w17, [x2, x15]
    sub     w9, w14, #'A'
    cmp     w9, #25
    b.hi    .Lfsci_sv1
    orr     w14, w14, #0x20
.Lfsci_sv1:
    sub     w9, w17, #'A'
    cmp     w9, #25
    b.hi    .Lfsci_sv2
    orr     w17, w17, #0x20
.Lfsci_sv2:
    cmp     w14, w17
    b.ne    .Lfsci_sc_next
    add     x15, x15, #1
    b       .Lfsci_sc_ver
.Lfsci_sc_next:
    add     x8, x8, #1
    b       .Lfsci_scalar

.Lfsci_found_x13:
    mov     x0, x13
    ret
.Lfsci_found_x8:
    mov     x0, x8
    ret
.Lfsci_miss:
    mov     x0, #-1
    ret
.Lfsci_zero:
    mov     x0, #0
    ret

/* ptrdiff_t ih_asm_scan_masked(const uint8_t *buf, size_t buf_len, const uint8_t *pat, const uint8_t *mask, size_t pat_len) */
.globl SYM(ih_asm_scan_masked)
.balign 4
SYM(ih_asm_scan_masked):
    cbz     x4, .Lsm_zero
    cmp     x1, x4
    b.lo    .Lsm_miss
    sub     x5, x1, x4
    add     x5, x5, #1          /* limit */

    mov     x6, #0              /* anchor_idx */
    mov     x7, #0              /* found */
    mov     x8, #0
.Lsm_fa:
    cmp     x8, x4
    b.hs    .Lsm_fa_done
    ldrb    w9, [x3, x8]
    cmp     w9, #0xff
    b.eq    .Lsm_fa_ff
    cbz     w9, .Lsm_fa_next
    cbnz    x7, .Lsm_fa_next
    mov     x6, x8
    mov     x7, #1
.Lsm_fa_next:
    add     x8, x8, #1
    b       .Lsm_fa
.Lsm_fa_ff:
    mov     x6, x8
    mov     x7, #1
.Lsm_fa_done:
    cbz     x7, .Lsm_zero

    ldrb    w9, [x3, x6]
    ldrb    w10, [x2, x6]
    and     w10, w10, w9
    dup     v2.16b, w9
    dup     v1.16b, w10
    mov     x8, #0              /* pos */

.Lsm_simd:
    sub     x11, x5, x8
    cmp     x11, #16
    b.lo    .Lsm_scalar
    add     x12, x0, x8
    add     x12, x12, x6
    ld1     {v0.16b}, [x12]
    and     v0.16b, v0.16b, v2.16b
    cmeq    v0.16b, v0.16b, v1.16b
    umaxv   b3, v0.16b
    fmov    w13, s3
    cbz     w13, .Lsm_next16
    mov     x12, #0
.Lsm_win:
    cmp     x12, #16
    b.hs    .Lsm_next16
    add     x13, x8, x12
    mov     x14, #0
.Lsm_ver:
    cmp     x14, x4
    b.hs    .Lsm_found_x13
    add     x15, x13, x14
    ldrb    w16, [x0, x15]
    ldrb    w17, [x3, x14]
    and     w16, w16, w17
    ldrb    w11, [x2, x14]
    and     w11, w11, w17
    cmp     w16, w11
    b.ne    .Lsm_wnext
    add     x14, x14, #1
    b       .Lsm_ver
.Lsm_wnext:
    add     x12, x12, #1
    b       .Lsm_win
.Lsm_next16:
    add     x8, x8, #16
    b       .Lsm_simd

.Lsm_scalar:
    cmp     x8, x5
    b.hs    .Lsm_miss
    mov     x14, #0
.Lsm_sc_ver:
    cmp     x14, x4
    b.hs    .Lsm_found_x8
    add     x15, x8, x14
    ldrb    w16, [x0, x15]
    ldrb    w17, [x3, x14]
    and     w16, w16, w17
    ldrb    w11, [x2, x14]
    and     w11, w11, w17
    cmp     w16, w11
    b.ne    .Lsm_sc_next
    add     x14, x14, #1
    b       .Lsm_sc_ver
.Lsm_sc_next:
    add     x8, x8, #1
    b       .Lsm_scalar

.Lsm_found_x13:
    mov     x0, x13
    ret
.Lsm_found_x8:
    mov     x0, x8
    ret
.Lsm_miss:
    mov     x0, #-1
    ret
.Lsm_zero:
    mov     x0, #0
    ret

#ifdef __linux__
.section .note.GNU-stack,"",@progbits
#endif
