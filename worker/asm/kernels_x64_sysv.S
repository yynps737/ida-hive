/* ida-hive v3.0.0 — x86-64 SSE2 hot kernels for Linux/macOS SysV ABI (GAS) */
/* Args: rdi, rsi, rdx, rcx, r8 */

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
c_22:    .fill 16, 1, 0x22
c_5c:    .fill 16, 1, 0x5c
c_0f:    .fill 16, 1, 0x0f
c_09:    .fill 16, 1, 0x09
c_07:    .fill 16, 1, 0x07
c_30:    .fill 16, 1, 0x30
c_2f:    .fill 16, 1, 0x2f
c_3a:    .fill 16, 1, 0x3a
c_60:    .fill 16, 1, 0x60
c_67:    .fill 16, 1, 0x67
c_20:    .fill 16, 1, 0x20
c_57:    .fill 16, 1, 0x57
c_00ff:  .fill 8, 2, 0x00ff

.text

/* size_t ih_asm_json_scan_plain(const char *s, size_t len) */
.globl SYM(ih_asm_json_scan_plain)
SYM(ih_asm_json_scan_plain):
    xorq    %rax, %rax
    cmpq    $16, %rsi
    jb      .Ljscan_tail

    movdqa  c_20(%rip), %xmm3
    movdqa  c_22(%rip), %xmm4
    movdqa  c_5c(%rip), %xmm5

.Ljscan_loop:
    movdqu  (%rdi, %rax), %xmm0
    movdqa  %xmm3, %xmm1
    pcmpgtb %xmm0, %xmm1
    movdqa  %xmm0, %xmm2
    pcmpeqb %xmm4, %xmm2
    por     %xmm2, %xmm1
    pcmpeqb %xmm5, %xmm0
    por     %xmm0, %xmm1
    pmovmskb %xmm1, %r8d
    testl   %r8d, %r8d
    jnz     .Ljscan_hit
    addq    $16, %rax
    movq    %rsi, %r9
    subq    %rax, %r9
    cmpq    $16, %r9
    jae     .Ljscan_loop

.Ljscan_tail:
    cmpq    %rsi, %rax
    jae     .Ljscan_done
    movzbl  (%rdi, %rax), %r8d
    cmpl    $0x20, %r8d
    jb      .Ljscan_done
    cmpl    $0x80, %r8d
    jae     .Ljscan_done
    cmpl    $0x22, %r8d
    je      .Ljscan_done
    cmpl    $0x5c, %r8d
    je      .Ljscan_done
    incq    %rax
    jmp     .Ljscan_tail

.Ljscan_hit:
    bsfl    %r8d, %r8d
    addq    %r8, %rax
.Ljscan_done:
    ret

/* void ih_asm_hex_encode(const uint8_t *src, size_t n, char *dst) */
.globl SYM(ih_asm_hex_encode)
SYM(ih_asm_hex_encode):
    testq   %rsi, %rsi
    jz      .Lhexenc_done
    cmpq    $16, %rsi
    jb      .Lhexenc_tail

    movdqa  c_0f(%rip), %xmm3
    movdqa  c_09(%rip), %xmm4
    movdqa  c_30(%rip), %xmm5
    movdqa  c_07(%rip), %xmm6

.Lhexenc_loop:
    movdqu  (%rdi), %xmm0
    movdqa  %xmm0, %xmm1
    pand    %xmm3, %xmm1
    psrlw   $4, %xmm0
    pand    %xmm3, %xmm0

    movdqa  %xmm0, %xmm2
    pcmpgtb %xmm4, %xmm2
    pand    %xmm6, %xmm2
    paddb   %xmm5, %xmm0
    paddb   %xmm2, %xmm0

    movdqa  %xmm1, %xmm2
    pcmpgtb %xmm4, %xmm2
    pand    %xmm6, %xmm2
    paddb   %xmm5, %xmm1
    paddb   %xmm2, %xmm1

    movdqa  %xmm0, %xmm2
    punpcklbw %xmm1, %xmm2
    movdqu  %xmm2, (%rdx)
    punpckhbw %xmm1, %xmm0
    movdqu  %xmm0, 16(%rdx)

    addq    $16, %rdi
    addq    $32, %rdx
    subq    $16, %rsi
    cmpq    $16, %rsi
    jae     .Lhexenc_loop

.Lhexenc_tail:
    testq   %rsi, %rsi
    jz      .Lhexenc_done
    leaq    hex_lut(%rip), %r8
.Lhexenc_scalar:
    movzbl  (%rdi), %eax
    movl    %eax, %r9d
    shrl    $4, %r9d
    andl    $0x0f, %eax
    movzbl  (%r8, %r9), %r9d
    movzbl  (%r8, %rax), %eax
    movb    %r9b, (%rdx)
    movb    %al, 1(%rdx)
    incq    %rdi
    addq    $2, %rdx
    decq    %rsi
    jnz     .Lhexenc_scalar
.Lhexenc_done:
    ret

/* int ih_asm_hex_decode(const char *src, size_t len, uint8_t *dst) */
.globl SYM(ih_asm_hex_decode)
SYM(ih_asm_hex_decode):
    testq   $1, %rsi
    jnz     .Lhexdec_fail
    testq   %rsi, %rsi
    jz      .Lhexdec_ok
    cmpq    $16, %rsi
    jb      .Lhexdec_tail

    movdqa  c_00ff(%rip), %xmm6
    movdqa  c_20(%rip), %xmm7
    movdqa  c_2f(%rip), %xmm8
    movdqa  c_3a(%rip), %xmm9
    movdqa  c_60(%rip), %xmm10
    movdqa  c_67(%rip), %xmm11
    movdqa  c_30(%rip), %xmm12
    movdqa  c_57(%rip), %xmm13

.Lhexdec_loop:
    movdqu  (%rdi), %xmm0
    movdqa  %xmm0, %xmm1
    pcmpgtb %xmm8, %xmm1
    movdqa  %xmm9, %xmm2
    pcmpgtb %xmm0, %xmm2
    pand    %xmm2, %xmm1 /* is_dig */

    movdqa  %xmm0, %xmm3
    por     %xmm7, %xmm3 /* bl = b | 0x20 */
    movdqa  %xmm3, %xmm2
    pcmpgtb %xmm10, %xmm2
    movdqa  %xmm11, %xmm4
    pcmpgtb %xmm3, %xmm4
    pand    %xmm4, %xmm2 /* is_hex */

    movdqa  %xmm1, %xmm4
    por     %xmm2, %xmm4
    pmovmskb %xmm4, %eax
    cmpl    $0xffff, %eax
    jne     .Lhexdec_fail

    psubb   %xmm12, %xmm0
    pand    %xmm1, %xmm0
    psubb   %xmm13, %xmm3
    pand    %xmm2, %xmm3
    por     %xmm3, %xmm0

    movdqa  %xmm0, %xmm1
    pand    %xmm6, %xmm1
    psllw   $4, %xmm1
    psrlw   $8, %xmm0
    por     %xmm1, %xmm0
    packuswb %xmm0, %xmm0
    movq    %xmm0, (%rdx)

    addq    $16, %rdi
    addq    $8, %rdx
    subq    $16, %rsi
    cmpq    $16, %rsi
    jae     .Lhexdec_loop

.Lhexdec_tail:
    testq   %rsi, %rsi
    jz      .Lhexdec_ok
    movzbl  (%rdi), %eax
    cmpl    $'0', %eax
    jb      .Lhexdec_fail
    cmpl    $'9', %eax
    jbe     .Lhd_hi_dig
    orl     $0x20, %eax
    cmpl    $'a', %eax
    jb      .Lhexdec_fail
    cmpl    $'f', %eax
    ja      .Lhexdec_fail
    subl    $('a' - 10), %eax
    jmp     .Lhd_lo
.Lhd_hi_dig:
    subl    $'0', %eax
.Lhd_lo:
    shll    $4, %eax
    movzbl  1(%rdi), %r8d
    cmpl    $'0', %r8d
    jb      .Lhexdec_fail
    cmpl    $'9', %r8d
    jbe     .Lhd_lo_dig
    orl     $0x20, %r8d
    cmpl    $'a', %r8d
    jb      .Lhexdec_fail
    cmpl    $'f', %r8d
    ja      .Lhexdec_fail
    subl    $('a' - 10), %r8d
    jmp     .Lhd_store
.Lhd_lo_dig:
    subl    $'0', %r8d
.Lhd_store:
    orl     %r8d, %eax
    movb    %al, (%rdx)
    addq    $2, %rdi
    incq    %rdx
    subq    $2, %rsi
    jmp     .Lhexdec_tail

.Lhexdec_ok:
    xorl    %eax, %eax
    ret
.Lhexdec_fail:
    movl    $-1, %eax
    ret

/* ptrdiff_t ih_asm_find_substr_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len) */
.globl SYM(ih_asm_find_substr_ci)
SYM(ih_asm_find_substr_ci):
    testq   %rcx, %rcx
    jz      .Lfsci_zero
    cmpq    %rcx, %rsi
    jb      .Lfsci_miss

    pushq   %rbx
    pushq   %r12
    pushq   %r13
    pushq   %r14

    movq    %rsi, %r12
    subq    %rcx, %r12
    incq    %r12        /* limit = hay_len - needle_len + 1 */
    movq    %rcx, %r13  /* needle_len */

    movzbl  (%rdx), %eax
    movl    %eax, %r14d
    orl     $0x20, %r14d
    xorl    %ebx, %ebx
    cmpl    $'a', %r14d
    jb      .Lfsci_na
    cmpl    $'z', %r14d
    ja      .Lfsci_na
    movl    %r14d, %eax
    movl    $1, %ebx
.Lfsci_na:
    movd    %eax, %xmm1
    punpcklbw %xmm1, %xmm1
    punpcklwd %xmm1, %xmm1
    pshufd  $0, %xmm1, %xmm1
    movdqa  c_20(%rip), %xmm2
    movl    %eax, %r14d
    xorq    %r8, %r8    /* pos = 0 */

.Lfsci_simd:
    movq    %r12, %rax
    subq    %r8, %rax
    cmpq    $16, %rax
    jb      .Lfsci_scalar

    movdqu  (%rdi, %r8), %xmm0
    testl   %ebx, %ebx
    jz      .Lfsci_cmp
    por     %xmm2, %xmm0
.Lfsci_cmp:
    pcmpeqb %xmm1, %xmm0
    pmovmskb %xmm0, %r9d
    testl   %r9d, %r9d
    jz      .Lfsci_next16

.Lfsci_bits:
    bsfl    %r9d, %r10d
    leaq    (%r8, %r10), %rax
    movq    $1, %r11
.Lfsci_ver:
    cmpq    %r13, %r11
    jae     .Lfsci_found
    addq    %r11, %rax
    movzbl  (%rdi, %rax), %esi
    subq    %r11, %rax
    movzbl  (%rdx, %r11), %ecx
    cmpl    $'A', %esi
    jb      .Lfsci_v1
    cmpl    $'Z', %esi
    ja      .Lfsci_v1
    orl     $0x20, %esi
.Lfsci_v1:
    cmpl    $'A', %ecx
    jb      .Lfsci_v2
    cmpl    $'Z', %ecx
    ja      .Lfsci_v2
    orl     $0x20, %ecx
.Lfsci_v2:
    cmpl    %ecx, %esi
    jne     .Lfsci_bit_next
    incq    %r11
    jmp     .Lfsci_ver
.Lfsci_bit_next:
    leal    -1(%r9d), %ecx
    andl    %ecx, %r9d
    jnz     .Lfsci_bits

.Lfsci_next16:
    addq    $16, %r8
    jmp     .Lfsci_simd

.Lfsci_scalar:
    cmpq    %r12, %r8
    jae     .Lfsci_miss_pop
    movzbl  (%rdi, %r8), %esi
    testl   %ebx, %ebx
    jz      .Lfsci_sc_cmp
    orl     $0x20, %esi
.Lfsci_sc_cmp:
    cmpl    %r14d, %esi
    jne     .Lfsci_sc_next
    movq    $1, %r11
.Lfsci_sc_ver:
    cmpq    %r13, %r11
    jae     .Lfsci_found_r8
    leaq    (%r8, %r11), %rax
    movzbl  (%rdi, %rax), %esi
    movzbl  (%rdx, %r11), %ecx
    cmpl    $'A', %esi
    jb      .Lfsci_sv1
    cmpl    $'Z', %esi
    ja      .Lfsci_sv1
    orl     $0x20, %esi
.Lfsci_sv1:
    cmpl    $'A', %ecx
    jb      .Lfsci_sv2
    cmpl    $'Z', %ecx
    ja      .Lfsci_sv2
    orl     $0x20, %ecx
.Lfsci_sv2:
    cmpl    %ecx, %esi
    jne     .Lfsci_sc_next
    incq    %r11
    jmp     .Lfsci_sc_ver
.Lfsci_sc_next:
    incq    %r8
    jmp     .Lfsci_scalar

.Lfsci_found_r8:
    movq    %r8, %rax
.Lfsci_found:
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
    ret
.Lfsci_miss_pop:
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
.Lfsci_miss:
    movq    $-1, %rax
    ret
.Lfsci_zero:
    xorq    %rax, %rax
    ret

/* ptrdiff_t ih_asm_scan_masked(const uint8_t *buf, size_t buf_len, const uint8_t *pat, const uint8_t *mask, size_t pat_len) */
.globl SYM(ih_asm_scan_masked)
SYM(ih_asm_scan_masked):
    testq   %r8, %r8
    jz      .Lsm_zero
    cmpq    %r8, %rsi
    jb      .Lsm_miss

    pushq   %rbx
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15

    movq    %rsi, %r12
    subq    %r8, %r12
    incq    %r12        /* limit */
    movq    %r8, %r13   /* pat_len */

    xorq    %r14, %r14  /* anchor_idx */
    xorq    %r15, %r15  /* found */
    xorq    %r9, %r9
.Lsm_fa:
    cmpq    %r13, %r9
    jae     .Lsm_fa_done
    movzbl  (%rcx, %r9), %eax
    cmpl    $0xff, %eax
    je      .Lsm_fa_ff
    testl   %eax, %eax
    jz      .Lsm_fa_next
    testq   %r15, %r15
    jnz     .Lsm_fa_next
    movq    %r9, %r14
    movq    $1, %r15
.Lsm_fa_next:
    incq    %r9
    jmp     .Lsm_fa
.Lsm_fa_ff:
    movq    %r9, %r14
    movq    $1, %r15
.Lsm_fa_done:
    testq   %r15, %r15
    jz      .Lsm_zero_pop

    movzbl  (%rcx, %r14), %eax
    movzbl  (%rdx, %r14), %ebx
    andl    %eax, %ebx
    movd    %eax, %xmm2
    punpcklbw %xmm2, %xmm2
    punpcklwd %xmm2, %xmm2
    pshufd  $0, %xmm2, %xmm2
    movd    %ebx, %xmm1
    punpcklbw %xmm1, %xmm1
    punpcklwd %xmm1, %xmm1
    pshufd  $0, %xmm1, %xmm1

    xorq    %r8, %r8    /* pos */
.Lsm_simd:
    movq    %r12, %rax
    subq    %r8, %rax
    cmpq    $16, %rax
    jb      .Lsm_scalar

    leaq    (%rdi, %r8), %r9
    movdqu  (%r9, %r14), %xmm0
    pand    %xmm2, %xmm0
    pcmpeqb %xmm1, %xmm0
    pmovmskb %xmm0, %r9d
    testl   %r9d, %r9d
    jz      .Lsm_next16

.Lsm_bits:
    bsfl    %r9d, %r10d
    leaq    (%r8, %r10), %rax
    xorq    %r11, %r11
.Lsm_ver:
    cmpq    %r13, %r11
    jae     .Lsm_found
    leaq    (%rax, %r11), %rsi
    movzbl  (%rdi, %rsi), %ebx
    movzbl  (%rcx, %r11), %r15d
    andl    %r15d, %ebx
    movzbl  (%rdx, %r11), %esi
    andl    %r15d, %esi
    cmpl    %esi, %ebx
    jne     .Lsm_bit_next
    incq    %r11
    jmp     .Lsm_ver
.Lsm_bit_next:
    leal    -1(%r9d), %ebx
    andl    %ebx, %r9d
    jnz     .Lsm_bits

.Lsm_next16:
    addq    $16, %r8
    jmp     .Lsm_simd

.Lsm_scalar:
    cmpq    %r12, %r8
    jae     .Lsm_miss_pop
    xorq    %r11, %r11
.Lsm_sc_ver:
    cmpq    %r13, %r11
    jae     .Lsm_found_r8
    leaq    (%r8, %r11), %rax
    movzbl  (%rdi, %rax), %ebx
    movzbl  (%rcx, %r11), %r15d
    andl    %r15d, %ebx
    movzbl  (%rdx, %r11), %esi
    andl    %r15d, %esi
    cmpl    %esi, %ebx
    jne     .Lsm_sc_next
    incq    %r11
    jmp     .Lsm_sc_ver
.Lsm_sc_next:
    incq    %r8
    jmp     .Lsm_scalar

.Lsm_found_r8:
    movq    %r8, %rax
.Lsm_found:
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
    ret
.Lsm_zero_pop:
    xorq    %rax, %rax
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
    ret
.Lsm_miss_pop:
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
.Lsm_miss:
    movq    $-1, %rax
    ret
.Lsm_zero:
    xorq    %rax, %rax
    ret

#ifdef __linux__
.section .note.GNU-stack,"",@progbits
#endif
