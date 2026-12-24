; ida-hive v3.0.0 — x86-64 SSE2 hot kernels for Windows MSVC (ml64.exe)
; Win64 ABI: args in rcx, rdx, r8, r9, [rsp+40]
; Preserves all nonvolatile registers (rbx, rbp, rdi, rsi, r12-r15, xmm6-xmm15).

OPTION CASEMAP:NONE

.data
ALIGN 16
hex_lut BYTE '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F'
c_22    BYTE 16 DUP(22h)
c_5c    BYTE 16 DUP(5Ch)
c_0f    BYTE 16 DUP(0Fh)
c_09    BYTE 16 DUP(09h)
c_07    BYTE 16 DUP(07h)
c_30    BYTE 16 DUP(30h)
c_2f    BYTE 16 DUP(2Fh)
c_3a    BYTE 16 DUP(3Ah)
c_60    BYTE 16 DUP(60h)
c_67    BYTE 16 DUP(67h)
c_20    BYTE 16 DUP(20h)
c_57    BYTE 16 DUP(57h) ; 'a' - 10 = 0x57
c_00ff  WORD 8 DUP(00FFh)

.code

; ---------------------------------------------------------------------------
; size_t ih_asm_json_scan_plain(const char *s, size_t len)
; rcx = s, rdx = len
; ---------------------------------------------------------------------------
PUBLIC ih_asm_json_scan_plain
ih_asm_json_scan_plain PROC
    xor     rax, rax
    cmp     rdx, 16
    jb      jscan_tail

    movdqa  xmm3, XMMWORD PTR [c_20]
    movdqa  xmm4, XMMWORD PTR [c_22]
    movdqa  xmm5, XMMWORD PTR [c_5c]

jscan_loop:
    movdqu  xmm0, XMMWORD PTR [rcx + rax]
    ; Signed compare: 0x1F > b is true iff unsigned b < 0x20 OR b >= 0x80
    movdqa  xmm1, xmm3
    pcmpgtb xmm1, xmm0
    movdqa  xmm2, xmm0
    pcmpeqb xmm2, xmm4
    por     xmm1, xmm2
    pcmpeqb xmm0, xmm5
    por     xmm1, xmm0
    pmovmskb r8d, xmm1
    test    r8d, r8d
    jnz     jscan_hit
    add     rax, 16
    mov     r9, rdx
    sub     r9, rax
    cmp     r9, 16
    jae     jscan_loop

jscan_tail:
    cmp     rax, rdx
    jae     jscan_done
    movzx   r8d, BYTE PTR [rcx + rax]
    cmp     r8d, 20h
    jb      jscan_done
    cmp     r8d, 80h
    jae     jscan_done
    cmp     r8d, 22h
    je      jscan_done
    cmp     r8d, 5Ch
    je      jscan_done
    inc     rax
    jmp     jscan_tail

jscan_hit:
    bsf     r8d, r8d
    add     rax, r8

jscan_done:
    ret
ih_asm_json_scan_plain ENDP

; ---------------------------------------------------------------------------
; void ih_asm_hex_encode(const uint8_t *src, size_t n, char *dst)
; rcx = src, rdx = n, r8 = dst
; ---------------------------------------------------------------------------
PUBLIC ih_asm_hex_encode
ih_asm_hex_encode PROC
    test    rdx, rdx
    jz      hexenc_done

    cmp     rdx, 16
    jb      hexenc_tail

    movdqa  xmm3, XMMWORD PTR [c_0f]
    movdqa  xmm4, XMMWORD PTR [c_09]
    movdqa  xmm5, XMMWORD PTR [c_30]

hexenc_loop:
    movdqu  xmm0, XMMWORD PTR [rcx]
    ; lo nibbles in xmm1
    movdqa  xmm1, xmm0
    pand    xmm1, xmm3
    ; hi nibbles in xmm0
    psrlw   xmm0, 4
    pand    xmm0, xmm3

    ; hi ASCII: nib + '0' + ((nib > 9) ? 7 : 0)
    movdqa  xmm2, xmm0
    pcmpgtb xmm2, xmm4
    pand    xmm2, XMMWORD PTR [c_07]
    paddb   xmm0, xmm5
    paddb   xmm0, xmm2

    ; lo ASCII
    movdqa  xmm2, xmm1
    pcmpgtb xmm2, xmm4
    pand    xmm2, XMMWORD PTR [c_07]
    paddb   xmm1, xmm5
    paddb   xmm1, xmm2

    ; interleave hi, lo
    movdqa  xmm2, xmm0
    punpcklbw xmm2, xmm1
    movdqu  XMMWORD PTR [r8], xmm2
    punpckhbw xmm0, xmm1
    movdqu  XMMWORD PTR [r8 + 16], xmm0

    add     rcx, 16
    add     r8, 32
    sub     rdx, 16
    cmp     rdx, 16
    jae     hexenc_loop

hexenc_tail:
    test    rdx, rdx
    jz      hexenc_done
    lea     r9, [hex_lut]
hexenc_scalar:
    movzx   eax, BYTE PTR [rcx]
    mov     r10d, eax
    shr     r10d, 4
    and     eax, 0Fh
    movzx   r10d, BYTE PTR [r9 + r10]
    movzx   eax, BYTE PTR [r9 + rax]
    mov     BYTE PTR [r8], r10b
    mov     BYTE PTR [r8 + 1], al
    inc     rcx
    add     r8, 2
    dec     rdx
    jnz     hexenc_scalar

hexenc_done:
    ret
ih_asm_hex_encode ENDP

; ---------------------------------------------------------------------------
; int ih_asm_hex_decode(const char *src, size_t len, uint8_t *dst)
; rcx = src, rdx = len, r8 = dst
; returns 0 on success, -1 on odd length or invalid hex char
; ---------------------------------------------------------------------------
PUBLIC ih_asm_hex_decode
ih_asm_hex_decode PROC
    test    rdx, 1
    jnz     hexdec_fail
    test    rdx, rdx
    jz      hexdec_ok

    cmp     rdx, 16
    jb      hexdec_tail

    push    rbx
    push    rsi
    sub     rsp, 24           ; 16-byte aligned scratch slot for bl (Win64 entry rsp%16==8)
    mov     rsi, rcx
    movdqa  xmm4, XMMWORD PTR [c_00ff]
    movdqa  xmm5, XMMWORD PTR [c_20]

hexdec_loop:
    movdqu  xmm0, XMMWORD PTR [rsi]
    ; is_dig = (b > 0x2F) & (0x3A > b)
    movdqa  xmm1, xmm0
    pcmpgtb xmm1, XMMWORD PTR [c_2f]
    movdqa  xmm2, XMMWORD PTR [c_3a]
    pcmpgtb xmm2, xmm0
    pand    xmm1, xmm2 ; is_dig mask

    ; bl = b | 0x20; is_hex = (bl > 0x60) & (0x67 > bl)
    movdqa  xmm3, xmm0
    por     xmm3, xmm5 ; bl
    movdqa  xmm2, xmm3
    pcmpgtb xmm2, XMMWORD PTR [c_60]
    movdqa  XMMWORD PTR [rsp], xmm3 ; save bl
    movdqa  xmm3, XMMWORD PTR [c_67]
    pcmpgtb xmm3, XMMWORD PTR [rsp]
    pand    xmm2, xmm3 ; is_hex mask

    ; valid = is_dig | is_hex
    movdqa  xmm3, xmm1
    por     xmm3, xmm2
    pmovmskb eax, xmm3
    cmp     eax, 0FFFFh
    jne     hexdec_loop_fail

    ; dig_val = (b - 0x30) & is_dig
    psubb   xmm0, XMMWORD PTR [c_30]
    pand    xmm0, xmm1
    ; hex_val = (bl - 0x57) & is_hex
    movdqa  xmm3, XMMWORD PTR [rsp]
    psubb   xmm3, XMMWORD PTR [c_57]
    pand    xmm3, xmm2
    por     xmm0, xmm3 ; 16 nibbles (0..15)

    ; pack pairs: [even, odd] -> (even << 4) | odd
    movdqa  xmm1, xmm0
    pand    xmm1, xmm4
    psllw   xmm1, 4
    psrlw   xmm0, 8
    por     xmm0, xmm1
    packuswb xmm0, xmm0
    movq    QWORD PTR [r8], xmm0

    add     rsi, 16
    add     r8, 8
    sub     rdx, 16
    cmp     rdx, 16
    jae     hexdec_loop

    mov     rcx, rsi
    add     rsp, 24
    pop     rsi
    pop     rbx
    jmp     hexdec_tail

hexdec_loop_fail:
    add     rsp, 24
    pop     rsi
    pop     rbx
    mov     eax, -1
    ret

hexdec_tail:
    test    rdx, rdx
    jz      hexdec_ok
    movzx   eax, BYTE PTR [rcx]
    cmp     eax, '0'
    jb      hexdec_fail
    cmp     eax, '9'
    jbe     hd_hi_dig
    or      eax, 20h
    cmp     eax, 'a'
    jb      hexdec_fail
    cmp     eax, 'f'
    ja      hexdec_fail
    sub     eax, ('a' - 10)
    jmp     hd_lo
hd_hi_dig:
    sub     eax, '0'
hd_lo:
    shl     eax, 4
    movzx   r9d, BYTE PTR [rcx + 1]
    cmp     r9d, '0'
    jb      hexdec_fail
    cmp     r9d, '9'
    jbe     hd_lo_dig
    or      r9d, 20h
    cmp     r9d, 'a'
    jb      hexdec_fail
    cmp     r9d, 'f'
    ja      hexdec_fail
    sub     r9d, ('a' - 10)
    jmp     hd_store
hd_lo_dig:
    sub     r9d, '0'
hd_store:
    or      eax, r9d
    mov     BYTE PTR [r8], al
    add     rcx, 2
    inc     r8
    sub     rdx, 2
    jmp     hexdec_tail

hexdec_ok:
    xor     eax, eax
    ret

hexdec_fail:
    mov     eax, -1
    ret
ih_asm_hex_decode ENDP

; ---------------------------------------------------------------------------
; ptrdiff_t ih_asm_find_substr_ci(const char *hay, size_t hay_len,
;                                 const char *needle, size_t needle_len)
; rcx = hay, rdx = hay_len, r8 = needle, r9 = needle_len
; ---------------------------------------------------------------------------
PUBLIC ih_asm_find_substr_ci
ih_asm_find_substr_ci PROC
    test    r9, r9
    jz      fsci_zero
    cmp     rdx, r9
    jb      fsci_miss

    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14

    mov     rsi, rcx          ; hay
    mov     r12, rdx          ; hay_len
    sub     r12, r9
    inc     r12               ; limit = hay_len - needle_len + 1
    mov     rdi, r8           ; needle
    mov     r13, r9           ; needle_len

    movzx   eax, BYTE PTR [rdi]
    mov     r14d, eax
    or      r14d, 20h
    xor     ebx, ebx          ; is_alpha = 0
    cmp     r14d, 'a'
    jb      fsci_not_alpha
    cmp     r14d, 'z'
    ja      fsci_not_alpha
    mov     eax, r14d         ; lowercased alpha
    mov     ebx, 1            ; is_alpha = 1
fsci_not_alpha:
    ; broadcast target first byte into xmm1
    movd    xmm1, eax
    punpcklbw xmm1, xmm1
    punpcklwd xmm1, xmm1
    pshufd  xmm1, xmm1, 0
    movdqa  xmm2, XMMWORD PTR [c_20]

    xor     rcx, rcx          ; pos = 0
    mov     r14d, eax         ; target first byte (lowercased if alpha)

fsci_simd:
    mov     rax, r12
    sub     rax, rcx
    cmp     rax, 16
    jb      fsci_scalar

    movdqu  xmm0, XMMWORD PTR [rsi + rcx]
    test    ebx, ebx
    jz      fsci_cmp
    por     xmm0, xmm2
fsci_cmp:
    pcmpeqb xmm0, xmm1
    pmovmskb r8d, xmm0
    test    r8d, r8d
    jz      fsci_next16

fsci_bits:
    bsf     r9d, r8d
    lea     rax, [rcx + r9]   ; candidate index
    ; verify needle[1..needle_len-1]
    mov     r10, 1
fsci_ver_loop:
    cmp     r10, r13
    jae     fsci_found_rax
    lea     r11, [rsi + rax]
    movzx   edx, BYTE PTR [r11 + r10]
    movzx   r11d, BYTE PTR [rdi + r10]
    cmp     edx, 'A'
    jb      fsci_v1
    cmp     edx, 'Z'
    ja      fsci_v1
    or      edx, 20h
fsci_v1:
    cmp     r11d, 'A'
    jb      fsci_v2
    cmp     r11d, 'Z'
    ja      fsci_v2
    or      r11d, 20h
fsci_v2:
    cmp     edx, r11d
    jne     fsci_bit_next
    inc     r10
    jmp     fsci_ver_loop

fsci_bit_next:
    lea     r10d, [r8d - 1]
    and     r8d, r10d
    jnz     fsci_bits

fsci_next16:
    add     rcx, 16
    jmp     fsci_simd

fsci_scalar:
    cmp     rcx, r12
    jae     fsci_miss_pop
    movzx   edx, BYTE PTR [rsi + rcx]
    test    ebx, ebx
    jz      fsci_sc_cmp
    or      edx, 20h
fsci_sc_cmp:
    cmp     edx, r14d
    jne     fsci_sc_next
    mov     r10, 1
fsci_sc_ver:
    cmp     r10, r13
    jae     fsci_found_rcx
    lea     r11, [rsi + rcx]
    movzx   edx, BYTE PTR [r11 + r10]
    movzx   r11d, BYTE PTR [rdi + r10]
    cmp     edx, 'A'
    jb      fsci_sv1
    cmp     edx, 'Z'
    ja      fsci_sv1
    or      edx, 20h
fsci_sv1:
    cmp     r11d, 'A'
    jb      fsci_sv2
    cmp     r11d, 'Z'
    ja      fsci_sv2
    or      r11d, 20h
fsci_sv2:
    cmp     edx, r11d
    jne     fsci_sc_next
    inc     r10
    jmp     fsci_sc_ver
fsci_sc_next:
    inc     rcx
    jmp     fsci_scalar

fsci_found_rax:
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

fsci_found_rcx:
    mov     rax, rcx
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

fsci_miss_pop:
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
fsci_miss:
    mov     rax, -1
    ret

fsci_zero:
    xor     rax, rax
    ret
ih_asm_find_substr_ci ENDP

; ---------------------------------------------------------------------------
; ptrdiff_t ih_asm_scan_masked(const uint8_t *buf, size_t buf_len,
;                              const uint8_t *pat, const uint8_t *mask,
;                              size_t pat_len)
; rcx = buf, rdx = buf_len, r8 = pat, r9 = mask, [rsp+40] = pat_len
; ---------------------------------------------------------------------------
PUBLIC ih_asm_scan_masked
ih_asm_scan_masked PROC
    mov     rax, QWORD PTR [rsp + 40] ; pat_len
    test    rax, rax
    jz      sm_zero
    cmp     rdx, rax
    jb      sm_miss

    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    ; 7 pushes -> stack offset shifted by 56; pat_len already in r13
    mov     rsi, rcx          ; buf
    mov     r12, rdx          ; buf_len
    mov     rdi, r8           ; pat
    mov     rbx, r9           ; mask
    mov     r13, rax          ; pat_len
    sub     r12, r13
    inc     r12               ; limit = buf_len - pat_len + 1

    ; Pick anchor byte: prefer mask[a] == 0xFF, else first nonzero mask[a]
    xor     r14, r14          ; anchor_idx = 0
    xor     r15, r15          ; found_anchor = 0
    xor     rcx, rcx
sm_find_anchor:
    cmp     rcx, r13
    jae     sm_anchor_done
    movzx   eax, BYTE PTR [rbx + rcx]
    cmp     eax, 0FFh
    je      sm_anchor_ff
    test    eax, eax
    jz      sm_anchor_next
    test    r15, r15
    jnz     sm_anchor_next
    mov     r14, rcx
    mov     r15, 1
sm_anchor_next:
    inc     rcx
    jmp     sm_find_anchor
sm_anchor_ff:
    mov     r14, rcx
    mov     r15, 1
sm_anchor_done:
    test    r15, r15
    jz      sm_zero_pop       ; all-zero mask matches at offset 0

    movzx   eax, BYTE PTR [rbx + r14] ; anchor_mask
    movzx   edx, BYTE PTR [rdi + r14]
    and     edx, eax                  ; anchor_val = pat[a] & mask[a]

    movd    xmm2, eax
    punpcklbw xmm2, xmm2
    punpcklwd xmm2, xmm2
    pshufd  xmm2, xmm2, 0     ; broadcast anchor_mask

    movd    xmm1, edx
    punpcklbw xmm1, xmm1
    punpcklwd xmm1, xmm1
    pshufd  xmm1, xmm1, 0     ; broadcast anchor_val

    xor     rcx, rcx          ; pos = 0

sm_simd:
    mov     rax, r12
    sub     rax, rcx
    cmp     rax, 16
    jb      sm_scalar

    lea     r8, [rsi + rcx]
    movdqu  xmm0, XMMWORD PTR [r8 + r14]
    pand    xmm0, xmm2
    pcmpeqb xmm0, xmm1
    pmovmskb r8d, xmm0
    test    r8d, r8d
    jz      sm_next16

sm_bits:
    bsf     r9d, r8d
    lea     rax, [rcx + r9]
    xor     r10, r10
sm_ver_loop:
    cmp     r10, r13
    jae     sm_found_rax
    lea     r15, [rsi + rax]
    movzx   r11d, BYTE PTR [r15 + r10]
    movzx   r15d, BYTE PTR [rbx + r10]
    and     r11d, r15d
    movzx   edx, BYTE PTR [rdi + r10]
    and     edx, r15d
    cmp     r11d, edx
    jne     sm_bit_next
    inc     r10
    jmp     sm_ver_loop
sm_bit_next:
    lea     r10d, [r8d - 1]
    and     r8d, r10d
    jnz     sm_bits

sm_next16:
    add     rcx, 16
    jmp     sm_simd

sm_scalar:
    cmp     rcx, r12
    jae     sm_miss_pop
    xor     r10, r10
sm_sc_ver:
    cmp     r10, r13
    jae     sm_found_rcx
    lea     r15, [rsi + rcx]
    movzx   r11d, BYTE PTR [r15 + r10]
    movzx   r15d, BYTE PTR [rbx + r10]
    and     r11d, r15d
    movzx   edx, BYTE PTR [rdi + r10]
    and     edx, r15d
    cmp     r11d, edx
    jne     sm_sc_next
    inc     r10
    jmp     sm_sc_ver
sm_sc_next:
    inc     rcx
    jmp     sm_scalar

sm_found_rax:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

sm_found_rcx:
    mov     rax, rcx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

sm_zero_pop:
    xor     rax, rax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

sm_miss_pop:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
sm_miss:
    mov     rax, -1
    ret

sm_zero:
    xor     rax, rax
    ret
ih_asm_scan_masked ENDP

END
