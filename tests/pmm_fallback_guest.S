/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA, opt-in hardware observer. Included after the unchanged native E820
 * and reservation gates have admitted the identity-mapped 4–8 MiB arena.
 * Each mutating allocator action is performed by the exact native HIA f0.
 */
    subq $144, %rsp                 /* 32 wire, 24 reply, 65 state snapshot */
    movq %rsp, %r12
    leaq 32(%rsp), %r13
    leaq allocator_state(%rip), %r14
    .macro pmm_fallback_call0 op, a, b, c
        movq $\op, 0(%r12)
        movq $\a, 8(%r12)
        movq $\b, 16(%r12)
        movq $\c, 24(%r12)
        movq $-1, 0(%r13)
        movq $-1, 8(%r13)
        movq $-1, 16(%r13)
        movq %r12, %rdi
        movl $32, %esi
        movq %r13, %rdx
        movl $24, %ecx
        movq %r14, %r8
        movl $65, %r9d
        call f0
        testl %eax, %eax
        jne fail64
        cmpq $0, 0(%r13)
        jne fail64
    .endm
    /* Eight real pages: reserve page 0 and claim page 4 to block both
     * naturally aligned four-page options. Expected first two-page run: 2–3. */
    pmm_fallback_call0 0, 8, 0x400000, 1
    cmpq $7, 8(%r13)
    jne fail64
    pmm_fallback_call0 6, 0x404000, 1, 0
    cmpq $6, 32(%r14)
    jne fail64
    cmpb $0x11, 64(%r14)
    jne fail64
    movq %r14, %rsi
    leaq 56(%rsp), %rdi
    movl $65, %ecx
    cld
    rep movsb

    pmm_fallback_call0 11, 4, 0, 0
    cmpq $0x402000, 8(%r13)
    jne fail64
    cmpq $2, 16(%r13)
    jne fail64
    cmpq $4, 32(%r14)
    jne .Lfallback_not_committed
    cmpb $0x1d, 64(%r14)
    jne .Lfallback_not_committed

    /* Read/write actual guest frames at the returned address and next page.
     * Different sentinels detect an alias; the original bytes are restored. */
    movq 8(%r13), %r15
    movq 0(%r15), %r8
    movq 4096(%r15), %r9
    movabsq $0x771b5aa65ae314f1, %r10
    movabsq $0x13d221aa42c6286e, %r11
    movq %r10, 0(%r15)
    movq %r11, 4096(%r15)
    cmpq %r10, 0(%r15)
    jne fail64
    cmpq %r11, 4096(%r15)
    jne fail64
    movq %r8, 0(%r15)
    movq %r9, 4096(%r15)
    cmpq %r8, 0(%r15)
    jne fail64
    cmpq %r9, 4096(%r15)
    jne fail64

    pmm_fallback_call0 5, 0x402000, 2, 0
    movq %r14, %rsi
    leaq 56(%rsp), %rdi
    movl $65, %ecx
    cld
    repe cmpsb
    jne fail64
    leaq .Lfallback_pass_message(%rip), %rsi
    call puts64
    movl $0x10, %eax
    jmp debug_exit64
.Lfallback_not_committed:
    leaq .Lfallback_no_commit_message(%rip), %rsi
    call puts64
    movl $0x3a, %eax
    jmp debug_exit64
.pushsection .rodata.boot
.Lfallback_pass_message:
    .asciz "HEPTAKERNEL HIA CAPPED FALLBACK TWO PHYSICAL FRAMES VERIFIED\r\n"
.Lfallback_no_commit_message:
    .asciz "HEPTAKERNEL HIA CAPPED FALLBACK MISSING COMMIT DETECTED\r\n"
.popsection
