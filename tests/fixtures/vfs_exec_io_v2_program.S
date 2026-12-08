/* SPDX-License-Identifier: GPL-2.0-only
 * Real static ELF payload. Linux and HeptaKernel execute these identical bytes.
 * This program is data in the initial image until openat/pwrite create alpha.
 */
.global _start, exec_bad, exec_old_code_probe
.section .text,"ax",@progbits
.macro exec_flags
    pushq $0x202
    popfq
.endm
.macro exec_call number, nr, a, b, c, wanted, fourth=0
    .if \a < 0
    movq $\a, %rdi
    .else
    movl $\a, %edi
    .endif
    .if \b > 0xffffffff
    movabsq $\b, %rsi
    .else
    movl $\b, %esi
    .endif
    movl $\c, %edx
    .if \fourth == 0
    xorl %r10d, %r10d
    .else
    movq $\fourth, %r10
    .endif
    /* Expected volatile arguments live below the fixed syscall stack top.
     * The common post-return checker compares all four actual registers. */
    call exec_prepare
    movl $\nr, %eax
.global exec_site_\number, exec_return_\number
exec_site_\number:
    syscall
exec_return_\number:
    .if \wanted > 0x7fffffff
    movabsq $\wanted, %rcx
    cmpq %rcx, %rax
    .else
    cmpq $\wanted, %rax
    .endif
    jne exec_bad
    call exec_preserved
.endm
_start:
#ifdef HEPTAKERNEL_EXEC_VECTOR_ARGS
    cmpq $4, (%rsp)
#else
    cmpq $1, (%rsp)
#endif
    jne exec_bad
    movq 8(%rsp), %rax
    cmpl $0x68706c61, (%rax)
    jne exec_bad
    cmpw $0x0061, 4(%rax)
    jne exec_bad
#ifdef HEPTAKERNEL_EXEC_VECTOR_ARGS
    testq $15, %rsp
    jne exec_bad
    movq 16(%rsp), %rdi
    movl $80, %ecx
    movb $0x4c, %al
    repe scasb
    jne exec_bad
    cmpb $0, (%rdi)
    jne exec_bad
    movq 24(%rsp), %rax
    cmpb $0, (%rax)
    jne exec_bad
    movq 32(%rsp), %rax
    cmpl $0x68706c61, (%rax)
    jne exec_bad
    cmpw $0x0061, 4(%rax)
    jne exec_bad
    cmpq $0, 40(%rsp)
    jne exec_bad
    movq 48(%rsp), %rax
    cmpl $0x474e414c, (%rax)
    jne exec_bad
    cmpw $0x433d, 4(%rax)
    jne exec_bad
    cmpb $0, 6(%rax)
    jne exec_bad
    movq 56(%rsp), %rax
    movabsq $0x69683d4154504548, %rdx
    cmpq %rdx, (%rax)
    jne exec_bad
    cmpw $0x0061, 8(%rax)
    jne exec_bad
    cmpq $0, 64(%rsp)
    jne exec_bad
    leaq 72(%rsp), %rsi
#else
    cmpq $0, 16(%rsp)
    jne exec_bad
    cmpq $0, 24(%rsp)
    jne exec_bad
    /* Linux supplies a larger auxv; scan it by type, not its order. */
    leaq 32(%rsp), %rsi
#endif
    xorl %r8d, %r8d
    movl $64, %ecx
1:
    movq (%rsi), %rax
    testq %rax, %rax
    jz 8f
    cmpq $3, %rax
    jne 2f
    cmpq $0x400040, 8(%rsi)
    jne exec_bad
    orl $1, %r8d
2:  cmpq $4, %rax
    jne 3f
    cmpq $56, 8(%rsi)
    jne exec_bad
    orl $2, %r8d
3:  cmpq $5, %rax
    jne 4f
    cmpq $2, 8(%rsi)
    jne exec_bad
    orl $4, %r8d
4:  cmpq $6, %rax
    jne 5f
    cmpq $4096, 8(%rsi)
    jne exec_bad
    orl $8, %r8d
5:  cmpq $9, %rax
    jne 6f
    cmpq $_start, 8(%rsi)
    jne exec_bad
    orl $16, %r8d
6:  addq $16, %rsi
    loop 1b
    jmp exec_bad
8:  cmpl $31, %r8d
    jne exec_bad
    movl $0x600000, %edi
    movl $4096, %ecx
    xorl %eax, %eax
    repe scasb
    jne exec_bad
    movl $0x602000, %esp
    movabsq $0x735441434b475541, %rax
    movq %rax, -96(%rsp)
#ifdef HEPTAKERNEL_EXEC_IO_V2_BAD_CANARY
    /* Test-only control: native capture must reject the first new-program
     * syscall before frame admission or any I/O call. */
    xorq $1, -96(%rsp)
#endif
    movl $0x68706c61, 0x600f00
    movw $0x0061, 0x600f04
    movl $0x61746562, 0x600f10
    movb $0, 0x600f14
    movabsq $0x1011121314151617, %rbx
    movabsq $0x2021222324252627, %rbp
    movabsq $0x3031323334353637, %r8
    movabsq $0x4041424344454647, %r9
    movabsq $0x6061626364656667, %r12
    movabsq $0x7071727374757677, %r13
    movabsq $0x18191a1b1c1d1e1f, %r14
    movabsq $0x28292a2b2c2d2e2f, %r15
    exec_call 0, 72, 1, 1, 0, -9, 0
    exec_call 1, 72, 3, 1, 0, -9, 0
    exec_call 2, 72, 5, 1, 0, -9, 0
    exec_call 3, 72, 2, 1, 0, 0, 0
    exec_call 4, 72, 4, 1, 0, 0, 0
    exec_call 5, 72, 6, 1, 0, 0, 0
    exec_call 6, 8, 2, 0, 1, 2, 0
    exec_call 7, 8, 4, 0, 1, 3, 0
    exec_call 8, 8, 6, 0, 1, 0, 0
#ifdef HEPTAKERNEL_EXEC_IO_V2_ACTIVE_WRITER_LOW
    exec_call 9, 1, 6, 1, 1, -5, 0
    jmp exec_refusal_done
#elif defined(HEPTAKERNEL_EXEC_IO_V2_BAD_PIN_LOW) || defined(HEPTAKERNEL_EXEC_IO_V2_BAD_GRAPH_LOW)
    exec_call 9, 0, 6, 1, 1, -5, 0
    jmp exec_refusal_done
#elif defined(HEPTAKERNEL_EXEC_IO_V2_ACTIVE_WRITER)
    exec_call 9, 1, 6, 6293504, 1, -5, 0
    jmp exec_refusal_done
#elif defined(HEPTAKERNEL_EXEC_IO_V2_BAD_PIN)
    exec_call 9, 0, 6, 6293504, 4, -5, 0
    jmp exec_refusal_done
#else
    exec_call 9, 0, 6, 6293504, 4, 4, 0
    cmpl $1179403647, 0x600800
    jne exec_bad
#endif
    exec_call 10, 1, 6, 6293504, 1, -9, 0
    exec_call 11, 1, 6, 140737488355328, 1, -9, 0
    exec_call 12, 1, 6, 140737488355328, 0, -9, 0
    exec_call 13, 0, 6, 0, 0, 0, 0
    exec_call 14, 32, 6, 0, 0, 0, 0
    exec_call 15, 0, 0, 6293508, 4, 4, 0
    cmpl $65794, 0x600804
    jne exec_bad
    exec_call 16, 3, 0, 0, 0, 0, 0
    exec_call 17, 0, 6, 140737488355328, 1, -14, 0
    movw $20295, 0x600800
    exec_call 18, 1, 2, 6293504, 2, 2, 0
    exec_call 19, 257, -100, 6295296, 1, -26, 0
    exec_call 20, 257, -100, 6295296, 512, -26, 0
    exec_call 21, 257, -100, 6295312, 1026, 0, 0
    movb $33, 0x600800
    exec_call 22, 1, 0, 6293504, 1, 1, 0
    exec_call 23, 3, 0, 0, 0, 0, 0
    exec_call 24, 257, -100, 6295312, 2, 0, 0
    exec_call 25, 257, -100, 6295312, 2, 1, 0
    exec_call 26, 257, -100, 6295296, 0, 3, 0
    exec_call 27, 0, 3, 6293504, 4, 4, 0
    cmpl $1179403647, 0x600800
    jne exec_bad
    movl $1128618053, 0x600800
    exec_call 28, 1, 2, 6293504, 4, 4, 0
    exec_call 29, 8, 2, 0, 1, 8, 0
    exec_call 30, 0, 6, 6293512, 2, 2, 0
    cmpw $0, 0x600808
    jne exec_bad
    exec_call 31, 0, 6, 0, 0, 0, 0
    exec_call 32, 0, 8, 140737488351233, 0, -9, 0
    exec_call 33, 0, 8, 0, 1, -9, 0
    exec_call 34, 1, 6, 140737488351233, 0, -9, 0
#ifdef HEPTAKERNEL_EXEC_IO_V2_CURSOR_FIRST
    exec_call 35, 8, 6, 9223372036854775807, 0, 9223372036854775807, 0
    exec_call 36, 0, 6, 0, 1, -22, 0
    exec_call 37, 0, 6, 1, 1, -22, 0
    exec_call 38, 0, 6, 140737488351233, 1, -14, 0
    exec_call 39, 0, 6, 0, 0, 0, 0
    exec_call 40, 8, 6, 0, 1, 9223372036854775807, 0
    exec_call 41, 8, 6, 10, 0, 10, 0
    exec_call 42, 0, 6, 140737488351233, 0, -14, 0
    exec_call 43, 0, 6, 140737488351232, 0, 0, 0
#else
    exec_call 35, 0, 6, 140737488351233, 0, -14, 0
    exec_call 36, 0, 6, 140737488351232, 0, 0, 0
    exec_call 37, 8, 6, 9223372036854775807, 0, 9223372036854775807, 0
    exec_call 38, 0, 6, 0, 1, -22, 0
    exec_call 39, 0, 6, 1, 1, -22, 0
    exec_call 40, 0, 6, 140737488351233, 1, -14, 0
    exec_call 41, 0, 6, 0, 0, 0, 0
    exec_call 42, 8, 6, 0, 1, 9223372036854775807, 0
    exec_call 43, 8, 6, 10, 0, 10, 0
#endif
    exec_call 44, 60, 0, 0, 0, 0, 0
exec_old_code_probe:
    nop
    jmp exec_bad
.global exec_refusal_done
exec_refusal_done:
    ud2
exec_bad:
    ud2
/* The helper call itself only uses the return slot at 0x601ff8.
 * Four expected arguments stay at 0x601fc0..0x601fa8; the exact canary
 * remains below them at 0x601fa0. Hardware SYSCALL still sees RSP=0x602000.
 * Sharing these stores keeps the extended program within the unchanged
 * single-page file contract; it removes no argument or canary check. */
exec_prepare:
    movq %rdi, -56(%rsp)
    movq %rsi, -64(%rsp)
    movq %rdx, -72(%rsp)
    movq %r10, -80(%rsp)
    exec_flags
    ret
exec_preserved:
    cmpq -56(%rsp), %rdi
    jne exec_bad
    cmpq -64(%rsp), %rsi
    jne exec_bad
    cmpq -72(%rsp), %rdx
    jne exec_bad
    cmpq -80(%rsp), %r10
    jne exec_bad
    movabsq $0x1011121314151617, %rax
    cmpq %rax, %rbx
    jne exec_bad
    movabsq $0x2021222324252627, %rax
    cmpq %rax, %rbp
    jne exec_bad
    movabsq $0x3031323334353637, %rax
    cmpq %rax, %r8
    jne exec_bad
    movabsq $0x4041424344454647, %rax
    cmpq %rax, %r9
    jne exec_bad
    movabsq $0x6061626364656667, %rax
    cmpq %rax, %r12
    jne exec_bad
    movabsq $0x7071727374757677, %rax
    cmpq %rax, %r13
    jne exec_bad
    movabsq $0x18191a1b1c1d1e1f, %rax
    cmpq %rax, %r14
    jne exec_bad
    movabsq $0x28292a2b2c2d2e2f, %rax
    cmpq %rax, %r15
    jne exec_bad
    cmpq $0x601ff8, %rsp
    jne exec_bad
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601fa0
    jne exec_bad
    ret
