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
    .if (\a < 0) || (\a > 0xffffffff)
    movabsq $\a, %rdi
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
    movq %rdi, -64(%rsp)
    movq %rsi, -72(%rsp)
    movq %rdx, -80(%rsp)
    movq %r10, -88(%rsp)
    .if \nr > 0xffffffff
    movabsq $\nr, %rax
    .else
    movl $\nr, %eax
    .endif
    exec_flags
.global exec_site_\number, exec_return_\number
exec_site_\number:
    syscall
exec_return_\number:
    cmpq $\wanted, %rax
    jne exec_bad
    leaq -16(%rsp), %rsp
    call exec_preserved
    leaq 16(%rsp), %rsp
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
#ifdef HEPTAKERNEL_LINKED_IO_BAD_CANARY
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
#ifdef HEPTAKERNEL_LINKED_IO_ACTIVE_WRITER
    exec_call 9, 18, 6, 6293504, 1, -5, 1
    jmp exec_refusal_done
#elif defined(HEPTAKERNEL_LINKED_IO_BAD_PIN)
    exec_call 9, 17, 6, 6293504, 4, -5, 1
    jmp exec_refusal_done
#else
    exec_call 9, 17, 6, 6293504, 4, 4, 1
    cmpl $0x02464c45, 0x600800
    jne exec_bad
#endif
    exec_call 10, 8, 6, 0, 1, 0, 0
    exec_call 11, 18, 6, 6293504, 1, -9, 1
    exec_call 12, 17, -1, 6293504, 1, -22, -1
#ifdef HEPTAKERNEL_LINKED_IO_HIGH_NUMBER
    /* The strict full-width HIA profile rejects this number; Linux instead
     * dispatches its low 32 bits. This variant is not a Linux-equivalence test. */
    exec_call 13, 4294967313, 6, 6293504, 1, -38, 1
#else
    exec_call 13, 4095, 6, 6293504, 1, -38, 1
#endif
    exec_call 14, 17, 6, 6293504, 1, -22, 9223372036854775807
    exec_call 15, 17, 6, 0, 0, 0, 9223372036854775807
    exec_call 16, 17, 6, 140737488355328, 1, -14, 9223372036854775807
    movw $0x4f47, 0x600800
    exec_call 17, 18, 0xaabbccdd00000002, 6293504, 2, 2, 5
    exec_call 18, 8, 2, 0, 1, 2, 0
#if defined(HEPTAKERNEL_LINKED_IO_SEQ_BAD_PIN) || defined(HEPTAKERNEL_LINKED_IO_SEQ_ACTIVE_WRITER)
    exec_call 19, 0, 0xaabbccdd00000002, 6293504, 2, -5, 0
    jmp exec_refusal_done
#else
    exec_call 19, 0, 0xaabbccdd00000002, 6293504, 2, 2, 0
#endif
    cmpw $0x5857, 0x600800
    jne exec_bad
    exec_call 20, 17, 2, 6293504, 7, 7, 0
    cmpl $0x58575655, 0x600800
    jne exec_bad
    cmpw $0x4759, 0x600804
    jne exec_bad
    cmpb $0x4f, 0x600806
    jne exec_bad
    exec_call 21, 257, -100, 6295312, 1026, 0, 0
    movb $0x21, 0x600800
    exec_call 22, 18, 0, 6293504, 1, 1, 1
    exec_call 23, 8, 0, 0, 1, 0, 0
    exec_call 24, 32, 0, 0, 0, 1, 0
    exec_call 25, 17, 1, 6293504, 3, 3, 5
    cmpw $0x4f47, 0x600800
    jne exec_bad
    cmpb $0x21, 0x600802
    jne exec_bad
    exec_call 26, 3, 1, 0, 0, 0, 0
    movw $0x7978, 0x600800
    exec_call 27, 18, 2, 6293504, 2, 2, 10
    exec_call 28, 17, 2, 6293504, 5, 5, 7
    cmpl $0x78000021, 0x600800
    jne exec_bad
    cmpb $0x79, 0x600804
    jne exec_bad
    exec_call 29, 8, 2, 0, 1, 4, 0
    movw $0x5a5a, 0x600800
    exec_call 30, 1, 2, 6293504, 2, 2, 0
    exec_call 31, 17, 4, 6293504, 2, 2, 4
    cmpw $0x5a5a, 0x600800
    jne exec_bad
    exec_call 32, 60, 0, 0, 0, 0, 0
exec_old_code_probe:
    nop
    jmp exec_bad
.global exec_refusal_done
exec_refusal_done:
    ud2
exec_bad:
    ud2
exec_preserved:
    cmpq -40(%rsp), %rdi
    jne exec_bad
    cmpq -48(%rsp), %rsi
    jne exec_bad
    cmpq -56(%rsp), %rdx
    jne exec_bad
    cmpq -64(%rsp), %r10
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
    cmpq $0x601fe8, %rsp
    jne exec_bad
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601fa0
    jne exec_bad
    ret
