/* SPDX-License-Identifier: GPL-2.0-only */
/* Compact argument loads retain full GPR checks and the original ELF bound. */
.macro rex_call nr, a=0, b=0, c=0, expected=0, fourth=0
    movl $\nr, %eax
    .if \a == 0
    xorl %edi, %edi
    .elseif \a > 0 && \a <= 0xffffffff
    movl $\a, %edi
    .else
    movq $\a, %rdi
    .endif
    .ifc \b,0
    xorl %esi, %esi
    .else
    movl $\b, %esi
    .endif
    .ifc \c,0
    xorl %edx, %edx
    .else
    movl $\c, %edx
    .endif
    .if \fourth == 0
    xorl %r10d, %r10d
    .else
    movq $\fourth, %r10
    .endif
    .ifc \expected,0
    xorl %r12d, %r12d
    .else
    movq $\expected, %r12
    .endif
    leaq 1f(%rip), %r15
    jmp rex_syscall
1:
.global rex_continuation_\@
rex_continuation_\@:
.endm
.macro rex_start
    cmpq $1, (%rsp)
    jne rex_bad
    cmpq $0, 16(%rsp)
    jne rex_bad
    cmpq $0, 24(%rsp)
    jne rex_bad
    movl $0x600000, %edi
    movl $4096, %ecx
    xorl %eax, %eax
    repe scasb
    jne rex_bad
    movl $0x602000, %esp
    movabsq $0x735441434b475541, %rax
    movq %rax, -8(%rsp)
    movl $0x68706c61, 0x600f00
    movw $0x61, 0x600f04
    movl $0x61746562, 0x600f10
    movb $0, 0x600f14
    movq $0x600f80, 0x600f40
    movq $0, 0x600f48
.endm
.macro rex_helpers
.global rex_bad, rex_syscall_site, rex_syscall_return
rex_bad:
    ud2
rex_syscall:
#ifdef HEPTAKERNEL_REEXEC_FULL_GPRS
    /* Independent user witness: keep all twelve preserved GPRs below the
     * flag scratch and compare the actual registers after privilege return. */
    movq %rdi, -64(%rsp)
    movq %rsi, -72(%rsp)
    movq %rdx, -80(%rsp)
    movq %r10, -88(%rsp)
    movq %r8, -96(%rsp)
    movq %r9, -104(%rsp)
    movq %rbx, -112(%rsp)
    movq %rbp, -120(%rsp)
    movq %r12, -128(%rsp)
    movq %r13, -136(%rsp)
    movq %r14, -144(%rsp)
    movq %r15, -152(%rsp)
#endif
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
rex_syscall_site:
    syscall
rex_syscall_return:
    cmpq %r12, %rax
    jne rex_bad
#ifdef HEPTAKERNEL_REEXEC_FULL_GPRS
    cmpq $rex_syscall_return, %rcx
    jne rex_bad
    cmpq $0x202, %r11
    jne rex_bad
    cmpq -64(%rsp), %rdi
    jne rex_bad
    cmpq -72(%rsp), %rsi
    jne rex_bad
    cmpq -80(%rsp), %rdx
    jne rex_bad
    cmpq -88(%rsp), %r10
    jne rex_bad
    cmpq -96(%rsp), %r8
    jne rex_bad
    cmpq -104(%rsp), %r9
    jne rex_bad
    cmpq -112(%rsp), %rbx
    jne rex_bad
    cmpq -120(%rsp), %rbp
    jne rex_bad
    cmpq -128(%rsp), %r12
    jne rex_bad
    cmpq -136(%rsp), %r13
    jne rex_bad
    cmpq -144(%rsp), %r14
    jne rex_bad
    cmpq -152(%rsp), %r15
    jne rex_bad
#endif
    cmpq $0x602000, %rsp
    jne rex_bad
    movabsq $0x735441434b475541, %rcx
    cmpq %rcx, -8(%rsp)
    jne rex_bad
    jmp *%r15
.endm
