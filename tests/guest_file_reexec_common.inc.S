/* SPDX-License-Identifier: GPL-2.0-only */
/* One reusable syscall site keeps both complete ELF files below 4 KiB.
 * R12 binds the expected result and R15 carries the user continuation. */
.macro rex_call nr, a=0, b=0, c=0, expected=0, fourth=0
    movl $\nr, %eax
    movq $\a, %rdi
    movq $\b, %rsi
    movq $\c, %rdx
    movq $\fourth, %r10
    movq $\expected, %r12
    leaq 1f(%rip), %r15
    jmp rex_syscall
1:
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
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
rex_syscall_site:
    syscall
rex_syscall_return:
    cmpq %r12, %rax
    jne rex_bad
    cmpq $0x602000, %rsp
    jne rex_bad
    movabsq $0x735441434b475541, %rcx
    cmpq %rcx, -8(%rsp)
    jne rex_bad
    jmp *%r15
.endm
