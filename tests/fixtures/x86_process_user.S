/* SPDX-License-Identifier: GPL-2.0-only */
.macro query nr, offset
    movl $\nr,%eax
    syscall
    movq %rax,USER_DATA+\offset
.endm
.macro reap offset
    movl $2,%edi
    movl $USER_DATA+80,%esi
    movl $1,%edx
    xorl %r10d,%r10d
    query 61,\offset
.endm
    movabsq $0xcafeabcd33332222,%rax
    movq %rax,USER_DATA+80
    query 39,24
    query 186,32
    query 110,40
    query 0x7fffffff,48
    reap 56
    query 24,64
    cmpq $0,%rax
    jne user_bad
    xorq %rax,%rax
    xorq %rcx,%rcx
    xorq %r11,%r11
    xorq %rdi,%rdi
    xorq %rsi,%rsi
    xorq %rdx,%rdx
user_spin:
    movq %r15,USER_DATA
    incq %r14
    movq %r14,USER_DATA+8
    movq %r15,-16(%rsp)
    movq %r14,-8(%rsp)
    cmpq $0,USER_DATA+16
    je user_spin
    cmpq $1,%r15
    je user_reap
    movl $0x125,%edi
    movl $231,%eax
    syscall
user_bad:
    ud2
user_reap:
    reap 72
    reap 88
user_done:
    ud2
