/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_yield
_start:
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
    mov $0x40006ff0,%esp
    xor %r14d,%r14d
    xor %r13d,%r13d
    mov $0x101,%r15d
    jmp pair_loop
.org 128
pair_loop:
    inc %r14
    mov %r14,(%rsp)
    test %r13,%r13
    jz pair_loop
    test %r14,%r14
    jz failure
    cmpq $0,0x40007ff0
    je failure
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
.if early == 1
    cmp $0x102,%r15
    je group_done
.elseif early == 2
    mov $0x103,%r15d
.endif
    jmp request
.org 224
request:
    mov $24,%eax
    syscall
after_yield:
    test %rax,%rax
    jnz failure
    cmp $0x101,%r15
    jne failure
    cmpq $0,0x40006ff0
    je failure
group_done:
    mov $42,%edi
    mov $231,%eax
    syscall
failure:
    ud2
