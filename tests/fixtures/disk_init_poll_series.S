/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_poll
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
    mov $rounds,%r12d
again:
    xor %edi,%edi
    xor %esi,%esi
    mov %r12d,%edx
    jmp request
.org 224
request:
    mov $7,%eax
    syscall
after_poll:
    test %rax,%rax
    jnz failure
    dec %r12
    jnz again
    cmp $0x101,%r15
    jne failure
.org 256,0x90
group_done:
    mov $42,%edi
    mov $231,%eax
    syscall
failure:
    ud2
