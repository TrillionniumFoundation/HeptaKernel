/* SPDX-License-Identifier: GPL-2.0-only */
/* One ext2-loaded address space with two private stack pages. */
.section .text,"ax"
.global _start, pair_loop
_start:
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
    mov $0x40006ff0,%esp
    xor %r14d,%r14d
    xor %r13d,%r13d
.if refuse
    mov $0x103,%r15d
.else
    mov $0x101,%r15d
.endif
    jmp pair_loop
.org 128
pair_loop:
    inc %r14
    mov %r14,(%rsp)
.if refuse
    cmp $1500000,%r14
    jb pair_loop
.else
    test %r13,%r13
    jz pair_loop
    cmp $0x101,%r15
    jne failure
    cmpq $0,0x40007ff0
    je failure
    test %r14,%r14
    jz failure
.endif
    mov $42,%edi
    mov $60,%eax
    syscall
failure:
    ud2
