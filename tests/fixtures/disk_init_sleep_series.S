/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_sleep_train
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
.if mode == 35
    mov $0x600000,%edi
    mov $0x600800,%esi
    mov $0x12345678,%edx
.else
    mov $1,%edi
    xor %esi,%esi
    mov $0x600000,%edx
    mov $0x600800,%r10d
.endif
again:
.if mode == 35
    movq $0,(%rdi)
    movq $nanos,8(%rdi)
.else
    movq $0,(%rdx)
    movq $nanos,8(%rdx)
.endif
    xor %r12d,%r12d
    jmp request
.org 224
request:
    mov $mode,%eax
    syscall
after_sleep_train:
    test %rax,%rax
    jnz failure
.if mode == 35
    add $16,%edi
    cmp $(0x600000+16*rounds),%edi
.else
    add $16,%edx
    cmp $(0x600000+16*rounds),%edx
.endif
    jne again
    cmp $0x101,%r15
    jne failure
.org 256,0x90
group_done:
    mov $42,%edi
    mov $231,%eax
    syscall
failure:
    ud2
