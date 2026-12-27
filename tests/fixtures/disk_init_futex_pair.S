/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_request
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
    cmp $0x101,%r15
    jne worker
    mov $0x600000,%edi
    movl $0x81234567,(%rdi)
    mov $128,%esi
.if variant == 1
    mov $0x81234566,%edx
.else
    mov $0x81234567,%edx
.endif
    mov $202,%eax
    jmp request
.org 229,0x90
request:
    syscall
after_request:
.if variant == 1
    cmp $-11,%rax
    jne failure
    cmpl $0x81234567,(%rdi)
.else
    test %rax,%rax
    jnz failure
    cmpl $0xfedcba98,(%rdi)
.endif
    jne failure
    cmp $0x101,%r15
    jne failure
.org 256,0x90
group_done:
    mov $42,%edi
    mov $231,%eax
    syscall
failure:
    ud2
worker:
    mov $0x600000,%edi
    cmpl $0x81234567,(%rdi)
    jne failure
    movl $0xfedcba98,(%rdi)
    mov $129,%esi
    mov $1,%edx
.if variant == 2
    add $4,%edi
.elseif variant == 3
    mov $0x103,%r15d
.endif
    jmp invoke
.org 320,0x90
invoke:
    xor %eax,%eax
    mov $202,%eax
    syscall
    cmp $0x600000,%edi
    je matching
    test %rax,%rax
    jnz failure
    sub $4,%edi
    jmp invoke
matching:
    cmp $1,%rax
    jne failure
.org 384,0x90
    mov $202,%eax
    syscall
    test %rax,%rax
    jnz failure
    mov $24,%eax
    jmp request
