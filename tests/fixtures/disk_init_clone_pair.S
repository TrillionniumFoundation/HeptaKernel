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
    mov $0x50f00,%edi
    mov $0x40007ff0,%esi
.if variant == 1
    mov $0x50e00,%edi
.elseif variant == 2
    mov $0x40006ff0,%esi
.endif
    jmp create
.org 64
create:
    mov $56,%eax
    syscall
    test %rax,%rax
    je child
.if variant == 1 || variant == 2
    cmp $-22,%rax
    je retry
.endif
.if variant == 3
    cmp $2,%rax
    je repeat
    cmp $-11,%rax
.else
    cmp $2,%rax
.endif
    jne failure
    cmp $0x40006ff0,%rsp
    jne failure
    jmp pair_loop
child:
    cmp %rsp,%rsi
    jne failure
    mov $0x102,%r15d
    jmp pair_loop
.org 128
pair_loop:
    inc %r14
    mov %r14,(%rsp)
    test %r13,%r13
    jz pair_loop
.if passive
    cmp $0x102,%r15
    je observe
.endif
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
    jmp prepare
.org 229,0x90
request:
    syscall
after_request:
.if passive
    cmp $-110,%rax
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
    jmp invoke
.org 320,0x90
invoke:
    xor %eax,%eax
    mov $202,%eax
    syscall
    cmp $1,%rax
    jne failure
.org 384,0x90
    mov $202,%eax
    syscall
    test %rax,%rax
    jnz failure
    mov $24,%eax
    jmp request
.org 432
prepare:
    mov $0x600000,%edi
    movl $0x81234567,(%rdi)
    movq $0,8(%rdi)
    movq $nanos,16(%rdi)
    mov $0x600008,%r10d
    mov $128,%esi
    mov $0x81234567,%edx
    mov $202,%eax
    jmp request
observe:
    xor %r13d,%r13d
    jmp pair_loop
retry:
    mov $0x50f00,%edi
    mov $0x40007ff0,%esi
    jmp create
repeat:
    jmp create
