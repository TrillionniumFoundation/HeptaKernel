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
    mov $0x1250f00,%edi
    mov $0x40007ff0,%esi
    mov $0x600000,%r10d
    jmp prepare
.org 64
create:
    mov $56,%eax
    syscall
    test %rax,%rax
    je child
.if variant == 1
    cmp $-22,%rax
    je retry
.endif
    cmp $2,%rax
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
    test %r14,%r14
    jz failure
    cmpq $0,0x40007ff0
    je failure
    cmpl $2,(%r10)
    jne failure
    cmpl $0xeeba1205,4(%r10)
    jne failure
    cmp $0x102,%r15
    je leave_thread
    mov $0x600000,%edi
    mov $128,%esi
.if variant == 2
    mov $3,%edx
.else
    mov $2,%edx
.endif
    xor %r10d,%r10d
    jmp wait
.org 224
wait:
    mov $202,%eax
    syscall
after_request:
.if variant == 2
    cmp $-11,%rax
    je mismatch
.endif
    test %rax,%rax
    jnz failure
    cmp $0x101,%r15
    jne failure
    cmpl $0,(%rdi)
    jne failure
    cmpl $0xeeba1205,4(%rdi)
    jne failure
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
    jmp check_survivor
mismatch:
    cmpl $2,(%rdi)
    jne failure
    mov $2,%edx
    jmp wait
.org 320
leave_thread:
    mov $result,%edi
    mov $60,%eax
    syscall
failure:
    ud2
.org 384
check_survivor:
    mov $186,%eax
    syscall
    cmp $1,%rax
    jne failure
    cmpq $0,0x40006ff0
    je failure
    mov $42,%edi
    mov $231,%eax
    syscall
    ud2
prepare:
    movl $0xbcde7654,(%r10)
    movl $0xeeba1205,4(%r10)
.if variant == 1
    add $4,%r10
.endif
    xor %edx,%edx
    jmp create
retry:
    mov $0x600000,%r10d
    cmpl $0xbcde7654,(%r10)
    jne failure
    cmpl $0xeeba1205,4(%r10)
    jne failure
    jmp create
