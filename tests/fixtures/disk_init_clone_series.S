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
    xor %esi,%esi
    mov $2,%edx
    xor %r10d,%r10d
    jmp dispatch
.org 224
dispatch:
    mov $202,%eax
    syscall
after_request:
    test %rax,%rax
    jnz failure
    cmp $0x101,%r15
    jne failure
    cmpl $0,(%rdi)
    jne failure
    cmpl $0xeeba1205,4(%rdi)
    jne failure
    mov $3,%r12d
    jmp again
.org 320
leave_thread:
    mov $17,%edi
    mov $60,%eax
    syscall
failure:
    ud2
prepare:
    movl $0xbcde7654,(%r10)
    movl $0xeeba1205,4(%r10)
    xor %edx,%edx
    jmp create
again:
    mov $0x1250f00,%edi
    mov $0x40007ff0,%esi
    mov $0x600000,%r10d
    xor %edx,%edx
    jmp spawn
.org 576
spawn:
    mov $56,%eax
    syscall
    test %rax,%rax
    je new_child
.if limit == 64
    cmp $-11,%rax
    je exhausted
.endif
    cmp %r12,%rax
    jne failure
    cmp %r12d,(%r10)
    jne failure
    cmp $0x40006ff0,%rsp
    jne failure
    mov $0x600000,%edi
    xor %esi,%esi
    mov %r12d,%edx
    xor %r10d,%r10d
    jmp park
new_child:
    cmp %rsi,%rsp
    jne failure
    cmp %r12d,(%r10)
    jne failure
    mov %r12,(%rsp)
    lea 0x100(%r12),%r15
    xor %eax,%eax
    jmp identity
.org 704
park:
    mov $202,%eax
    syscall
    test %rax,%rax
    jnz failure
    cmp $0x101,%r15
    jne failure
    cmpl $0,(%rdi)
    jne failure
    cmpl $0xeeba1205,4(%rdi)
    jne failure
    cmp %r12,0x40007ff0
    jne failure
    inc %r12
.if limit == 64
    jmp again
.else
    cmp $limit,%r12
    jbe again
    jmp parent
.endif
exhausted:
    cmp $65,%r12
    jne failure
    cmpl $0,(%r10)
    jne failure
    cmpl $0xeeba1205,4(%r10)
    jne failure
    jmp parent
.org 832
identity:
    mov $186,%eax
    syscall
    cmp %r12,%rax
    jne failure
    mov %eax,%edi
    jmp leave
.org 896
leave:
    mov $60,%eax
    syscall
    ud2
parent:
    xor %edi,%edi
    xor %esi,%esi
    xor %edx,%edx
    xor %r10d,%r10d
    jmp leader
.org 960
leader:
    mov $186,%eax
    syscall
    cmp $1,%rax
    jne failure
    mov $42,%edi
    jmp finish
.org 1024
finish:
    mov $231,%eax
    syscall
    ud2
