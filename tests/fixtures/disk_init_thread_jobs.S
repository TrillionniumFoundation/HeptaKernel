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
.if variant == 1
    cmp $0x102,%r15
    jne ask_tid
    mov $0x103,%r15d
.endif
    jmp ask_tid
.org 224
request:
    mov $24,%eax
    syscall
after_yield:
    test %rax,%rax
    jnz failure
    cmp $0x101,%r15
    jne failure
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
    jmp check_survivor
.org 288
ask_tid:
    mov $186,%eax
    syscall
    cmp $0x102,%r15
    je verify_second
    cmp $1,%rax
    jne failure
    jmp request
verify_second:
    cmp $2,%rax
    jne failure
.if variant == 2
    mov $0x103,%r15d
.endif
    jmp leave_thread
.org 352
leave_thread:
.if variant == 3
    mov $0x234,%edi
.else
    mov $17,%edi
.endif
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
.if variant == 3
    mov $11,%edi
.else
    mov $42,%edi
.endif
    mov $231,%eax
    syscall
    ud2
