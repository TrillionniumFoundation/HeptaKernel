/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_clock_sleep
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
    mov $address,%edx
.if address >= 0x600000 && address <= 0x600ff0
.if seconds > 0x7fffffff
    movabs $seconds,%rax
    mov %rax,(%rdx)
.else
    movq $seconds,(%rdx)
.endif
    movq $nanos,8(%rdx)
.endif
    mov $clock_id,%edi
    mov $clock_flags,%esi
    mov $0x600040,%r10d
    xor %r12d,%r12d
    jmp request
.org 224
request:
    mov $230,%eax
    syscall
after_clock_sleep:
    cmp $expected,%rax
    jne failure
    cmp $address,%edx
    jne failure
    cmp $0x101,%r15
    jne failure
    jmp group_done
.org 256
group_done:
    mov $42,%edi
    mov $231,%eax
    syscall
failure:
    ud2
