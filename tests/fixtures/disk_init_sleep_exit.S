/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_leaf_sleep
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
    mov $depth,%ecx
    call descend
failure:
    ud2
.org 320
descend:
    dec %ecx
    jz leaf
    call descend
    ret
leaf:
    mov $address,%eax
    movq $0,(%rax)
    movq $nanos,8(%rax)
.if mode == 35
    mov $address,%edi
    mov $0x600040,%esi
    mov $0x12345678,%edx
.else
    mov $1,%edi
    xor %esi,%esi
    mov $address,%edx
    mov $0x600040,%r10d
.endif
    mov $mode,%eax
    xor %r12d,%r12d
.if shape == 1
    stc
.elseif shape == 2
    test %r15,%r15
.elseif shape == 3
    cmp $1,%r12d
.endif
    movabs $token,%r12
    movabs $(token ^ 0xfedcba9876543210),%r13
    movabs $(token ^ 0x1234812348123456),%r14
    movabs $(token ^ 0xabababababababab),%r15
    movabs $(token ^ 0x5555555555555555),%rbp
    movabs $(token ^ 0x3333333333333333),%rbx
    movabs $(token ^ 0x7777777777777777),%r8
    movabs $(token ^ 0x8000000000000001),%r9
    .org 496,0x90
    syscall
after_leaf_sleep:
    test %rax,%rax
    jne failure
check_all:
.macro verify mask, register
    movabs $(token ^ \mask),%rax
    cmp %rax,\register
    jne failure
.endm
    verify 0,%r12
    verify 0xfedcba9876543210,%r13
    verify 0x1234812348123456,%r14
    verify 0xabababababababab,%r15
    verify 0x5555555555555555,%rbp
    verify 0x3333333333333333,%rbx
    verify 0x7777777777777777,%r8
    verify 0x8000000000000001,%r9
    xor %eax,%eax
    mov $42,%edi
    mov $231,%eax
    .org site,0x90
    syscall
    ud2
