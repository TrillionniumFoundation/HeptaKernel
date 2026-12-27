/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, first_sleep_site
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
    jmp first_sleep_site
.org 238
verify:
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

.set iteration,0
.org 320
first_sleep_site:
.rept rounds
    .org 320+64*iteration,0x90
    .if ((iteration+flip)&1) == 0
        mov $(0x600000+16*iteration),%edi
        movq $0,(%rdi)
        movq $(11+iteration*500000),8(%rdi)
        mov $0x600800,%esi
        mov $0x12345678,%edx
        xor %r10d,%r10d
        mov $35,%eax
    .else
        mov $(0x600000+16*iteration),%edx
        movq $0,(%rdx)
        movq $(11+iteration*500000),8(%rdx)
        mov $1,%edi
        xor %esi,%esi
        mov $0x600800,%r10d
        mov $230,%eax
    .endif
    xor %r12d,%r12d
    .org 368+64*iteration,0x90
    syscall
    test %rax,%rax
    jne failure
    .set iteration,iteration+1
.endr
.if ((iteration+flip)&1) == 1
    add $16,%edi
.else
    add $16,%edx
.endif
    jmp verify
