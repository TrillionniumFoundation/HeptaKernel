/* SPDX-License-Identifier: GPL-2.0-only */
/* Interrupt-to-SysV ABI adapter only. The privileged EOI is compiled from
 * src/x86_pic_irq0_eoi.hepta with the explicit native kernel profile. */
.section .text.boot,"ax",@progbits
.type guest_native_pic_eoi64,@function
guest_native_pic_eoi64:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    andq $-16, %rsp
    call native_pic_irq0_eoi
    leaq -72(%rbp), %rsp
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    popq %rbp
    ret
.size guest_native_pic_eoi64,.-guest_native_pic_eoi64
