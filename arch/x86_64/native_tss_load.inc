/* SPDX-License-Identifier: GPL-2.0-only */
/* The selected HIA object alone executes LTR. STR and descriptor readback
 * independently observe hardware activation and the exact busy-bit change. */
.section .text.boot,"ax",@progbits
.type guest_native_tss_load64,@function
guest_native_tss_load64:
    native_timer_save
    xorw %ax, %ax
    str %ax
    movw %ax, native_tss_before_tr(%rip)
    movq gdt+32(%rip), %rax
    movq %rax, native_tss_before_low(%rip)
    movq gdt+40(%rip), %rax
    movq %rax, native_tss_before_high(%rip)
    movl $0x20, %edi
#if defined(HEPTAKERNEL_TEST_NATIVE_TSS_IF) || defined(HEPTAKERNEL_TEST_NATIVE_TSS_SELECTOR) || defined(HEPTAKERNEL_TEST_NATIVE_TSS_NULL) || defined(HEPTAKERNEL_TEST_NATIVE_TSS_LDT)
#ifdef HEPTAKERNEL_TEST_NATIVE_TSS_IF
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    sti
#elif defined(HEPTAKERNEL_TEST_NATIVE_TSS_NULL)
    xorl %edi, %edi
#elif defined(HEPTAKERNEL_TEST_NATIVE_TSS_LDT)
    movl $0x24, %edi
#else
    movl $0x23, %edi
#endif
    call native_tss_activate
    cli
#ifdef HEPTAKERNEL_TEST_NATIVE_TSS_IF
    cmpq $16, %rax
#else
    cmpq $6, %rax
#endif
    jne guest_native_tss_bad64
    xorw %ax, %ax
    str %ax
    cmpw native_tss_before_tr(%rip), %ax
    jne guest_native_tss_bad64
    movq native_tss_before_low(%rip), %rax
    cmpq %rax, gdt+32(%rip)
    jne guest_native_tss_bad64
    movq native_tss_before_high(%rip), %rax
    cmpq %rax, gdt+40(%rip)
    jne guest_native_tss_bad64
    jmp guest_native_tss_refusal_pass64
#else
    call native_tss_activate
    testq %rax, %rax
    jnz guest_native_tss_bad64
    xorw %ax, %ax
    str %ax
    cmpw $0x20, %ax
    jne guest_native_tss_bad64
    movq native_tss_before_low(%rip), %rax
    movabsq $0x20000000000, %rdx
    orq %rdx, %rax
    cmpq %rax, gdt+32(%rip)
    jne guest_native_tss_bad64
    movq native_tss_before_high(%rip), %rax
    cmpq %rax, gdt+40(%rip)
    jne guest_native_tss_bad64
    cmpb $0x8b, gdt+37(%rip)
    jne guest_native_tss_bad64
#ifdef HEPTAKERNEL_TEST_NATIVE_TSS_REPEAT
    /* Repeated activation must refuse before the CPU sees a busy TSS. */
    movq gdt+32(%rip), %rax
    movq %rax, native_tss_before_low(%rip)
    movl $0x20, %edi
    call native_tss_activate
    cmpq $9, %rax
    jne guest_native_tss_bad64
    xorw %ax, %ax
    str %ax
    cmpw $0x20, %ax
    jne guest_native_tss_bad64
    movq native_tss_before_low(%rip), %rax
    cmpq %rax, gdt+32(%rip)
    jne guest_native_tss_bad64
    movq native_tss_before_high(%rip), %rax
    cmpq %rax, gdt+40(%rip)
    jne guest_native_tss_bad64
    jmp guest_native_tss_refusal_pass64
#else
    native_timer_restore
#endif
#endif
.size guest_native_tss_load64,.-guest_native_tss_load64

guest_native_tss_refusal_pass64:
    leaq guest_native_tss_refusal_pass(%rip), %rsi
    call puts64
    movl $34, %eax
    jmp debug_exit64
guest_native_tss_bad64:
    cli
    leaq guest_native_tss_bad(%rip), %rsi
    call puts64
    movl $33, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
guest_native_tss_bad: .asciz "HIA NATIVE TSS ACTIVATION REFUSED\r\n"
guest_native_tss_refusal_pass: .asciz "HIA NATIVE TSS INPUT REFUSAL PASS\r\n"
.section .bss.boot,"aw",@nobits
.balign 8
native_tss_before_low: .skip 8
native_tss_before_high: .skip 8
native_tss_before_tr: .skip 2
