/* SPDX-License-Identifier: GPL-2.0-only */
/* Two caller-owned, identity-compatible roots have passed the existing Core
 * gate. The selected HIA object alone performs the task-switch CR3 write. */
.section .text.boot,"ax",@progbits
.type guest_native_cr3_switch64,@function
guest_native_cr3_switch64:
    native_timer_save
    movq %cr3, %rax
    movq %rax, native_cr3_before(%rip)
    movq %r14, %rdi               /* complete expected old CR3, including flags */
    movq %r13, %rsi
    movzbl pte_caps(%rip), %edx   /* MAXPHYADDR sampled from actual CPUID */
#if defined(HEPTAKERNEL_TEST_NATIVE_CR3_IF) || defined(HEPTAKERNEL_TEST_NATIVE_CR3_STALE) || \
    defined(HEPTAKERNEL_TEST_NATIVE_CR3_OLD_FLAGS) || defined(HEPTAKERNEL_TEST_NATIVE_CR3_NULL) || \
    defined(HEPTAKERNEL_TEST_NATIVE_CR3_UNALIGNED) || defined(HEPTAKERNEL_TEST_NATIVE_CR3_HIGH) || \
    defined(HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_LOW) || defined(HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_HIGH)
    /* Refusal probes run on the initial A root before entering CPL3. A valid
     * probe target is the already constructed B root, distinct from A. */
    leaq pml4(%rip), %rax
    cmpq native_cr3_before(%rip), %rax
    jne guest_native_cr3_bad64
    leaq pit_cpl3_b_root(%rip), %rsi
#ifdef HEPTAKERNEL_TEST_NATIVE_CR3_IF
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    sti
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_STALE)
    xorq $4096, %rdi
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_OLD_FLAGS)
    xorq $8, %rdi
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_NULL)
    xorl %esi, %esi
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_UNALIGNED)
    orq $1, %rsi
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_HIGH)
    movabsq $0x10000000000000, %rsi
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_LOW)
    movl $31, %edx
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_HIGH)
    movl $53, %edx
#endif
    call native_cr3_switch
    cli
#ifdef HEPTAKERNEL_TEST_NATIVE_CR3_IF
    cmpq $16, %rax
#elif defined(HEPTAKERNEL_TEST_NATIVE_CR3_STALE) || defined(HEPTAKERNEL_TEST_NATIVE_CR3_OLD_FLAGS)
    cmpq $9, %rax
#else
    cmpq $6, %rax
#endif
    jne guest_native_cr3_bad64
    movq %cr3, %rax
    cmpq native_cr3_before(%rip), %rax
    jne guest_native_cr3_bad64
    jmp guest_native_cr3_refusal_pass64
#else
    call native_cr3_switch
    testq %rax, %rax
    jnz guest_native_cr3_bad64
    movq %cr3, %rax
    cmpq %r13, %rax
    jne guest_native_cr3_bad64
    native_timer_restore
#endif
.size guest_native_cr3_switch64,.-guest_native_cr3_switch64

guest_native_cr3_refusal_pass64:
    leaq guest_native_cr3_refusal_pass(%rip), %rsi
    call puts64
    movl $36, %eax
    jmp debug_exit64
guest_native_cr3_bad64:
    cli
    leaq guest_native_cr3_bad(%rip), %rsi
    call puts64
    movl $35, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
guest_native_cr3_bad: .asciz "HIA NATIVE CR3 SWITCH REFUSED\r\n"
guest_native_cr3_refusal_pass: .asciz "HIA NATIVE CR3 INPUT REFUSAL PASS\r\n"
.section .bss.boot,"aw",@nobits
.balign 8
native_cr3_before: .skip 8
