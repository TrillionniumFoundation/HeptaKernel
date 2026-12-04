/* SPDX-License-Identifier: GPL-2.0-only */
/* The selected native HIA object owns LIDT. SIDT below is an independent
 * hardware observer; the adapter does not install a fallback table. */
.section .text.boot,"ax",@progbits
.type guest_native_idt_load64,@function
guest_native_idt_load64:
    native_timer_save
    movabsq $0x51ca1e51ca1e51ca, %rax
    movq %rax, native_idt_before(%rip)
    movq %rax, native_idt_before+8(%rip)
    movq %rax, native_idt_after(%rip)
    movq %rax, native_idt_after+8(%rip)
    sidt native_idt_before(%rip)
    leaq native_idt_descriptor(%rip), %rdi
#if defined(HEPTAKERNEL_TEST_NATIVE_IDT_IF) || defined(HEPTAKERNEL_TEST_NATIVE_IDT_UNALIGNED) || defined(HEPTAKERNEL_TEST_NATIVE_IDT_NULL) || defined(HEPTAKERNEL_TEST_NATIVE_IDT_HIGH)
#ifdef HEPTAKERNEL_TEST_NATIVE_IDT_IF
    /* Only this hostile-input observer changes IF before the initial table
     * activation, with every PIC input masked. HIA must preserve IDTR. */
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    sti
#elif defined(HEPTAKERNEL_TEST_NATIVE_IDT_UNALIGNED)
    incq %rdi
#elif defined(HEPTAKERNEL_TEST_NATIVE_IDT_NULL)
    xorl %edi, %edi
#elif defined(HEPTAKERNEL_TEST_NATIVE_IDT_HIGH)
    movabsq $0x800000000000, %rdi
#endif
    call native_idt_activate
    cli
#ifdef HEPTAKERNEL_TEST_NATIVE_IDT_IF
    cmpq $16, %rax
#else
    cmpq $6, %rax
#endif
    jne guest_native_idt_bad64
    sidt native_idt_after(%rip)
    movq native_idt_before(%rip), %rax
    cmpq %rax, native_idt_after(%rip)
    jne guest_native_idt_bad64
    movq native_idt_before+8(%rip), %rax
    cmpq %rax, native_idt_after+8(%rip)
    jne guest_native_idt_bad64
    leaq guest_native_idt_refusal_pass(%rip), %rsi
    call puts64
    movl $32, %eax
    jmp debug_exit64
#else
    call native_idt_activate
    testq %rax, %rax
    jnz guest_native_idt_bad64
    sidt native_idt_after(%rip)
    cmpw $4095, native_idt_after(%rip)
    jne guest_native_idt_bad64
    leaq idt64(%rip), %rax
    cmpq %rax, native_idt_after+2(%rip)
    jne guest_native_idt_bad64
    movq native_idt_after+8(%rip), %rax
    shrq $16, %rax
    movabsq $0x51ca1e51ca1e, %rdx
    cmpq %rdx, %rax
    jne guest_native_idt_bad64
    native_timer_restore
#endif
.size guest_native_idt_load64,.-guest_native_idt_load64

guest_native_idt_bad64:
    cli
    leaq guest_native_idt_bad(%rip), %rsi
    call puts64
    movl $31, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
guest_native_idt_bad: .asciz "HIA NATIVE IDT ACTIVATION REFUSED\r\n"
guest_native_idt_refusal_pass: .asciz "HIA NATIVE IDT INPUT REFUSAL PASS\r\n"
.balign 16
native_idt_descriptor:
    .word 4095
    .quad idt64
    .zero 6
/* Alternative descriptors are reachable only from compiled HIA mutants. */
native_idt_wrong_base:
    .word 4095
    .quad idt64+16
    .zero 6
native_idt_wrong_limit:
    .word 4094
    .quad idt64
    .zero 6

.section .bss.boot,"aw",@nobits
.balign 16
native_idt_before: .skip 16
native_idt_after: .skip 16
