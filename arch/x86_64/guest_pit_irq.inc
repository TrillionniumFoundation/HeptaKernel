/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolated UP PIT/PIC qualification. All ports are privileged bridge code. */
.section .text.boot,"ax",@progbits
guest_pit_test64:
    cli
    /* Reset PIT output low before initializing the edge-triggered master. */
    call guest_pit_arm64

    /* ICW1-4 for paired 8259 PICs, IRQ0 -> native-HIA-built vector 0x20. */
    movb $0x11, %al
    outb %al, $0x20
    outb %al, $0xa0
    movb $0x20, %al
    outb %al, $0x21
    movb $0x28, %al
    outb %al, $0xa1
    movb $0x04, %al
    outb %al, $0x21
    movb $0x02, %al
    outb %al, $0xa1
    movb $0x01, %al
    outb %al, $0x21
    outb %al, $0xa1
    movb $0xff, %al
    outb %al, $0xa1
    movb $0xfe, %al
    outb %al, $0x21

    movq $0, guest_pit_wakes(%rip)
    movq $1, guest_pit_expected(%rip)
    call guest_pit_wait64
    movq $2, guest_pit_expected(%rip)
    call guest_pit_wait64
    movb $0xff, %al
    outb %al, $0x21
    leaq guest_pit_pass(%rip), %rsi
    call puts64
    movl $26, %eax
    jmp debug_exit64

guest_pit_arm64:
    /* Channel 0, low/high bytes, mode 0, binary countdown. */
    movb $0x30, %al
    outb %al, $0x43
    movw $32768, %ax
    outb %al, $0x40
    movb %ah, %al
    outb %al, $0x40
    ret

guest_pit_wait64:
    call guest_pit_arm64
    /* STI shadow makes the first interruptible point the HLT boundary. */
    sti
    hlt
guest_pit_resume64:
    cli
    movq guest_pit_expected(%rip), %rax
    cmpq %rax, guest_pit_wakes(%rip)
    jne guest_pit_missing_wake64
    /* IRQ0 must no longer be in service after the handler's EOI. */
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al
    jnz guest_pit_missing_eoi64
    ret

guest_pit_irq64:
    pushq %rax
    leaq guest_pit_resume64(%rip), %rax
    cmpq %rax, 8(%rsp)
    jne fail64
    cmpw $0x08, 16(%rsp)
    jne fail64
    testq $0x200, 24(%rsp)
    jz fail64
    /* Prove hardware acknowledgement; a software INT cannot set PIC ISR0. */
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al
    jz fail64
#ifndef HEPTAKERNEL_TEST_PIT_DROP_WAKE
    incq guest_pit_wakes(%rip)
#endif
#ifndef HEPTAKERNEL_TEST_PIT_DROP_EOI
    /* Specific EOI for master IRQ0; slave was never unmasked. */
    movb $0x60, %al
    outb %al, $0x20
#endif
    popq %rax
    iretq

guest_pit_missing_eoi64:
    leaq guest_pit_bad_eoi(%rip), %rsi
    jmp guest_pit_refuse64
guest_pit_missing_wake64:
    leaq guest_pit_bad_wake(%rip), %rsi
guest_pit_refuse64:
    movb $0xff, %al
    outb %al, $0x21
    call puts64
    movl $27, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
guest_pit_pass:     .asciz "HIA IDT PIT IRQ0 TWO HLT WAKES PASS\r\n"
guest_pit_bad_eoi:  .asciz "HIA IDT PIT IRQ0 MISSING EOI REFUSED\r\n"
guest_pit_bad_wake: .asciz "HIA IDT PIT IRQ0 MISSING WAKE REFUSED\r\n"

.section .bss.boot,"aw",@nobits
.balign 8
guest_pit_wakes:    .skip 8
guest_pit_expected: .skip 8
