/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolated UP PIT/PIC qualification. The explicit native kernel profile moves
 * IRQ0 EOI to HIA; PIC/PIT setup and independent ISR readback remain here. */
.section .text.boot,"ax",@progbits
guest_pit_test64:
    cli
    /* Reset PIT output low before initializing the edge-triggered master. */
    call guest_pit_arm64

    /* ICW1-4 for paired 8259 PICs, IRQ0 -> native-HIA-built vector 0x20. */
#ifdef HEPTAKERNEL_NATIVE_PIC_PIT_INIT
    call guest_native_pic_init64
#else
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
#endif

#ifdef HEPTAKERNEL_TEST_PIT_DISPATCH
    movb $1, guest_sched_request+1(%rip)
    movb $1, guest_sched_request+2(%rip)
#ifdef HEPTAKERNEL_TEST_PIT_IDLE_QUEUE
    movb $3, guest_sched_request+3(%rip)
#else
    movb $2, guest_sched_request+3(%rip)
#endif
    movb $1, guest_sched_request+4(%rip)
    movabsq $0x51ca1e51ca1e51ca, %rax
    movq %rax, guest_sched_a_stack(%rip)
    movq %rax, guest_sched_b_stack(%rip)
#endif
    movq $0, guest_pit_wakes(%rip)
    movq $1, guest_pit_expected(%rip)
    call guest_pit_wait64
    movq $2, guest_pit_expected(%rip)
    call guest_pit_wait64
#ifdef HEPTAKERNEL_TEST_PIT_IDLE_QUEUE
    movq $3, guest_pit_expected(%rip)
    call guest_pit_wait64
    movq $4, guest_pit_expected(%rip)
    call guest_pit_wait64
    cmpb $0x14, guest_sched_idle_mask(%rip)
    jne guest_sched_missing_idle64
#endif
    movb $0xff, %al
    outb %al, $0x21
#ifdef HEPTAKERNEL_TEST_PIT_DISPATCH
    cmpb $2, guest_sched_request+1(%rip)
    jne guest_sched_missing64
    cmpb $2, guest_sched_request+2(%rip)
    jne guest_sched_missing64
    cmpw $0x0102, guest_sched_order(%rip)
    jne guest_sched_wrong64
#ifdef HEPTAKERNEL_TEST_PIT_IDLE_QUEUE
    leaq guest_sched_idle_pass(%rip), %rsi
#else
    leaq guest_sched_pass(%rip), %rsi
#endif
#else
    leaq guest_pit_pass(%rip), %rsi
#endif
    call puts64
    movl $26, %eax
    jmp debug_exit64

guest_pit_arm64:
#ifdef HEPTAKERNEL_NATIVE_PIC_PIT_INIT
    jmp guest_native_pit_arm64
#else
    /* Channel 0, low/high bytes, mode 0, binary countdown. */
    movb $0x30, %al
    outb %al, $0x43
    movw $32768, %ax
    outb %al, $0x40
    movb %ah, %al
    outb %al, $0x40
    ret
#endif

guest_pit_wait64:
    call guest_pit_arm64
    /* STI shadow makes the first interruptible point the HLT boundary. */
    sti
    hlt
guest_pit_resume64:
    cli
#ifdef HEPTAKERNEL_TEST_PIT_DISPATCH
    movq guest_pit_expected(%rip), %rax
#ifdef HEPTAKERNEL_TEST_PIT_IDLE_QUEUE
    cmpq $1, %rax
    je 1f
    cmpq $2, %rax
    je 1f
    movl $2, %eax
    jmp 2f
1:  movl $1, %eax
2:
#endif
    cmpq %rax, guest_sched_dispatched(%rip)
    jne guest_sched_missing64
#ifdef HEPTAKERNEL_TEST_PIT_IDLE_QUEUE
    movq guest_pit_expected(%rip), %rcx
    cmpq $2, %rcx
    je 3f
    cmpq $4, %rcx
    jne 4f
3:  movl $1, %eax
    shll %cl, %eax
    testb %al, guest_sched_idle_mask(%rip)
    jz guest_sched_missing_idle64
4:
#endif
#endif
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
#ifdef HEPTAKERNEL_NATIVE_PIC_EOI
    call guest_native_pic_eoi64
#else
    movb $0x60, %al
    outb %al, $0x20
#endif
#endif
#ifdef HEPTAKERNEL_TEST_PIT_DISPATCH
    jmp guest_sched_irq_tail64
#else
    popq %rax
    iretq
#endif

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

#ifdef HEPTAKERNEL_TEST_PIT_DISPATCH
#include "guest_pit_dispatch.inc"
#endif
