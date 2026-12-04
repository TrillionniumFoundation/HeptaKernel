/* SPDX-License-Identifier: GPL-2.0-only */
/* SysV adapters and independent device observers. All operational ICW and PIT
 * count programming in the selected guests executes native HIA. */
.section .text.boot,"ax",@progbits
.macro native_timer_save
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
.endm
.macro native_timer_restore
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
.endm

.type guest_native_pic_init64,@function
guest_native_pic_init64:
    native_timer_save
    call native_pic_init
    testq %rax, %rax
    jnz guest_native_timer_bad64
    /* Independent mask readback. Delivery below independently tests remap. */
    inb $0x21, %al
    cmpb $0xfe, %al
    jne guest_native_timer_bad64
    inb $0xa1, %al
    cmpb $0xff, %al
    jne guest_native_timer_bad64
    native_timer_restore
.size guest_native_pic_init64,.-guest_native_pic_init64

.type guest_native_pit_arm64,@function
guest_native_pit_arm64:
    native_timer_save
#if defined(HEPTAKERNEL_TEST_NATIVE_PIT_IF) || defined(HEPTAKERNEL_TEST_NATIVE_PIC_IF) || defined(HEPTAKERNEL_TEST_NATIVE_PIT_ZERO)
    /* A separate refusal scenario runs before PIC initialization. Hardware
     * interrupts stay masked while actual IF=1 is presented to HIA. */
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movb $0x36, %al
    outb %al, $0x43
    movb $0x34, %al
    outb %al, $0x40
    movb $0x12, %al
    outb %al, $0x40
#ifdef HEPTAKERNEL_TEST_NATIVE_PIT_ZERO
    xorl %edi, %edi
    call native_pit_channel0_arm
    cmpq $6, %rax
#else
    movl $32768, %edi
    sti
#ifdef HEPTAKERNEL_TEST_NATIVE_PIC_IF
    call native_pic_init
#else
    call native_pit_channel0_arm
#endif
    cli
    cmpq $16, %rax
#endif
    jne guest_native_timer_bad64
    inb $0x21, %al
    cmpb $0xff, %al
    jne guest_native_timer_bad64
    inb $0xa1, %al
    cmpb $0xff, %al
    jne guest_native_timer_bad64
    movb $0xe2, %al
    outb %al, $0x43
    inb $0x40, %al
    andb $0x7f, %al
    cmpb $0x36, %al
    jne guest_native_timer_bad64
    leaq guest_native_timer_refusal_pass(%rip), %rsi
    call puts64
    movl $30, %eax
    jmp debug_exit64
#else
    movl $32768, %edi
    call native_pit_channel0_arm
    testq %rax, %rax
    jnz guest_native_timer_bad64
    /* Read-back status: RW=low/high, mode=0, binary, non-null count.
     * OUT may change with time and is not treated as a programming failure. */
    movb $0xe2, %al
    outb %al, $0x43
    inb $0x40, %al
    andb $0x7f, %al
    cmpb $0x30, %al
    jne guest_native_timer_bad64
    /* Latch a moving counter independently; reject reversed/missing bytes.
     * This bound belongs to this icount-controlled 32768-tick fixture. */
    xorl %eax, %eax
    outb %al, $0x43
    inb $0x40, %al
    movzbl %al, %ecx
    inb $0x40, %al
    movzbl %al, %eax
    shll $8, %eax
    orl %ecx, %eax
    cmpl $32768, %eax
    ja guest_native_timer_bad64
    cmpl $16384, %eax
    jbe guest_native_timer_bad64
    native_timer_restore
#endif
.size guest_native_pit_arm64,.-guest_native_pit_arm64

guest_native_timer_bad64:
    cli
    leaq guest_native_timer_bad(%rip), %rsi
    call puts64
    movl $29, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
guest_native_timer_bad: .asciz "HIA NATIVE PIC/PIT SETUP REFUSED\r\n"
guest_native_timer_refusal_pass: .asciz "HIA NATIVE PIC/PIT INPUT REFUSAL PASS\r\n"
