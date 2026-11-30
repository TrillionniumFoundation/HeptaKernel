/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only bounded UP IRQ-to-task dispatch, not the production scheduler. */
.section .text.boot,"ax",@progbits
guest_sched_irq_tail64:
    /* Entered only after the base handler has verified the real IRQ0 frame
     * and acknowledged the PIC. Save all additional SysV volatile GPRs. */
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    movq %rsp, %r12
    andq $-16, %rsp
    incb guest_sched_request(%rip)
    leaq guest_sched_request(%rip), %rdi
    movl $5, %esi
    /* Pinned entry ABI requires two mutable extents; this selector never
     * reads or writes these disjoint zero-length placeholders. */
    leaq guest_sched_placeholder(%rip), %rdx
    xorl %ecx, %ecx
    leaq guest_sched_placeholder+1(%rip), %r8
    xorl %r9d, %r9d
    call guest_pit_dispatch_f0
    movq %r12, %rsp
    /* Nine saved registers here, then base handler's saved RAX. */
    cmpl $1, %eax
    je 1f
    cmpl $2, %eax
    jne guest_sched_missing64
    leaq guest_sched_task_b64(%rip), %rax
    jmp 2f
1:  leaq guest_sched_task_a64(%rip), %rax
2:
#ifndef HEPTAKERNEL_TEST_PIT_SUPPRESS_DISPATCH
    movq %rax, guest_sched_target(%rip)
    leaq guest_sched_after_iret64(%rip), %rax
    movq %rax, 80(%rsp)
#endif
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rax
    iretq

guest_sched_after_iret64:
    cli
    movq %rsp, guest_sched_idle_rsp(%rip)
    jmp *guest_sched_target(%rip)

guest_sched_task_a64:
    cmpb $2, guest_sched_request(%rip)
    jne guest_sched_wrong64
    cmpb $1, guest_sched_request+1(%rip)
    jne guest_sched_wrong64
#ifndef HEPTAKERNEL_TEST_PIT_SUPPRESS_STACK
    leaq guest_sched_a_top(%rip), %rsp
#endif
    leaq guest_sched_a_stack(%rip), %rdi
    leaq guest_sched_a_top(%rip), %rsi
    call guest_sched_stack_check64
    movb $2, guest_sched_request+1(%rip)
    movb $1, guest_sched_order+1(%rip)
    jmp guest_sched_task_done64

guest_sched_task_b64:
    cmpb $1, guest_sched_request(%rip)
    jne guest_sched_wrong64
    cmpb $1, guest_sched_request+2(%rip)
    jne guest_sched_wrong64
#ifndef HEPTAKERNEL_TEST_PIT_SUPPRESS_STACK
    leaq guest_sched_b_top(%rip), %rsp
#endif
    leaq guest_sched_b_stack(%rip), %rdi
    leaq guest_sched_b_top(%rip), %rsi
    call guest_sched_stack_check64
    movb $2, guest_sched_request+2(%rip)
    movb $2, guest_sched_order(%rip)

guest_sched_task_done64:
    incq guest_sched_dispatched(%rip)
    movq guest_sched_idle_rsp(%rip), %rsp
    jmp guest_pit_resume64

guest_sched_stack_check64:
    leaq -8(%rsi), %rdx
    cmpq %rdx, %rsp
    jne guest_sched_bad_stack64
    /* The CALL's actual saved return word is on the selected task stack. */
    movabsq $0x51ca1e51ca1e51ca, %rax
    cmpq %rax, (%rdi)
    jne guest_sched_bad_stack64
    ret

guest_sched_missing64:
    leaq guest_sched_no_dispatch(%rip), %rsi
    jmp guest_pit_refuse64
guest_sched_wrong64:
    leaq guest_sched_bad_order(%rip), %rsi
    jmp guest_pit_refuse64
guest_sched_bad_stack64:
    leaq guest_sched_bad_stack(%rip), %rsi
    jmp guest_pit_refuse64

.section .rodata.boot,"a",@progbits
guest_sched_pass:        .asciz "HIA PIT TASK DISPATCH B THEN A PASS\r\n"
guest_sched_no_dispatch: .asciz "HIA PIT TASK DISPATCH HANDOFF REFUSED\r\n"
guest_sched_bad_order:   .asciz "HIA PIT TASK DISPATCH WRONG ORDER REFUSED\r\n"
guest_sched_bad_stack:   .asciz "HIA PIT TASK DISPATCH WRONG STACK REFUSED\r\n"

.section .bss.boot,"aw",@nobits
.balign 8
guest_sched_idle_rsp: .skip 8
guest_sched_dispatched: .skip 8
guest_sched_target: .skip 8
/* tick, A state, B state, A deadline, B deadline */
guest_sched_request: .skip 5
guest_sched_order: .skip 2
guest_sched_placeholder: .skip 2
.balign 16
guest_sched_a_stack: .skip 4096
guest_sched_a_top:
guest_sched_b_stack: .skip 4096
guest_sched_b_top:
