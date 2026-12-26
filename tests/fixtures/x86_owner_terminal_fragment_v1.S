/* SPDX-License-Identifier: GPL-2.0-only
 * Additive fixed-BSP terminal fixture. No task stack is freed or reused.
 * These paths are reached from a task loop after the final actual IRET.
 */
.section .text.owner_terminal,"ax",@progbits
.code64
.balign 16
.global owner_terminal_task0,owner_terminal_task1
owner_terminal_task0:
    cli
    movq $0,owner_terminal_origin_task(%rip)
    movq %rsp,owner_terminal_origin_rsp(%rip)
    jmp owner_terminal_switch
owner_terminal_task1:
    cli
    movq $1,owner_terminal_origin_task(%rip)
    movq %rsp,owner_terminal_origin_rsp(%rip)
    jmp owner_terminal_switch

/* No CALL, PUSH or retained return address crosses this stack boundary. */
.global owner_terminal_switch,owner_terminal_control_entry
owner_terminal_switch:
    leaq owner_terminal_control_stack_top(%rip),%rsp
    jmp owner_terminal_control_entry
owner_terminal_control_entry:
    cli
    cld
    movq %rsp,owner_terminal_entry_rsp(%rip)
    movq $2,owner_terminal_stage(%rip)
    movabsq $0x123456780badcafe,%rax
    movq %rax,owner_terminal_control_stack(%rip)
    movabsq $0x87654321c001d00d,%rax
    movq %rax,owner_terminal_control_stack_top(%rip)
    cmpq $1,owner_terminal_requested(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_lease_phase(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_lease_held(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_epoch(%rip)
    jne owner_terminal_failure
    cmpq $8,active_task(%rip)
    jne owner_terminal_failure
    cmpq $8,actual_switches(%rip)
    jne owner_terminal_failure
    cmpq $8,interrupt_count(%rip)
    jne owner_terminal_failure
    cmpq $8,captured_frames(%rip)
    jne owner_terminal_failure
    cmpq $8,native_owner_publications(%rip)
    jne owner_terminal_failure
    cmpq $0,owner_terminal_origin_task(%rip)
    jne owner_terminal_failure
    leaq task0_stack_top(%rip),%rax
    cmpq %rax,owner_terminal_origin_rsp(%rip)
    jne owner_terminal_failure
    cmpq $0,task0_frame(%rip)
    jne owner_terminal_failure
    leaq task1_stack_top-160(%rip),%rax
    cmpq %rax,task1_frame(%rip)
    jne owner_terminal_failure
    cmpq $0,task0_progress(%rip)
    je owner_terminal_failure
    cmpq $0,task1_progress(%rip)
    je owner_terminal_failure
    movq active_task(%rip),%rax
    movq %rax,owner_terminal_generation(%rip)
    movq task0_progress(%rip),%rax
    movq %rax,owner_terminal_progress0(%rip)
    movq task1_progress(%rip),%rax
    movq %rax,owner_terminal_progress1(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_epoch_before(%rip)

    /* Capture both entire task allocations before the first terminal call. */
    leaq task0_stack(%rip),%rsi
    leaq owner_terminal_task0_before(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq task1_stack(%rip),%rsi
    leaq owner_terminal_task1_before(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq owner_registration(%rip),%rsi
    leaq owner_terminal_registration_before(%rip),%rdi
    movl $10,%ecx
    rep movsq
    leaq task0_frame(%rip),%rsi
    leaq owner_terminal_triad_before(%rip),%rdi
    movl $3,%ecx
    rep movsq

    /* Detach every continuation route in this closed one-BSP fixture.
     * Unexpected exceptions enter a nonreturning quarantine on the current
     * control stack. No old IRQ callback or saved task frame can be selected. */
    leaq owner_terminal_failure(%rip),%rax
    movq %rax,irq_dispatch_slot(%rip)
    leaq idt(%rip),%rdi
    movl $256,%ecx
owner_terminal_idt_loop:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    addq $16,%rdi
    loop owner_terminal_idt_loop

    leaq owner_terminal_context_before(%rip),%rdi
    call owner_terminal_observe_context
    /* The HIA predicate performs the full live quiescence admission. */
.global owner_terminal_quiet_before_call,owner_terminal_quiet_before_return
owner_terminal_quiet_before_call:
    call hia_owner_terminal_quiet
owner_terminal_quiet_before_return:
    movq %rax,owner_terminal_quiet_before_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    movq $3,owner_terminal_stage(%rip)
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    movl $1,%edx
.global owner_terminal_release_call,owner_terminal_release_return
owner_terminal_release_call:
    call hia_owner_lease_step
owner_terminal_release_return:
    movq %rax,owner_terminal_release_result(%rip)
    cmpq $4,%rax
    jne owner_terminal_failure
    cmpq $4,owner_epoch(%rip)
    jne owner_terminal_failure
    movq $4,owner_terminal_stage(%rip)

    /* A real stale replay must refuse; never reset or repair the epoch. */
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    movl $1,%edx
.global owner_terminal_stale_call,owner_terminal_stale_return
owner_terminal_stale_call:
    call hia_owner_lease_step
owner_terminal_stale_return:
    movq %rax,owner_terminal_stale_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    cmpq $4,owner_epoch(%rip)
    jne owner_terminal_failure
    movq $5,owner_terminal_stage(%rip)
.global owner_terminal_quiet_after_call,owner_terminal_quiet_after_return
owner_terminal_quiet_after_call:
    call hia_owner_terminal_quiet
owner_terminal_quiet_after_return:
    movq %rax,owner_terminal_quiet_after_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    leaq owner_terminal_context_after(%rip),%rdi
    call owner_terminal_observe_context

    /* Snapshot exact post-call bytes; the independent reader compares them. */
    leaq task0_stack(%rip),%rsi
    leaq owner_terminal_task0_after(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq task1_stack(%rip),%rsi
    leaq owner_terminal_task1_after(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq owner_registration(%rip),%rsi
    leaq owner_terminal_registration_after(%rip),%rdi
    movl $10,%ecx
    rep movsq
    leaq task0_frame(%rip),%rsi
    leaq owner_terminal_triad_after(%rip),%rdi
    movl $3,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_epoch_after(%rip)
    movl $4096,%ecx
owner_terminal_settle:
    pause
    loop owner_terminal_settle
    movq active_task(%rip),%rax
    movq %rax,owner_terminal_generation_after(%rip)
    cmpq $8,%rax
    jne owner_terminal_failure
    movq task0_progress(%rip),%rax
    cmpq %rax,owner_terminal_progress0(%rip)
    jne owner_terminal_failure
    movq task1_progress(%rip),%rax
    cmpq %rax,owner_terminal_progress1(%rip)
    jne owner_terminal_failure
    movq $6,owner_terminal_stage(%rip)
    /* An explicit branch makes this final boundary a distinct TCG TB. */
    jmp owner_terminal_done
.global owner_terminal_done,owner_terminal_halt
owner_terminal_done:
    cli
    movb $'T',%al
    outb %al,$0xe9
owner_terminal_halt:
    hlt
    jmp owner_terminal_halt
.global owner_terminal_failure,owner_terminal_failure_halt
owner_terminal_failure:
    cli
    movq $1,owner_terminal_fault(%rip)
    movb $'F',%al
    outb %al,$0xe9
owner_terminal_failure_halt:
    hlt
    jmp owner_terminal_failure_halt

/* Independent assembly observer only; this does not implement admission. */
owner_terminal_observe_context:
    pushfq
    popq %rax
    movq %rax,0(%rdi)
    movl $27,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,8(%rdi)
    movabsq $0xfee00000,%rsi
    movl 0x20(%rsi),%eax
    movq %rax,16(%rdi)
    movl 0xf0(%rsi),%eax
    movq %rax,24(%rdi)
    movl 0x80(%rsi),%eax
    movq %rax,32(%rdi)
    movl 0x320(%rsi),%eax
    movq %rax,40(%rdi)
    movl 0x380(%rsi),%eax
    movq %rax,48(%rdi)
    movl 0x390(%rsi),%eax
    movq %rax,56(%rdi)
    xorl %ecx,%ecx
owner_terminal_context_loop:
    movq %rcx,%rdx
    shlq $4,%rdx
    movl 0x100(%rsi,%rdx),%eax
    movq %rax,64(%rdi,%rcx,8)
    movl 0x200(%rsi,%rdx),%eax
    movq %rax,128(%rdi,%rcx,8)
    incq %rcx
    cmpq $8,%rcx
    jb owner_terminal_context_loop
    xorl %eax,%eax
    inb $0x21,%al
    movq %rax,192(%rdi)
    inb $0xa1,%al
    movq %rax,200(%rdi)
    ret

.section .bss.owner_terminal,"aw",@nobits
.balign 16
owner_terminal_control_stack: .skip 65536
owner_terminal_control_stack_top: .skip 16
.balign 8
owner_terminal_requested: .skip 8
owner_terminal_stage: .skip 8
owner_terminal_origin_task: .skip 8
owner_terminal_origin_rsp: .skip 8
owner_terminal_entry_rsp: .skip 8
owner_terminal_generation: .skip 8
owner_terminal_generation_after: .skip 8
owner_terminal_progress0: .skip 8
owner_terminal_progress1: .skip 8
owner_terminal_epoch_before: .skip 8
owner_terminal_epoch_after: .skip 8
owner_terminal_quiet_before_result: .skip 8
owner_terminal_release_result: .skip 8
owner_terminal_stale_result: .skip 8
owner_terminal_quiet_after_result: .skip 8
owner_terminal_fault: .skip 8
owner_terminal_registration_before: .skip 80
owner_terminal_registration_after: .skip 80
owner_terminal_triad_before: .skip 24
owner_terminal_triad_after: .skip 24
owner_terminal_context_before: .skip 208
owner_terminal_context_after: .skip 208
.balign 16
owner_terminal_task0_before: .skip 16392
.balign 16
owner_terminal_task1_before: .skip 16392
.balign 16
owner_terminal_task0_after: .skip 16392
.balign 16
owner_terminal_task1_after: .skip 16392
