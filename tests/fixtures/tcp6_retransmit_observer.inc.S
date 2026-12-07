/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and independent observations. Never writes the owned
 * timer suffix. Saved tickets come from HIA before real DMA submission. */
.section .text,"ax",@progbits
.code64
rt_sleep:
    subq $8,%rsp
    incq clock_wait_attempts(%rip)
    movq clock_wait_attempts(%rip),%r10
    SAVE_GPRS
    call clock_emit_wait
rt_wait_halt:
    sti
    hlt
rt_wait_resume:
    cli
    incq wakeups(%rip)
    CHECK_GPRS
    addq $8,%rsp
    ret
rt_call:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,rt_operation(%rip)
rt_read_time:
    movq rt_operation(%rip),%rdi
    addq $16,%rdi
    call clock_sample
    cmpq $-16,%rax
    jne rt_time_returned
    call rt_sleep
    jmp rt_read_time
rt_time_returned:
    cmpq $-1,%rax
    je fail64
    movq %rax,rt_timer+8(%rip)
    movq rt_operation(%rip),%rax
    movq %rax,rt_timer(%rip)
    movq $0,rt_timer+16(%rip)
    movq $0,rt_timer+24(%rip)
    cmpq $1,%rax
    jne rt_command_ready
    movq rt_submission(%rip),%rax
    movq %rax,rt_timer+16(%rip)
    movq rt_submission+8(%rip),%rax
    movq %rax,rt_timer+24(%rip)
rt_command_ready:
    incq rt_calls(%rip)
    movq rt_calls(%rip),%rax
    movq %rax,rt_record(%rip)
    movq %r15,rt_record+16(%rip)
    movl $MMIO,%ebx
    movl 0x3810(%rbx),%eax
    movq %rax,rt_record+24(%rip)
    movl 0x3818(%rbx),%eax
    movq %rax,rt_record+32(%rip)
    movq %r15,%rdx
    shlq $4,%rdx
    movl DMA+0x1008(%rdx),%eax
    movq %rax,rt_record+40(%rip)
    movl DMA+0x100c(%rdx),%eax
    movq %rax,rt_record+48(%rip)
    movq rt_completed_tx(%rip),%rax
    movq %rax,rt_record+56(%rip)
    leaq tcp_state(%rip),%rsi
    leaq rt_record+64(%rip),%rdi
    movl $80,%ecx
    rep movsq
    leaq rt_timer(%rip),%rsi
    leaq rt_record+704(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq tcp_state(%rip),%rdi
    movl $640,%esi
    movq %r15,%rdx
    shlq $11,%rdx
    addq $(DMA+0xa000),%rdx
    movl $2048,%ecx
    leaq rt_timer(%rip),%r8
    movl $160,%r9d
    call native_tcp6_retransmit
    movl %eax,%r12d
    movq %r12,rt_record+8(%rip)
    leaq rt_timer(%rip),%rsi
    leaq rt_record+864(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq rt_record(%rip),%rsi
    movl $1024,%ecx
    movw $0xef,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    testl %r12d,%r12d
    jz 3f
    cmpl $-1,%r12d
    je 3f
    cmpl $586,%r12d
    ja fail64
    movq %r15,%rsi
    shlq $11,%rsi
    addq $(DMA+0xa000),%rsi
    movl %r12d,%ecx
2:  lodsb
    outb %al,%dx
    loop 2b
3:  movl %r12d,%eax
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.section .data,"aw",@progbits
.balign 16
rt_guard_before: .quad 0x9696969696969696,0x9696969696969696
rt_timer: .zero 160
rt_guard_after: .quad 0x6969696969696969,0x6969696969696969
.section .bss,"aw",@nobits
.balign 16
rt_submission: .skip 16
rt_operation: .skip 8
rt_has_rx: .skip 8
rt_calls: .skip 8
rt_completed_tx: .skip 8
rt_record: .skip 1024
.section .note.GNU-stack,"",@progbits
