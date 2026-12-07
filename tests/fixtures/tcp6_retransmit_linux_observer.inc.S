/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and read-only packet/descriptor observations.
 * HIA classifies the transmission. Its existing generation/UNA/NXT tuple is
 * saved before DMA, then supplied unchanged only after native DD admission.
 * No packet fields, timer policy, owner state or descriptor result are computed
 * by these observers. Port E4 records every TX, including stateless packets.
 */
.section .text,"ax",@progbits
.code64
linux_tx_prepare:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    leaq tcp_state(%rip),%rdi
    movl $640,%esi
    movq %r15,%rdx
    shlq $11,%rdx
    addq $(DMA+0xa000),%rdx
    movq %r14,%rcx
    leaq rt_timer(%rip),%r8
    movl $160,%r9d
    call native_tcp6_tx_select
    cmpl $1,%eax
    ja fail64
    movq %rax,linux_tx_tracked(%rip)
    movq %rax,linux_tx_record+32(%rip)
    movq $0,rt_submission(%rip)
    movq $0,rt_submission+8(%rip)
    testl %eax,%eax
    jz 1f
    movq rt_timer+112(%rip),%rax
    movq %rax,rt_submission(%rip)
    movq rt_timer+64(%rip),%rax
    movq %rax,rt_submission+8(%rip)
1:  movq $0x3658544c,linux_tx_record(%rip)
    movq rt_completed_tx(%rip),%rax
    incq %rax
    movq %rax,linux_tx_record+8(%rip)
    movq %r12,linux_tx_record+16(%rip)
    movq %r15,linux_tx_record+24(%rip)
    movq rt_submission(%rip),%rax
    movq %rax,linux_tx_record+40(%rip)
    movq rt_submission+8(%rip),%rax
    movq %rax,linux_tx_record+48(%rip)
    movq rt_has_rx(%rip),%rax
    movq %rax,linux_tx_record+96(%rip)
    movq %r14,linux_tx_record+104(%rip)
    movq rt_calls(%rip),%rax
    movq %rax,linux_tx_record+112(%rip)
    leaq tcp_state(%rip),%rsi
    leaq linux_tx_record+128(%rip),%rdi
    movl $80,%ecx
    rep movsq
    leaq rt_timer(%rip),%rsi
    leaq linux_tx_record+768(%rip),%rdi
    movl $20,%ecx
    rep movsq
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
linux_tx_complete:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movl $MMIO,%ebx
    movl 0x3810(%rbx),%eax
    movq %rax,linux_tx_record+56(%rip)
    movl 0x3818(%rbx),%eax
    movq %rax,linux_tx_record+64(%rip)
    movq %r15,%rdx
    shlq $4,%rdx
    movq DMA+0x1000(%rdx),%rax
    movq %rax,linux_tx_record+72(%rip)
    movl DMA+0x1008(%rdx),%eax
    movq %rax,linux_tx_record+80(%rip)
    movl DMA+0x100c(%rdx),%eax
    movq %rax,linux_tx_record+88(%rip)
    movq rt_calls(%rip),%rax
    movq %rax,linux_tx_record+120(%rip)
    leaq rt_timer(%rip),%rsi
    leaq linux_tx_record+928(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq linux_tx_record(%rip),%rsi
    movl $1088,%ecx
    movw $0xe4,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    movq %r15,%rsi
    shlq $11,%rsi
    addq $(DMA+0xa000),%rsi
    movq %r14,%rcx
2:  lodsb
    outb %al,%dx
    loop 2b
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.section .bss,"aw",@nobits
.balign 16
linux_tx_tracked: .skip 8
linux_tx_record: .skip 1088
.section .note.GNU-stack,"",@progbits
