/* SPDX-License-Identifier: GPL-2.0-only
 * SOURCE-ONLY NON-HIA fixture call adapter. No default fixture selects this file.
 * Include once in a new 64-bit fixture that supplies DMA, tcp_state[640],
 * rt_timer[160], and the saved rt_submission[16]. No storage is defined here.
 *
 * Input: RDI = operation (1 TX_DONE, 2 ACK, 3 POLL); R15 = output slot [0,16).
 * Entry RSP must be 8 mod 16. IF-clear/sole-BSP/stable-memory and the bound
 * HIA entry's physical-isolation preconditions remain caller obligations.
 *
 * This adapter writes the command header before the HIA entry's guards:
 * timer[0,8) and timer[16,32). It never writes timer[8,16) or the owned suffix.
 * TX_DONE copies the ticket saved before actual DMA submission; other ops
 * leave both ticket words zero. The HIA callee can modify its declared state.
 *
 * Exactly one HIA CALL on an admitted path; no external sample, retry or sleep.
 * RAX is returned as a complete u64. A caller must classify clock sentinels
 * before treating a zero-extended result as the original TCP u32 status.
 * No old rt_record/rt_calls telemetry is emitted or updated by this adapter.
 */
.section .text,"ax",@progbits
.code64
.global rt_call_bound
.type rt_call_bound,@function
rt_call_bound:
    cmpq $1,%rdi
    jb .Lrt_call_bound_refuse
    cmpq $3,%rdi
    ja .Lrt_call_bound_refuse
    cmpq $16,%r15
    jae .Lrt_call_bound_refuse
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,rt_timer(%rip)
    movq $0,rt_timer+16(%rip)
    movq $0,rt_timer+24(%rip)
    cmpq $1,%rdi
    jne .Lrt_call_bound_ready
    movq rt_submission(%rip),%rax
    movq %rax,rt_timer+16(%rip)
    movq rt_submission+8(%rip),%rax
    movq %rax,rt_timer+24(%rip)
.Lrt_call_bound_ready:
    leaq tcp_state(%rip),%rdi
    movl $640,%esi
    movq %r15,%rdx
    shlq $11,%rdx
    addq $(DMA+0xa000),%rdx
    movl $2048,%ecx
    leaq rt_timer(%rip),%r8
    movl $160,%r9d
    call native_tcp6_retransmit_clock_sample_bound
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.Lrt_call_bound_refuse:
    movq $-1,%rax
    ret
.size rt_call_bound,.-rt_call_bound
.section .note.GNU-stack,"",@progbits
