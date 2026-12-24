/* SPDX-License-Identifier: GPL-2.0-only
 * Non-HIA SysV view adapter: sequence incumbent admission and native
 * IPv6 extension traversal. No protocol policy or packet writes here.
 * Caller supplies stable, non-overlapping frame, reply and empty state.
 * Return UINT32_MAX-1 on admission refusal; otherwise parser result is
 * IPv6-relative offset/-1. The 3 output bytes are inspection metadata,
 * not a packet to transmit. No forwarding or reassembly.
 */
.section .text,"ax",@progbits
.global net_ipv6_exthdr_inspect
.type net_ipv6_exthdr_inspect,@function
net_ipv6_exthdr_inspect:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    call eth_admit
    cmpl $-1,%eax
    jne 1f
    movl $-2,%eax
    jmp 2f
1:
    leaq 14(%r12),%rdi
    movl %eax,%esi
    subq $14,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_exthdr_datagram
2:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_exthdr_inspect,.-net_ipv6_exthdr_inspect
.section .note.GNU-stack,"",@progbits
