/* SPDX-License-Identifier: GPL-2.0-only
 * Diagnostic only. Existing Ethernet admission establishes envelope;
 * this helper receives actual capture skb length, including padding,
 * not a production trimmed IPv6 skb. No route/reassembly or TX.
 */
.section .text,"ax",@progbits
.global net_ipv6_frag_truncated_inspect
.type net_ipv6_frag_truncated_inspect,@function
net_ipv6_frag_truncated_inspect:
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
    movl $-22,%eax
    jmp 2f
1:
    leaq 14(%r12),%rdi
    leaq -14(%r13),%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6frag_truncated_datagram
2:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_frag_truncated_inspect,.-net_ipv6_frag_truncated_inspect
.section .note.GNU-stack,"",@progbits
