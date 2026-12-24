/* SPDX-License-Identifier: GPL-2.0-only
 * Declared envelope finder, actual captured linear skb prefix only.
 * No lookup, queue, actual ICMP, transmit or route. */
.section .text,"ax",@progbits
.global net_ipv6_frag_rcv_prefix_inspect
.type net_ipv6_frag_rcv_prefix_inspect,@function
net_ipv6_frag_rcv_prefix_inspect:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $72,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    cmpq $6,%rbx
    jne 1f
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call eth_admit
    cmpl $-1,%eax
    je 1f
    addq $14,%r12
    subl $14,%eax
    movl %eax,40(%rsp)
    subq $14,%r13
    movq $0,0(%rsp)
    movl $0,8(%rsp)
    movb $0,12(%rsp)
    movl $44,4(%rsp)
    movq %r12,%rdi
    movl 40(%rsp),%esi
    leaq 16(%rsp),%rdx
    movl $10,%ecx
    movq %rsp,%r8
    movl $13,%r9d
    call ipv6_find_hdr_datagram
    cmpl $44,%eax
    jne 1f
    movw 16(%rsp),%ax
    movw %ax,32(%rsp)
    movl 0(%rbp),%eax
    movl %eax,34(%rsp)
    movw 4(%rbp),%ax
    movw %ax,38(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    leaq 32(%rsp),%r8
    movl $8,%r9d
    call linux_ipv6_frag_rcv_prefix
    jmp 2f
1:
    movl $-22,%eax
2:
    addq $72,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_frag_rcv_prefix_inspect,.-net_ipv6_frag_rcv_prefix_inspect
.section .note.GNU-stack,"",@progbits
