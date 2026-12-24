/* SPDX-License-Identifier: GPL-2.0-only
 * Pure diagnostic actual Ethernet admitted fragment view. Find header
 * with prior native ipv6_find_hdr, stage scalar request using HIA,
 * call exact original-C-qualified pre-insert gate. Caller supplies
 * only synthetic queue length/flags; no actual queue is modified.
 */
.section .text,"ax",@progbits
.global net_ip6_frag_preinsert_inspect
.type net_ip6_frag_preinsert_inspect,@function
net_ip6_frag_preinsert_inspect:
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
    cmpq $3,%rbx
    jne 1f
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call eth_admit
    cmpl $-1,%eax
    je 1f
    addq $14,%r12
    movl %eax,%r13d
    subq $14,%r13
    movq $0,0(%rsp)
    movl $0,8(%rsp)
    movb $0,12(%rsp)
    movl $44,4(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    leaq 16(%rsp),%rdx
    movl $10,%ecx
    movq %rsp,%r8
    movl $13,%r9d
    call ipv6_find_hdr_datagram
    cmpl $44,%eax
    jne 1f
    movl 16(%rsp),%eax
    movl %eax,32(%rsp)
    movzwl 0(%rbp),%eax
    movw %ax,36(%rsp)
    movb 2(%rbp),%al
    movb %al,38(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    leaq 48(%rsp),%rdx
    movl $11,%ecx
    leaq 32(%rsp),%r8
    movl $7,%r9d
    call ip6_frag_preinsert_request
    testl %eax,%eax
    jne 1f
    leaq 48(%rsp),%rdi
    movl $11,%esi
    movq %r14,%rdx
    movq %r15,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call linux_ip6_frag_queue_preinsert
    jmp 2f
1:
    movl $-74,%eax
2:
    addq $72,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ip6_frag_preinsert_inspect,.-net_ip6_frag_preinsert_inspect
.section .note.GNU-stack,"",@progbits
