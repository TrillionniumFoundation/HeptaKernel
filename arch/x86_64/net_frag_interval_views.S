/* SPDX-License-Identifier: GPL-2.0-only
 * Pure diagnostic stage sequence. Prior actual frame preinsert returns
 * only scalar metadata. Synthetic run roster/secpath fixture is read
 * only. No actual interval insertion, queue, ICMP or other network send.
 */
.section .text,"ax",@progbits
.global net_frag_interval_inspect
.type net_frag_interval_inspect,@function
net_frag_interval_inspect:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $152,%rsp
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    cmpq $5,%rbx
    jb 1f
    cmpq $133,%rbx
    ja 1f
    movl $3,%r9d
    call net_ip6_frag_preinsert_inspect
    cmpl $-74,%eax
    je 4f
    movb $0,29(%r14)
    testl %eax,%eax
    jne 4f
    movq %r14,%rdi
    movl $20,%esi
    movq %rsp,%rdx
    movl $138,%ecx
    movq %rbp,%r8
    movq %rbx,%r9
    call frag_interval_request
    testl %eax,%eax
    jns 2f
    movb $2,29(%r14)
    jmp 4f
2:
    movb $1,29(%r14)
    movq %rsp,%rdi
    movl %eax,%esi
    leaq 20(%r14),%rdx
    leaq -20(%r15),%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call linux_inet_frag_interval
    jmp 4f
1:
    movl $-22,%eax
4:
    addq $152,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_frag_interval_inspect,.-net_frag_interval_inspect
.section .note.GNU-stack,"",@progbits
