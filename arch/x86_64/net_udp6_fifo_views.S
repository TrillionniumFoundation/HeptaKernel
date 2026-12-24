/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA fixed staging/view sequencing. HIA select/commit own all FIFO
 * policy; the prior native exclusive mailbox performs actual staged
 * publish/take. Exclusive owner must supply disjoint valid extents.
 */
.section .text,"ax",@progbits
.global net_udp6_fifo_receive
.type net_udp6_fifo_receive,@function
net_udp6_fifo_receive:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $3000,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    cmpq $4,%rbx
    jne 1f
    movq %rsp,%rdi
    movl $372,%ecx
    xorl %eax,%eax
    rep stosq
    movb $0,2976(%rsp)
    movl 0(%rbp),%eax
    movl %eax,2977(%rsp)
    leaq 2976(%rsp),%rdi
    movl $5,%esi
    movq %rsp,%rdx
    movl $2969,%ecx
    movq %r14,%r8
    movq %r15,%r9
    call udp6_fifo_select
    testl %eax,%eax
    jne 2f
    movq %r12,%rdi
    movq %r13,%rsi
    leaq 8(%rsp),%rdx
    movl $1488,%ecx
    leaq 4(%rsp),%r8
    movl $4,%r9d
    call net_udp6_owned_receive
    testl %eax,%eax
    js 2f
    movl %eax,2965(%rsp)
    movl 2977(%rsp),%eax
    movl %eax,2960(%rsp)
    movb $0,2964(%rsp)
    movq %rsp,%rdi
    movl $2969,%esi
    xorl %edx,%edx
    xorl %ecx,%ecx
    movq %r14,%r8
    movq %r15,%r9
    call udp6_fifo_commit
    jmp 2f
1:
    movl $-22,%eax
2:
    addq $3000,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_udp6_fifo_receive,.-net_udp6_fifo_receive

.global net_udp6_fifo_take
.type net_udp6_fifo_take,@function
net_udp6_fifo_take:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $3000,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    cmpq $4,%r13
    jne 3f
    movq %rsp,%rdi
    movl $372,%ecx
    xorl %eax,%eax
    rep stosq
    movb $1,2976(%rsp)
    movl 0(%r12),%eax
    movl %eax,2977(%rsp)
    leaq 2976(%rsp),%rdi
    movl $5,%esi
    movq %rsp,%rdx
    movl $2969,%ecx
    movq %rbp,%r8
    movq %rbx,%r9
    call udp6_fifo_select
    testl %eax,%eax
    jne 4f
    leaq 4(%rsp),%rdi
    movl $4,%esi
    leaq 1496(%rsp),%rdx
    movq %r15,%rcx
    cmpq $1464,%rcx
    jbe 5f
    movl $1464,%ecx
5:
    leaq 8(%rsp),%r8
    movl $1488,%r9d
    call udp6_owned_take
    testl %eax,%eax
    js 4f
    movl %eax,2965(%rsp)
    movl 2977(%rsp),%eax
    movl %eax,2960(%rsp)
    movb $1,2964(%rsp)
    movq %rsp,%rdi
    movl $2969,%esi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call udp6_fifo_commit
    jmp 4f
3:
    movl $-22,%eax
4:
    addq $3000,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_udp6_fifo_take,.-net_udp6_fifo_take
.section .note.GNU-stack,"",@progbits
