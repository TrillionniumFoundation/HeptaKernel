/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA fixed borrowed-view adapter. Actual original direct UDP
 * validator precedes native port selection. Selected FIFO owns all
 * staged state updates; no transmission or route installation.
 */
.section .text,"ax",@progbits
.global net_udp6_endpoint_receive
.type net_udp6_endpoint_receive,@function
net_udp6_endpoint_receive:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $2072,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    testq %rbx,%rbx
    jne 1f
    movq %rsp,%rdx
    movl $2048,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call net_ipv6_ext_dispatch
    cmpl $-1,%eax
    je 2f
    cmpl $-2,%eax
    je 2f
    cmpb $0,7(%rsp)
    jne 2f
    movq %r12,%rdi
    movq %r13,%rsi
    movq %rsp,%rdx
    movl $12,%ecx
    movq %r14,%r8
    movq %r15,%r9
    call udp6_endpoint_route
    testl %eax,%eax
    jne 3f
    movl 0(%rsp),%eax
    movq %r12,%rdi
    movq %r13,%rsi
    leaq (%r14,%rax),%rdx
    movl $5968,%ecx
    leaq 4(%rsp),%r8
    movl $4,%r9d
    call net_udp6_fifo_receive
    jmp 3f
1:
    movl $-22,%eax
    jmp 3f
2:
    movl $-74,%eax
3:
    addq $2072,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_udp6_endpoint_receive,.-net_udp6_endpoint_receive

.global net_udp6_endpoint_take
.type net_udp6_endpoint_take,@function
net_udp6_endpoint_take:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $24,%rsp
    movq %rdi,%r12
    movq %rsi,%r13
    movq %rdx,%r14
    movq %rcx,%r15
    movq %r8,%rbp
    movq %r9,%rbx
    movq %rsp,%rdx
    movl $12,%ecx
    call udp6_endpoint_take_select
    testl %eax,%eax
    jne 4f
    movl 0(%rsp),%eax
    leaq 4(%rsp),%rdi
    movl $4,%esi
    movq %r14,%rdx
    movq %r15,%rcx
    leaq (%rbp,%rax),%r8
    movl $5968,%r9d
    call net_udp6_fifo_take
4:
    addq $24,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_udp6_endpoint_take,.-net_udp6_endpoint_take
.section .note.GNU-stack,"",@progbits
