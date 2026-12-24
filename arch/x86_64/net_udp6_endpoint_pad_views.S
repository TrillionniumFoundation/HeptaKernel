/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in local direct, strict atomic, or padding-only UDP receiver.
 * Original direct owner remains unchanged; padding-only payload stage gets
 * distinct validated offset and destination port. No TX/socket.
 */
.section .text,"ax",@progbits
.global net_udp6_endpoint_receive_pad_enabled
.type net_udp6_endpoint_receive_pad_enabled,@function
net_udp6_endpoint_receive_pad_enabled:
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
    call net_ipv6_pad_input_view
    cmpl $-1,%eax
    je 2f
    cmpl $-2,%eax
    je 2f
    cmpb $0,7(%rsp)
    je 4f
    cmpb $1,7(%rsp)
    je 4f
    cmpb $4,7(%rsp)
    jne 2f
    movq %r12,%rdi
    movq %r13,%rsi
    movq %rsp,%rdx
    movl $12,%ecx
    movq %r14,%r8
    movq %r15,%r9
    call udp6_pad_endpoint_route
    testl %eax,%eax
    jne 3f
    movl 0(%rsp),%eax
    movq %r12,%rdi
    movq %r13,%rsi
    leaq (%r14,%rax),%rdx
    movl $5968,%ecx
    leaq 4(%rsp),%r8
    movl $4,%r9d
    call net_udp6_fifo_pad_receive
    jmp 3f
4:
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call net_udp6_endpoint_receive_atomic_enabled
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
.size net_udp6_endpoint_receive_pad_enabled,.-net_udp6_endpoint_receive_pad_enabled
.section .note.GNU-stack,"",@progbits
