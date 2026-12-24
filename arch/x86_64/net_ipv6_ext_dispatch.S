/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in NON-HIA SysV view sequencing, no TX or route mutation.
 * Calls incumbent admission, qualified IPv6 inspection, native metadata
 * gate, and only for class 0 unchanged direct UDP validator.
 * Caller supplies stable disjoint frame, reply and empty state.
 */
.section .text,"ax",@progbits
.global net_ipv6_ext_dispatch
.type net_ipv6_ext_dispatch,@function
net_ipv6_ext_dispatch:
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
    call eth_admit
    cmpl $-1,%eax
    jne 1f
    movl $-2,%eax
    jmp 4f
1:
    addq $14,%r12
    movl %eax,%r13d
    subq $14,%r13
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,0(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    leaq 4(%rsp),%rdx
    movl $3,%ecx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_exthdr_datagram
    movl %eax,0(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rsp,%r8
    movl $8,%r9d
    call ipv6_dispatch_gate
    movb %al,7(%rsp)
    testl %eax,%eax
    jne 2f
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_udp_input
    jmp 3f
2:
    movl $-1,%eax
3:
    movq 0(%rsp),%rdx
    movq %rdx,0(%r14)
4:
    addq $24,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_ext_dispatch,.-net_ipv6_ext_dispatch
.section .note.GNU-stack,"",@progbits
