/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in direct + strict immediate atomic UDP read-only view.
 * Actual original admission and native metadata classifier determine
 * candidate class. No extension-bearing packet is rewritten or emitted.
 */
.section .text,"ax",@progbits
.global net_ipv6_atomic_input_view
.type net_ipv6_atomic_input_view,@function
net_ipv6_atomic_input_view:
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
    call net_ipv6_ext_dispatch
    cmpl $-1,%eax
    jne 1f
    cmpb $1,7(%r14)
    jne 1f
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call eth_admit
    cmpl $-1,%eax
    je 1f
    leaq 14(%r12),%rdi
    movl %eax,%esi
    subq $14,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_atomic_udp_input
1:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_atomic_input_view,.-net_ipv6_atomic_input_view
.section .note.GNU-stack,"",@progbits
