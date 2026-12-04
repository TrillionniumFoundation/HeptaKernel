/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA SysV view adapter. Core v8 has no buffer subview opcode.
 * All packet policy is in native Core: eth_admit, ipv6_reply, eth_finish.
 * The caller supplies stable, disjoint valid frame/output extents and an
 * empty third buffer. Admission establishes >=62-byte frame/output views.
 * This adapter adjusts only the fixed Ethernet payload origin and lengths.
 */
.section .text,"ax",@progbits
.global net_ipv6_echo
.type net_ipv6_echo,@function
net_ipv6_echo:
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
    je 1f
    leaq 14(%r12),%rdi
    leaq -14(%r13),%rsi
    leaq 14(%r14),%rdx
    leaq -14(%r15),%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_reply
    cmpl $-1,%eax
    je 1f
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call eth_finish
1:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_echo,.-net_ipv6_echo
.section .note.GNU-stack,"",@progbits
