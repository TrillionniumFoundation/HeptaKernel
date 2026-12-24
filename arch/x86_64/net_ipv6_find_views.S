/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in view sequencing, no TX. Existing admission gets its original
 * empty third extent; the separate 13-byte control is owned by find_hdr.
 */
.section .text,"ax",@progbits
.global net_ipv6_find_inspect
.type net_ipv6_find_inspect,@function
net_ipv6_find_inspect:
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
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call eth_admit
    cmpl $-1,%eax
    jne 1f
    movl $-22,%eax
    jmp 2f
1:
    leaq 14(%r12),%rdi
    movl %eax,%esi
    subq $14,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    movq %rbp,%r8
    movq %rbx,%r9
    call ipv6_find_hdr_datagram
2:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_ipv6_find_inspect,.-net_ipv6_find_inspect
.section .note.GNU-stack,"",@progbits
