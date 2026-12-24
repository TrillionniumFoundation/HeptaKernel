/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA view adapter: actual strict atomic UDP validator then exclusive
 * HIA bounded atomic single-slot copy. No send, socket, or route mutation.
 */
.section .text,"ax",@progbits
.global net_udp6_atomic_owned_receive
.type net_udp6_atomic_owned_receive,@function
net_udp6_atomic_owned_receive:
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
    cmpq $4,%rbx
    jne 1f
    movl 0(%rbp),%eax
    movl %eax,2048(%rsp)
    movq %rsp,%rdx
    movl $2048,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call net_ipv6_atomic_input_view
    cmpl $-1,%eax
    je 2f
    cmpl $-2,%eax
    je 2f
    cmpb $1,7(%rsp)
    jne 2f
    movl %eax,2052(%rsp)
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    leaq 2048(%rsp),%r8
    movl $8,%r9d
    call udp6_atomic_owned_publish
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
.size net_udp6_atomic_owned_receive,.-net_udp6_atomic_owned_receive
.section .note.GNU-stack,"",@progbits
