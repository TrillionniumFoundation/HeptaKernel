/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI/lifetime adapter and byte observer. The native owner decides all
 * TCP transitions and packet contents. Status zero means no TX descriptor.
 * The old polling observer represents both no-output statuses as an RX drop;
 * port E8 retains the original status and the complete guarded owner record.
 */
#ifndef NET_TCP6_ISS
#define NET_TCP6_ISS 0xfffffff0
#endif
.section .text,"ax",@progbits
.code64
.global net_tcp6_entry
.type net_tcp6_entry,@function
net_tcp6_entry:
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
    cmpl $0,tcp_initialized(%rip)
    jne 1f
    movl $NET_TCP6_ISS,tcp_state+8(%rip)
    xorl %edi,%edi
    xorl %esi,%esi
    movq %r14,%rdx
    movq %r15,%rcx
    leaq tcp_state(%rip),%r8
    movl $640,%r9d
    call net_tcp6_owner
    movl %eax,%ebx
    call tcp_record
    movl $1,tcp_initialized(%rip)
1:
    movq %r12,%rdi
    movq %r13,%rsi
    movq %r14,%rdx
    movq %r15,%rcx
    leaq tcp_state(%rip),%r8
    movl $640,%r9d
    call net_tcp6_owner
    movl %eax,%ebx
    call tcp_record
    movl %ebx,%eax
    testl %eax,%eax
    jnz 2f
    movl $-1,%eax
2:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size net_tcp6_entry,.-net_tcp6_entry
tcp_record:
    movl %ebx,%eax
    movl $4,%ecx
1:
    outb %al,$0xe8
    shrl $8,%eax
    loop 1b
    leaq tcp_guard_before(%rip),%rsi
    movl $672,%ecx
2:
    lodsb
    outb %al,$0xe8
    loop 2b
    ret
.section .data,"aw",@progbits
.balign 16
tcp_guard_before:
    .quad 0x9696969696969696,0x9696969696969696
.global tcp_state
tcp_state:
    .zero 640
tcp_guard_after:
    .quad 0x6969696969696969,0x6969696969696969
.section .bss,"aw",@nobits
.balign 4
tcp_initialized:
    .zero 4
.section .note.GNU-stack,"",@progbits
