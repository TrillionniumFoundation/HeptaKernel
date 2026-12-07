/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA test observer. Called only after native TX completion (if any),
 * native RX release, exact release checks and native repeated-release refusal.
 * The observer copies original results/registers/descriptors; it has no packet
 * producer, TCP transition, descriptor ownership action or syscall entry.
 * Record: eleven little-endian u64 words on port ED, 88 bytes per input.
 */
.section .text,"ax",@progbits
.code64
.global linux_peer_completed
linux_peer_completed:
    movq %r12,linux_peer_record(%rip)
    movq %r13,linux_peer_record+8(%rip)
    movq %r15,linux_peer_record+16(%rip)
    movq linux_peer_tx_result(%rip),%rax
    movq %rax,linux_peer_record+24(%rip)
    movq linux_peer_release_result(%rip),%rax
    movq %rax,linux_peer_record+32(%rip)
    movq %r13,%rax
    shlq $4,%rax
    movq 0x400008(%rax),%rax
    movq %rax,linux_peer_record+40(%rip)
    movl 0x2810(%rbx),%eax
    movq %rax,linux_peer_record+48(%rip)
    movl 0x2818(%rbx),%eax
    movq %rax,linux_peer_record+56(%rip)
    movl 0x3810(%rbx),%eax
    movq %rax,linux_peer_record+64(%rip)
    movl 0x3818(%rbx),%eax
    movq %rax,linux_peer_record+72(%rip)
    movzbl tcp_state+4(%rip),%eax
    movq %rax,linux_peer_record+80(%rip)
    leaq linux_peer_record(%rip),%rsi
    movl $88,%ecx
1:
    lodsb
    outb %al,$0xed
    loop 1b
    ret
.section .bss,"aw",@nobits
.balign 8
.global linux_peer_tx_result
linux_peer_tx_result: .skip 8
.global linux_peer_release_result
linux_peer_release_result: .skip 8
linux_peer_record: .skip 88
.section .note.GNU-stack,"",@progbits
