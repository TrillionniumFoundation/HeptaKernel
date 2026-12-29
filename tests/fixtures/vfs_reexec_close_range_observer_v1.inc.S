/* SPDX-License-Identifier: GPL-2.0-only
 * Transport-only observer: HIA owns every range decision and state mutation.
 * E records saved128 + full canonical9024; F adds phase, code and reply96.
 */
gopen_reexec_range_v1:
    cld
    leaq gopen_saved(%rip), %rsi
    leaq reexec_range_before(%rip), %rdi
    movl $16, %ecx
    rep movsq
    leaq gopen_state(%rip), %rsi
    leaq reexec_range_before+128(%rip), %rdi
    movl $1128, %ecx
    rep movsq
    movb $'E', %al
    leaq reexec_range_before(%rip), %rdi
    movl $9152, %esi
    call gopen_capture_emit
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq reexec_range_reply(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call native_vfs_close_range_syscalls
    movl %eax, %eax
    movq %rax, reexec_range_after+8(%rip)
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, reexec_range_after(%rip)
    leaq gopen_saved(%rip), %rsi
    leaq reexec_range_after+16(%rip), %rdi
    movl $16, %ecx
    rep movsq
    leaq reexec_range_reply(%rip), %rsi
    leaq reexec_range_after+144(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq gopen_state(%rip), %rsi
    leaq reexec_range_after+240(%rip), %rdi
    movl $1128, %ecx
    rep movsq
    movb $'F', %al
    leaq reexec_range_after(%rip), %rdi
    movl $9264, %esi
    call gopen_capture_emit
    cmpq $0, reexec_range_after+8(%rip)
    jne gopen_internal
    movq reexec_range_reply(%rip), %rax
    jmp gopen_dispatch_return
.pushsection .data.boot,"aw",@progbits
.balign 16
reexec_range_before: .zero 9152
.balign 16
reexec_range_after: .zero 9264
.balign 16
reexec_range_reply: .zero 96
.popsection
