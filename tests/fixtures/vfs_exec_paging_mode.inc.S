/* SPDX-License-Identifier: GPL-2.0-only
 * Independent phase-2 observer. Optional fixtures change the actual CPU mode;
 * the linked HIA publisher alone decides whether publication is admissible.
 * No observed value is an input to the native transaction or syscall result.
 * Restore bootstrap mode before returning to the existing CPL3 workload.
 */
.code64
gexec_mode_before:
    incq gexec_mode_record+8(%rip)
    movq %cr0, %rax
    movq %rax, gexec_mode_record+40(%rip)
    movq %cr4, %rax
    movq %rax, gexec_mode_record+48(%rip)
    movq pdpt(%rip), %rax
    movq %rax, gexec_mode_record+120(%rip)
    movq gexec_tx+13448(%rip), %rax
    movq %rax, gexec_mode_record+136(%rip)
    movq gexec_tx+13416(%rip), %rax
    movq %rax, gexec_mode_record+144(%rip)
    movq gexec_tx+13408(%rip), %rax
    movq %rax, gexec_mode_record+152(%rip)
    movq %rax, %rsi
    leaq gexec_mode_directory_before(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq gopen_state(%rip), %rsi
    leaq gexec_mode_state_before(%rip), %rdi
    movl $1128, %ecx
    rep movsq
#if defined(HEPTAKERNEL_EXEC_MODE_NO_WP) || defined(HEPTAKERNEL_EXEC_MODE_PCID)
    /* Refuse the first native publication, then exercise the same transaction
     * through a complete user-visible retry with the valid bootstrap mode. */
    cmpq $1, gexec_mode_record+8(%rip)
    jne 1f
#ifdef HEPTAKERNEL_EXEC_MODE_NO_WP
    movq %cr0, %rax
    andq $-65537, %rax
    movq %rax, %cr0
#else
    movq %cr4, %rax
    orq $0x20000, %rax
    movq %rax, %cr4
#endif
1:
#endif
#ifdef HEPTAKERNEL_EXEC_MODE_PGE
    movq %cr4, %rax
    orq $0x80, %rax
    movq %rax, %cr4
#endif
    movq %cr0, %rax
    movq %rax, gexec_mode_record+56(%rip)
    movq %cr4, %rax
    movq %rax, gexec_mode_record+64(%rip)
    movq %cr3, %rax
    movq %rax, gexec_mode_record+72(%rip)
    movl $0xc0000080, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gexec_mode_record+80(%rip)
    pushfq
    popq %rax
    movq %rax, gexec_mode_record+88(%rip)
    ret

gexec_mode_after:
    movl %eax, %eax
    movq %rax, gexec_mode_record+16(%rip)
    movq gexec_reply(%rip), %rax
    movq %rax, gexec_mode_record+24(%rip)
    movq gexec_reply+8(%rip), %rax
    movq %rax, gexec_mode_record+32(%rip)
    movq gexec_mode_record+40(%rip), %rax
    movq %rax, %cr0
    movq gexec_mode_record+48(%rip), %rax
    movq %rax, %cr4
    movq %cr0, %rax
    movq %rax, gexec_mode_record+96(%rip)
    movq %cr4, %rax
    movq %rax, gexec_mode_record+104(%rip)
    movq %cr3, %rax
    movq %rax, gexec_mode_record+112(%rip)
    movq pdpt(%rip), %rax
    movq %rax, gexec_mode_record+128(%rip)
    movq gexec_mode_record+152(%rip), %rsi
    leaq gexec_mode_directory_after(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq gopen_state(%rip), %rsi
    leaq gexec_mode_state_after(%rip), %rdi
    movl $1128, %ecx
    rep movsq
    leaq gexec_mode_record(%rip), %rsi
    movl $26400, %ecx
    movw $0xe9, %dx
1:  lodsb
    outb %al, %dx
    loop 1b
    movl gexec_mode_record+16(%rip), %eax
    ret

.pushsection .data
.balign 8
gexec_mode_record:
    .ascii "HKEXMODE"
    .zero 152
gexec_mode_state_before: .zero 9024
gexec_mode_state_after: .zero 9024
gexec_mode_directory_before: .zero 4096
gexec_mode_directory_after: .zero 4096
.popsection
