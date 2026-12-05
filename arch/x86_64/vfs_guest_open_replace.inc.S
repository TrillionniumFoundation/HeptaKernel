/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA transport only. Native HIA owns replacement policy, the descriptor
 * mutation and independent canonical OFD lifetime publication.
 */
gopen_replace:
    movq $9, gopen_q+8(%rip)
    cmpq $33, gopen_saved(%rip)
    je 1f
    movq $10, gopen_q+8(%rip)
1:
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_q+24(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_q+32(%rip)
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    leaq gopen_q(%rip), %rsi
    leaq gopen_io_tx(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq $5, gopen_io_tx(%rip)
    leaq gopen_plan_reply(%rip), %rdi
    movl $96, %esi
    leaq gopen_io_tx+48(%rip), %rdx
    movl $96, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_state(%rip), %rdi
    movl $384, %esi
    leaq gopen_io_tx+184(%rip), %rdx
    movl $384, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_saved(%rip), %rax
    movq %rax, gopen_io_q(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_io_q+8(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_io_q+16(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_io_q+24(%rip)
    movq gopen_plan_reply+32(%rip), %rax
    movq %rax, gopen_io_q+32(%rip)
    movq gopen_plan_reply+64(%rip), %rax
    movq %rax, gopen_io_q+40(%rip)
    leaq gopen_io_q(%rip), %rdi
    movl $48, %esi
    leaq gopen_io_tx+144(%rip), %rdx
    movl $40, %ecx
    leaq gopen_io_tx+184(%rip), %r8
    movl $384, %r9d
    call gopen_replace_f0
#ifdef HEPTAKERNEL_TEST_GOPEN_REPLACE_BAD_TARGET_EPOCH
    xorq $1, gopen_io_tx+128(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_REPLACE_BAD_STAGE_TAIL
    xorb $1, gopen_io_tx+567(%rip)
#endif
    leaq gopen_io_tx(%rip), %rdi
    movl $568, %esi
    leaq gopen_plan_reply(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call gopen_owner_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_plan_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    movq gopen_plan_reply+16(%rip), %rax
    jmp gopen_dispatch_return
