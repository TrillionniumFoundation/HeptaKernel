/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA transport. Native HIA resolves the allocation and inode epochs,
 * validates both complete stages, then publishes the FD/OFD and zeroed inode.
 * No canonical state is written by this adapter.
 */
gopen_open_truncate:
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    leaq gopen_q(%rip), %rsi
    leaq gopen_io_tx(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq $6, gopen_io_tx(%rip)
    leaq gopen_state(%rip), %rdi
    movl $256, %esi
    leaq gopen_io_tx+88(%rip), %rdx
    movl $256, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_plan_reply+24(%rip), %rax
    movq %rax, gopen_backend_q(%rip)
    movq gopen_plan_reply+32(%rip), %rax
    movq %rax, gopen_backend_q+8(%rip)
    movq $0, gopen_backend_q+16(%rip)
    movq gopen_plan_reply+40(%rip), %rax
    movq %rax, gopen_backend_q+24(%rip)
    movq gopen_plan_reply+64(%rip), %rax
    movq %rax, gopen_backend_q+32(%rip)
    leaq gopen_backend_q(%rip), %rdi
    movl $40, %esi
    leaq gopen_io_tx+48(%rip), %rdx
    movl $40, %ecx
    leaq gopen_io_tx+88(%rip), %r8
    movl $256, %r9d
    call gopen_install_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_plan_reply(%rip), %rdi
    movl $96, %esi
    leaq gopen_io_tx+344(%rip), %rdx
    movl $96, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_plan_reply+96(%rip), %rdi
    movl $4120, %esi
    leaq gopen_io_tx+440(%rip), %rdx
    movl $4120, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_plan_reply+104(%rip), %rax
    movq %rax, gopen_io_tx+4592(%rip)
    movq $5, gopen_io_q(%rip)
    movq gopen_plan_reply+88(%rip), %rax
    movq %rax, gopen_io_q+8(%rip)
    movq $0, gopen_io_q+16(%rip)
    leaq gopen_io_q(%rip), %rdi
    movl $24, %esi
    leaq gopen_io_tx+4560(%rip), %rdx
    movl $32, %ecx
    leaq gopen_io_tx+440(%rip), %r8
    movl $4120, %r9d
    call gopen_trunc_f0
    testl %eax, %eax
    jne gopen_internal
#ifdef HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_OLD_SIZE
    xorq $1, gopen_io_tx+4592(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_FD_STAGE
    xorb $1, gopen_io_tx+343(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_RAM_TAIL
    xorb $1, gopen_io_tx+4559(%rip)
#endif
    leaq gopen_io_tx(%rip), %rdi
    movl $4600, %esi
    leaq gopen_plan_reply(%rip), %rdx
    movl $4216, %ecx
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
