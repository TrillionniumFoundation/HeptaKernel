/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA transport only. Native HIA owns permission/length checks, shared
 * inode resolution, zeroing, stale identity checks and canonical publication.
 */
gopen_truncate:
#ifdef HEPTAKERNEL_NATIVE_VFS_TRUNCATE_SYSCALLS
#ifndef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
#error Native ftruncate requires the qualified raw SYSCALL capture profile
#endif
    /* One native call owns decoding, graph/pin admission and publication.
     * This block transports three bounded views and selects the recorded
     * full-width result. No staged truncate transaction runs on this path. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq gopen_truncate_reply(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    movl $9024, %r9d
#else
    movl $8992, %r9d
#endif
    call native_vfs_truncate_syscalls
    testl %eax, %eax
    jne gopen_internal
    movq gopen_truncate_reply(%rip), %rax
    jmp gopen_dispatch_return
.pushsection .bss,"aw",@nobits
.balign 16
gopen_truncate_reply: .zero 96
.popsection
#else
    movq $8, gopen_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_q+24(%rip)
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    leaq gopen_q(%rip), %rsi
    leaq gopen_io_tx(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq $4, gopen_io_tx(%rip)
    leaq gopen_plan_reply(%rip), %rdi
    movl $96, %esi
    leaq gopen_io_tx+48(%rip), %rdx
    movl $96, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_plan_reply+96(%rip), %rdi
    movl $4120, %esi
    leaq gopen_io_tx+144(%rip), %rdx
    movl $4120, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    /* Bind the old size independently of the inode epoch. The RAM primitive
     * overwrites its stage size, so preserve the original in the transaction. */
    movq gopen_plan_reply+104(%rip), %rax
    movq %rax, gopen_io_tx+4296(%rip)
    movq $5, gopen_io_q(%rip)
    movq gopen_plan_reply+88(%rip), %rax
    movq %rax, gopen_io_q+8(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_io_q+16(%rip)
    leaq gopen_io_q(%rip), %rdi
    movl $24, %esi
    leaq gopen_io_tx+4264(%rip), %rdx
    movl $32, %ecx
    leaq gopen_io_tx+144(%rip), %r8
    movl $4120, %r9d
    call gopen_trunc_f0
#ifdef HEPTAKERNEL_TEST_GOPEN_TRUNCATE_BAD_OLD_SIZE
    xorq $1, gopen_io_tx+4296(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_TRUNCATE_BAD_INODE_EPOCH
    xorq $1, gopen_io_tx+136(%rip)
#endif
    leaq gopen_io_tx(%rip), %rdi
    movl $4304, %esi
    leaq gopen_plan_reply(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call gopen_owner_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_plan_reply+8(%rip), %rax
    jmp gopen_dispatch_return
#endif
