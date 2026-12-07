/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA privilege wiring and independent observation. Native HIA owns the
 * namespace, dynamic OFD graph, shared inode bytes and transaction publication.
 * Single exclusive owner; complete canonical/user snapshots are observers only.
 */
#if defined(HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS) && !defined(HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE)
#error "native scalar VFS calls require the qualified native raw capture"
#endif
#if defined(HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS) && !defined(HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE)
#error "native VFS lifecycle calls require the qualified native raw capture"
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
#include "../../build/guest-file-exec-constants.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV)
#include "../../build/guest-open-iov-constants.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC)
.set GOPEN_CALLS, 89
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE)
.set GOPEN_CALLS, 85
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE)
.set GOPEN_CALLS, 61
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK)
.set GOPEN_CALLS, 53
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO)
.set GOPEN_CALLS, 94
#else
.set GOPEN_CALLS, 77
#endif
.set GOPEN_HIGH, 0xa5c31f4800000000

#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
#include "vfs_guest_native_capture.inc.S"
#else
gopen_entry:
    /* First memory operation exchanges only supervisor storage: no push or
     * read/write through the user RSP precedes the kernel-stack switch.
     * All user GPRs are captured before any register is used as scratch. */
    xchgq %rsp, gopen_stack_exchange(%rip)
    movq %rax, gopen_saved+0(%rip)
    movq %rbx, gopen_saved+8(%rip)
    movq %rbp, gopen_saved+16(%rip)
    movq %rdi, gopen_saved+24(%rip)
    movq %rsi, gopen_saved+32(%rip)
    movq %rdx, gopen_saved+40(%rip)
    movq %r8, gopen_saved+48(%rip)
    movq %r9, gopen_saved+56(%rip)
    movq %r10, gopen_saved+64(%rip)
    movq %r12, gopen_saved+72(%rip)
    movq %r13, gopen_saved+80(%rip)
    movq %r14, gopen_saved+88(%rip)
    movq %r15, gopen_saved+96(%rip)
    movq %rcx, gopen_saved+104(%rip)
    movq %r11, gopen_saved+112(%rip)
    movq gopen_phase(%rip), %r12
    cmpq $GOPEN_CALLS, %r12
    jae gopen_bad_state
    movw %cs, %ax
    cmpw $0x08, %ax
    jne gopen_bad_state
    movw %ss, %ax
    cmpw $0x10, %ax
    jne gopen_bad_state
    pushfq
    popq %rax
    testq $0x200, %rax
    jne gopen_bad_state
    leaq syscall_kernel_entry64(%rip), %rax
    cmpq syscall_expected_lstar(%rip), %rax
    jne gopen_bad_state
    movq gopen_stack_exchange(%rip), %rdi
    movabsq $stack_top, %rsi
    movq tss64+4(%rip), %rdx
    call syscall_stack_admit_f0
    testl %eax, %eax
    jne gopen_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, %rsp
    jne gopen_bad_state
    leaq gopen_return_sites(%rip), %rax
    movq (%rax,%r12,8), %rdi
    movq gopen_saved+104(%rip), %rsi
    movq $0x202, %rdx
    movq gopen_saved+112(%rip), %rcx
    movq $0x602000, %r8
    movq gopen_stack_exchange(%rip), %r9
    call syscall_return_frame_admit_f0
    testl %eax, %eax
    jne gopen_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    leaq gopen_frame_pass(%rip), %rsi
    call puts64
    call gopen_dispatch
    movq %rax, gopen_result(%rip)
    incq gopen_phase(%rip)
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    jmp gopen_native_return
#else
    movq gopen_saved+8(%rip), %rbx
    movq gopen_saved+16(%rip), %rbp
    movq gopen_saved+24(%rip), %rdi
    movq gopen_saved+32(%rip), %rsi
    movq gopen_saved+40(%rip), %rdx
    movq gopen_saved+48(%rip), %r8
    movq gopen_saved+56(%rip), %r9
    movq gopen_saved+64(%rip), %r10
#ifdef HEPTAKERNEL_TEST_GOPEN_CORRUPT_R10
    xorq $1, %r10
#endif
    movq gopen_saved+72(%rip), %r12
    movq gopen_saved+80(%rip), %r13
    movq gopen_saved+88(%rip), %r14
    movq gopen_saved+96(%rip), %r15
    movq gopen_saved+104(%rip), %rcx
    movq gopen_saved+112(%rip), %r11
    movq gopen_result(%rip), %rax
    xchgq %rsp, gopen_stack_exchange(%rip)
    sysretq
#endif
#endif /* legacy raw entry */

gopen_dispatch:
    subq $8, %rsp
    leaq gopen_state(%rip), %rsi
    leaq gopen_state_snapshot(%rip), %rdi
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    movl $9024, %ecx
#else
    movl $8992, %ecx
#endif
    rep movsb
    movl $0x600000, %esi
    leaq gopen_user_snapshot(%rip), %rdi
    movl $4096, %ecx
    rep movsb
    leaq gopen_q(%rip), %rdi
    movl $6, %ecx
    xorl %eax, %eax
    rep stosq
    movq gopen_saved(%rip), %rax
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    cmpq $59, %rax
    je gexec_dispatch
    cmpq $60, %rax
    je gexec_exit
#endif
    cmpq $257, %rax
    je gopen_open
    cmpq $32, %rax
    je gopen_dup
    cmpq $3, %rax
    je gopen_close
    cmpq $1, %rax
    jbe gopen_io
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV
    cmpq $19, %rax
    je gopen_iov
    cmpq $20, %rax
    je gopen_iov
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO
    cmpq $17, %rax
    je gopen_pio
    cmpq $18, %rax
    je gopen_pio
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK
    cmpq $8, %rax
    je gopen_seek
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE
    cmpq $77, %rax
    je gopen_truncate
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE
    cmpq $33, %rax
    je gopen_replace
    cmpq $292, %rax
    je gopen_replace
#endif
    cmpq $72, %rax
    je gopen_fcntl
    movq $-38, %rax
gopen_dispatch_return:
    movq %rax, gopen_answer(%rip)
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV
    call gopen_iov_observe
    movq gopen_answer(%rip), %rax
#endif
    testq %rax, %rax
    jns 1f
    leaq gopen_state(%rip), %rsi
    leaq gopen_state_snapshot(%rip), %rdi
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    movl $9024, %ecx
#else
    movl $8992, %ecx
#endif
    repe cmpsb
    jne gopen_bad_state
    movl $0x600000, %esi
    leaq gopen_user_snapshot(%rip), %rdi
    movl $4096, %ecx
    repe cmpsb
    jne gopen_bad_state
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    cmpq $59, gopen_saved(%rip)
    jne 9f
    call gexec_refused
9:
#endif
    leaq gopen_unchanged(%rip), %rsi
    call puts64
1:
    movq gopen_answer(%rip), %rax
    addq $8, %rsp
    ret
gopen_internal:
    movq $-5, %rax
    jmp gopen_dispatch_return

gopen_open:
    movl $0x600000, %edi
    movl $4096, %esi
    leaq gopen_path_q+32(%rip), %rdx
    movl $4096, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_path_q(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_path_q+8(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_path_q+16(%rip)
    movq $0x600000, gopen_path_q+24(%rip)
    /* Linux 7.3.4 captures the name first but FD_ADD reserves the FD before
     * do_file_open consumes a captured name error. Native HIA operation 13
     * applies that precedence to the checked name result and owned FD table. */
    movq $1, gopen_path_q+4128(%rip)
    leaq gopen_path_q(%rip), %rdi
    movl $4136, %esi
    leaq gopen_path_reply(%rip), %rdx
    movl $48, %ecx
    leaq gopen_namespace(%rip), %r8
    movl $96, %r9d
    call gopen_path_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_path_reply+8(%rip), %rax
#ifdef HEPTAKERNEL_TEST_GOPEN_OTRUNC_EARLY_NAME_ERROR
    testq %rax, %rax
    jne gopen_dispatch_return
#endif
    movq %rax, gopen_q+16(%rip)
#ifndef HEPTAKERNEL_TEST_GOPEN_OTRUNC_SKIP_CAPACITY
    movq $13, gopen_q+8(%rip)
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
#endif
    movq $0, gopen_q+8(%rip)
    movq $0, gopen_q+16(%rip)
    leaq gopen_path_q(%rip), %rdi
    movl $4128, %esi
    leaq gopen_path_reply(%rip), %rdx
    movl $48, %ecx
    leaq gopen_namespace(%rip), %r8
    movl $96, %r9d
    call gopen_path_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_path_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    call gexec_open_gate
    testq %rax, %rax
    jne gopen_dispatch_return
#endif
    leaq gopen_path_reply+16(%rip), %rsi
    leaq gopen_q+16(%rip), %rdi
    movl $4, %ecx
    rep movsq
    testq $512, gopen_q+32(%rip)
    jz gopen_metadata
    movq $11, gopen_q+8(%rip)
    jmp gopen_open_truncate
gopen_dup:
#ifdef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
    jmp gopen_lifecycle
#else
    movq $1, gopen_q+8(%rip)
    jmp gopen_existing
#endif
gopen_close:
#ifdef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
gopen_lifecycle:
    /* HIA owns FD decoding, the complete preflight/plan/publication sequence
     * and result selection. This block transports views and records bytes. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq gopen_lifecycle_record+16(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call native_vfs_lifecycle_syscalls
    movl %eax, %eax
    movq %rax, gopen_lifecycle_record+8(%rip)
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, gopen_lifecycle_record(%rip)
    movb $'L', %al
    leaq gopen_lifecycle_record(%rip), %rdi
    movl $112, %esi
    call gopen_capture_emit
    cmpq $0, gopen_lifecycle_record+8(%rip)
    jne gopen_internal
    movq gopen_lifecycle_record+16(%rip), %rax
    jmp gopen_dispatch_return
#else
    movq $2, gopen_q+8(%rip)
gopen_existing:
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
#endif
gopen_metadata:
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    leaq gopen_q(%rip), %rsi
    leaq gopen_meta_tx(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq $1, gopen_meta_tx(%rip)
    leaq gopen_state(%rip), %rdi
    movl $256, %esi
    leaq gopen_meta_tx+88(%rip), %rdx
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
#ifndef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
    cmpq $0, gopen_q+8(%rip)
    jne 1f
#endif
    movq gopen_plan_reply+40(%rip), %rax
    movq %rax, gopen_backend_q+24(%rip)
    movq gopen_plan_reply+64(%rip), %rax
    movq %rax, gopen_backend_q+32(%rip)
#ifndef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
    leaq gopen_install_f0(%rip), %r11
#endif
    movl $40, %esi
#ifndef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
    jmp 3f
1:
    cmpq $1, gopen_q+8(%rip)
    jne 2f
    movl gopen_saved+24(%rip), %eax
    movq %rax, gopen_backend_q(%rip)
    shlq $5, %rax
    leaq gopen_state(%rip), %rdx
    movq (%rdx,%rax), %rax
    movq %rax, gopen_backend_q+8(%rip)
    leaq gopen_dup_f0(%rip), %r11
    movl $24, %esi
    jmp 3f
2:
    leaq gopen_close_f0(%rip), %r11
    movl $16, %esi
3:
#endif
    leaq gopen_backend_q(%rip), %rdi
    leaq gopen_meta_tx+48(%rip), %rdx
    movl $40, %ecx
    leaq gopen_meta_tx+88(%rip), %r8
    movl $256, %r9d
#ifdef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
    call gopen_install_f0
#else
    call *%r11
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_BAD_META_TAIL
    cmpq $0, gopen_phase(%rip)
    jne 4f
    xorb $1, gopen_meta_tx+343(%rip)
4:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_BAD_META_REPLY
    cmpq $3, gopen_phase(%rip)
    jne 4f
    xorq $1, gopen_meta_tx+64(%rip)
4:
#endif
    leaq gopen_meta_tx(%rip), %rdi
    movl $344, %esi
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

gopen_plan:
    subq $8, %rsp
    leaq gopen_q(%rip), %rdi
    movl $48, %esi
    leaq gopen_plan_reply(%rip), %rdx
    movl $4216, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call gopen_owner_f0
    testl %eax, %eax
    jne 1f
    movq gopen_plan_reply+8(%rip), %rax
    jmp 2f
1:
    movq $-5, %rax
2:
    addq $8, %rsp
    ret
gopen_io:
    movl gopen_saved+24(%rip), %eax
    movq %rax, gopen_route_q(%rip)
    xorl %edx, %edx
    cmpl $8, %eax
    jae 1f
    shlq $5, %rax
    leaq gopen_state(%rip), %rcx
    movq (%rcx,%rax), %rdx
1:
    movq %rdx, gopen_route_q+8(%rip)
    movq gopen_saved(%rip), %rax
    movq %rax, gopen_route_q+16(%rip)
    leaq gopen_route_q(%rip), %rdi
    movl $24, %esi
    leaq gopen_route_reply(%rip), %rdx
    movl $40, %ecx
    leaq gopen_state(%rip), %r8
    movl $256, %r9d
    call gopen_route_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_route_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    movq gopen_saved(%rip), %rdi
    movq gopen_saved+32(%rip), %rsi
    movq gopen_saved+40(%rip), %rdx
    movl $0x600000, %ecx
    movl $4096, %r8d
    call gopen_admit_f0
    testq %rax, %rax
    js gopen_dispatch_return
    movq gopen_saved(%rip), %rax
    addq $3, %rax
    movq %rax, gopen_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_q+24(%rip)
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    leaq gopen_q(%rip), %rsi
    leaq gopen_io_tx(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq $2, gopen_io_tx(%rip)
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
    movq gopen_saved(%rip), %rax
    movq %rax, gopen_io_q(%rip)
    movq gopen_plan_reply+48(%rip), %rax
    movq %rax, gopen_io_q+8(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_io_q+16(%rip)
    movq $24, gopen_request_length(%rip)
    cmpq $0, gopen_saved(%rip)
    je 2f
    movq gopen_saved+32(%rip), %rdi
    movq gopen_saved+40(%rip), %rsi
    leaq gopen_io_q+24(%rip), %rdx
    movq %rsi, %rcx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_saved+40(%rip), %rax
    addq $24, %rax
    movq %rax, gopen_request_length(%rip)
2:
    leaq gopen_io_q(%rip), %rdi
    movq gopen_request_length(%rip), %rsi
    leaq gopen_io_tx+4264(%rip), %rdx
    movl $4128, %ecx
    leaq gopen_io_tx+144(%rip), %r8
    movl $4120, %r9d
    call gopen_ram_f0
#ifdef HEPTAKERNEL_TEST_GOPEN_BAD_IO_TAIL
    cmpq $8, gopen_phase(%rip)
    jne 3f
    xorb $1, gopen_io_tx+4263(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_BAD_IO_PAYLOAD
    cmpq $6, gopen_phase(%rip)
    jne 3f
    xorb $1, gopen_io_tx+4296(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_BAD_INODE_EPOCH
    cmpq $6, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+136(%rip)
3:
#endif
    leaq gopen_io_tx(%rip), %rdi
    movl $8392, %esi
    movq gopen_saved+32(%rip), %rdx
    movq gopen_saved+40(%rip), %rcx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call gopen_owner_f0
    movslq %eax, %rax
    jmp gopen_dispatch_return

#include "vfs_guest_open_otrunc.inc.S"

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV
#include "vfs_guest_open_iov.inc.S"
#endif

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO
#include "vfs_guest_open_pio.inc.S"
#endif

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK
gopen_seek:
#ifdef HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS
    jmp gopen_scalar
#else
    movq $3, gopen_q(%rip)
    movq $7, gopen_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_q+24(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_q+32(%rip)
    leaq gopen_q(%rip), %rdi
    movl $48, %esi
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
#ifdef HEPTAKERNEL_TEST_GOPEN_SEEK_TRUNCATE_RESULT
    movl gopen_plan_reply+16(%rip), %eax
#else
    movq gopen_plan_reply+16(%rip), %rax
#endif
    jmp gopen_dispatch_return
#endif
#endif

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE
#include "vfs_guest_open_truncate.inc.S"
#endif

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE
#include "vfs_guest_open_replace.inc.S"
#endif

gopen_fcntl:
#ifdef HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS
gopen_scalar:
    /* ABI transport and a raw result observer. HIA owns register decoding,
     * the actual owner call, errno selection and the complete 64-bit result. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq gopen_scalar_record+16(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call native_vfs_scalar_syscalls
    movl %eax, %eax
    movq %rax, gopen_scalar_record+8(%rip)
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, gopen_scalar_record(%rip)
    movb $'S', %al
    leaq gopen_scalar_record(%rip), %rdi
    movl $112, %esi
    call gopen_capture_emit
    cmpq $0, gopen_scalar_record+8(%rip)
    jne gopen_internal
    movq gopen_scalar_record+16(%rip), %rax
    jmp gopen_dispatch_return
#else
    cmpl $1, gopen_saved+32(%rip)
    jne 2f
    movq $0, gopen_backend_q(%rip)
    movl gopen_saved+24(%rip), %eax
    movq %rax, gopen_backend_q+8(%rip)
    xorl %edx, %edx
    cmpl $8, %eax
    jae 1f
    shlq $5, %rax
    leaq gopen_state(%rip), %rcx
    movq (%rcx,%rax), %rdx
1:
    movq %rdx, gopen_backend_q+16(%rip)
    movq $0, gopen_backend_q+24(%rip)
    movq $8, gopen_backend_q+32(%rip)
    leaq gopen_backend_q(%rip), %rdi
    movl $40, %esi
    leaq gopen_route_reply(%rip), %rdx
    movl $24, %ecx
    leaq gopen_state(%rip), %r8
    movl $384, %r9d
    call gopen_flags_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_route_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    movq gopen_route_reply+16(%rip), %rax
    jmp gopen_dispatch_return
2:
    movq $-95, %rax
    jmp gopen_dispatch_return
#endif

gopen_fault:
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
    testb $3, 8(%rsp)
    jz gopen_capture_ud
#endif
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    testb $3, 8(%rsp)
    jz gopen_native_ud
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    cmpq $0, gopen_state+9008(%rip)
    jne gexec_fault
#endif
    cmpq $(ARENA_MIN+gopen_user_bad-gopen_user_start), 0(%rsp)
    je gopen_bad_user
    cmpq $(ARENA_MIN+gopen_user_ok-gopen_user_start), 0(%rsp)
    jne gopen_bad_state
    cmpq $GOPEN_CALLS, gopen_phase(%rip)
    jne gopen_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, tss64+4(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_stack_exchange(%rip)
    jne gopen_bad_state
    subq $40, %rax
    cmpq %rax, %rsp
    jne gopen_bad_state
    cmpq $0x43, 8(%rsp)
    jne gopen_bad_state
    movq 16(%rsp), %rax
    andq $0x202, %rax
    cmpq $0x202, %rax
    jne gopen_bad_state
    cmpq $0x602000, 24(%rsp)
    jne gopen_bad_state
    cmpq $0x3b, 32(%rsp)
    jne gopen_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    leaq gopen_state(%rip), %rsi
    leaq gopen_expected_state(%rip), %rdi
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    movl $9024, %ecx
#else
    movl $8992, %ecx
#endif
    repe cmpsb
    jne gopen_bad_state
    leaq gopen_namespace(%rip), %rsi
    leaq gopen_expected_namespace(%rip), %rdi
    movl $96, %ecx
    repe cmpsb
    jne gopen_bad_state
    movabsq $0x71b4938adc512ef0, %rax
    cmpq %rax, gopen_before(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_state_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_plan_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_meta_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_io_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_io_q_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_path_q_after(%rip)
    jne gopen_bad_state
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV
    cmpq %rax, gopen_iov_q_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_iov_plan_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gopen_iov_preview_after(%rip)
    jne gopen_bad_state
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO
    cmpq %rax, gopen_pio_q_after(%rip)
    jne gopen_bad_state
#endif
    leaq emergency_stack_top(%rip), %rsp
    leaq gopen_pass(%rip), %rsi
    call puts64
    movl $0x16, %eax
    jmp debug_exit64
gopen_bad_state:
    leaq gopen_state_fail(%rip), %rsi
    call puts64
    jmp fail64
gopen_bad_user:
    leaq gopen_user_fail(%rip), %rsi
    call puts64
    jmp fail64

#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
#include "vfs_guest_native_return.inc.S"
#endif

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
#include "vfs_guest_file_exec.inc.S"
#include "vfs_guest_file_exec_user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV)
#include "../../build/guest-open-iov-user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC)
#include "vfs_guest_open_otrunc_user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE)
#include "vfs_guest_open_replace_user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE)
#include "vfs_guest_open_truncate_user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK)
#include "vfs_guest_open_seek_user.inc.S"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO)
#include "vfs_guest_open_pio_user.inc.S"
#else
#include "vfs_guest_open_user.inc.S"
#endif
.pushsection .data.boot,"aw",@progbits
.balign 8
gopen_stack_exchange: .quad stack_top
gopen_phase: .quad 0
gopen_result: .quad 0
gopen_answer: .quad 0
gopen_request_length: .quad 0
gopen_saved: .zero 120
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
    .zero 8                  /* native adapter's captured user RSP */
#endif
#ifdef HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS
.balign 16
gopen_scalar_record: .zero 112
#endif
#ifdef HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS
.balign 16
gopen_lifecycle_record: .zero 112
#endif
gopen_q: .zero 48
gopen_backend_q: .zero 40
gopen_route_q: .zero 24
gopen_route_reply: .zero 40
gopen_path_reply: .zero 48
gopen_state_snapshot:
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    .zero 9024
#else
    .zero 8992
#endif
gopen_user_snapshot: .zero 4096
gopen_before: .quad 0x71b4938adc512ef0
gopen_state:
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    .incbin "build/guest-file-exec-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV)
    .incbin "build/guest-open-iov-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC)
    .incbin "build/guest-open-otrunc-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE)
    .incbin "build/guest-open-replace-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE)
    .incbin "build/guest-open-truncate-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK)
    .incbin "build/guest-open-seek-initial-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO)
    .incbin "build/guest-open-pio-initial-state.bin"
#else
    .incbin "build/guest-open-initial-state.bin"
#endif
gopen_state_after: .quad 0x71b4938adc512ef0
gopen_expected_state:
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    .incbin "build/guest-file-exec-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV)
    .incbin "build/guest-open-iov-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC)
    .incbin "build/guest-open-otrunc-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE)
    .incbin "build/guest-open-replace-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE)
    .incbin "build/guest-open-truncate-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK)
    .incbin "build/guest-open-seek-expected-state.bin"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO)
    .incbin "build/guest-open-pio-expected-state.bin"
#else
    .incbin "build/guest-open-expected-state.bin"
#endif
gopen_namespace:
    .quad 1, 5
    .asciz "alpha"
    .zero 26
    .quad 2, 4
    .asciz "beta"
    .zero 27
gopen_expected_namespace:
    .quad 1, 5
    .asciz "alpha"
    .zero 26
    .quad 2, 4
    .asciz "beta"
    .zero 27
gopen_plan_reply: .zero 4216
gopen_plan_after: .quad 0x71b4938adc512ef0
gopen_meta_tx: .zero 344
gopen_meta_after: .quad 0x71b4938adc512ef0
gopen_io_tx: .zero 8392
gopen_io_after: .quad 0x71b4938adc512ef0
gopen_io_q: .zero 4120
gopen_io_q_after: .quad 0x71b4938adc512ef0
gopen_path_q: .zero 4136
gopen_path_q_after: .quad 0x71b4938adc512ef0
gopen_frame_pass: .asciz "HIA GUEST OPEN FRAME ADMITTED\n"
gopen_unchanged: .asciz "HIA GUEST OPEN REFUSED UNCHANGED\n"
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV
gopen_pass: .asciz "HIA CPL3 OPEN READV WRITEV PREFIX SHARED OFD PASS\n"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC)
gopen_pass: .asciz "HIA CPL3 OPEN O_TRUNC INODE ALLOCATION ORDER PASS\n"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE)
gopen_pass: .asciz "HIA CPL3 OPEN DUP2 DUP3 OFD LIFETIME PASS\n"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE)
gopen_pass: .asciz "HIA CPL3 OPEN FTRUNCATE SHARED INODE CURSORS PASS\n"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK)
gopen_pass: .asciz "HIA CPL3 OPEN LSEEK SHARED OFD CURSORS PASS\n"
#elif defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO)
gopen_pass: .asciz "HIA CPL3 OPEN POSITIONAL SHARED INODES PRESERVED CURSORS PASS\n"
#else
gopen_pass: .asciz "HIA CPL3 OPEN SHARED INODES INDEPENDENT OFDS PASS\n"
#endif
gopen_state_fail: .asciz "HIA GUEST OPEN STATE MISMATCH\n"
gopen_user_fail: .asciz "HIA GUEST OPEN USER MISMATCH\n"
.popsection
