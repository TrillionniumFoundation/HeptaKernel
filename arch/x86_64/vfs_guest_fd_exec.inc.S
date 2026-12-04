/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated NON-HIA privilege adapter and independent guest observer.
 * Original HIA performs fcntl, close/dup2/dup3, CLOEXEC sweep, ELF admission,
 * page planning/materialization, descriptor routing and checked byte copy.
 * Static image selection, privilege and OFD lifetime remain fixture boundaries.
 */
.set GFD_EXEC_CALLS, 36
#include "../../build/guest-fd-exec-b-defines.inc"
.set GFD_EXEC_HIGH, 0xa5c31f4800000000

/* Materialize the separate ELF while the physical arena is still supervisor
 * writable. The existing HIA PDE path subsequently makes the whole code
 * window user RX. This is static fixture ownership, not a general loader. */
gfdexec_prepare64:
    subq $8, %rsp
    leaq gfdexec_elf(%rip), %rdi
    movl $GFD_EXEC_ELF_SIZE, %esi
    xorl %edx, %edx
    xorl %ecx, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gfdexec_elf_layout_f0
    testl %eax, %eax
    jne gfdexec_bad_elf
    cmpq $0x410000, gfdexec_elf+24(%rip)
    jne gfdexec_bad_elf
    movq $0, gfdexec_selector+8(%rip)
1:
    leaq gfdexec_elf(%rip), %rdi
    movl $GFD_EXEC_ELF_SIZE, %esi
    leaq gfdexec_selector(%rip), %rdx
    movl $16, %ecx
    leaq gfdexec_envelope(%rip), %r8
    movl $40, %r9d
    call gfdexec_elf_plan_f0
    testl %eax, %eax
    jne gfdexec_bad_elf
    leaq gfdexec_envelope(%rip), %rdi
    movl $(GFD_EXEC_ELF_SIZE+40), %esi
    leaq gfdexec_fill_receipt(%rip), %rdx
    movl $16, %ecx
    movq gfdexec_selector+8(%rip), %r8
    shlq $12, %r8
    addq $0x410000, %r8
    movl $4096, %r9d
    call gfdexec_elf_fill_f0
    testl %eax, %eax
    jne gfdexec_bad_elf
    cmpq $0xa5, gfdexec_fill_receipt(%rip)
    jne gfdexec_bad_elf
    cmpq $0, gfdexec_fill_receipt+8(%rip)
    jne gfdexec_bad_elf
    incq gfdexec_selector+8(%rip)
    cmpq $GFD_EXEC_B_PAGES, gfdexec_selector+8(%rip)
    jb 1b
    /* Independent full physical file-byte and zero-tail observation. */
    movl $0x410000, %edi
    leaq gfdexec_elf+GFD_EXEC_B_FILE_OFFSET(%rip), %rsi
    movl $GFD_EXEC_B_FILE_SIZE, %ecx
    repe cmpsb
    jne gfdexec_bad_elf
    movl $(GFD_EXEC_B_PAGES*4096-GFD_EXEC_B_FILE_SIZE), %ecx
    xorl %eax, %eax
    repe scasb
    jne gfdexec_bad_elf
    leaq gfdexec_elf_pass(%rip), %rsi
    call puts64
    addq $8, %rsp
    ret
gfdexec_bad_elf:
    leaq gfdexec_elf_fail(%rip), %rsi
    call puts64
    jmp fail64

gfdexec_entry:
    /* First memory operation exchanges only supervisor storage: no push or
     * read/write through the user RSP precedes the kernel-stack switch.
     * All user GPRs are captured before any register is used as scratch. */
    xchgq %rsp, gfdexec_stack_exchange(%rip)
    movq %rax, gfdexec_saved+0(%rip)
    movq %rbx, gfdexec_saved+8(%rip)
    movq %rbp, gfdexec_saved+16(%rip)
    movq %rdi, gfdexec_saved+24(%rip)
    movq %rsi, gfdexec_saved+32(%rip)
    movq %rdx, gfdexec_saved+40(%rip)
    movq %r8, gfdexec_saved+48(%rip)
    movq %r9, gfdexec_saved+56(%rip)
    movq %r10, gfdexec_saved+64(%rip)
    movq %r12, gfdexec_saved+72(%rip)
    movq %r13, gfdexec_saved+80(%rip)
    movq %r14, gfdexec_saved+88(%rip)
    movq %r15, gfdexec_saved+96(%rip)
    movq %rcx, gfdexec_saved+104(%rip)
    movq %r11, gfdexec_saved+112(%rip)
    movq gfdexec_phase(%rip), %r12
    cmpq $GFD_EXEC_CALLS, %r12
    jae gfdexec_bad_state
    movw %cs, %ax
    cmpw $0x08, %ax
    jne gfdexec_bad_state
    movw %ss, %ax
    cmpw $0x10, %ax
    jne gfdexec_bad_state
    pushfq
    popq %rax
    testq $0x200, %rax
    jne gfdexec_bad_state
    leaq syscall_kernel_entry64(%rip), %rax
    cmpq syscall_expected_lstar(%rip), %rax
    jne gfdexec_bad_state
    movq gfdexec_stack_exchange(%rip), %rdi
    movabsq $stack_top, %rsi
    movq tss64+4(%rip), %rdx
    call syscall_stack_admit_f0
    testl %eax, %eax
    jne gfdexec_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, %rsp
    jne gfdexec_bad_state
    leaq gfdexec_return_sites(%rip), %rax
    movq (%rax,%r12,8), %rdi
    movq gfdexec_saved+104(%rip), %rsi
    movq $0x202, %rdx
    movq gfdexec_saved+112(%rip), %rcx
    movq $0x602000, %r8
    movq gfdexec_stack_exchange(%rip), %r9
    call syscall_return_frame_admit_f0
    testl %eax, %eax
    jne gfdexec_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gfdexec_bad_state
    leaq gfdexec_frame_pass(%rip), %rsi
    call puts64
    cmpq $25, %r12
    jne 2f
    leaq gfdexec_b_entered(%rip), %rsi
    call puts64
2:
    call gfdexec_dispatch
    movq %rax, gfdexec_result(%rip)
    incq gfdexec_phase(%rip)
    movq gfdexec_saved+8(%rip), %rbx
    movq gfdexec_saved+16(%rip), %rbp
    movq gfdexec_saved+24(%rip), %rdi
    movq gfdexec_saved+32(%rip), %rsi
    movq gfdexec_saved+40(%rip), %rdx
    movq gfdexec_saved+48(%rip), %r8
    movq gfdexec_saved+56(%rip), %r9
    movq gfdexec_saved+64(%rip), %r10
#ifndef HEPTAKERNEL_TEST_GFD_EXEC_OMIT_R12
    movq gfdexec_saved+72(%rip), %r12
#endif
    movq gfdexec_saved+80(%rip), %r13
    movq gfdexec_saved+88(%rip), %r14
    movq gfdexec_saved+96(%rip), %r15
    movq gfdexec_saved+104(%rip), %rcx
    movq gfdexec_saved+112(%rip), %r11
    movq gfdexec_result(%rip), %rax
    xchgq %rsp, gfdexec_stack_exchange(%rip)
    sysretq

gfdexec_dispatch:
    subq $8, %rsp                    /* SysV alignment for nested HIA calls */
    movq gfdexec_saved(%rip), %rax
    cmpq $72, %rax
    je gfdexec_fcntl
    cmpq $3, %rax
    je gfdexec_table_ops
    cmpq $33, %rax
    je gfdexec_table_ops
    cmpq $292, %rax
    je gfdexec_table_ops
    cmpq $0x7ff0, %rax
    je gfdexec_transition
    testq %rax, %rax
    je gfdexec_read
    movq $-38, %rax
gfdexec_dispatch_return:
    addq $8, %rsp
    ret

/* The raw syscall registers are not narrowed by this adapter. Only the
 * separate, kernel-side generation lookup uses the low descriptor index. */
gfdexec_fcntl:
    movq gfdexec_saved+24(%rip), %rax
    movq %rax, gfdexec_q(%rip)
    movq gfdexec_saved+32(%rip), %rax
    movq %rax, gfdexec_q+8(%rip)
    movq gfdexec_saved+40(%rip), %rax
    movq %rax, gfdexec_q+16(%rip)
    call gfdexec_generation
    movq %rax, gfdexec_q+24(%rip)
    leaq gfdexec_q(%rip), %rdi
    movl $32, %esi
    leaq gfdexec_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfdexec_table(%rip), %r8
    movl $192, %r9d
    call gfdexec_native_f0
    testl %eax, %eax
    jne gfdexec_internal_result
    cmpq $0, gfdexec_reply(%rip)
    jne gfdexec_internal_result
    movq gfdexec_reply+8(%rip), %rax
    testq %rax, %rax
    jne 1f
    movq gfdexec_reply+16(%rip), %rax
1:  jmp gfdexec_dispatch_return

gfdexec_generation:
    xorl %eax, %eax
    movl gfdexec_saved+24(%rip), %edx
    cmpl $4, %edx
    jae 1f
    shlq $5, %rdx
    leaq gfdexec_table(%rip), %r8
    movq (%r8,%rdx), %rax
1:  ret

/* Test-only opcode 0x7ff0 selects the already-admitted ELF. The coordinator
 * validates the native release list but does not reclaim the OFD objects. */
gfdexec_transition:
    cmpq $24, gfdexec_phase(%rip)
    jne gfdexec_bad_state
    cmpq $0x410000, gfdexec_saved+24(%rip)
    jne gfdexec_bad_state
    cmpq $GFD_EXEC_ELF_SIZE, gfdexec_saved+32(%rip)
    jne gfdexec_bad_state
    cmpq $0, gfdexec_saved+40(%rip)
    jne gfdexec_bad_state
    leaq gfdexec_table(%rip), %rsi
    leaq gfdexec_pre_sweep(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    movq gfdexec_elf+24(%rip), %rdi
    movl $0x602000, %esi
    movl $0x202, %edx
    call sysret_admit_f0
    testl %eax, %eax
    jne gfdexec_bad_state
#ifdef HEPTAKERNEL_TEST_GFD_EXEC_LATE_TAG
    movq $39, gfdexec_table+176(%rip)
#endif
    leaq gfdexec_sweep_q(%rip), %rdi
    movl $8, %esi
    leaq gfdexec_sweep_reply(%rip), %rdx
#ifdef HEPTAKERNEL_TEST_GFD_EXEC_SHORT_REPLY
    movl $71, %ecx
#else
    movl $72, %ecx
#endif
    leaq gfdexec_table(%rip), %r8
    movl $192, %r9d
#ifndef HEPTAKERNEL_TEST_GFD_EXEC_OMIT_SWEEP
    call gfdexec_exec_close_f0
#else
    xorl %eax, %eax
#endif
#if defined(HEPTAKERNEL_TEST_GFD_EXEC_LATE_TAG) || defined(HEPTAKERNEL_TEST_GFD_EXEC_SHORT_REPLY)
#ifdef HEPTAKERNEL_TEST_GFD_EXEC_LATE_TAG
    cmpl $2, %eax
    jne gfdexec_bad_state
    cmpq $2, gfdexec_sweep_reply(%rip)
    jne gfdexec_bad_state
    movq gfdexec_sweep_reply+8(%rip), %rax
    orq gfdexec_sweep_reply+16(%rip), %rax
    jne gfdexec_bad_state
    leaq gfdexec_sweep_reply+24(%rip), %rdi
    movq $-1, %rax
    movl $6, %ecx
    repe scasq
    jne gfdexec_bad_state
    movq $40, gfdexec_table+176(%rip) /* Undo only the deliberate injected tag. */
#else
    cmpl $1, %eax
    jne gfdexec_bad_state
    leaq gfdexec_sweep_reply(%rip), %rdi
    movq $-1, %rax
    movl $9, %ecx
    repe scasq
    jne gfdexec_bad_state
#endif
    leaq gfdexec_table(%rip), %rsi
    leaq gfdexec_pre_sweep(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    leaq gfdexec_sweep_refused(%rip), %rsi
    call puts64
    jmp fail64
#endif
    testl %eax, %eax
    jne gfdexec_bad_state
    leaq gfdexec_sweep_reply(%rip), %rsi
    leaq gfdexec_expected_release(%rip), %rdi
    movl $9, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    leaq gfdexec_table(%rip), %rsi
    leaq gfdexec_post_sweep(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    /* Repeating original HIA sweep must produce zero releases and no change. */
    leaq gfdexec_sweep_q(%rip), %rdi
    movl $8, %esi
    leaq gfdexec_repeat_reply(%rip), %rdx
    movl $24, %ecx
    leaq gfdexec_table(%rip), %r8
    movl $192, %r9d
    call gfdexec_exec_close_f0
    testl %eax, %eax
    jne gfdexec_bad_state
    movq gfdexec_repeat_reply(%rip), %rax
    orq gfdexec_repeat_reply+8(%rip), %rax
    orq gfdexec_repeat_reply+16(%rip), %rax
    jne gfdexec_bad_state
    leaq gfdexec_table(%rip), %rsi
    leaq gfdexec_post_sweep(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    leaq gfdexec_sweep_pass(%rip), %rsi
    call puts64
#ifdef HEPTAKERNEL_TEST_GFD_EXEC_WRONG_SURVIVOR
    movq $202, gfdexec_table+72(%rip)
#endif
#ifndef HEPTAKERNEL_TEST_GFD_EXEC_RETURN_OLD
    movq gfdexec_elf+24(%rip), %rax
    movq %rax, gfdexec_saved+104(%rip)
#endif
    movl $0x4242, %eax
    jmp gfdexec_dispatch_return

/* Raw syscall arguments plus two kernel-owned generation snapshots. */
gfdexec_table_ops:
    movq gfdexec_saved(%rip), %rax
    movq %rax, gfdexec_table_q(%rip)
    movq gfdexec_saved+24(%rip), %rax
    movq %rax, gfdexec_table_q+8(%rip)
    movq gfdexec_saved+32(%rip), %rax
    movq %rax, gfdexec_table_q+16(%rip)
    movq gfdexec_saved+40(%rip), %rax
    movq %rax, gfdexec_table_q+24(%rip)
    call gfdexec_generation
    movq %rax, gfdexec_table_q+32(%rip)
    xorl %eax, %eax
    movl gfdexec_saved+32(%rip), %edx
    cmpl $4, %edx
    jae 1f
    shlq $5, %rdx
    leaq gfdexec_table(%rip), %r8
    movq (%r8,%rdx), %rax
1:
    movq %rax, gfdexec_table_q+40(%rip)
    leaq gfdexec_table_q(%rip), %rdi
    movl $48, %esi
    leaq gfdexec_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfdexec_table(%rip), %r8
    movl $192, %r9d
    call gfdexec_table_f0
    testl %eax, %eax
    jne gfdexec_internal_result
    cmpq $0, gfdexec_reply(%rip)
    jne gfdexec_internal_result
    movq gfdexec_reply+8(%rip), %rax
    testq %rax, %rax
    jne 2f
    cmpq $3, gfdexec_saved(%rip)
    jne 3f
    movl gfdexec_saved+24(%rip), %r10d
    movq %r10, %r11
    shlq $5, %r10
    shlq $4, %r11
    leaq gfdexec_table(%rip), %r8
    cmpq $0, 8(%r8,%r10)
    jne gfdexec_bad_state
    cmpq $0, 16(%r8,%r10)
    jne gfdexec_bad_state
    cmpq $0, 136(%r8,%r11)
    jne gfdexec_bad_state
    movq (%r8,%r10), %rax
    cmpq gfdexec_reply+24(%rip), %rax
    jne gfdexec_bad_state
    cmpq 128(%r8,%r11), %rax
    jne gfdexec_bad_state
3:
    movq gfdexec_reply+16(%rip), %rax
2:  jmp gfdexec_dispatch_return

gfdexec_read:
    call gfdexec_generation
    movq %rax, gfdexec_route_q+8(%rip)
    movl gfdexec_saved+24(%rip), %eax
    movq %rax, gfdexec_route_q(%rip)
    leaq gfdexec_route_q(%rip), %rdi
    movl $24, %esi
    leaq gfdexec_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfdexec_table(%rip), %r8
    movl $128, %r9d
    call gfdexec_route_f0
    testl %eax, %eax
    jne gfdexec_internal_result
    cmpq $0, gfdexec_reply(%rip)
    jne gfdexec_internal_result
    movq gfdexec_reply+8(%rip), %rax
    testq %rax, %rax
    jne 2f
    xorl %edi, %edi
    xorl %esi, %esi                 /* descriptor already admitted by native route */
    movq gfdexec_saved+32(%rip), %rdx
    movq gfdexec_saved+40(%rip), %rcx
    call gfdexec_read_admit
    cmpq $1, %rax
    jne 2f
    movq gfdexec_reply+16(%rip), %rax
    leaq gfdexec_file_a(%rip), %r8
    cmpq $101, %rax
    je 1f
    cmpq $202, %rax
    jne gfdexec_internal_result
    leaq gfdexec_file_b(%rip), %r8
1:
    movq (%r8), %rax
    movq %rax, gfdexec_io_q+8(%rip)
    leaq gfdexec_io_q(%rip), %rdi
    movl $24, %esi
    leaq gfdexec_io_reply(%rip), %rdx
    movl $33, %ecx
    movl $32, %r9d
    call gfdexec_io_f0
    testl %eax, %eax
    jne gfdexec_internal_result
    cmpq $0, gfdexec_io_reply(%rip)
    jne gfdexec_internal_result
    movq gfdexec_io_reply+8(%rip), %rax
    testq %rax, %rax
    je 2f
    cmpq $1, %rax
    jne gfdexec_internal_result
    leaq gfdexec_io_reply(%rip), %rdi
    movl $33, %esi
    movl $0x600019, %edx
    movl $1, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gfdexec_checked_copy_f0
    cmpq $1, %rax
    jne gfdexec_internal_result
2:  jmp gfdexec_dispatch_return
gfdexec_internal_result:
    /* An internal shape refusal becomes a visible fixture error; semantic
     * mutants must be detected by independent assertions, not timeout. */
    movq $-5, %rax
    jmp gfdexec_dispatch_return

gfdexec_fault:
    cmpq $GFD_EXEC_B_BAD, 0(%rsp)
    je gfdexec_bad_user
    cmpq $(ARENA_MIN+gfdexec_user_bad-gfdexec_user_start), 0(%rsp)
    je gfdexec_bad_user
    cmpq $GFD_EXEC_B_OK, 0(%rsp)
    jne gfdexec_bad_state
    cmpq $GFD_EXEC_CALLS, gfdexec_phase(%rip)
    jne gfdexec_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, tss64+4(%rip)
    jne gfdexec_bad_state
    cmpq %rax, gfdexec_stack_exchange(%rip)
    jne gfdexec_bad_state
    subq $40, %rax
    cmpq %rax, %rsp
    jne gfdexec_bad_state
    cmpq $0x43, 8(%rsp)
    jne gfdexec_bad_state
    movq 16(%rsp), %rax
    andq $0x202, %rax
    cmpq $0x202, %rax
    jne gfdexec_bad_state
    cmpq $0x602000, 24(%rsp)
    jne gfdexec_bad_state
    cmpq $0x3b, 32(%rsp)
    jne gfdexec_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gfdexec_bad_state
    leaq gfdexec_table(%rip), %rsi
    leaq gfdexec_expected_table(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfdexec_bad_state
    movabsq $0x71b4938adc512ef0, %rax
    cmpq %rax, gfdexec_before(%rip)
    jne gfdexec_bad_state
    cmpq %rax, gfdexec_after(%rip)
    jne gfdexec_bad_state
    cmpq $1003, gfdexec_file_a(%rip)
    jne gfdexec_bad_state
    cmpq $3, gfdexec_file_a+8(%rip)
    jne gfdexec_bad_state
    cmpq $3, gfdexec_file_a+16(%rip)
    jne gfdexec_bad_state
    cmpq $2002, gfdexec_file_b(%rip)
    jne gfdexec_bad_state
    cmpq $2, gfdexec_file_b+8(%rip)
    jne gfdexec_bad_state
    cmpq $2, gfdexec_file_b+16(%rip)
    jne gfdexec_bad_state
    movabsq $0x7a7a7a7a7a636261, %rax
    cmpq %rax, gfdexec_file_a+24(%rip)
    jne gfdexec_bad_state
    movabsq $0x7a7a7a7a7a7a5655, %rax
    cmpq %rax, gfdexec_file_b+24(%rip)
    jne gfdexec_bad_state
    leaq emergency_stack_top(%rip), %rsp
    leaq gfdexec_pass(%rip), %rsi
    call puts64
    movl $0x16, %eax
    jmp debug_exit64
gfdexec_bad_state:
    leaq gfdexec_state_fail(%rip), %rsi
    call puts64
    jmp fail64
gfdexec_bad_user:
    leaq gfdexec_user_fail(%rip), %rsi
    call puts64
    jmp fail64

.set GFX_USER_BAD, gfdexec_user_bad
#include "vfs_guest_fd_exec_user.inc.S"

.pushsection .data.boot,"aw",@progbits
.balign 8
gfdexec_return_sites:
.popsection
gfdexec_user_start:
    gfx_call 0, 72, 0, 1, 0, 1
    gfx_call 1, 33, (GFD_EXEC_HIGH|0), (GFD_EXEC_HIGH|1), GFD_EXEC_HIGH, 1
    gfx_call 2, 72, 1, 1, 0, 0
    gfx_call 3, 33, 1, 1, 0, 1
    gfx_call 4, 292, 0, 0, 0, -22
    gfx_call 5, 292, 0xffffffff, 1, 1, -22
    gfx_call 6, 292, 0xffffffff, 1, 0, -9
    gfx_call 7, 33, 0, 4, 0, -9
    gfx_call 8, 292, 3, 2, 0x80000, 2
    gfx_call 9, 72, 2, 1, 0, 1
    gfx_read_user 10, 1, 0x61, 1
    gfx_read_user 11, 2, 0x55, 1
    gfx_call 12, 33, 0, 2, 0, 2
    gfx_call 13, 72, 2, 1, 0, 0
    gfx_read_user 14, 2, 0x62, 1
    gfx_call 15, 3, (GFD_EXEC_HIGH|1), GFD_EXEC_HIGH, GFD_EXEC_HIGH, 0
    gfx_call 16, 72, 1, 1, 0, -9
    gfx_call 17, 72, 0, 1030, 1, 1
    gfx_call 18, 72, 1, 1, 0, 1
    gfx_call 19, 3, 1, 0, 0, 0
    gfx_call 20, 292, 3, 1, 0x80000, 1
    gfx_call 21, 72, 1, 1, 0, 1
    gfx_call 22, 33, 0, 2, 0, 2
    gfx_call 23, 72, 0, 1, 0, 1
    /* Test-only transition opcode: success never resumes this continuation. */
    gfx_call 24, 0x7ff0, 0x410000, GFD_EXEC_ELF_SIZE, 0, 0
gfdexec_user_bad:
    ud2
gfdexec_user_end:

.pushsection .data.boot,"aw",@progbits
#include "../../build/guest-fd-exec-b-returns.inc"
.popsection

.pushsection .data.boot,"aw",@progbits
.balign 8
gfdexec_stack_exchange: .quad stack_top
gfdexec_phase: .quad 0
gfdexec_result: .quad 0
gfdexec_saved: .zero 120
gfdexec_before: .quad 0x71b4938adc512ef0
gfdexec_table:
    .quad 7, 101, 1, 0
    .quad 20, 0, 0, 0
    .quad 30, 0, 0, 0
    .quad 40, 202, 1, 0
    .quad 7, 1, 20, 0, 30, 0, 40, 0
gfdexec_after: .quad 0x71b4938adc512ef0
gfdexec_expected_table:
    .quad 9, 101, 1, 0
    .quad 26, 0, 0, 0
    .quad 34, 0, 0, 0
    .quad 40, 202, 1, 0
    .quad 9, 0, 26, 0, 34, 0, 40, 0
gfdexec_q: .zero 32
gfdexec_reply: .zero 40
gfdexec_table_q: .zero 48
gfdexec_sweep_q: .quad 1
gfdexec_sweep_reply:
    .rept 9
    .quad -1
    .endr
gfdexec_repeat_reply:
    .rept 3
    .quad -1
    .endr
gfdexec_expected_release: .quad 0,0,2,0,101,8,1,202,26
gfdexec_pre_sweep:
    .quad 7,101,1,0, 25,202,1,0, 33,101,1,0, 40,202,1,0
    .quad 7,1, 25,1, 33,0, 40,0
gfdexec_post_sweep:
    .quad 8,0,0,0, 26,0,0,0, 33,101,1,0, 40,202,1,0
    .quad 8,0, 26,0, 33,0, 40,0
gfdexec_route_q: .quad 0, 0, 0
gfdexec_io_q: .quad 0, 0, 1
gfdexec_io_reply: .zero 33
.balign 8
gfdexec_file_a: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
gfdexec_file_b: .quad 2000, 2, 0, 0x7a7a7a7a7a7a5655
gfdexec_frame_pass: .asciz "HIA GUEST FD EXEC FRAME ADMITTED\n"
gfdexec_pass: .asciz "HIA CPL3 FD TABLE ELF TRANSITION PASS\n"
gfdexec_state_fail: .asciz "HIA GUEST FD EXEC STATE MISMATCH\n"
gfdexec_user_fail: .asciz "HIA GUEST FD EXEC USER MISMATCH\n"
gfdexec_elf_pass: .asciz "HIA GUEST FD EXEC ELF MATERIALIZED\n"
gfdexec_elf_fail: .asciz "HIA GUEST FD EXEC ELF MISMATCH\n"
gfdexec_sweep_pass: .asciz "HIA GUEST FD EXEC RELEASE LIST PASS\n"
gfdexec_sweep_refused: .asciz "HIA GUEST FD EXEC SWEEP REFUSED INTACT\n"
gfdexec_b_entered: .asciz "HIA GUEST FD EXEC ELF B ENTERED\n"
.balign 8
gfdexec_selector: .quad 0,0
gfdexec_fill_receipt: .zero 16
gfdexec_envelope: .zero 40
gfdexec_elf:
    .incbin "build/guest-fd-exec-b.elf"
gfdexec_elf_end:
.popsection
