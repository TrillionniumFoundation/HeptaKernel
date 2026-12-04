/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA privilege adapter and independent observer. Native HIA owns fd
 * permission routing, complete user-range admission, staged RAM transitions,
 * bulk copy, complete reply/payload validation and publication. This fixture
 * has a single exclusive owner, fixed OFDs and an already mapped user page.
 */
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
.set GIO_CALLS, 40
#else
.set GIO_CALLS, 43
#endif
.set GIO_HIGH, 0xa5c31f4800000000

gio_entry:
    /* First memory operation exchanges only supervisor storage: no push or
     * read/write through the user RSP precedes the kernel-stack switch.
     * All user GPRs are captured before any register is used as scratch. */
    xchgq %rsp, gio_stack_exchange(%rip)
    movq %rax, gio_saved+0(%rip)
    movq %rbx, gio_saved+8(%rip)
    movq %rbp, gio_saved+16(%rip)
    movq %rdi, gio_saved+24(%rip)
    movq %rsi, gio_saved+32(%rip)
    movq %rdx, gio_saved+40(%rip)
    movq %r8, gio_saved+48(%rip)
    movq %r9, gio_saved+56(%rip)
    movq %r10, gio_saved+64(%rip)
    movq %r12, gio_saved+72(%rip)
    movq %r13, gio_saved+80(%rip)
    movq %r14, gio_saved+88(%rip)
    movq %r15, gio_saved+96(%rip)
    movq %rcx, gio_saved+104(%rip)
    movq %r11, gio_saved+112(%rip)
    movq gio_phase(%rip), %r12
    cmpq $GIO_CALLS, %r12
    jae gio_bad_state
    movw %cs, %ax
    cmpw $0x08, %ax
    jne gio_bad_state
    movw %ss, %ax
    cmpw $0x10, %ax
    jne gio_bad_state
    pushfq
    popq %rax
    testq $0x200, %rax
    jne gio_bad_state
    leaq syscall_kernel_entry64(%rip), %rax
    cmpq syscall_expected_lstar(%rip), %rax
    jne gio_bad_state
    movq gio_stack_exchange(%rip), %rdi
    movabsq $stack_top, %rsi
    movq tss64+4(%rip), %rdx
    call syscall_stack_admit_f0
    testl %eax, %eax
    jne gio_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, %rsp
    jne gio_bad_state
    leaq gio_return_sites(%rip), %rax
    movq (%rax,%r12,8), %rdi
    movq gio_saved+104(%rip), %rsi
    movq $0x202, %rdx
    movq gio_saved+112(%rip), %rcx
    movq $0x602000, %r8
    movq gio_stack_exchange(%rip), %r9
    call syscall_return_frame_admit_f0
    testl %eax, %eax
    jne gio_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gio_bad_state
    leaq gio_frame_pass(%rip), %rsi
    call puts64
    call gio_dispatch
    movq %rax, gio_result(%rip)
    incq gio_phase(%rip)
    movq gio_saved+8(%rip), %rbx
    movq gio_saved+16(%rip), %rbp
    movq gio_saved+24(%rip), %rdi
    movq gio_saved+32(%rip), %rsi
    movq gio_saved+40(%rip), %rdx
    movq gio_saved+48(%rip), %r8
    movq gio_saved+56(%rip), %r9
    movq gio_saved+64(%rip), %r10
#ifdef HEPTAKERNEL_TEST_GPIO_CORRUPT_R10
    xorq $1, %r10
#endif
#ifndef HEPTAKERNEL_TEST_GIO_OMIT_R12
    movq gio_saved+72(%rip), %r12
#endif
    movq gio_saved+80(%rip), %r13
    movq gio_saved+88(%rip), %r14
    movq gio_saved+96(%rip), %r15
    movq gio_saved+104(%rip), %rcx
    movq gio_saved+112(%rip), %r11
    movq gio_result(%rip), %rax
    xchgq %rsp, gio_stack_exchange(%rip)
    sysretq

gio_dispatch:
    subq $8, %rsp
    movq gio_saved(%rip), %rax
    cmpq $1, %rax
    jbe gio_route
    cmpq $8, %rax
    je gio_route
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    cmpq $17, %rax
    je gio_pio_dispatch
    cmpq $18, %rax
    je gio_pio_dispatch
#endif
    movq $-38, %rax
gio_dispatch_return:
    addq $8, %rsp
    ret

gio_route:
    /* Linux takes fd as int; preserve the complete user argument for return. */
    movl gio_saved+24(%rip), %eax
    movq %rax, gio_route_q(%rip)
    xorq %rdx, %rdx
    cmpl $4, %eax
    jae 1f
    shlq $5, %rax
    leaq gio_table(%rip), %rsi
    movq (%rsi,%rax), %rdx
1:
    movq %rdx, gio_route_q+8(%rip)
    movq gio_saved(%rip), %rax
    cmpq $8, %rax
    jne 2f
    movl $2, %eax                   /* lseek needs a live object, not read mode */
2:
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    cmpq $17, %rax
    jb 2f
    movq gio_pio_operation(%rip), %rax
2:
#endif
    movq %rax, gio_route_q+16(%rip)
    leaq gio_route_q(%rip), %rdi
    movl $24, %esi
    leaq gio_route_reply(%rip), %rdx
    movl $40, %ecx
    leaq gio_table(%rip), %r8
    movl $128, %r9d
    call gio_route_f0
    testl %eax, %eax
    jne gio_internal
    cmpq $0, gio_route_reply(%rip)
    jne gio_internal
    movq gio_route_reply+8(%rip), %rax
    testq %rax, %rax
    jne gio_dispatch_return
    movq gio_route_reply+16(%rip), %rax
    leaq gio_file_a(%rip), %rdx
    cmpq $101, %rax
    je 3f
    leaq gio_file_b(%rip), %rdx
    cmpq $202, %rax
    je 3f
    leaq gio_file_c(%rip), %rdx
    cmpq $303, %rax
    jne gio_internal
3:
    movq %rdx, gio_current(%rip)
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    cmpq $17, gio_saved(%rip)
    je gio_pio_execute
    cmpq $18, gio_saved(%rip)
    je gio_pio_execute
#endif
    cmpq $8, gio_saved(%rip)
    je gio_seek
    /* Admit the entire requested span before any copy or state transition. */
    movq gio_saved(%rip), %rdi
    movq gio_saved+32(%rip), %rsi
    movq gio_saved+40(%rip), %rdx
    movl $0x600000, %ecx
    movl $4096, %r8d
    call gio_admit_f0
    testq %rax, %rax
    js gio_dispatch_return

    /* Independent snapshots are observation only, never functional state. */
    movq gio_current(%rip), %rsi
    leaq gio_state_snapshot(%rip), %rdi
    movl $4120, %ecx
    rep movsb
    movl $0x600000, %esi
    leaq gio_user_snapshot(%rip), %rdi
    movl $4096, %ecx
    rep movsb
    movq gio_saved(%rip), %rax
    movq %rax, gio_transaction(%rip)
    movq %rax, gio_io_q(%rip)
    movq gio_saved+40(%rip), %rax
    movq %rax, gio_transaction+8(%rip)
    movq %rax, gio_io_q+16(%rip)
    movq gio_current(%rip), %rdx
    movq (%rdx), %rax
    movq %rax, gio_transaction+16(%rip)
    movq %rax, gio_io_q+8(%rip)
    movq 8(%rdx), %rax
    movq %rax, gio_transaction+24(%rip)
    movq 16(%rdx), %rax
    movq %rax, gio_transaction+32(%rip)
    movq %rdx, %rdi
    movl $4120, %esi
    leaq gio_transaction+4168(%rip), %rdx
    movl $4120, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gio_copy_f0                 /* native full-state staging */
    testl %eax, %eax
    jne gio_reject
    movq $24, gio_request_length(%rip)
    cmpq $0, gio_saved(%rip)
    je 4f
    movq gio_saved+32(%rip), %rdi
    movq gio_saved+40(%rip), %rsi
    leaq gio_io_q+24(%rip), %rdx
    movq %rsi, %rcx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gio_copy_f0                 /* native copy from admitted user input */
    testl %eax, %eax
    jne gio_reject
    movq gio_saved+40(%rip), %rax
    addq $24, %rax
    movq %rax, gio_request_length(%rip)
4:
    leaq gio_io_q(%rip), %rdi
    movq gio_request_length(%rip), %rsi
    leaq gio_transaction+40(%rip), %rdx
    movl $4128, %ecx
    leaq gio_transaction+4168(%rip), %r8
    movl $4120, %r9d
    call gio_io_f0                   /* only private staged state can change */

    /* Explicit corruptions exercise native commit preflight in the guest. */
#ifdef HEPTAKERNEL_TEST_GIO_BAD_STATUS
    cmpq $2, gio_phase(%rip)
    jne 5f
    movq $4, gio_transaction+40(%rip)
5:
#endif
#ifdef HEPTAKERNEL_TEST_GIO_BAD_COUNT
    cmpq $2, gio_phase(%rip)
    jne 5f
    xorq $1, gio_transaction+48(%rip)
5:
#endif
#ifdef HEPTAKERNEL_TEST_GIO_BAD_PAYLOAD
    cmpq $3, gio_phase(%rip)
    jne 5f
    xorb $1, gio_transaction+72(%rip)
5:
#endif
#ifdef HEPTAKERNEL_TEST_GIO_BAD_TAIL
    cmpq $2, gio_phase(%rip)
    jne 5f
    xorb $1, gio_transaction+8287(%rip)
5:
#endif
#ifdef HEPTAKERNEL_TEST_GIO_BAD_CURSOR
    cmpq $2, gio_phase(%rip)
    jne 5f
    addq $1, gio_transaction+4184(%rip)
5:
#endif
    leaq gio_transaction(%rip), %rdi
    movl $8288, %esi
    movq gio_current(%rip), %rdx
    movl $4120, %ecx
    movq gio_saved+32(%rip), %r8
    movq gio_saved+40(%rip), %r9
    call gio_commit_f0               /* all headers and all bytes, then publish */
    movslq %eax, %rax
    cmpq $-5, %rax
    jne gio_dispatch_return
gio_reject:
    movq gio_current(%rip), %rsi
    leaq gio_state_snapshot(%rip), %rdi
    movl $4120, %ecx
    repe cmpsb
    jne gio_bad_state
    movl $0x600000, %esi
    leaq gio_user_snapshot(%rip), %rdi
    movl $4096, %ecx
    repe cmpsb
    jne gio_bad_state
    leaq gio_unchanged(%rip), %rsi
    call puts64
gio_internal:
    movq $-5, %rax
    jmp gio_dispatch_return

/* Existing native seek owns offset arithmetic and generation/state changes.
 * This is bounded RAM-file lseek, not a general VFS or filesystem hook. */
gio_seek:
    movl gio_saved+40(%rip), %eax
    cmpl $2, %eax
    ja gio_seek_invalid
    addq $2, %rax
    movq %rax, gio_seek_q(%rip)
    movq gio_current(%rip), %r8
    movq (%r8), %rax
    movq %rax, gio_seek_q+8(%rip)
    movq gio_saved+32(%rip), %rax
    movq %rax, gio_seek_q+16(%rip)
    leaq gio_seek_q(%rip), %rdi
    movl $24, %esi
    leaq gio_seek_reply(%rip), %rdx
    movl $32, %ecx
    movl $4120, %r9d
    call gio_seek_f0
    cmpl $8, %eax
    je gio_seek_invalid
    testl %eax, %eax
    jne gio_internal
    cmpq $0, gio_seek_reply(%rip)
    jne gio_internal
    cmpq $0, gio_seek_reply+8(%rip)
    jne gio_internal
    movq gio_current(%rip), %rdx
    movq (%rdx), %rax
    cmpq %rax, gio_seek_reply+24(%rip)
    jne gio_internal
    movq 16(%rdx), %rax
    cmpq %rax, gio_seek_reply+16(%rip)
    jne gio_internal
    jmp gio_dispatch_return
gio_seek_invalid:
    movq $-22, %rax
    jmp gio_dispatch_return

gio_fault:
    cmpq $(ARENA_MIN+gio_user_bad-gio_user_start), 0(%rsp)
    je gio_bad_user
    cmpq $(ARENA_MIN+gio_user_ok-gio_user_start), 0(%rsp)
    jne gio_bad_state
    cmpq $GIO_CALLS, gio_phase(%rip)
    jne gio_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, tss64+4(%rip)
    jne gio_bad_state
    cmpq %rax, gio_stack_exchange(%rip)
    jne gio_bad_state
    subq $40, %rax
    cmpq %rax, %rsp
    jne gio_bad_state
    cmpq $0x43, 8(%rsp)
    jne gio_bad_state
    movq 16(%rsp), %rax
    andq $0x202, %rax
    cmpq $0x202, %rax
    jne gio_bad_state
    cmpq $0x602000, 24(%rsp)
    jne gio_bad_state
    cmpq $0x3b, 32(%rsp)
    jne gio_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gio_bad_state
    leaq gio_table(%rip), %rsi
    leaq gio_expected_table(%rip), %rdi
    movl $128, %ecx
    repe cmpsb
    jne gio_bad_state
    leaq gio_file_a(%rip), %rsi
    leaq gio_expected_a(%rip), %rdi
    movl $4120, %ecx
    repe cmpsb
    jne gio_bad_state
    leaq gio_file_b(%rip), %rsi
    leaq gio_expected_b(%rip), %rdi
    movl $4120, %ecx
    repe cmpsb
    jne gio_bad_state
    leaq gio_file_c(%rip), %rsi
    leaq gio_expected_c(%rip), %rdi
    movl $4120, %ecx
    repe cmpsb
    jne gio_bad_state
    movabsq $0x71b4938adc512ef0, %rax
    cmpq %rax, gio_before(%rip)
    jne gio_bad_state
    cmpq %rax, gio_table_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_file_a_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_file_b_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_file_c_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_transaction_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_io_q_after(%rip)
    jne gio_bad_state
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    cmpq %rax, gio_pio_transaction_after(%rip)
    jne gio_bad_state
    cmpq %rax, gio_pio_q_after(%rip)
    jne gio_bad_state
#endif
    leaq emergency_stack_top(%rip), %rsp
    leaq gio_pass(%rip), %rsi
    call puts64
    movl $0x16, %eax
    jmp debug_exit64
gio_bad_state:
    leaq gio_state_fail(%rip), %rsi
    call puts64
    jmp fail64
gio_bad_user:
    leaq gio_user_fail(%rip), %rsi
    call puts64
    jmp fail64

#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
#include "vfs_guest_pio.inc.S"
#endif
#include "vfs_guest_io_user.inc.S"

.pushsection .data.boot,"aw",@progbits
.balign 8
gio_stack_exchange: .quad stack_top
gio_phase: .quad 0
gio_result: .quad 0
gio_current: .quad 0
gio_request_length: .quad 0
gio_saved: .zero 120
gio_route_q: .zero 24
gio_route_reply: .zero 40
gio_seek_q: .zero 24
gio_seek_reply: .zero 32
gio_state_snapshot: .zero 4120
gio_user_snapshot: .zero 4096
gio_before: .quad 0x71b4938adc512ef0
gio_table:
    .quad 7, 101, 3, 0
    .quad 20, 101, 3, 0
    .quad 30, 202, 1, 0
    .quad 40, 303, 3, 0
gio_table_after: .quad 0x71b4938adc512ef0
gio_expected_table:
    .quad 7, 101, 3, 0
    .quad 20, 101, 3, 0
    .quad 30, 202, 1, 0
    .quad 40, 303, 3, 0
gio_file_a:
    .quad 1000, 32, 0
    .ascii "abcdefghijklmnopqrstuvwxyz012345"
    .fill 4064, 1, 0x7a
gio_file_a_after: .quad 0x71b4938adc512ef0
gio_file_b:
    .quad 2000, 4096, 0
    .set gio_pattern_index, 0
    .rept 4096
    .byte (gio_pattern_index*17+3)&255
    .set gio_pattern_index, gio_pattern_index+1
    .endr
gio_file_b_after: .quad 0x71b4938adc512ef0
gio_file_c:
    .quad 3000, 4090, 4090
    .fill 4096, 1, 0x63
gio_file_c_after: .quad 0x71b4938adc512ef0
gio_expected_a:
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    .quad 1006, 4096, 13
    .fill 4096, 1, 0x6b
#else
    .quad 1012, 4096, 4096
    .ascii "HELLOfghijklmnopqrstuvwxyz012345"
    .zero 32
    .byte 0x58
    .fill 4031, 1, 0x6b
#endif
gio_expected_b:
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    .quad 2000, 4096, 0
#else
    .quad 2001, 4096, 4096
#endif
    .set gio_pattern_index, 0
    .rept 4096
    .byte (gio_pattern_index*17+3)&255
    .set gio_pattern_index, gio_pattern_index+1
    .endr
gio_expected_c:
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    .quad 3002, 4096, 4096
    .fill 4090, 1, 0x63
    .zero 4
    .byte 0x80, 0x81
#else
    .quad 3003, 4096, 4096
    .fill 4090, 1, 0x63
    .byte 0x80, 0x81, 0x82, 0x83, 0x84, 0x85
#endif
gio_transaction: .zero 8288
gio_transaction_after: .quad 0x71b4938adc512ef0
gio_io_q: .zero 4120
gio_io_q_after: .quad 0x71b4938adc512ef0
gio_frame_pass: .asciz "HIA GUEST IO FRAME ADMITTED\n"
gio_unchanged: .asciz "HIA GUEST IO REJECTED UNCHANGED\n"
gio_pass:
#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
    .asciz "HIA CPL3 POSITIONAL IO CURSOR PASS\n"
#else
    .asciz "HIA CPL3 VARIABLE IO ALIASES BOUNDS PASS\n"
#endif
gio_state_fail: .asciz "HIA GUEST IO STATE MISMATCH\n"
gio_user_fail: .asciz "HIA GUEST IO USER MISMATCH\n"
.popsection
