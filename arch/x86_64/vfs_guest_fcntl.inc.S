/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated NON-HIA privilege adapter and independent guest observer.
 * Original HIA objects perform fcntl, descriptor routing, RAM-file reads and
 * legacy close. The fixed table, single-owner execution and one-byte user
 * copy are explicit fixture boundaries, not a complete Linux dispatcher.
 */
.set GFCNTL_CALLS, 34
.set GFCNTL_HIGH, 0xa5c31f4800000000

gfcntl_entry:
    /* First memory operation exchanges only supervisor storage: no push or
     * read/write through the user RSP precedes the kernel-stack switch.
     * All user GPRs are captured before any register is used as scratch. */
    xchgq %rsp, gfcntl_stack_exchange(%rip)
    movq %rax, gfcntl_saved+0(%rip)
    movq %rbx, gfcntl_saved+8(%rip)
    movq %rbp, gfcntl_saved+16(%rip)
    movq %rdi, gfcntl_saved+24(%rip)
    movq %rsi, gfcntl_saved+32(%rip)
    movq %rdx, gfcntl_saved+40(%rip)
    movq %r8, gfcntl_saved+48(%rip)
    movq %r9, gfcntl_saved+56(%rip)
    movq %r10, gfcntl_saved+64(%rip)
    movq %r12, gfcntl_saved+72(%rip)
    movq %r13, gfcntl_saved+80(%rip)
    movq %r14, gfcntl_saved+88(%rip)
    movq %r15, gfcntl_saved+96(%rip)
    movq %rcx, gfcntl_saved+104(%rip)
    movq %r11, gfcntl_saved+112(%rip)
    movq gfcntl_phase(%rip), %r12
    cmpq $GFCNTL_CALLS, %r12
    jae gfcntl_bad_state
    movw %cs, %ax
    cmpw $0x08, %ax
    jne gfcntl_bad_state
    movw %ss, %ax
    cmpw $0x10, %ax
    jne gfcntl_bad_state
    pushfq
    popq %rax
    testq $0x200, %rax
    jne gfcntl_bad_state
    leaq syscall_kernel_entry64(%rip), %rax
    cmpq syscall_expected_lstar(%rip), %rax
    jne gfcntl_bad_state
    movq gfcntl_stack_exchange(%rip), %rdi
    movabsq $stack_top, %rsi
    movq tss64+4(%rip), %rdx
    call syscall_stack_admit_f0
    testl %eax, %eax
    jne gfcntl_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, %rsp
    jne gfcntl_bad_state
    leaq gfcntl_return_sites(%rip), %rax
    movq (%rax,%r12,8), %rdi
    movq gfcntl_saved+104(%rip), %rsi
    movq $0x202, %rdx
    movq gfcntl_saved+112(%rip), %rcx
    movq $0x602000, %r8
    movq gfcntl_stack_exchange(%rip), %r9
    call syscall_return_frame_admit_f0
    testl %eax, %eax
    jne gfcntl_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gfcntl_bad_state
    leaq gfcntl_frame_pass(%rip), %rsi
    call puts64
    call gfcntl_dispatch
    movq %rax, gfcntl_result(%rip)
    incq gfcntl_phase(%rip)
    movq gfcntl_saved+8(%rip), %rbx
    movq gfcntl_saved+16(%rip), %rbp
    movq gfcntl_saved+24(%rip), %rdi
    movq gfcntl_saved+32(%rip), %rsi
    movq gfcntl_saved+40(%rip), %rdx
    movq gfcntl_saved+48(%rip), %r8
    movq gfcntl_saved+56(%rip), %r9
    movq gfcntl_saved+64(%rip), %r10
#ifndef HEPTAKERNEL_TEST_GFCNTL_OMIT_R12
    movq gfcntl_saved+72(%rip), %r12
#endif
    movq gfcntl_saved+80(%rip), %r13
    movq gfcntl_saved+88(%rip), %r14
    movq gfcntl_saved+96(%rip), %r15
    movq gfcntl_saved+104(%rip), %rcx
    movq gfcntl_saved+112(%rip), %r11
    movq gfcntl_result(%rip), %rax
    xchgq %rsp, gfcntl_stack_exchange(%rip)
    sysretq

gfcntl_dispatch:
    subq $8, %rsp                    /* SysV alignment for nested HIA calls */
    movq gfcntl_saved(%rip), %rax
    cmpq $72, %rax
    je gfcntl_fcntl
    cmpq $3, %rax
    je gfcntl_close
    testq %rax, %rax
    je gfcntl_read
    movq $-38, %rax
gfcntl_dispatch_return:
    addq $8, %rsp
    ret

/* The raw syscall registers are not narrowed by this adapter. Only the
 * separate, kernel-side generation lookup uses the low descriptor index. */
gfcntl_fcntl:
    movq gfcntl_saved+24(%rip), %rax
    movq %rax, gfcntl_q(%rip)
    movq gfcntl_saved+32(%rip), %rax
    movq %rax, gfcntl_q+8(%rip)
    movq gfcntl_saved+40(%rip), %rax
    movq %rax, gfcntl_q+16(%rip)
    call gfcntl_generation
    movq %rax, gfcntl_q+24(%rip)
    leaq gfcntl_q(%rip), %rdi
    movl $32, %esi
    leaq gfcntl_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfcntl_table(%rip), %r8
    movl $192, %r9d
    call gfcntl_native_f0
    testl %eax, %eax
    jne gfcntl_internal_result
    cmpq $0, gfcntl_reply(%rip)
    jne gfcntl_internal_result
    movq gfcntl_reply+8(%rip), %rax
    testq %rax, %rax
    jne 1f
    movq gfcntl_reply+16(%rip), %rax
1:  jmp gfcntl_dispatch_return

gfcntl_generation:
    xorl %eax, %eax
    movl gfcntl_saved+24(%rip), %edx
    cmpl $4, %edx
    jae 1f
    shlq $5, %rdx
    leaq gfcntl_table(%rip), %r8
    movq (%r8,%rdx), %rax
1:  ret

/* This inherited close deliberately does not reset the flag sidecar.
 * Reissue through original HIA fcntl must overwrite its stale lifetime. */
gfcntl_close:
    call gfcntl_generation
    movq %rax, gfcntl_close_q+8(%rip)
    movl gfcntl_saved+24(%rip), %eax
    movq %rax, gfcntl_close_q(%rip)
    leaq gfcntl_close_q(%rip), %rdi
    movl $40, %esi
    leaq gfcntl_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfcntl_table(%rip), %r8
    movl $128, %r9d
    call gfcntl_close_f0
    testl %eax, %eax
    jne gfcntl_internal_result
    cmpq $0, gfcntl_reply(%rip)
    jne gfcntl_internal_result
    movq gfcntl_reply+8(%rip), %rax
    jmp gfcntl_dispatch_return

gfcntl_read:
    cmpq $0x601000, gfcntl_saved+32(%rip)
    jne gfcntl_bad_buffer
    cmpq $1, gfcntl_saved+40(%rip)
    jne gfcntl_bad_buffer
    call gfcntl_generation
    movq %rax, gfcntl_route_q+8(%rip)
    movl gfcntl_saved+24(%rip), %eax
    movq %rax, gfcntl_route_q(%rip)
    leaq gfcntl_route_q(%rip), %rdi
    movl $24, %esi
    leaq gfcntl_reply(%rip), %rdx
    movl $40, %ecx
    leaq gfcntl_table(%rip), %r8
    movl $128, %r9d
    call gfcntl_route_f0
    testl %eax, %eax
    jne gfcntl_internal_result
    cmpq $0, gfcntl_reply(%rip)
    jne gfcntl_internal_result
    movq gfcntl_reply+8(%rip), %rax
    testq %rax, %rax
    jne 2f
    movq gfcntl_reply+16(%rip), %rax
    leaq gfcntl_file_a(%rip), %r8
    cmpq $101, %rax
    je 1f
    cmpq $202, %rax
    jne gfcntl_internal_result
    leaq gfcntl_file_b(%rip), %r8
1:
    movq (%r8), %rax
    movq %rax, gfcntl_io_q+8(%rip)
    leaq gfcntl_io_q(%rip), %rdi
    movl $24, %esi
    leaq gfcntl_io_reply(%rip), %rdx
    movl $33, %ecx
    movl $32, %r9d
    call gfcntl_io_f0
    testl %eax, %eax
    jne gfcntl_internal_result
    cmpq $0, gfcntl_io_reply(%rip)
    jne gfcntl_internal_result
    movq gfcntl_io_reply+8(%rip), %rax
    testq %rax, %rax
    je 2f
    cmpq $1, %rax
    jne gfcntl_internal_result
    movb gfcntl_io_reply+32(%rip), %dl
    movb %dl, 0x601000
2:  jmp gfcntl_dispatch_return
gfcntl_bad_buffer:
    movq $-14, %rax
    jmp gfcntl_dispatch_return
gfcntl_internal_result:
    /* An internal shape refusal becomes a visible fixture error; semantic
     * mutants must be detected by independent CPL3 assertions, not timeout. */
    movq $-5, %rax
    jmp gfcntl_dispatch_return

gfcntl_fault:
    cmpq $(ARENA_MIN+gfcntl_user_bad-gfcntl_user_start), 0(%rsp)
    je gfcntl_bad_user
    cmpq $(ARENA_MIN+gfcntl_user_ok-gfcntl_user_start), 0(%rsp)
    jne gfcntl_bad_state
    cmpq $GFCNTL_CALLS, gfcntl_phase(%rip)
    jne gfcntl_bad_state
    movabsq $stack_top, %rax
    cmpq %rax, tss64+4(%rip)
    jne gfcntl_bad_state
    cmpq %rax, gfcntl_stack_exchange(%rip)
    jne gfcntl_bad_state
    subq $40, %rax
    cmpq %rax, %rsp
    jne gfcntl_bad_state
    cmpq $0x43, 8(%rsp)
    jne gfcntl_bad_state
    movq 16(%rsp), %rax
    andq $0x202, %rax
    cmpq $0x202, %rax
    jne gfcntl_bad_state
    cmpq $0x602000, 24(%rsp)
    jne gfcntl_bad_state
    cmpq $0x3b, 32(%rsp)
    jne gfcntl_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gfcntl_bad_state
    leaq gfcntl_table(%rip), %rsi
    leaq gfcntl_expected_table(%rip), %rdi
    movl $24, %ecx
    repe cmpsq
    jne gfcntl_bad_state
    movabsq $0x71b4938adc512ef0, %rax
    cmpq %rax, gfcntl_before(%rip)
    jne gfcntl_bad_state
    cmpq %rax, gfcntl_after(%rip)
    jne gfcntl_bad_state
    cmpq $1003, gfcntl_file_a(%rip)
    jne gfcntl_bad_state
    cmpq $3, gfcntl_file_a+8(%rip)
    jne gfcntl_bad_state
    cmpq $3, gfcntl_file_a+16(%rip)
    jne gfcntl_bad_state
    cmpq $2001, gfcntl_file_b(%rip)
    jne gfcntl_bad_state
    cmpq $2, gfcntl_file_b+8(%rip)
    jne gfcntl_bad_state
    cmpq $1, gfcntl_file_b+16(%rip)
    jne gfcntl_bad_state
    movabsq $0x7a7a7a7a7a636261, %rax
    cmpq %rax, gfcntl_file_a+24(%rip)
    jne gfcntl_bad_state
    movabsq $0x7a7a7a7a7a7a5655, %rax
    cmpq %rax, gfcntl_file_b+24(%rip)
    jne gfcntl_bad_state
    leaq emergency_stack_top(%rip), %rsp
    leaq gfcntl_pass(%rip), %rsi
    call puts64
    movl $0x16, %eax
    jmp debug_exit64
gfcntl_bad_state:
    leaq gfcntl_state_fail(%rip), %rsi
    call puts64
    jmp fail64
gfcntl_bad_user:
    leaq gfcntl_user_fail(%rip), %rsi
    call puts64
    jmp fail64

.macro gfcntl_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm

/* User checks every GPR that Linux SYSCALL preserves, including all supplied
 * argument registers. RAX, RCX and R11 are the three documented clobbers. */
.macro gfcntl_call phase, nr, fd, cmd, arg, expected
    movabsq $0x1011121314151617, %rbx
    movabsq $0x2021222324252627, %rbp
    movabsq $0x3031323334353637, %r8
    movabsq $0x4041424344454647, %r9
    movabsq $0x5051525354555657, %r10
    movabsq $0x6061626364656667, %r12
    movabsq $0x7071727374757677, %r13
    movabsq $0x18191a1b1c1d1e1f, %r14
    movabsq $0x28292a2b2c2d2e2f, %r15
    movabsq $\fd, %rdi
    movabsq $\cmd, %rsi
    movabsq $\arg, %rdx
    movl $\nr, %eax
    gfcntl_flags
gfcntl_site_\phase:
    syscall
gfcntl_return_\phase:
    cmpq $\expected, %rax
    jne gfcntl_user_bad
    movabsq $\fd, %rax
    cmpq %rax, %rdi
    jne gfcntl_user_bad
    movabsq $\cmd, %rax
    cmpq %rax, %rsi
    jne gfcntl_user_bad
    movabsq $\arg, %rax
    cmpq %rax, %rdx
    jne gfcntl_user_bad
    movabsq $0x1011121314151617, %rax
    cmpq %rax, %rbx
    jne gfcntl_user_bad
    movabsq $0x2021222324252627, %rax
    cmpq %rax, %rbp
    jne gfcntl_user_bad
    movabsq $0x3031323334353637, %rax
    cmpq %rax, %r8
    jne gfcntl_user_bad
    movabsq $0x4041424344454647, %rax
    cmpq %rax, %r9
    jne gfcntl_user_bad
    movabsq $0x5051525354555657, %rax
    cmpq %rax, %r10
    jne gfcntl_user_bad
    movabsq $0x6061626364656667, %rax
    cmpq %rax, %r12
    jne gfcntl_user_bad
    movabsq $0x7071727374757677, %rax
    cmpq %rax, %r13
    jne gfcntl_user_bad
    movabsq $0x18191a1b1c1d1e1f, %rax
    cmpq %rax, %r14
    jne gfcntl_user_bad
    movabsq $0x28292a2b2c2d2e2f, %rax
    cmpq %rax, %r15
    jne gfcntl_user_bad
    cmpq $0x602000, %rsp
    jne gfcntl_user_bad
    movabsq $0x735441434b475541, %rax
    cmpq %rax, -8(%rsp)
    jne gfcntl_user_bad
.pushsection .data.boot,"aw",@progbits
    .quad ARENA_MIN + gfcntl_return_\phase - gfcntl_user_start
.popsection
.endm

.macro gfcntl_read_user phase, fd, value, amount
    movl $0x5a5a5a5a, 0x601000
    gfcntl_call \phase, 0, \fd, 0x601000, 1, \amount
    cmpl $(0x5a5a5a00 | \value), 0x601000
    jne gfcntl_user_bad
.endm

.pushsection .data.boot,"aw",@progbits
.balign 8
gfcntl_return_sites:
.popsection
gfcntl_user_start:
    gfcntl_call 0, 72, (GFCNTL_HIGH|0), (GFCNTL_HIGH|1), GFCNTL_HIGH, 1
    gfcntl_call 1, 72, 0, 2, 0, 0
    gfcntl_call 2, 72, 0, 1, 0, 0
    gfcntl_call 3, 72, (GFCNTL_HIGH|0), (GFCNTL_HIGH|2), (GFCNTL_HIGH|3), 0
    gfcntl_call 4, 72, 0, 1, 0, 1
    gfcntl_call 5, 72, (GFCNTL_HIGH|0), GFCNTL_HIGH, GFCNTL_HIGH, 1
    gfcntl_call 6, 72, 1, 1, 0, 0
    gfcntl_call 7, 72, 0, 1, 0, 1
    gfcntl_call 8, 72, (GFCNTL_HIGH|0), (GFCNTL_HIGH|1030), (GFCNTL_HIGH|1), 2
    gfcntl_call 9, 72, 2, 1, 0, 1
    gfcntl_call 10, 72, 1, 2, 1, 0
    gfcntl_call 11, 72, 1, 1, 0, 1
    gfcntl_call 12, 72, 2, 2, 2, 0
    gfcntl_call 13, 72, 2, 1, 0, 0
    gfcntl_call 14, 72, 0, 1, 0, 1
    gfcntl_call 15, 72, 0, 0, 0, -24
    gfcntl_call 16, 72, 0, 0x7fffffff, 0, -22
    gfcntl_call 17, 72, 0xffffffff, 0x7fffffff, 0, -9
    gfcntl_call 18, 72, 0, 0, 4, -22
    gfcntl_call 19, 72, 0, 0, 0xffffffff, -22
    gfcntl_read_user 20, 1, 0x61, 1
    gfcntl_read_user 21, 2, 0x62, 1
    gfcntl_call 22, 3, 1, 0, 0, 0
    gfcntl_call 23, 72, 1, 1, 0, -9
    gfcntl_call 24, 72, 2, 1030, 0, 1
    gfcntl_call 25, 72, 1, 1, 0, 1
    gfcntl_call 26, 72, 2, 1, 0, 0
    gfcntl_read_user 27, 1, 0x63, 1
    gfcntl_read_user 28, 0, 0x5a, 0
    gfcntl_read_user 29, 3, 0x55, 1
    gfcntl_call 30, 3, 1, 0, 0, 0
    gfcntl_call 31, 3, 1, 0, 0, -9
    gfcntl_call 32, 999, 0, 0, 0, -38
    gfcntl_call 33, 72, 0, 1, 0, 1
gfcntl_user_ok:
    ud2
gfcntl_user_bad:
    ud2
gfcntl_user_end:

.pushsection .data.boot,"aw",@progbits
.balign 8
gfcntl_stack_exchange: .quad stack_top
gfcntl_phase: .quad 0
gfcntl_result: .quad 0
gfcntl_saved: .zero 120
gfcntl_before: .quad 0x71b4938adc512ef0
gfcntl_table:
    .quad 7, 101, 1, 0
    .quad 20, 0, 0, 0
    .quad 30, 0, 0, 0
    .quad 40, 202, 1, 0
    .quad 7, 1, 999, 1, 888, 0, 40, 0
gfcntl_after: .quad 0x71b4938adc512ef0
gfcntl_expected_table:
    .quad 7, 101, 1, 0
    .quad 24, 0, 0, 0
    .quad 31, 101, 1, 0
    .quad 40, 202, 1, 0
    .quad 7, 1, 23, 1, 31, 0, 40, 0
gfcntl_q: .zero 32
gfcntl_reply: .zero 40
gfcntl_close_q: .quad 0, 0, 1, 0, 0
gfcntl_route_q: .quad 0, 0, 0
gfcntl_io_q: .quad 0, 0, 1
gfcntl_io_reply: .zero 33
.balign 8
gfcntl_file_a: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
gfcntl_file_b: .quad 2000, 2, 0, 0x7a7a7a7a7a7a5655
gfcntl_frame_pass: .asciz "HIA GUEST FCNTL FRAME ADMITTED\n"
gfcntl_pass: .asciz "HIA CPL3 FCNTL FLAGS ALIASES REUSE PASS\n"
gfcntl_state_fail: .asciz "HIA GUEST FCNTL STATE MISMATCH\n"
gfcntl_user_fail: .asciz "HIA GUEST FCNTL USER MISMATCH\n"
.popsection
