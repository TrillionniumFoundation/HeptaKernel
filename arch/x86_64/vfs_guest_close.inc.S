/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed one-CPU guest fixture. HIA performs route, data, close and lease
 * operations; this bridge owns the fixed description and pending request.
 */
gclose_dispatch:
    subq $8, %rsp
    movq gclose_fd(%rip), %rax
    movq %rax, gclose_q(%rip)
    shlq $5, %rax
    leaq gclose_table(%rip), %r8
    movq (%r8,%rax), %rax
    movq %rax, gclose_q+8(%rip)
    leaq gclose_calls(%rip), %rax
    movq gclose_phase(%rip), %rcx
    cmpq $3, (%rax,%rcx,8)
    je gclose_close
    movq $0, gclose_q+16(%rip)
    leaq gclose_q(%rip), %rdi
    movl $24, %esi
    leaq gclose_r(%rip), %rdx
    movl $40, %ecx
    leaq gclose_table(%rip), %r8
    movl $64, %r9d
    call gclose_route_f0
    testl %eax, %eax
    jne gclose_bad_state
    movq gclose_r+8(%rip), %rax
    testq %rax, %rax
    jne gclose_return             /* native EBADF, no user copy or data operation */
    cmpq $101, gclose_r+16(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_phase(%rip)
    jne 1f
    /* Admit one deferred read lease on the routed object, retaining its
     * native-issued token after the initial one-byte user read. */
    movq $0, gclose_borrow_q(%rip)
    movq $0, gclose_borrow_q+16(%rip)
    call gclose_lease_call
    cmpq $41, gclose_borrow_r+24(%rip)
    jne gclose_bad_state
    movq gclose_borrow_r+24(%rip), %rax
    movq %rax, gclose_pending_token(%rip)
1:
    movq gclose_file(%rip), %rax
    movq %rax, gclose_io_q+8(%rip)
    leaq gclose_io_q(%rip), %rdi
    movl $24, %esi
    leaq gclose_io_r(%rip), %rdx
    movl $33, %ecx
    leaq gclose_file(%rip), %r8
    movl $32, %r9d
    call gclose_io_f0
    testl %eax, %eax
    jne gclose_bad_state
    cmpq $0, gclose_io_r(%rip)
    jne gclose_bad_state
    cmpq $1, gclose_io_r+8(%rip)
    jne gclose_bad_state
    incq gclose_reads(%rip)
    movb gclose_io_r+32(%rip), %dl
    movb %dl, 0x601000
    movl $1, %eax
    jmp gclose_return

gclose_close:
    leaq gclose_q(%rip), %rdi
    movl $16, %esi
    leaq gclose_r(%rip), %rdx
    movl $40, %ecx
    leaq gclose_table(%rip), %r8
    movl $64, %r9d
    call gclose_close_f0
    testl %eax, %eax
    jne gclose_bad_state
    movq gclose_r+8(%rip), %rax
    testq %rax, %rax
    jne gclose_return             /* duplicate close does not reconcile twice */
    cmpq $101, gclose_r+16(%rip)
    jne gclose_bad_state
    movq $2, gclose_borrow_q(%rip)
    movq gclose_r+32(%rip), %rax  /* exact surviving aliases from native close */
    movq %rax, gclose_borrow_q+16(%rip)
    call gclose_lease_call
    movq gclose_r+32(%rip), %rax
    cmpq %rax, gclose_borrow_r+16(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_borrow_r+32(%rip)
    jne gclose_bad_state         /* even last ordinary close still leaves the lease */
    incq gclose_closes(%rip)
    xorl %eax, %eax
gclose_return:
    addq $8, %rsp
    ret

gclose_lease_call:
    subq $8, %rsp
    leaq gclose_borrow_q(%rip), %rdi
    movl $24, %esi
    leaq gclose_borrow_r(%rip), %rdx
    movl $40, %ecx
    leaq gclose_ledger(%rip), %r8
    movl $40, %r9d
    call gclose_borrow_f0
    testl %eax, %eax
    jne gclose_bad_state
    cmpq $0, gclose_borrow_r+8(%rip)
    jne gclose_bad_state
    addq $8, %rsp
    ret

/* Called by the independent completion trap, after actual user comparisons. */
gclose_verify:
    cmpq $6, gclose_phase(%rip)
    jne gclose_bad_state
    cmpq $2, gclose_reads(%rip)
    jne gclose_bad_state
    cmpq $2, gclose_closes(%rip)
    jne gclose_bad_state
    cmpq $11, gclose_table(%rip)
    jne gclose_bad_state
    cmpq $21, gclose_table+32(%rip)
    jne gclose_bad_state
    movq gclose_table+8(%rip), %rax
    orq gclose_table+16(%rip), %rax
    orq gclose_table+24(%rip), %rax
    orq gclose_table+40(%rip), %rax
    orq gclose_table+48(%rip), %rax
    orq gclose_table+56(%rip), %rax
    jne gclose_bad_state
    cmpq $2, gclose_file+16(%rip)
    jne gclose_bad_state
    cmpq $1002, gclose_file(%rip)
    jne gclose_bad_state
    cmpq $3, gclose_file+8(%rip)
    jne gclose_bad_state
    movabsq $0x7a7a7a7a7a636261, %rax
    cmpq %rax, gclose_file+24(%rip)
    jne gclose_bad_state
    cmpq $101, gclose_ledger(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_ledger+8(%rip)
    jne gclose_bad_state
    movq gclose_pending_token(%rip), %rax
    cmpq $41, %rax
    jne gclose_bad_state
    cmpq %rax, gclose_ledger+16(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_ledger+24(%rip)
    jne gclose_bad_state
    cmpq %rax, gclose_ledger+32(%rip)
    jne gclose_bad_state
    /* Complete the deferred read against the held description after both
     * user descriptors are retired, then release that exact lease. */
    movq %rax, gclose_borrow_q+16(%rip)
    movq $1, gclose_borrow_q(%rip)
    movq gclose_file(%rip), %rax
    movq %rax, gclose_io_q+8(%rip)
    leaq gclose_io_q(%rip), %rdi
    movl $24, %esi
    leaq gclose_io_r(%rip), %rdx
    movl $33, %ecx
    leaq gclose_file(%rip), %r8
    movl $32, %r9d
    call gclose_io_f0
    testl %eax, %eax
    jne gclose_bad_state
    cmpq $1, gclose_io_r+8(%rip)
    jne gclose_bad_state
    cmpb $0x63, gclose_io_r+32(%rip)
    jne gclose_bad_state
    cmpq $3, gclose_file+16(%rip)
    jne gclose_bad_state
    call gclose_lease_call
    cmpq $1, gclose_borrow_r+32(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_ledger+16(%rip)
    jne gclose_bad_state
    ret

gclose_bad_state:
    leaq gclose_state_error(%rip), %rsi
    call puts64
    jmp fail64
gclose_bad_user:
    leaq gclose_user_error(%rip), %rsi
    call puts64
    jmp fail64

.macro gclose_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm
.macro gclose_read fd, phase, value, amount
    movl $0x5a5a5a5a, 0x601000
    movl $\fd, %edi
    movl $0x601000, %esi
    movl $1, %edx
    xorl %eax, %eax
    gclose_flags
    syscall
gclose_ret_\phase:
    cmpq $\amount, %rax
    jne gclose_user_bad
    cmpl $(0x5a5a5a00 | \value), 0x601000
    jne gclose_user_bad
.endm
.macro gclose_close_user fd, phase, result
    movl $\fd, %edi
    movl $3, %eax
    gclose_flags
    syscall
gclose_ret_\phase:
    cmpq $\result, %rax
    jne gclose_user_bad
.endm
gclose_user_start:
    gclose_read 0, 0, 0x61, 1
    gclose_close_user 0, 1, 0
    gclose_read 1, 2, 0x62, 1
    gclose_close_user 1, 3, 0
    gclose_read 1, 4, 0x5a, -9
    gclose_close_user 1, 5, -9
gclose_user_ok:
    ud2
gclose_user_bad:
    ud2
gclose_user_end:
.pushsection .data.boot,"aw",@progbits
.balign 8
gclose_ret_addr:
    .quad ARENA_MIN + gclose_ret_0 - gclose_user_start
    .quad ARENA_MIN + gclose_ret_1 - gclose_user_start
    .quad ARENA_MIN + gclose_ret_2 - gclose_user_start
    .quad ARENA_MIN + gclose_ret_3 - gclose_user_start
    .quad ARENA_MIN + gclose_ret_4 - gclose_user_start
    .quad ARENA_MIN + gclose_ret_5 - gclose_user_start
gclose_calls: .quad 0, 3, 0, 3, 0, 3
gclose_phase: .quad 0
gclose_fd: .quad 0
gclose_reads: .quad 0
gclose_closes: .quad 0
gclose_pending_token: .quad 0
gclose_table: .quad 10, 101, 1, 0, 20, 101, 1, 0
gclose_ledger: .quad 101, 2, 0, 0, 40
gclose_file: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
gclose_q: .quad 0, 0, 0
gclose_r: .zero 40
gclose_borrow_q: .quad 0, 101, 0
gclose_borrow_r: .zero 40
gclose_io_q: .quad 0, 0, 1
gclose_io_r: .zero 33
gclose_state_error: .asciz "HIA GUEST CLOSE STATE MISMATCH\n"
gclose_user_error: .asciz "HIA GUEST CLOSE USER MISMATCH\n"
gclose_pass: .asciz "HIA CPL3 CLOSE LEASE DRAIN PASS\n"
.popsection
