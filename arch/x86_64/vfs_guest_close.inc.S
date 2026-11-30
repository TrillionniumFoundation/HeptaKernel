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
    /* Bind admission to the live kernel-routed descriptor and cookie.
     * The table below is the same storage used by route and close. */
    movq gclose_q(%rip), %rax
    movq %rax, gclose_bound_q+8(%rip)
    movq gclose_q+8(%rip), %rax
    movq %rax, gclose_bound_q+16(%rip)
    movq gclose_r+16(%rip), %rax
    movq %rax, gclose_bound_q+24(%rip)
    movq gclose_bound_state+72(%rip), %rax
    movq %rax, gclose_bound_q+32(%rip)
    call gclose_bound_call
    testl %eax, %eax
    jne gclose_bad_state
    cmpq $0, gclose_bound_r(%rip)
    jne gclose_bad_state
    cmpq $101, gclose_bound_r+8(%rip)
    jne gclose_bad_state
    movq gclose_bound_r+24(%rip), %rax
    cmpq gclose_q+8(%rip), %rax
    jne gclose_bad_state
    movq gclose_bound_r+32(%rip), %rax
    cmpq gclose_bound_state(%rip), %rax
    jne gclose_bad_state
    movq gclose_bound_r+16(%rip), %rax
    cmpq $41, %rax
    jne gclose_bad_state
    cmpq gclose_bound_state+56(%rip), %rax
    jne gclose_bad_state
    cmpq gclose_bound_state+72(%rip), %rax
    jne gclose_bad_state
    cmpq $0, gclose_bound_state+64(%rip)
    jne gclose_bad_state
    /* The bounded one-CPU bridge projects the issued token and epoch
     * into the existing native release/reconciliation subject. */
    movq %rax, gclose_ledger+16(%rip)
    movq %rax, gclose_ledger+32(%rip)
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
    movq %rax, gclose_bound_state+48(%rip)
    cmpq $1, %rax
    jne 2f
    /* Reuse the saved fd-0 identity after its close. A different alias
     * remains live; the epoch is current and lease slot 1 is vacant. */
    movq gclose_bound_state+72(%rip), %rax
    movq %rax, gclose_bound_q+32(%rip)
    movq $1, gclose_bound_q+40(%rip)
    call gclose_bound_call
    cmpl $2, %eax
    jne gclose_bad_state
    cmpq $2, gclose_bound_r(%rip)
    jne gclose_bad_state
    movq gclose_bound_r+8(%rip), %rax
    orq gclose_bound_r+16(%rip), %rax
    orq gclose_bound_r+24(%rip), %rax
    orq gclose_bound_r+32(%rip), %rax
    jne gclose_bad_state
    /* Validate every state word, including both table rows, after
     * refusal. This deliberately fixed oracle is not an admission path. */
    leaq gclose_bound_state(%rip), %r8
    leaq gclose_bound_after_first_close(%rip), %r9
    xorl %ecx, %ecx
3:
    movq (%r8,%rcx,8), %rax
    cmpq (%r9,%rcx,8), %rax
    jne gclose_bad_state
    incl %ecx
    cmpl $18, %ecx
    jne 3b
    leaq gclose_bound_refused(%rip), %rsi
    call puts64
2:
    incq gclose_closes(%rip)
    xorl %eax, %eax
gclose_return:
    addq $8, %rsp
    ret

gclose_bound_call:
    subq $8, %rsp
    leaq gclose_bound_q(%rip), %rdi
    movl $48, %esi
    leaq gclose_bound_r(%rip), %rdx
    movl $40, %ecx
    leaq gclose_bound_state(%rip), %r8
    movl $144, %r9d
    call gclose_bound_f0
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

/* Inspect the outstanding work after the actual user comparisons. */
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
    cmpq $0, gclose_bound_state+48(%rip)
    jne gclose_bad_state
    cmpq %rax, gclose_bound_state+56(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_bound_state+64(%rip)
    jne gclose_bad_state
    cmpq %rax, gclose_bound_state+72(%rip)
    jne gclose_bad_state
#ifdef HEPTAKERNEL_TEST_GCLOSE_IRQ
    jmp gclose_irq_wait
gclose_complete:
    subq $8, %rsp
    movq gclose_pending_token(%rip), %rax
#endif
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
    /* Publish the release projection after committed native release. */
    movq gclose_ledger+16(%rip), %rax
    movq %rax, gclose_bound_state+56(%rip)
    movq gclose_ledger+32(%rip), %rax
    movq %rax, gclose_bound_state+72(%rip)
#ifdef HEPTAKERNEL_TEST_GCLOSE_IRQ
    addq $8, %rsp
#endif
    ret

#ifdef HEPTAKERNEL_TEST_GCLOSE_IRQ
/* Bounded UP fixture: arm a single timer only after the closed user has
 * entered the observer. Only this post-close phase enables the IRQ route. */
gclose_irq_wait:
    cli
    subq $8, %rsp
    leaq gclose_irq_ready(%rip), %rsi
    call puts64
#ifdef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
    call gclose_recycle_held
#endif
    /* Reset PIT output low before initializing the edge-triggered master. */
    movb $0x30, %al
    outb %al, $0x43
    movb $0x11, %al
    outb %al, $0x20
    outb %al, $0xa0
    movb $0x20, %al
    outb %al, $0x21
    movb $0x28, %al
    outb %al, $0xa1
    movb $0x04, %al
    outb %al, $0x21
    movb $0x02, %al
    outb %al, $0xa1
    movb $0x01, %al
    outb %al, $0x21
    outb %al, $0xa1
    movb $0xff, %al
    outb %al, $0xa1
    movb $0xfe, %al
    outb %al, $0x21
    /* Mode 0 binary one-shot, with interrupts only at the HLT boundary. */
    movw $32768, %ax
    outb %al, $0x40
    movb %ah, %al
    outb %al, $0x40
    sti
    hlt
gclose_irq_resume:
    cli
    movb $0xff, %al
    outb %al, $0x21
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al
    jnz gclose_bad_state
    cmpq $1, gclose_irq_completed(%rip)
    jne gclose_irq_incomplete
    cmpq $3, gclose_file+16(%rip)
    jne gclose_bad_state
    cmpq $0, gclose_bound_state+56(%rip)
    jne gclose_bad_state
    leaq gclose_irq_resumed(%rip), %rsi
    call puts64
#ifdef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
    call gclose_recycle_reissue
#endif
    addq $8, %rsp
    ret

gclose_irq_entry:
    /* Save call-clobbered GPRs before invoking the completion subject. */
    pushq %rax
    leaq gclose_irq_resume(%rip), %rax
    cmpq %rax, 8(%rsp)
    jne gclose_bad_state
    cmpq $0x08, 16(%rsp)
    jne gclose_bad_state
    testq $0x200, 24(%rsp)
    jz gclose_bad_state
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al
    jz gclose_bad_state
    cmpq $0, gclose_irq_completed(%rip)
    jne gclose_bad_state
    cmpq $0, 40(%rsp)            /* interrupted supervisor SS */
    jne gclose_bad_state
    testq $15, 32(%rsp)          /* aligned wait stack captured by hardware */
    jnz gclose_bad_state
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    /* Hardware saved the RSP on this long-mode interrupt frame. The
     * interrupted stack is 0 mod 16; nine pushes plus five frame words
     * leave 0 mod 16 before each call. */
    leaq gclose_irq_entered(%rip), %rsi
    call puts64
#ifndef HEPTAKERNEL_TEST_GCLOSE_IRQ_DROP
    call gclose_complete
    incq gclose_irq_completed(%rip)
    leaq gclose_irq_released(%rip), %rsi
    call puts64
#endif
    movb $0x60, %al
    outb %al, $0x20
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    iretq
gclose_irq_incomplete:
    leaq gclose_irq_missing(%rip), %rsi
    call puts64
    jmp gclose_bad_state
#endif

#ifdef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
gclose_recycle_held:
    subq $8, %rsp
    cld
    leaq gclose_bound_state(%rip), %rsi
    leaq gclose_recycle_snap(%rip), %rdi
    movl $22, %ecx
    rep movsq
    call gclose_recycle_call
    cmpl $3, %eax
    jne gclose_bad_state
    cmpq $3, gclose_recycle_reply(%rip)
    jne gclose_bad_state
    leaq gclose_bound_state(%rip), %rsi
    leaq gclose_recycle_snap(%rip), %rdi
    movl $22, %ecx
    repe cmpsq
    jne gclose_bad_state
    leaq gclose_recycle_blocked(%rip), %rsi
    call puts64
    addq $8, %rsp
    ret

gclose_recycle_reissue:
    subq $8, %rsp
    call gclose_recycle_call
    testl %eax, %eax
    jne gclose_bad_state
    cmpq $0, gclose_recycle_reply(%rip)
    jne gclose_bad_state
    /* The same fixed backing address now belongs to object 202. Observe
     * the scrubbed payload before routing/reading the new descriptor. */
    cld
    leaq gclose_bound_state(%rip), %rsi
    leaq gclose_recycle_expected(%rip), %rdi
    movl $22, %ecx
    repe cmpsq
    jne gclose_bad_state
    movq $0, gclose_q(%rip)
    movq $10, gclose_q+8(%rip)
    movq $0, gclose_q+16(%rip)
    call gclose_recycle_route
    cmpq $-9, gclose_r+8(%rip)
    jne gclose_bad_state
    movq $12, gclose_q+8(%rip)
    call gclose_recycle_route
    cmpq $0, gclose_r+8(%rip)
    jne gclose_bad_state
    cmpq $202, gclose_r+16(%rip)
    jne gclose_bad_state
    movq $1004, gclose_io_q+8(%rip)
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
    cmpb $0x78, gclose_io_r+32(%rip)
    jne gclose_bad_state
    cmpq $1, gclose_file+16(%rip)
    jne gclose_bad_state
    cmpq $1005, gclose_file(%rip)
    jne gclose_bad_state
    leaq gclose_recycle_pass(%rip), %rsi
    call puts64
    addq $8, %rsp
    ret

gclose_recycle_call:
    subq $8, %rsp
    leaq gclose_recycle_snap(%rip), %rdi  /* empty request */
    xorl %esi, %esi
    leaq gclose_recycle_reply(%rip), %rdx
    movl $8, %ecx
    leaq gclose_bound_state(%rip), %r8
    movl $176, %r9d
    call gclose_recycle_f0
    addq $8, %rsp
    ret

gclose_recycle_route:
    subq $8, %rsp
    leaq gclose_q(%rip), %rdi
    movl $24, %esi
    leaq gclose_r(%rip), %rdx
    movl $40, %ecx
    leaq gclose_table(%rip), %r8
    movl $64, %r9d
    call gclose_route_f0
    testl %eax, %eax
    jne gclose_bad_state
    addq $8, %rsp
    ret
#endif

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
/* Header, ledger metadata, then two rows in table A; table B is empty. */
gclose_bound_state: .quad 301, 302, 2, 0, 1, 101, 2, 0, 0, 40
gclose_table: .quad 10, 101, 1, 0, 20, 101, 1, 0
#ifdef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
/* Single owned interval: the 144-byte descriptor snapshot is followed by
 * the same 32-byte backing used by both the old and new native read. */
gclose_file: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
gclose_recycle_reply: .quad 0
gclose_recycle_snap: .zero 176
gclose_recycle_expected:
    .quad 301, 302, 2, 0, 1, 202, 1, 0, 0, 41
    .quad 12, 202, 1, 0, 21, 0, 0, 0
    .quad 1004, 1, 0, 0x78
#endif
gclose_ledger: .quad 101, 2, 0, 0, 40
gclose_bound_after_first_close:
    .quad 301, 302, 2, 0, 1, 101, 1, 41, 0, 41
    .quad 11, 0, 0, 0, 20, 101, 1, 0
#ifndef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
gclose_file: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
#endif
gclose_q: .quad 0, 0, 0
gclose_r: .zero 40
gclose_borrow_q: .quad 0, 101, 0
gclose_borrow_r: .zero 40
gclose_bound_q: .quad 301, 0, 0, 0, 0, 0
gclose_bound_r: .zero 40
gclose_io_q: .quad 0, 0, 1
gclose_io_r: .zero 33
gclose_state_error: .asciz "HIA GUEST CLOSE STATE MISMATCH\n"
gclose_user_error: .asciz "HIA GUEST CLOSE USER MISMATCH\n"
gclose_bound_refused: .asciz "HIA CPL3 CLOSED ALIAS BORROW REFUSED\n"
#ifdef HEPTAKERNEL_TEST_GCLOSE_IRQ
gclose_irq_completed: .quad 0
gclose_irq_ready: .asciz "HIA IRQ0 CLOSE DRAIN WAITING\n"
gclose_irq_entered: .asciz "HIA IRQ0 CLOSE DRAIN ENTERED\n"
gclose_irq_released: .asciz "HIA IRQ0 CLOSE DRAIN RELEASED\n"
gclose_irq_resumed: .asciz "HIA IRQ0 CLOSE DRAIN RESUMED\n"
gclose_irq_missing: .asciz "HIA IRQ0 CLOSE DRAIN INCOMPLETE\n"
#endif
#ifdef HEPTAKERNEL_TEST_GCLOSE_RECYCLE
gclose_recycle_blocked: .asciz "HIA FIXED BACKING REISSUE HELD REFUSED\n"
gclose_recycle_pass: .asciz "HIA FIXED BACKING REISSUE PASS\n"
#endif
gclose_pass: .asciz "HIA CPL3 CLOSE LEASE DRAIN PASS\n"
.popsection
