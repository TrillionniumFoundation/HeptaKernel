/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA privilege wiring. Positional admission, FD permissions, effective
 * O_APPEND offset, shared inode publication and cursor preservation are native
 * HIA. The original positional RAM primitive consumes only private work bytes.
 */
gopen_pio:
    /* Linux rejects a negative position before looking up the fd. A second
     * call below checks positive position+count overflow after FD routing. */
    movq gopen_saved(%rip), %rdi
    movq gopen_saved+64(%rip), %rsi
    xorl %edx, %edx
    call gopen_pio_admit_f0
    testq %rax, %rax
    js gopen_dispatch_return
    movq %rax, gopen_route_q+16(%rip)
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
    movq gopen_saved+64(%rip), %rsi
    movq gopen_saved+40(%rip), %rdx
    call gopen_pio_admit_f0
    testq %rax, %rax
    js gopen_dispatch_return
    movq %rax, %rdi
    movq gopen_saved+32(%rip), %rsi
    movq gopen_saved+40(%rip), %rdx
    movl $0x600000, %ecx
    movl $4096, %r8d
    call gopen_admit_f0
    testq %rax, %rax
    js gopen_dispatch_return
    movq gopen_saved(%rip), %rax
    subq $12, %rax
    movq %rax, gopen_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_q+24(%rip)
    movq gopen_saved+64(%rip), %rax
    movq %rax, gopen_q+32(%rip)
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
    subq $10, %rax
    movq %rax, gopen_pio_q(%rip)
    movq gopen_plan_reply+88(%rip), %rax
    movq %rax, gopen_pio_q+8(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_pio_q+16(%rip)
    movq gopen_plan_reply+16(%rip), %rax
    movq %rax, gopen_pio_q+24(%rip)
    movq $32, gopen_request_length(%rip)
    cmpq $17, gopen_saved(%rip)
    je 2f
    movq gopen_saved+32(%rip), %rdi
    movq gopen_saved+40(%rip), %rsi
    leaq gopen_pio_q+32(%rip), %rdx
    movq %rsi, %rcx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_saved+40(%rip), %rax
    addq $32, %rax
    movq %rax, gopen_request_length(%rip)
2:
    leaq gopen_pio_q(%rip), %rdi
    movq gopen_request_length(%rip), %rsi
    leaq gopen_io_tx+4264(%rip), %rdx
    movl $4128, %ecx
    leaq gopen_io_tx+144(%rip), %r8
    movl $4120, %r9d
    call gopen_pram_f0
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_TAIL
    cmpq $6, gopen_phase(%rip)
    jne 3f
    xorb $1, gopen_io_tx+4263(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_REPLY
    cmpq $4, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+4280(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_INODE_EPOCH
    cmpq $4, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+136(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_OFD_EPOCH
    cmpq $4, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+96(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_EFFECTIVE_OFFSET
    cmpq $4, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+64(%rip)
3:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_PIO_BAD_REQUEST_OFFSET
    cmpq $4, gopen_phase(%rip)
    jne 3f
    xorq $1, gopen_io_tx+32(%rip)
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

.pushsection .data.boot,"aw",@progbits
.balign 8
gopen_pio_q: .zero 4128
gopen_pio_q_after: .quad 0x71b4938adc512ef0
.popsection
