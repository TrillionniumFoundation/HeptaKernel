/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA positional adapter; included only by the dedicated CPL3 fixture.
 * Native HIA owns signed offset/count admission and checked publication.
 */
gio_pio_dispatch:
    /* Linux rejects a negative positional offset before descriptor lookup.
     * Calling the native gate with count zero performs that first admission. */
    movq gio_saved(%rip), %rdi
    movq gio_saved+64(%rip), %rsi     /* actual fourth syscall argument: R10 */
    xorl %edx, %edx
    call gio_pio_admit_f0
    testq %rax, %rax
    js gio_dispatch_return
    movq %rax, gio_pio_operation(%rip)
    jmp gio_route

gio_pio_execute:
    movq gio_saved(%rip), %rdi
    movq gio_saved+64(%rip), %rsi
    movq gio_saved+40(%rip), %rdx
    call gio_pio_admit_f0
    testq %rax, %rax
    js gio_dispatch_return
    movq %rax, gio_pio_operation(%rip)
    movq %rax, %rdi
    movq gio_saved+32(%rip), %rsi
    movq gio_saved+40(%rip), %rdx
    movl $0x600000, %ecx
    movl $4096, %r8d
    call gio_admit_f0
    testq %rax, %rax
    js gio_dispatch_return
    /* Independent observations only, never used as a publication source. */
    movq gio_current(%rip), %rsi
    leaq gio_state_snapshot(%rip), %rdi
    movl $4120, %ecx
    rep movsb
    movl $0x600000, %esi
    leaq gio_user_snapshot(%rip), %rdi
    movl $4096, %ecx
    rep movsb
    movq gio_pio_operation(%rip), %rax
    movq %rax, gio_pio_transaction(%rip)
    addq $7, %rax
    movq %rax, gio_pio_q(%rip)
    movq gio_saved+40(%rip), %rax
    movq %rax, gio_pio_transaction+8(%rip)
    movq %rax, gio_pio_q+16(%rip)
    movq gio_saved+64(%rip), %rax
    movq %rax, gio_pio_transaction+40(%rip)
    movq %rax, gio_pio_q+24(%rip)
    movq gio_current(%rip), %rdi
    movq (%rdi), %rax
    movq %rax, gio_pio_transaction+16(%rip)
    movq %rax, gio_pio_q+8(%rip)
    movq 8(%rdi), %rax
    movq %rax, gio_pio_transaction+24(%rip)
    movq 16(%rdi), %rax
    movq %rax, gio_pio_transaction+32(%rip)
    movl $4120, %esi
    leaq gio_pio_transaction+4176(%rip), %rdx
    movl $4120, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gio_copy_f0
    testl %eax, %eax
    jne gio_reject
    movq $32, gio_request_length(%rip)
    cmpq $0, gio_pio_operation(%rip)
    je 1f
    movq gio_saved+32(%rip), %rdi
    movq gio_saved+40(%rip), %rsi
    leaq gio_pio_q+32(%rip), %rdx
    movq %rsi, %rcx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gio_copy_f0
    testl %eax, %eax
    jne gio_reject
    movq gio_saved+40(%rip), %rax
    addq $32, %rax
    movq %rax, gio_request_length(%rip)
1:
    leaq gio_pio_q(%rip), %rdi
    movq gio_request_length(%rip), %rsi
    leaq gio_pio_transaction+48(%rip), %rdx
    movl $4128, %ecx
    leaq gio_pio_transaction+4176(%rip), %r8
    movl $4120, %r9d
    call gio_pio_data_f0
#ifdef HEPTAKERNEL_TEST_GPIO_BAD_STATUS
    cmpq $0, gio_phase(%rip)
    jne 2f
    movq $4, gio_pio_transaction+48(%rip)
2:
#endif
#ifdef HEPTAKERNEL_TEST_GPIO_BAD_PAYLOAD
    cmpq $0, gio_phase(%rip)
    jne 2f
    xorb $1, gio_pio_transaction+80(%rip)
2:
#endif
#ifdef HEPTAKERNEL_TEST_GPIO_BAD_CURSOR
    cmpq $0, gio_phase(%rip)
    jne 2f
    addq $1, gio_pio_transaction+4192(%rip)
2:
#endif
#ifdef HEPTAKERNEL_TEST_GPIO_BAD_OLD_CURSOR
    cmpq $0, gio_phase(%rip)
    jne 2f
    addq $1, gio_pio_transaction+32(%rip)
2:
#endif
#ifdef HEPTAKERNEL_TEST_GPIO_BAD_TAIL
    cmpq $2, gio_phase(%rip)
    jne 2f
    xorb $1, gio_pio_transaction+8295(%rip)
2:
#endif
    leaq gio_pio_transaction(%rip), %rdi
    movl $8296, %esi
    movq gio_current(%rip), %rdx
    movl $4120, %ecx
    movq gio_saved+32(%rip), %r8
    movq gio_saved+40(%rip), %r9
    call gio_pio_commit_f0
    movslq %eax, %rax
    cmpq $-5, %rax
    je gio_reject
    jmp gio_dispatch_return

.pushsection .data.boot,"aw",@progbits
.balign 8
gio_pio_operation: .quad 0
gio_pio_transaction: .zero 8296
gio_pio_transaction_after: .quad 0x71b4938adc512ef0
gio_pio_q: .zero 4128
gio_pio_q_after: .quad 0x71b4938adc512ef0
.popsection
