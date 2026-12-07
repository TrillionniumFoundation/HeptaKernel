/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed transport for the HIA iovec planner and existing canonical RAM owner.
 * Import/range/prefix decisions are native HIA. User scatter stays private until
 * the existing scalar owner validates and publishes the complete transaction.
 */
gopen_iov:
    movq gopen_saved(%rip), %rax
    subq $16, %rax
    movq %rax, gopen_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_q+16(%rip)
    /* Phase zero is a read-only FD/mode plan, even for writev and zero count. */
    call gopen_plan
    testq %rax, %rax
    jne gopen_dispatch_return
    movq $0, gopen_iov_q(%rip)
    movq gopen_saved(%rip), %rax
    subq $19, %rax
    movq %rax, gopen_iov_q+8(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_iov_q+16(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_iov_q+24(%rip)
    movq $0x600000, gopen_iov_q+32(%rip)
    movq gopen_plan_reply+80(%rip), %rax
    movq %rax, gopen_iov_q+40(%rip)
    movq gopen_plan_reply+112(%rip), %rax
    movq %rax, gopen_iov_q+48(%rip)
    movq gopen_plan_reply+104(%rip), %rax
    movq %rax, gopen_iov_q+56(%rip)
    movq gopen_plan_reply+72(%rip), %rax
    movq %rax, gopen_iov_q+64(%rip)
    movq gopen_plan_reply+48(%rip), %rax
    movq %rax, gopen_iov_q+72(%rip)
    leaq gopen_iov_q(%rip), %rdi
    movl $80, %esi
    leaq gopen_iov_plan(%rip), %rdx
    movl $8256, %ecx
    leaq gopen_user_snapshot(%rip), %r8
    movl $4096, %r9d
    call gopen_iov_f0
    movslq %eax, %rax
    testq %rax, %rax
    js gopen_dispatch_return
    movq gopen_iov_plan+8(%rip), %rax
    testq %rax, %rax
    jz gopen_dispatch_return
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
    movq gopen_iov_q+8(%rip), %rax
    movq %rax, gopen_io_q(%rip)
    movq gopen_plan_reply+48(%rip), %rax
    movq %rax, gopen_io_q+8(%rip)
    movq gopen_iov_plan+8(%rip), %rax
    movq %rax, gopen_io_q+16(%rip)
    movq $24, gopen_request_length(%rip)
    cmpq $0, gopen_iov_q+8(%rip)
    je 1f
    leaq gopen_iov_plan+4160(%rip), %rdi
    movq gopen_iov_plan+8(%rip), %rsi
    leaq gopen_io_q+24(%rip), %rdx
    movq %rsi, %rcx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_iov_plan+8(%rip), %rax
    addq $24, %rax
    movq %rax, gopen_request_length(%rip)
1:
    leaq gopen_io_q(%rip), %rdi
    movq gopen_request_length(%rip), %rsi
    leaq gopen_io_tx+4264(%rip), %rdx
    movl $4128, %ecx
    leaq gopen_io_tx+144(%rip), %r8
    movl $4120, %r9d
    call gopen_ram_f0
#ifdef HEPTAKERNEL_TEST_GOPEN_IOV_PLAN_TAIL
    xorb $1, gopen_iov_plan+8255(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_IOV_RAM_BYTE
    cmpq $19, gopen_saved(%rip)
    jne 2f
    xorb $1, gopen_io_tx+4296(%rip)
2:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_IOV_OWNER_TAIL
    xorb $1, gopen_io_tx+4263(%rip)
#endif
    leaq gopen_io_tx+4264(%rip), %rdi
    movl $32, %esi
    leaq gopen_iov_q+80(%rip), %rdx
    movl $32, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_io_tx+4296(%rip), %rdi
    movl $4096, %esi
    leaq gopen_iov_q+112(%rip), %rdx
    movl $4096, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_user_snapshot(%rip), %rdi
    movl $4096, %esi
    leaq gopen_iov_preview(%rip), %rdx
    movl $4096, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
    movq $1, gopen_iov_q(%rip)
    leaq gopen_iov_q(%rip), %rdi
    movl $4208, %esi
    leaq gopen_iov_plan(%rip), %rdx
    movl $8256, %ecx
    leaq gopen_iov_preview(%rip), %r8
    movl $4096, %r9d
    call gopen_iov_f0
    movslq %eax, %rax
    testq %rax, %rax
    js gopen_dispatch_return
    leaq gopen_io_tx(%rip), %rdi
    movl $8392, %esi
    leaq gopen_io_q+24(%rip), %rdx
    movq gopen_iov_plan+8(%rip), %rcx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call gopen_owner_f0
    movslq %eax, %rax
    testq %rax, %rax
    js gopen_dispatch_return
    movq %rax, gopen_iov_result(%rip)
    cmpq $19, gopen_saved(%rip)
    jne 3f
#ifndef HEPTAKERNEL_TEST_GOPEN_IOV_SKIP_PREVIEW
    leaq gopen_iov_preview(%rip), %rdi
    movl $4096, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_internal
#endif
3:
    movq gopen_iov_result(%rip), %rax
    jmp gopen_dispatch_return

/* Independent raw observation only; none of these bytes feed the owners. */
gopen_iov_observe:
    subq $8, %rsp
    movq gopen_phase(%rip), %rax
    movq %rax, gopen_iov_context(%rip)
    movq gopen_saved(%rip), %rax
    movq %rax, gopen_iov_context+8(%rip)
    movq gopen_answer(%rip), %rax
    movq %rax, gopen_iov_context+16(%rip)
    movb $'J', %al
    leaq gopen_iov_context(%rip), %rdi
    movl $24, %esi
    call gopen_native_emit
    movb $'B', %al
    leaq gopen_state_snapshot(%rip), %rdi
    movl $8992, %esi
    call gopen_native_emit
    movb $'V', %al
    leaq gopen_state(%rip), %rdi
    movl $8992, %esi
    call gopen_native_emit
    movb $'Y', %al
    leaq gopen_user_snapshot(%rip), %rdi
    movl $4096, %esi
    call gopen_native_emit
    movb $'U', %al
    movl $0x600000, %edi
    movl $4096, %esi
    call gopen_native_emit
    addq $8, %rsp
    ret

.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_iov_q: .zero 4208
gopen_iov_q_after: .quad 0x71b4938adc512ef0
gopen_iov_plan: .zero 8256
gopen_iov_plan_after: .quad 0x71b4938adc512ef0
gopen_iov_preview: .zero 4096
gopen_iov_preview_after: .quad 0x71b4938adc512ef0
gopen_iov_result: .quad 0
gopen_iov_context: .zero 24
.popsection
