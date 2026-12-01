/* SPDX-License-Identifier: GPL-2.0-only */
/* Bounded qualification bridge, not a general syscall ABI. */
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
pit_fd_syscall_setup64:
    movl $0xc0000081, %ecx         /* IA32_STAR */
    xorl %eax, %eax
    movl $0x00300008, %edx         /* same kernel selector as the boot bridge */
    wrmsr
    movl $0xc0000084, %ecx         /* IA32_FMASK */
    movl $0x47700, %eax
    xorl %edx, %edx
    wrmsr
    leaq pit_fd_syscall_entry64(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xc0000082, %ecx         /* IA32_LSTAR */
    wrmsr
    movl $0xc0000080, %ecx         /* IA32_EFER */
    rdmsr
    orl $1, %eax
    wrmsr
    ret

pit_fd_syscall_entry64:
    /* SYSCALL does not switch stacks, unlike #UD. Do not push, call or
     * dereference the user RSP before switching to the bounded UP stack. */
    movq %rsp, pit_fd_user_rsp(%rip)
    movabsq $stack_top, %rsp
    pushq %rax
    pushfq
    popq %rax
    testq $0x47700, %rax          /* actual post-SYSCALL kernel flags */
    jnz pit_fd_bad64
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    movq %rdi, pit_fd_abi_fd(%rip)
    movq %rsi, pit_fd_abi_buf(%rip)
    movq %rdx, pit_fd_abi_len(%rip)
    movq pit_fd_abi_calls(%rip), %rax
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    cmpq $7, %rax
#else
    cmpq $6, %rax
#endif
    ja pit_fd_bad64
    leaq pit_fd_abi_rips(%rip), %rdi
#else
    testq %rdi, %rdi
    jne pit_fd_bad64
    movq pit_fd_calls(%rip), %rax
    cmpq $2, %rax
    ja pit_fd_bad64
    leaq pit_fd_trap_rips(%rip), %rdi
#endif
    movq (%rdi,%rax,8), %rdi      /* fixed known user continuation */
    movq %rcx, %rsi               /* actual hardware continuation */
    movq $0x202, %rdx
    movq %r11, %rcx               /* actual captured user flags */
    movq $PC3_A_STACK, %r8
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    cmpq $6, %rax
#else
    cmpq $5, %rax
#endif
#else
    cmpq $1, %rax
#endif
    jne 1f
    movq $PC3_B_STACK, %r8
1:
    movq pit_fd_user_rsp(%rip), %r9
    /* Keep captured continuation and stack for the admitted IRET frame. */
    pushq %rdi
    pushq %r9
    subq $8, %rsp
    call syscall_return_frame_admit_f0
    addq $8, %rsp
    testl %eax, %eax
    jne pit_fd_bad64
    popq %r8
    popq %rcx
    popq %rax
    pushq $0x3b
    pushq %r8
    pushq $0x202
    pushq $0x33
    pushq %rcx
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    leaq pml4(%rip), %rdx
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    cmpq $6, pit_fd_abi_calls(%rip)
#else
    cmpq $5, pit_fd_abi_calls(%rip)
#endif
    jne 2f
    leaq pit_cpl3_b_root(%rip), %rdx
2:
    movq %cr3, %rcx
    cmpq %rdx, %rcx
    jne pit_fd_bad64
    incq pit_fd_abi_calls(%rip)
    /* Linux x86-64 read register layout, only the one fixed FD and buffer.
     * All rejection/zero paths precede the native cursor mutation. */
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    movq %rax, %rdi
    movq pit_fd_abi_fd(%rip), %rsi
    movq pit_fd_abi_buf(%rip), %rdx
    movq pit_fd_abi_len(%rip), %rcx
    subq $8, %rsp
    call pit_fd_read_admit_f0
    addq $8, %rsp
    cmpq $1, %rax
    je 3f
    iretq
3:
#else
    testq %rax, %rax
    jne pit_fd_abi_enosys
    cmpq $0, pit_fd_abi_fd(%rip)
    jne pit_fd_abi_ebadf
    cmpq $0, pit_fd_abi_len(%rip)
    je pit_fd_abi_zero_reply
    cmpq $1, pit_fd_abi_len(%rip)
    jne pit_fd_abi_einval
    cmpq $PC3_FD_BUF, pit_fd_abi_buf(%rip)
    jne pit_fd_abi_efault
#endif
#endif
    xorl %edi, %edi
    /* Reuse native FD/read and live-root checks before bounded IRETQ. */
#endif
pit_fd_read64:
    cmpq $0x33, 8(%rsp)
    jne pit_fd_bad64
    cmpq $0x3b, 32(%rsp)
    jne pit_fd_bad64
    testq $0x200, 16(%rsp)
    jz pit_fd_bad64
    testq %rdi, %rdi                    /* user submitted fd 0 */
    jne pit_fd_bad64
    movq pit_fd_calls(%rip), %r8
    cmpq $2, %r8
    ja pit_fd_bad64
    leaq pit_fd_trap_rips(%rip), %rdx
    movq (%rdx,%r8,8), %rdx
    cmpq %rdx, 0(%rsp)
    jne pit_fd_bad64
    cmpb %r8b, pit_cpl3_request(%rip)
    jne pit_fd_bad64
    leaq pml4(%rip), %rdx
    movq $PC3_A_STACK, %rcx
    leaq pit_fd_a(%rip), %r9
    leaq pit_fd_file_a(%rip), %r10
    movq $101, %r11
    cmpq $1, %r8
    jne 1f
    leaq pit_cpl3_b_root(%rip), %rdx
    movq $PC3_B_STACK, %rcx
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_FD_TABLE
    leaq pit_fd_b(%rip), %r9
#endif
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_FD_BACKING
    leaq pit_fd_file_b(%rip), %r10
#endif
    movq $202, %r11
1:
    cmpq %rcx, 24(%rsp)
    jne pit_fd_bad64
    movq %cr3, %rcx
    cmpq %rdx, %rcx
    jne pit_fd_bad64
    /* The bounded user fixture keeps RAX and R12 as context canaries.
     * Other call-clobbered GPRs are scratch registers in this trap ABI. */
    movq %rdi, pit_fd_route_q(%rip)
    pushq %rax
    pushq %r10
    pushq %r11
    leaq pit_fd_route_q(%rip), %rdi
    movl $24, %esi
    leaq pit_fd_route_r(%rip), %rdx
    movl $40, %ecx
    movq %r9, %r8
    movl $32, %r9d
    call pit_fd_route_f0
    testl %eax, %eax
    jne pit_fd_bad64
    cmpq $0, pit_fd_route_r+8(%rip)
    jne pit_fd_bad64
    popq %r11
    cmpq %r11, pit_fd_route_r+16(%rip)
    jne pit_fd_bad64
    popq %r8
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY
    /* Fixed supervisor-owned file pointer, before the native commit. */
    movq %r8, pit_fd_snapshot_file(%rip)
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_SNAPSHOT
#ifdef HEPTAKERNEL_TEST_PC3_BAD_PRE_SIZE
    /* Actual malformed supervisor state, before any native read commit. */
    movq $9, 8(%r8)
#endif
    leaq pit_fd_read_q(%rip), %rdi
    xorl %esi, %esi
    leaq pit_fd_snapshot(%rip), %rdx
    movl $49, %ecx
    movl $32, %r9d
    call pit_fd_read_snapshot_f0
    movq pit_fd_snapshot_file(%rip), %r8
#ifdef HEPTAKERNEL_TEST_PC3_BAD_PRE_SIZE
    cmpq $0, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $1000, 0(%r8)
    jne pit_fd_bad64
    cmpq $9, 8(%r8)
    jne pit_fd_bad64
    cmpq $0, 16(%r8)
    jne pit_fd_bad64
    cmpb $97, 24(%r8)
    jne pit_fd_bad64
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_fd_bad64
    testl %eax, %eax
    jnz 5f
    cmpq $0, pit_fd_snapshot(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot+8(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot+16(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot+24(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot+32(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot+40(%rip)
    jne pit_fd_bad64
    cmpb $0, pit_fd_snapshot+48(%rip)
    jne pit_fd_bad64
    leaq pit_fd_snapshot_bad(%rip), %rsi
    jmp pit_cpl3_refuse64
5:
    cmpl $1, %eax
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot(%rip)
    jne pit_fd_bad64
    cmpq $1000, pit_fd_snapshot+8(%rip)
    jne pit_fd_bad64
    cmpq $9, pit_fd_snapshot+16(%rip)
    jne pit_fd_bad64
    cmpb $97, pit_fd_snapshot+48(%rip)
    jne pit_fd_bad64
    leaq pit_fd_snapshot_bypassed(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
    cmpl $1, %eax
    jne pit_fd_bad64
#else
    movq 16(%r8), %rax
    movq %rax, pit_fd_snapshot(%rip)
    /* Fixed 32-byte supervisor fixture: only eight payload bytes exist. */
    cmpq $8, %rax
    jae pit_fd_bad64
    movzbl 24(%r8,%rax), %eax
    movb %al, pit_fd_snapshot+48(%rip)
    movq 0(%r8), %rax
    movq %rax, pit_fd_snapshot+8(%rip)
    movq 8(%r8), %rax
    movq %rax, pit_fd_snapshot+16(%rip)
#endif
#endif
    movq (%r8), %rax
    movq %rax, pit_fd_read_q+8(%rip)
    leaq pit_fd_read_q(%rip), %rdi
    movl $24, %esi
    leaq pit_fd_read_r(%rip), %rdx
    movl $33, %ecx
    movl $32, %r9d
    call pit_fd_read_f0
    testl %eax, %eax
    jne pit_fd_bad64
#ifndef HEPTAKERNEL_TEST_PIT_CR3_FD_CHECKED_COPY
    cmpq $1, pit_fd_read_r+8(%rip)
    jne pit_fd_bad64
#endif
#ifndef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    movzbq pit_fd_read_r+32(%rip), %r13
#endif
    incq pit_fd_calls(%rip)
    popq %rax
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    /* The pointer was checked exactly; use the fixed private RW/NX mapping
     * under the verified active root, never an arbitrary user address. */
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY
#if defined(HEPTAKERNEL_TEST_PC3_BAD_READ_COUNT)
    movq $2, pit_fd_read_r+8(%rip)
#elif defined(HEPTAKERNEL_TEST_PC3_BAD_READ_STATUS)
    movb $1, pit_fd_read_r+7(%rip)
#endif
    leaq pit_fd_read_r(%rip), %rdi
    movl $33, %esi
    movq $PC3_FD_BUF, %rdx
    movl $1, %ecx
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY
    /* Snapshot actual state after the native commit; the reply is NOT
     * the source of expected metadata. Fault controls occur first. */
    movq pit_fd_snapshot_file(%rip), %r8
#if defined(HEPTAKERNEL_TEST_PC3_BAD_READ_POSITION)
    movq $2, pit_fd_read_r+16(%rip)
#elif defined(HEPTAKERNEL_TEST_PC3_BAD_READ_GENERATION)
    movq $1002, pit_fd_read_r+24(%rip)
#elif defined(HEPTAKERNEL_TEST_PC3_BAD_LIVE_SIZE)
    movq $3, 8(%r8)
#elif defined(HEPTAKERNEL_TEST_PC3_BAD_LIVE_CURSOR)
    movq $2, 16(%r8)
#elif defined(HEPTAKERNEL_TEST_PC3_BAD_READ_PAYLOAD)
    movb $113, pit_fd_read_r+32(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_POST_SNAPSHOT
    /* Native post-state capture records actual bytes, including malformed
     * state, so the subsequent independent publication guard can reject. */
    pushq %rax
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    leaq pit_fd_read_q(%rip), %rdi
    xorl %esi, %esi
    leaq pit_fd_snapshot(%rip), %rdx
    movl $49, %ecx
    movl $32, %r9d
    call pit_fd_post_snapshot_f0
    cmpl $1, %eax
    jne pit_fd_bad64
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rax
#ifdef HEPTAKERNEL_TEST_PC3_POST_CAPTURE_CHECK
    /* Same independent observer for the honest and wrong-cursor object.
     * Stop before publication and verify the real state and destination. */
    cmpq $1, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_file_a(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_a+8(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $0x6261, pit_fd_file_a+24(%rip)
    jne pit_fd_bad64
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot(%rip)
    jne pit_fd_bad64
    cmpq $1000, pit_fd_snapshot+8(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_snapshot+16(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_snapshot+32(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_snapshot+40(%rip)
    jne pit_fd_bad64
    cmpb $97, pit_fd_snapshot+48(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_snapshot+24(%rip)
    je 6f
    cmpq $2, pit_fd_snapshot+24(%rip)
    jne pit_fd_bad64
    leaq pit_fd_post_capture_wrong(%rip), %rsi
    jmp pit_cpl3_refuse64
6:
    leaq pit_fd_post_capture_ok(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
#else
    movq 16(%r8), %r9
    movq %r9, pit_fd_snapshot+24(%rip)
    movq 0(%r8), %r9
    movq %r9, pit_fd_snapshot+32(%rip)
    movq 8(%r8), %r9
    movq %r9, pit_fd_snapshot+40(%rip)
#endif
    leaq pit_fd_snapshot(%rip), %r8
    movl $49, %r9d
#else
    leaq pit_fd_read_r(%rip), %r8
    xorl %r9d, %r9d
#endif
    subq $8, %rsp
    call pit_fd_read_copy_f0
    addq $8, %rsp
#if defined(HEPTAKERNEL_TEST_PC3_BAD_READ_COUNT) || defined(HEPTAKERNEL_TEST_PC3_BAD_READ_STATUS)
    /* Same boot observer for real and mutated native objects. */
    cmpq $1, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_b+16(%rip)
    jne pit_fd_bad64
#ifdef HEPTAKERNEL_TEST_PC3_BAD_READ_COUNT
    cmpq $2, pit_fd_read_r+8(%rip)
    jne pit_fd_bad64
#else
    cmpb $1, pit_fd_read_r+7(%rip)
    jne pit_fd_bad64
#endif
    testl %eax, %eax
    jnz 4f
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_header_bad(%rip), %rsi
    jmp pit_cpl3_refuse64
4:
    cmpl $1, %eax
    jne pit_fd_bad64
    cmpq $0x5a613d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_header_bypassed(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
#if defined(HEPTAKERNEL_TEST_PC3_BAD_READ_POSITION) || defined(HEPTAKERNEL_TEST_PC3_BAD_READ_GENERATION) || defined(HEPTAKERNEL_TEST_PC3_BAD_LIVE_SIZE) || defined(HEPTAKERNEL_TEST_PC3_BAD_LIVE_CURSOR)
    /* Independent observer on the same image for native bypass. */
    cmpq $1, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_snapshot(%rip)
    jne pit_fd_bad64
    cmpq $1000, pit_fd_snapshot+8(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_snapshot+16(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_file_a(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_snapshot+32(%rip)
    jne pit_fd_bad64
    cmpq $2000, pit_fd_file_b(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_b+16(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_b+8(%rip)
    jne pit_fd_bad64
    cmpq $0x6261, pit_fd_file_a+24(%rip)
    jne pit_fd_bad64
    cmpq $0x7978, pit_fd_file_b+24(%rip)
    jne pit_fd_bad64
#ifdef HEPTAKERNEL_TEST_PC3_BAD_LIVE_CURSOR
    cmpq $2, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_snapshot+24(%rip)
    jne pit_fd_bad64
#else
    cmpq $1, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_snapshot+24(%rip)
    jne pit_fd_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PC3_BAD_LIVE_SIZE
    cmpq $3, pit_fd_file_a+8(%rip)
    jne pit_fd_bad64
    cmpq $3, pit_fd_snapshot+40(%rip)
    jne pit_fd_bad64
#else
    cmpq $2, pit_fd_file_a+8(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_snapshot+40(%rip)
    jne pit_fd_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PC3_BAD_READ_POSITION
    cmpq $2, pit_fd_read_r+16(%rip)
#else
    cmpq $1, pit_fd_read_r+16(%rip)
#endif
    jne pit_fd_bad64
#ifdef HEPTAKERNEL_TEST_PC3_BAD_READ_GENERATION
    cmpq $1002, pit_fd_read_r+24(%rip)
#else
    cmpq $1001, pit_fd_read_r+24(%rip)
#endif
    jne pit_fd_bad64
    cmpq $0, pit_fd_read_r(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_read_r+8(%rip)
    jne pit_fd_bad64
    cmpb $97, pit_fd_read_r+32(%rip)
    jne pit_fd_bad64
    testl %eax, %eax
    jnz 5f
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_transition_bad(%rip), %rsi
    jmp pit_cpl3_refuse64
5:
    cmpl $1, %eax
    jne pit_fd_bad64
    cmpq $0x5a613d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_transition_bypassed(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
#ifdef HEPTAKERNEL_TEST_PC3_BAD_READ_PAYLOAD
    /* Observe actual committed state and the independently corrupted reply. */
    cmpq $1, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_file_a(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_a+8(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $0x6261, pit_fd_file_a+24(%rip)
    jne pit_fd_bad64
    cmpq $2000, pit_fd_file_b(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_b+8(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_file_b+16(%rip)
    jne pit_fd_bad64
    cmpq $0x7978, pit_fd_file_b+24(%rip)
    jne pit_fd_bad64
    cmpq $0, pit_fd_read_r(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_read_r+8(%rip)
    jne pit_fd_bad64
    cmpq $1, pit_fd_read_r+16(%rip)
    jne pit_fd_bad64
    cmpq $1001, pit_fd_read_r+24(%rip)
    jne pit_fd_bad64
    cmpb $113, pit_fd_read_r+32(%rip)
    jne pit_fd_bad64
    cmpb $97, pit_fd_snapshot+48(%rip)
    jne pit_fd_bad64
    testl %eax, %eax
    jnz 6f
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_payload_bad(%rip), %rsi
    jmp pit_cpl3_refuse64
6:
    cmpl $1, %eax
    jne pit_fd_bad64
    cmpq $0x5a713d, PC3_FD_BUF-1
    jne pit_fd_bad64
    leaq pit_fd_payload_bypassed(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
    cmpl $1, %eax
    jne pit_fd_bad64
#else
    movq $PC3_FD_BUF, %rcx
    movzbl pit_fd_read_r+32(%rip), %eax
    movb %al, (%rcx)
    movl $1, %eax
#endif
#endif
#ifndef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    addq $2, 0(%rsp)                    /* fixed UD2 length, not user input */
#endif
    iretq

#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
pit_fd_abi_enosys:
    movq $-38, %rax
    iretq
pit_fd_abi_ebadf:
    movq $-9, %rax
    iretq
pit_fd_abi_zero_reply:
    xorl %eax, %eax
    iretq
pit_fd_abi_einval:
    movq $-22, %rax
    iretq
pit_fd_abi_efault:
    movq $-14, %rax
    iretq
#endif

pit_fd_bad64:
    leaq pit_fd_bad(%rip), %rsi
    jmp pit_cpl3_refuse64

.pushsection .rodata.boot,"a",@progbits
pit_fd_bad: .asciz "HIA PIT CR3 FD OWNER REFUSED\r\n"
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_SNAPSHOT
pit_fd_snapshot_bad: .asciz "HIA PIT CR3 FD SNAPSHOT REFUSED\r\n"
pit_fd_snapshot_bypassed: .asciz "HIA PIT CR3 FD SNAPSHOT BYPASS OBSERVED\r\n"
#ifdef HEPTAKERNEL_TEST_PC3_POST_CAPTURE_CHECK
pit_fd_post_capture_ok: .asciz "HIA PIT CR3 FD POST CAPTURE VERIFIED\r\n"
pit_fd_post_capture_wrong: .asciz "HIA PIT CR3 FD POST CAPTURE MUTANT DETECTED\r\n"
#endif
#endif
pit_fd_payload_bad: .asciz "HIA PIT CR3 FD PAYLOAD REFUSED\r\n"
pit_fd_payload_bypassed: .asciz "HIA PIT CR3 FD PAYLOAD BYPASS OBSERVED\r\n"
pit_fd_transition_bad: .asciz "HIA PIT CR3 FD TRANSITION REFUSED\r\n"
pit_fd_transition_bypassed: .asciz "HIA PIT CR3 FD TRANSITION BYPASS OBSERVED\r\n"
#endif
#if defined(HEPTAKERNEL_TEST_PC3_BAD_READ_COUNT) || defined(HEPTAKERNEL_TEST_PC3_BAD_READ_STATUS)
pit_fd_header_bad: .asciz "HIA PIT CR3 FD HEADER REFUSED\r\n"
pit_fd_header_bypassed: .asciz "HIA PIT CR3 FD HEADER BYPASS OBSERVED\r\n"
#endif
.popsection
.pushsection .data.boot,"aw",@progbits
.balign 8
pit_fd_calls: .quad 0
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
pit_fd_user_rsp: .quad 0
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
pit_fd_abi_calls: .quad 0
pit_fd_abi_fd: .quad 0
pit_fd_abi_buf: .quad 0
pit_fd_abi_len: .quad 0
pit_fd_abi_rips:
    .quad ARENA_MIN+pit_fd_abi_unknown_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_abi_zero_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_abi_badfd_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_abi_badbuf_return-pit_cpl3_user_a
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    .quad ARENA_MIN+pit_fd_abi_badlen_return-pit_cpl3_user_a
#endif
    .quad ARENA_MIN+pit_fd_a_first_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_b_read_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_a_second_return-pit_cpl3_user_a
#endif
pit_fd_trap_rips:
    .quad ARENA_MIN+pit_fd_a_first_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_b_read_return-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_a_second_return-pit_cpl3_user_a
#else
pit_fd_trap_rips:
    .quad ARENA_MIN+pit_fd_a_first-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_b_read-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_a_second-pit_cpl3_user_a
#endif
pit_fd_a: .quad 7, 101, 1, 0
pit_fd_b: .quad 7, 202, 1, 0
pit_fd_file_a: .quad 1000, 2, 0, 0x6261 /* a, b */
pit_fd_file_b: .quad 2000, 2, 1, 0x7978 /* x, y; start at y */
pit_fd_route_q: .quad 0, 7, 0
pit_fd_route_r: .zero 40
pit_fd_read_q: .quad 0, 0, 1
pit_fd_read_r: .zero 33
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY
.balign 8
pit_fd_snapshot_file: .quad 0
pit_fd_snapshot: .zero 49
#endif
.popsection
