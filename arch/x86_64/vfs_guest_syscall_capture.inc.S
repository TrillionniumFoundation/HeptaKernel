/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed callback coordination and independent records. The native HIA SCE
 * terminal alone captures/restores registers and changes privilege/GS bases.
 * HIA owns GS configuration admission, raw-frame adaptation and VFS semantics.
 */
#if !defined(HEPTAKERNEL_NATIVE_USER_RETURN) || !defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV)
#error "SCE VFS integration is qualified only with the bounded iovec fixture"
#endif

gopen_sce_setup:
    subq $8, %rsp
    xorl %edi, %edi
    movabsq $gopen_sce_descriptor, %rsi
    movabsq $stack_top, %rdx
    movabsq $gopen_sce_callback, %rcx
    xorl %r8d, %r8d
    movq syscall_expected_lstar(%rip), %r9
    call native_vfs_syscall_context
    testq %rax, %rax
    jne gopen_bad_state
    addq $8, %rsp
    ret

gopen_sce_callback:
    /* Ordinary SysV callback; the raw frame already exists above our stack. */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8, %rsp
    movq %rdi, gopen_sce_raw_pointer(%rip)
    movq %rsp, gopen_sce_observation+48(%rip)
    movq gopen_phase(%rip), %rax
    cmpq $GOPEN_CALLS, %rax
    jae gopen_bad_state
    movq %rax, gopen_sce_observation(%rip)
    leaq gopen_return_sites(%rip), %rdx
    movq (%rdx,%rax,8), %rax
    movq %rax, gopen_sce_request(%rip)
    movl $160, %esi
    leaq gopen_sce_request+8(%rip), %rdx
    movl $160, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gopen_copy_f0
    testl %eax, %eax
    jne gopen_bad_state
    /* Snapshots are observation only and precede any dispatch/publication. */
    leaq gopen_state(%rip), %rsi
    leaq gopen_sce_before(%rip), %rdi
    movl $8992, %ecx
    rep movsb
    movl $0x600000, %esi
    leaq gopen_sce_user_before(%rip), %rdi
    movl $4096, %ecx
    rep movsb
    movb $'A', %al
    leaq gopen_sce_request+8(%rip), %rdi
    movl $160, %esi
    call gopen_native_emit
    call gopen_sce_observe_context
#ifdef HEPTAKERNEL_TEST_SCE_BAD_RSP
    xorq $1, gopen_sce_request+152(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_SCE_BAD_RCX
    xorq $1, gopen_sce_request+104(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_SCE_BAD_R11
    xorq $1, gopen_sce_request+40(%rip)
#endif
#ifdef HEPTAKERNEL_TEST_SCE_BAD_SITE
    xorq $1, gopen_sce_request(%rip)
#endif
    movb $'K', %al
    leaq gopen_sce_request(%rip), %rdi
    movl $168, %esi
    call gopen_native_emit
    movq $1, gopen_sce_status(%rip)
    movl $1, %edi
    movabsq $gopen_sce_descriptor, %rsi
    movabsq $stack_top, %rdx
    movabsq $gopen_sce_callback, %rcx
    movq gopen_sce_raw_pointer(%rip), %r8
#ifdef HEPTAKERNEL_TEST_SCE_BAD_CONTEXT
    addq $16, %r8
#endif
    movq syscall_expected_lstar(%rip), %r9
    call native_vfs_syscall_context
    testq %rax, %rax
    jne gopen_sce_refused
    movq $2, gopen_sce_status(%rip)
    leaq gopen_sce_request(%rip), %rdi
    movl $168, %esi
    leaq gopen_native_request(%rip), %rdx
    movl $176, %ecx
    leaq gopen_saved(%rip), %r8
    movl $128, %r9d
    call native_vfs_syscall_capture
    testl %eax, %eax
    jne gopen_sce_refused
    /* Preflight the complete selected frame before a file operation can commit.
     * The post-dispatch constructor changes only its unconstrained result word. */
    movq $3, gopen_sce_status(%rip)
    leaq gopen_native_request(%rip), %rdi
    movl $176, %esi
    leaq gopen_native_reply(%rip), %rdx
    movl $16, %ecx
    leaq gopen_native_frame(%rip), %r8
    movl $160, %r9d
    call native_user_return_frame
    testl %eax, %eax
    jne gopen_sce_refused
    movq $0, gopen_sce_status(%rip)
    movq $0, gopen_sce_status+8(%rip)
    call gopen_sce_emit_admission
    leaq gopen_frame_pass(%rip), %rsi
    call puts64
    call gopen_dispatch
    movq %rax, gopen_result(%rip)
    movq %rax, gopen_native_request+8(%rip)
    incq gopen_phase(%rip)
    call gopen_native_prepare
#ifdef HEPTAKERNEL_TEST_SCE_SELECTED_CS
    movq $0x33, gopen_native_frame+128(%rip)
#endif
    movb $'T', %al
    leaq gopen_native_frame(%rip), %rdi
    movl $160, %esi
    call gopen_native_emit
    movabsq $gopen_native_frame, %rax
    jmp gopen_sce_callback_return

gopen_sce_refused:
    movq %rax, gopen_sce_status+8(%rip)
    call gopen_sce_emit_admission
    movb $'B', %al
    leaq gopen_sce_before(%rip), %rdi
    movl $8992, %esi
    call gopen_native_emit
    movb $'V', %al
    leaq gopen_state(%rip), %rdi
    movl $8992, %esi
    call gopen_native_emit
    movb $'Y', %al
    leaq gopen_sce_user_before(%rip), %rdi
    movl $4096, %esi
    call gopen_native_emit
    movb $'U', %al
    movl $0x600000, %edi
    movl $4096, %esi
    call gopen_native_emit
    movb $'C', %al
    leaq gopen_native_request(%rip), %rdi
    movl $176, %esi
    call gopen_native_emit
    movb $'R', %al
    leaq gopen_native_frame(%rip), %rdi
    movl $160, %esi
    call gopen_native_emit
    xorl %eax, %eax                /* native post-frame-null guard is fatal */
gopen_sce_callback_return:
    addq $8, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

gopen_sce_emit_admission:
    subq $8, %rsp
    movb $'L', %al
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    call gopen_native_emit
    movb $'E', %al
    leaq gopen_sce_status(%rip), %rdi
    movl $16, %esi
    call gopen_native_emit
    addq $8, %rsp
    ret

gopen_sce_observe_context:
    subq $8, %rsp
    movq gopen_sce_raw_pointer(%rip), %rax
    movq %rax, gopen_sce_observation+8(%rip)
    movabsq $gopen_sce_descriptor, %rax
    movq %rax, gopen_sce_observation+16(%rip)
    movq gopen_sce_descriptor(%rip), %rax
    movq %rax, gopen_sce_observation+24(%rip)
    movq gopen_sce_descriptor+8(%rip), %rax
    movq %rax, gopen_sce_observation+32(%rip)
    movabsq $stack_top, %rax
    movq %rax, gopen_sce_observation+40(%rip)
    xorl %eax, %eax
    movw %cs, %ax
    movq %rax, gopen_sce_observation+56(%rip)
    xorl %eax, %eax
    movw %ss, %ax
    movq %rax, gopen_sce_observation+64(%rip)
    pushfq
    popq %rax
    movq %rax, gopen_sce_observation+72(%rip)
    movq %cr4, %rax
    movq %rax, gopen_sce_observation+80(%rip)
    movl $0xc0000101, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_sce_observation+88(%rip)
    movl $0xc0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_sce_observation+96(%rip)
    movl $0xc0000082, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_sce_observation+104(%rip)
    movb $'G', %al
    leaq gopen_sce_observation(%rip), %rdi
    movl $112, %esi
    call gopen_native_emit
    addq $8, %rsp
    ret

/* Actual #UD observer, including all original GPRs and the hardware frame.
 * It does not resume a failed native entry or selected-frame admission. */
gopen_sce_kernel_fault:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp, %rdi
    movl $160, %esi
    movb $'F', %al
    call gopen_native_emit
    leaq emergency_stack_top(%rip), %rsp
    jmp gopen_bad_state

.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_sce_descriptor: .zero 16
gopen_sce_request: .zero 168
.balign 16
gopen_sce_raw_pointer: .zero 8
gopen_sce_status: .zero 16
gopen_sce_observation: .zero 112
gopen_sce_before: .zero 8992
gopen_sce_user_before: .zero 4096
.popsection
