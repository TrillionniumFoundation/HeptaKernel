/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit NON-HIA VFS coordination and independent observations. Actual raw
 * LSTAR capture, initial GS installation, frame adaptation, result publication
 * and final SWAPGS/IRET execute separately byte-bound native HIA objects.
 */
#if !defined(HEPTAKERNEL_NATIVE_SYSCALL_SETUP) || !defined(HEPTAKERNEL_NATIVE_IRET_USER)
#error "Native raw VFS capture requires native MSR setup and initial entry"
#endif
#if defined(HEPTAKERNEL_NATIVE_USER_RETURN) || defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC)
#error "Raw capture owns its return; exec context replacement is a separate contract"
#endif

gopen_capture_setup:
    subq $8, %rsp
    leaq gopen_capture_descriptor(%rip), %rdi
    leaq gopen_capture_callback(%rip), %rsi
    leaq stack_top(%rip), %rdx
#ifdef HEPTAKERNEL_TEST_GOPEN_CAPTURE_BAD_DESCRIPTOR
    addq $8, %rdi
#endif
    call native_vfs_syscall_gs
    movq %rax, gopen_capture_setup_status(%rip)
    movl $0xc0000101, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_capture_setup_gs(%rip)
    movl $0xc0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_capture_setup_kernel_gs(%rip)
    movb $'G', %al
    leaq gopen_capture_setup_status(%rip), %rdi
    movl $24, %esi
    call gopen_capture_emit
    cmpq $0, gopen_capture_setup_status(%rip)
    jne gopen_bad_state
    cmpq $0, gopen_capture_setup_gs(%rip)
    jne gopen_bad_state
    leaq gopen_capture_descriptor(%rip), %rax
    cmpq %rax, gopen_capture_setup_kernel_gs(%rip)
    jne gopen_bad_state
    addq $8, %rsp
    ret

/* Ordinary ABI callback, entered only after native raw capture. The captured
 * frame remains above this callback's stack for the entire synchronous call. */
gopen_capture_callback:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8, %rsp
    movq %rdi, gopen_capture_frame(%rip)
    movabsq $stack_top-160, %rax
    cmpq %rax, %rdi
    jne gopen_bad_state
    movq gopen_phase(%rip), %rax
    cmpq $GOPEN_CALLS, %rax
    jae gopen_bad_state
    incq %rax
    movq %rax, gopen_capture_context(%rip)
    movq %rdi, gopen_capture_context+8(%rip)
    movq %rsp, gopen_capture_context+16(%rip)
    pushfq
    popq %rax
    movq %rax, gopen_capture_context+24(%rip)
    testq $0x600, %rax
    jne gopen_bad_state
    movl $0xc0000101, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_capture_context+32(%rip)
    leaq gopen_capture_descriptor(%rip), %rdx
    cmpq %rax, %rdx
    jne gopen_bad_state
    movl $0xc0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_capture_context+40(%rip)
    testq %rax, %rax
    jne gopen_bad_state
    movq gopen_capture_descriptor+8(%rip), %rax
    movq %rax, gopen_capture_context+48(%rip)
    movabsq $stack_top, %rdx
    cmpq %rax, %rdx
    jne gopen_bad_state
    movb $'A', %al
    movq gopen_capture_frame(%rip), %rdi
    movl $160, %esi
    call gopen_capture_emit
    movb $'H', %al
    leaq gopen_capture_context(%rip), %rdi
    movl $56, %esi
    call gopen_capture_emit
    movq $0, gopen_capture_request(%rip)
    movq $0, gopen_capture_request+8(%rip)
    call gopen_capture_adapt
    movq gopen_saved+120(%rip), %rax
    movq %rax, gopen_stack_exchange(%rip)
    movq gopen_phase(%rip), %r12
    leaq gopen_return_sites(%rip), %rax
    movq (%rax,%r12,8), %rdi
    movq gopen_saved+104(%rip), %rsi
    movq $0x202, %rdx
    movq gopen_saved+112(%rip), %rcx
    movq $0x602000, %r8
    movq gopen_stack_exchange(%rip), %r9
    call syscall_return_frame_admit_f0
    testl %eax, %eax
    jne gopen_bad_state
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    movb $'B', %al
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    call gopen_capture_emit
    leaq gopen_frame_pass(%rip), %rsi
    call puts64
    call gopen_dispatch
    movq %rax, gopen_result(%rip)
    movq %rax, gopen_capture_request+8(%rip)
    movq $1, gopen_capture_request(%rip)
    call gopen_capture_adapt
    incq gopen_phase(%rip)
#ifdef HEPTAKERNEL_TEST_GOPEN_CORRUPT_R10
    movq gopen_capture_frame(%rip), %rax
    xorq $1, 40(%rax)
#endif
    movb $'R', %al
    movq gopen_capture_frame(%rip), %rdi
    movl $160, %esi
    call gopen_capture_emit
    movabsq $stack_top, %rax
    movq %rax, gopen_stack_exchange(%rip)
    movq gopen_capture_frame(%rip), %rax
    addq $8, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

gopen_capture_adapt:
    subq $8, %rsp
    leaq gopen_capture_request(%rip), %rdi
    movl $16, %esi
    leaq gopen_saved(%rip), %rdx
    movl $128, %ecx
    movq gopen_capture_frame(%rip), %r8
    movl $160, %r9d
    call native_vfs_syscall_frame
    testl %eax, %eax
    jne gopen_bad_state
    addq $8, %rsp
    ret

/* Exact binary observer records; never supplies register expectations. */
gopen_capture_emit:
    outb %al, $0xe9
    movq %rsi, %rdx
    movl $8, %ecx
1:
    movb %dl, %al
    outb %al, $0xe9
    shrq $8, %rdx
    loop 1b
    testq %rsi, %rsi
    jz 3f
2:
    movb (%rdi), %al
    outb %al, $0xe9
    incq %rdi
    decq %rsi
    jnz 2b
3:
    ret

gopen_capture_ud:
    movq %rsp, %rdi
    movl $40, %esi
    movb $'D', %al
    call gopen_capture_emit
    jmp gopen_bad_state

.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_capture_descriptor: .quad gopen_capture_callback, stack_top
gopen_capture_frame: .quad 0
gopen_capture_request: .zero 16
gopen_capture_context: .zero 56
gopen_capture_setup_status: .quad 0
gopen_capture_setup_gs: .quad 0
gopen_capture_setup_kernel_gs: .quad 0
.popsection
