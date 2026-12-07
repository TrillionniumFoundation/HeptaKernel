/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit NON-HIA VFS coordination and independent observations. Actual raw
 * Dedicated experimental raw-capture + file-exec fixture. Raw capture,
 * GS installation, both frame adapters and final SWAPGS/IRET remain native HIA.
 * The existing production raw-capture/file-exec refusal guard is unchanged.
 */
#if !defined(HEPTAKERNEL_NATIVE_SYSCALL_SETUP) || !defined(HEPTAKERNEL_NATIVE_IRET_USER)
#error "Native raw VFS capture requires native MSR setup and initial entry"
#endif
#if !defined(HEPTAKERNEL_NATIVE_VFS_FILE_EXEC_CAPTURE) || !defined(HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE) || !defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC) || defined(HEPTAKERNEL_NATIVE_USER_RETURN)
#error "This independent fixture requires raw-capture file exec and owns its selected return"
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
    /* Actual user-entry witness, emitted only after an image is published. */
    cmpq $0, gopen_state+9008(%rip)
    je 8f
    movb $'U', %al
    movl $0x601800, %edi
    movl $176, %esi
    call gopen_capture_emit
8:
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
    /* Exact independent publication records precede return construction. */
    call gopen_native_exec_observe
    movq gopen_result(%rip), %rax
    movq %rax, gopen_exec_return_request(%rip)
    movq gopen_stack_exchange(%rip), %rax
    movq %rax, gopen_exec_return_request+8(%rip)
    leaq gopen_exec_return_request(%rip), %rdi
    movl $16, %esi
    leaq gopen_saved(%rip), %rdx
    movl $128, %ecx
    leaq gopen_exec_selected_frame(%rip), %r8
    movl $160, %r9d
    call native_vfs_exec_return_frame
    testl %eax, %eax
    jne gopen_bad_state
    incq gopen_phase(%rip)
    /* Original stack capture is never rewritten. The terminal selects the
     * separate stable BSS frame, admitted under its existing native contract. */
    movb $'O', %al
    movq gopen_capture_frame(%rip), %rdi
    movl $160, %esi
    call gopen_capture_emit
    movb $'C', %al
    leaq gopen_exec_return_request(%rip), %rdi
    movl $16, %esi
    call gopen_capture_emit
    movb $'V', %al
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    call gopen_capture_emit
    movb $'R', %al
    leaq gopen_exec_selected_frame(%rip), %rdi
    movl $160, %esi
    call gopen_capture_emit
    movabsq $gopen_exec_selected_frame, %rax
    movq %rax, gopen_exec_return_context(%rip)
    movl $0xc0000101, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_exec_return_context+8(%rip)
    leaq gopen_capture_descriptor(%rip), %rdx
    cmpq %rdx, %rax
    jne gopen_bad_state
    movl $0xc0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, gopen_exec_return_context+16(%rip)
    testq %rax, %rax
    jne gopen_bad_state
    movq gopen_capture_descriptor+8(%rip), %rax
    movq %rax, gopen_exec_return_context+24(%rip)
    movabsq $stack_top, %rdx
    cmpq %rdx, %rax
    jne gopen_bad_state
    movb $'K', %al
    leaq gopen_exec_return_context(%rip), %rdi
    movl $32, %esi
    call gopen_capture_emit
    movabsq $stack_top, %rax
    movq %rax, gopen_stack_exchange(%rip)
    movabsq $gopen_exec_selected_frame, %rax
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

/* Import the unchanged independent native-publication observer. */
.set gopen_native_emit, gopen_capture_emit
#include "../../arch/x86_64/vfs_guest_exec_return.inc.S"
.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_exec_return_request: .zero 16
gopen_exec_selected_frame: .zero 160
gopen_exec_return_context: .zero 32
.popsection
