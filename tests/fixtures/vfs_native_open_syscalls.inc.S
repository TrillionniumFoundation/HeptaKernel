/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit isolated-fixture ABI transport and independent byte observations.
 * HIA decodes the saved registers, validates the complete namespace/state,
 * chooses errors, allocates and publishes. This bridge makes no such choice.
 */
#if !defined(HEPTAKERNEL_NATIVE_VFS_OPEN_SYSCALLS) || !defined(HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE) || !defined(HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS)
#error "The native openat fixture requires raw capture and native dup/close"
#endif
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
#define NATIVE_OPEN_STATE_BYTES 9024
#else
#define NATIVE_OPEN_STATE_BYTES 8992
#endif

gopen_open:
    /* Immutable packet = the exact saved128 followed by namespace96. */
    leaq gopen_saved(%rip), %rsi
    leaq gopen_open_request(%rip), %rdi
    movl $16, %ecx
    rep movsq
    leaq gopen_namespace(%rip), %rsi
    movl $12, %ecx
    rep movsq
    movb $'q', %al
    leaq gopen_open_request(%rip), %rdi
    movl $224, %esi
    call gopen_capture_emit
    movb $'u', %al
    movl $0x600000, %edi
    movl $4096, %esi
    call gopen_capture_emit
    movb $'b', %al
    leaq gopen_state(%rip), %rdi
    movl $NATIVE_OPEN_STATE_BYTES, %esi
    call gopen_capture_emit

    leaq gopen_open_request(%rip), %rdi
    movl $224, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $NATIVE_OPEN_STATE_BYTES, %r9d
    call native_vfs_open_syscalls
    movslq %eax, %rax
    movq %rax, gopen_open_record+8(%rip)
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, gopen_open_record(%rip)

    movb $'j', %al
    leaq gopen_open_record(%rip), %rdi
    movl $16, %esi
    call gopen_capture_emit
    movb $'v', %al
    movl $0x600000, %edi
    movl $4096, %esi
    call gopen_capture_emit
    movb $'s', %al
    leaq gopen_state(%rip), %rdi
    movl $NATIVE_OPEN_STATE_BYTES, %esi
    call gopen_capture_emit
    movb $'w', %al
    leaq gopen_open_request(%rip), %rdi
    movl $224, %esi
    call gopen_capture_emit
    movq gopen_open_record+8(%rip), %rax
    jmp gopen_dispatch_return

.pushsection .bss.boot,"aw",@nobits
.balign 16
gopen_open_request: .zero 224
gopen_open_record: .zero 16
.popsection
#undef NATIVE_OPEN_STATE_BYTES
