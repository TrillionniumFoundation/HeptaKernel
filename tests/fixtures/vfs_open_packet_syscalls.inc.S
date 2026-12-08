/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated ABI transport and complete observers. The native HIA constructor
 * owns all saved128 + namespace96 -> packet224 writes. Snapshot emission does
 * not construct a packet, change an input, choose an openat result or publish
 * canonical state. The pre-existing native open owner remains unchanged.
 */
#if !defined(HEPTAKERNEL_NATIVE_VFS_OPEN_SYSCALLS) || !defined(HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE) || !defined(HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS) || !defined(HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC)
#error "Native packet qualification requires the original raw-capture file-exec composition"
#endif

gopen_open:
    movb $'p', %al
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    call gopen_capture_emit
    movb $'n', %al
    leaq gopen_namespace(%rip), %rdi
    movl $96, %esi
    call gopen_capture_emit
    movb $'t', %al
    leaq gopen_open_packet_guard(%rip), %rdi
    movl $240, %esi
    call gopen_capture_emit

    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq gopen_namespace(%rip), %rdx
    movl $96, %ecx
    leaq gopen_open_request(%rip), %r8
    movl $224, %r9d
    movq %rdi, gopen_packet_record+16(%rip)
    movq %rsi, gopen_packet_record+24(%rip)
    movq %rdx, gopen_packet_record+32(%rip)
    movq %rcx, gopen_packet_record+40(%rip)
    movq %r8, gopen_packet_record+48(%rip)
    movq %r9, gopen_packet_record+56(%rip)
#ifdef HEPTAKERNEL_OPEN_PACKET_CONTROL
    /* A compiled incorrect constructor is selected only after the original
     * owners have actually published and entered the file executable. */
    cmpq $0, gopen_state+9008(%rip)
    je .Lpacket_original
    call native_vfs_open_packet_control
    jmp .Lpacket_constructed
.Lpacket_original:
#endif
    call native_vfs_open_packet
.Lpacket_constructed:
    movl %eax, %eax
    movq %rax, gopen_packet_record+8(%rip)
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, gopen_packet_record(%rip)

    movb $'y', %al
    leaq gopen_packet_record(%rip), %rdi
    movl $64, %esi
    call gopen_capture_emit
    movb $'a', %al
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    call gopen_capture_emit
    movb $'z', %al
    leaq gopen_namespace(%rip), %rdi
    movl $96, %esi
    call gopen_capture_emit
    movb $'x', %al
    leaq gopen_open_packet_guard(%rip), %rdi
    movl $240, %esi
    call gopen_capture_emit
    cmpq $0, gopen_packet_record+8(%rip)
    jne gopen_internal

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
    movl $9024, %esi
    call gopen_capture_emit

    leaq gopen_open_request(%rip), %rdi
    movl $224, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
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
    movl $9024, %esi
    call gopen_capture_emit
    movb $'w', %al
    leaq gopen_open_request(%rip), %rdi
    movl $224, %esi
    call gopen_capture_emit
    movq gopen_open_record+8(%rip), %rax
    jmp gopen_dispatch_return

.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_open_packet_guard: .quad 0x4f50454e5041434b
gopen_open_request: .zero 224
gopen_open_packet_guard_after: .quad 0x434f50594c494d54
.popsection
.pushsection .bss.boot,"aw",@nobits
.balign 16
gopen_open_record: .zero 16
gopen_packet_record: .zero 64
.popsection
