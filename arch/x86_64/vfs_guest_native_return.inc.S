/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit capture/coordination and independent observer for canonical VFS.
 * Core HIA constructs the complete frame; the qualified typed HIA terminal
 * alone restores GPRs and executes the user privilege return.
 */
#if !defined(HEPTAKERNEL_NATIVE_IRET_USER) || !defined(HEPTAKERNEL_NATIVE_SYSCALL_SETUP)
#error "Full native VFS return requires both typed initial-entry components"
#endif

#ifndef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
gopen_native_return:
    movabsq $stack_top, %rax
    cmpq %rax, %rsp
    jne gopen_bad_state
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
    call gopen_native_exec_observe
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_HANDOFF
    /* Independent context-handoff probe, not an ELF/exec implementation. */
    cmpq $1, gopen_phase(%rip)
    jne 9f
    movq $(ARENA_MIN+gopen_native_handoff_user-gopen_user_start), gopen_saved+104(%rip)
    movq $0x246, gopen_saved+112(%rip)
    movq $0x601f40, gopen_stack_exchange(%rip)
9:
#endif
#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_PF
    cmpq $0, gopen_native_fault_ready(%rip)
    jne 1f
    call gopen_native_install_fault
1:
#endif
    movq $1, gopen_native_request(%rip)
    movq gopen_result(%rip), %rax
    movq %rax, gopen_native_request+8(%rip)
    movq gopen_saved+104(%rip), %rax
    movq %rax, gopen_native_request+16(%rip)
    movq $0x43, gopen_native_request+24(%rip)
    movq gopen_saved+112(%rip), %rax
    movq %rax, gopen_native_request+32(%rip)
    movq gopen_stack_exchange(%rip), %rax
    movq %rax, gopen_native_request+40(%rip)
    movq $0x3b, gopen_native_request+48(%rip)
    /* Preserve the existing VFS capture ABI and adapt its named fields. */
    movq gopen_saved+0(%rip), %rax
    movq %rax, gopen_native_request+56(%rip)
    movq gopen_saved+104(%rip), %rax
    movq %rax, gopen_native_request+64(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gopen_native_request+72(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gopen_native_request+80(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_native_request+88(%rip)
    movq gopen_saved+48(%rip), %rax
    movq %rax, gopen_native_request+96(%rip)
    movq gopen_saved+56(%rip), %rax
    movq %rax, gopen_native_request+104(%rip)
    movq gopen_saved+64(%rip), %rax
    movq %rax, gopen_native_request+112(%rip)
    movq gopen_saved+112(%rip), %rax
    movq %rax, gopen_native_request+120(%rip)
    movq gopen_saved+8(%rip), %rax
    movq %rax, gopen_native_request+128(%rip)
    movq gopen_saved+16(%rip), %rax
    movq %rax, gopen_native_request+136(%rip)
    movq gopen_saved+72(%rip), %rax
    movq %rax, gopen_native_request+144(%rip)
    movq gopen_saved+80(%rip), %rax
    movq %rax, gopen_native_request+152(%rip)
    movq gopen_saved+88(%rip), %rax
    movq %rax, gopen_native_request+160(%rip)
    movq gopen_saved+96(%rip), %rax
    movq %rax, gopen_native_request+168(%rip)
    call gopen_native_prepare
    /* IRET abandons the current supervisor stack; reset the next exchange. */
    movabsq $stack_top, %rax
    movq %rax, gopen_stack_exchange(%rip)
    movabsq $0xdecafbad12345678, %r12
    /* SYSCALL executes through the existing higher-half LSTAR alias. The
     * owned terminal frame must use its admitted lower-half alias. */
    movabsq $gopen_native_frame, %rdi
    call native_restore_user_frame
    jmp gopen_bad_state
#endif /* capture terminal owns this configuration's privilege return */

gopen_native_prepare:
    subq $8, %rsp
    leaq gopen_native_request(%rip), %rdi
    movl $176, %esi
    leaq gopen_native_reply(%rip), %rdx
    movl $16, %ecx
    leaq gopen_native_frame(%rip), %r8
    movl $160, %r9d
    call native_user_return_frame
    testl %eax, %eax
    jne gopen_bad_state
    cmpq $0, gopen_native_reply(%rip)
    jne gopen_bad_state
    cmpq $20, gopen_native_reply+8(%rip)
    jne gopen_bad_state
#ifdef HEPTAKERNEL_TEST_GOPEN_CORRUPT_R10
    /* Keep the original, independently detected transport-corruption control. */
    xorq $1, gopen_native_frame+40(%rip)
#endif
    movq gopen_phase(%rip), %rax
    movq %rax, gopen_native_context(%rip)
    xorl %eax, %eax
    movw %cs, %ax
    movq %rax, gopen_native_context+8(%rip)
    xorl %eax, %eax
    movw %ss, %ax
    movq %rax, gopen_native_context+16(%rip)
    pushfq
    popq %rax
    movq %rax, gopen_native_context+24(%rip)
    movq %rsp, gopen_native_context+32(%rip)
    movb $'C', %al
    leaq gopen_native_request(%rip), %rdi
    movl $176, %esi
    call gopen_native_emit
    movb $'R', %al
    leaq gopen_native_frame(%rip), %rdi
    movl $160, %esi
    call gopen_native_emit
    movb $'H', %al
    leaq gopen_native_context(%rip), %rdi
    movl $40, %esi
    call gopen_native_emit
    addq $8, %rsp
    ret

/* Raw observer on a separate debug port; serial/Linux workload output is intact.
 * Each record is [one-byte kind, little-endian u64 extent, exact bytes]. */
gopen_native_emit:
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

gopen_native_ud:
    movq %rsp, %rdi
    movl $40, %esi
    movb $'D', %al
    call gopen_native_emit
    jmp gopen_bad_state

#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_PF
gopen_native_install_fault:
    subq $8, %rsp
    movq $14, gopen_native_idt_request(%rip)
    movabsq $gopen_native_page_fault, %rax
    movq %rax, gopen_native_idt_request+8(%rip)
    movq idt64+224(%rip), %rax
    movq %rax, gopen_native_idt_request+16(%rip)
    movq %rax, gopen_native_idt_record(%rip)
    movq idt64+232(%rip), %rax
    movq %rax, gopen_native_idt_request+24(%rip)
    movq %rax, gopen_native_idt_record+8(%rip)
    movq $0, gopen_native_idt_request+32(%rip)
    leaq gopen_native_idt_request(%rip), %rdi
    movl $40, %esi
    leaq gopen_native_idt_reply(%rip), %rdx
    movl $16, %ecx
    leaq idt64(%rip), %r8
    movl $4096, %r9d
    call idt_gate_f0
    testl %eax, %eax
    jne gopen_bad_state
    cmpq $0, gopen_native_idt_reply(%rip)
    jne gopen_bad_state
    movq idt64+224(%rip), %rax
    movq %rax, gopen_native_idt_record+16(%rip)
    movq idt64+232(%rip), %rax
    movq %rax, gopen_native_idt_record+24(%rip)
    movb $'I', %al
    leaq gopen_native_idt_record(%rip), %rdi
    movl $32, %esi
    call gopen_native_emit
    movq $1, gopen_native_fault_ready(%rip)
    addq $8, %rsp
    ret

gopen_native_page_fault:
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %rbp
    pushq %rbx
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rax
    subq $8, %rsp
    cld
    movabsq $stack_top-176, %rax
    cmpq %rax, %rsp
    jne gopen_bad_state
    cmpq $1, gopen_phase(%rip)
    jne gopen_bad_state
    cmpq $0x43, 144(%rsp)
    jne gopen_bad_state
    cmpq $0x602000, 160(%rsp)
    jne gopen_bad_state
    cmpq $0x3b, 168(%rsp)
    jne gopen_bad_state
    cmpq $0, gopen_native_fault_count(%rip)
    jne 1f
    cmpq $5, 128(%rsp)
    jne gopen_bad_state
    movq %cr2, %rax
    cmpq $0x100000, %rax
    jne gopen_bad_state
    cmpq $(ARENA_MIN+gopen_native_fault_read-gopen_user_start), 136(%rsp)
    jne gopen_bad_state
    movq $(ARENA_MIN+gopen_native_after_read-gopen_user_start), %rdx
    jmp 2f
1:
    cmpq $1, gopen_native_fault_count(%rip)
    jne gopen_bad_state
    cmpq $7, 128(%rsp)
    jne gopen_bad_state
    movq %cr2, %rax
    cmpq $0x400000, %rax
    jne gopen_bad_state
    cmpq $(ARENA_MIN+gopen_native_fault_write-gopen_user_start), 136(%rsp)
    jne gopen_bad_state
    movq $(ARENA_MIN+gopen_native_after_write-gopen_user_start), %rdx
2:
    movq %rax, gopen_native_fault_record(%rip)
    movq gopen_native_fault_count(%rip), %rax
    movq %rax, gopen_native_fault_record+8(%rip)
    leaq 128(%rsp), %rsi
    leaq gopen_native_fault_record+16(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq %rdx, 136(%rsp)
    incq gopen_native_fault_count(%rip)
    movb $'F', %al
    leaq gopen_native_fault_record(%rip), %rdi
    movl $64, %esi
    call gopen_native_emit
    movq $2, gopen_native_request(%rip)
    movq $0, gopen_native_request+8(%rip)
    leaq 136(%rsp), %rsi
    leaq gopen_native_request+16(%rip), %rdi
    movl $5, %ecx
    rep movsq
    leaq 8(%rsp), %rsi
    leaq gopen_native_request+56(%rip), %rdi
    movl $15, %ecx
    rep movsq
    call gopen_native_prepare
    movabsq $stack_top, %rax
    cmpq %rax, gopen_stack_exchange(%rip)
    jne gopen_bad_state
    movabsq $0xdecafbad12345678, %r12
    movabsq $gopen_native_frame, %rdi
    call native_restore_user_frame
    jmp gopen_bad_state

/* User-only source-authored probes expand inside the ordinary O_TRUNC image.
 * Every GPR has a distinct value, and all 15 are checked after both faults. */
.macro gopen_native_probe
    movabsq $0x9192939495969798, %rax
    movabsq $0x8182838485868788, %rcx
    movabsq $0x7172737475767778, %rdx
    movabsq $0x6162636465666768, %rsi
    movabsq $0x5152535455565758, %rdi
    movabsq $0x4142434445464748, %r8
    movabsq $0x3132333435363738, %r9
    movabsq $0x2122232425262728, %r10
    movabsq $0x1112131415161718, %r11
    movabsq $0x1011121314151617, %rbx
    movabsq $0x2021222324252627, %rbp
    movabsq $0x6061626364656667, %r12
    movabsq $0x7071727374757677, %r13
    movabsq $0x18191a1b1c1d1e1f, %r14
    movabsq $0x28292a2b2c2d2e2f, %r15
    movq %rax, -16(%rsp)
    movq %rcx, -24(%rsp)
    movq %rdx, -32(%rsp)
    movq %rsi, -40(%rsp)
    movq %rdi, -48(%rsp)
    movq %r8, -56(%rsp)
    movq %r9, -64(%rsp)
    movq %r10, -72(%rsp)
    movq %r11, -80(%rsp)
    movq %rbx, -88(%rsp)
    movq %rbp, -96(%rsp)
    movq %r12, -104(%rsp)
    movq %r13, -112(%rsp)
    movq %r14, -120(%rsp)
    movq %r15, -128(%rsp)
gopen_native_fault_read:
    movq 0x100000, %rax
    jmp gopen_user_bad
gopen_native_after_read:
    gopen_native_check_fault_registers
gopen_native_fault_write:
    movq $0x13579bdf, 0x400000
    jmp gopen_user_bad
gopen_native_after_write:
    gopen_native_check_fault_registers
.endm
.macro gopen_native_check_fault_registers
    cmpq -16(%rsp), %rax
    jne gopen_user_bad
    cmpq -24(%rsp), %rcx
    jne gopen_user_bad
    cmpq -32(%rsp), %rdx
    jne gopen_user_bad
    cmpq -40(%rsp), %rsi
    jne gopen_user_bad
    cmpq -48(%rsp), %rdi
    jne gopen_user_bad
    cmpq -56(%rsp), %r8
    jne gopen_user_bad
    cmpq -64(%rsp), %r9
    jne gopen_user_bad
    cmpq -72(%rsp), %r10
    jne gopen_user_bad
    cmpq -80(%rsp), %r11
    jne gopen_user_bad
    cmpq -88(%rsp), %rbx
    jne gopen_user_bad
    cmpq -96(%rsp), %rbp
    jne gopen_user_bad
    cmpq -104(%rsp), %r12
    jne gopen_user_bad
    cmpq -112(%rsp), %r13
    jne gopen_user_bad
    cmpq -120(%rsp), %r14
    jne gopen_user_bad
    cmpq -128(%rsp), %r15
    jne gopen_user_bad
.endm
#endif

.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_native_request: .zero 176
gopen_native_reply: .zero 16
gopen_native_frame: .zero 160
gopen_native_context: .zero 40
#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_PF
gopen_native_fault_ready: .quad 0
gopen_native_fault_count: .quad 0
gopen_native_fault_record: .zero 64
gopen_native_idt_request: .zero 40
gopen_native_idt_reply: .zero 16
gopen_native_idt_record: .zero 32
#endif
.popsection

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC
#include "vfs_guest_exec_return.inc.S"
#endif
