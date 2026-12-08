/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA cross-object ABI transport and independent full-state observation. Linker wrapping
 * retains the exact native symbol and machine code. The entry mutates only its separate working request. This code makes no syscall,
 * FD, permission, cursor, generation, or result decision and never writes owned state. */
.set EXEC_PIO_RECORD_BYTES,64+2*(128+4096+9024)
.section .text,"ax",@progbits
.code64
.global __wrap_native_linux_vfs_io_dispatch
.type __wrap_native_linux_vfs_io_dispatch,@function
__wrap_native_linux_vfs_io_dispatch:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,%r12
    movq %rdx,%r13
    movq %r8,%r14
    incq linux_io_observation_count(%rip)
    movq linux_io_observation_count(%rip),%rax
    movq %rax,linux_io_observation(%rip)
    movq %rsi,linux_io_observation+8(%rip)
    movq %rcx,linux_io_observation+16(%rip)
    movq %r9,linux_io_observation+24(%rip)
    movq %r12,linux_io_observation+40(%rip)
    movq %r13,linux_io_observation+48(%rip)
    movq %r14,linux_io_observation+56(%rip)
    movq %rax,linux_io_guard(%rip)
    movq %r12,linux_io_guard+8(%rip)
    movq -8(%r12),%rax
    movq %rax,linux_io_guard+16(%rip)
    movq 128(%r12),%rax
    movq %rax,linux_io_guard+24(%rip)
    movq %r12,%rsi
    leaq linux_io_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    movq %r12,%rdi
    movq linux_io_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq linux_io_observation+16(%rip),%rcx
    movq %r14,%r8
    movq linux_io_observation+24(%rip),%r9
#ifdef HEPTAKERNEL_LINUX_IO_ENTRY_CONTROL
    /* TEST-ONLY function selection after an actual exec publication. The
     * original native owner creates the executable; only the post-exec
     * control calls use separately compiled, byte-bound erroneous code. */
    cmpq $0, 9008(%r14)
    je 90f
    call native_linux_vfs_io_dispatch_control
    jmp 91f
90:
#endif
    call __real_native_linux_vfs_io_dispatch
91:
    movl %eax,%r15d
    movq %r15,linux_io_observation+32(%rip)
    /* Immediate post-entry guards include the final I/O call, which has no
     * later copy observer. Read owned bytes only; never repair a canary. */
    movq -8(%r12),%rax
    movq %rax,linux_io_guard+32(%rip)
    movq 128(%r12),%rax
    movq %rax,linux_io_guard+40(%rip)
    movq %r12,%rsi
    leaq linux_io_observation+13312(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    leaq linux_io_observation(%rip),%rsi
    movl $EXEC_PIO_RECORD_BYTES,%ecx
    movw $0xe8,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    leaq linux_io_guard(%rip),%rsi
    movl $48,%ecx
    movw $0xe6,%dx
2:  lodsb
    outb %al,%dx
    loop 2b
    movl %r15d,%eax
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size __wrap_native_linux_vfs_io_dispatch,.-__wrap_native_linux_vfs_io_dispatch

.section .bss,"aw",@nobits
.balign 16
linux_io_observation_count: .skip 8
.balign 16
linux_io_observation: .skip EXEC_PIO_RECORD_BYTES
.balign 16
linux_io_guard: .skip 48
.section .note.GNU-stack,"",@progbits
