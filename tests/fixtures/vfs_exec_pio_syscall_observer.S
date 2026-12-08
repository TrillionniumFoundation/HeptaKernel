/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and independent full-state observation. Linker wrapping
 * retains the exact native symbol and machine code. This code makes no syscall,
 * FD, permission, cursor, generation, or result decision and never writes owned state. */
.set EXEC_PIO_RECORD_BYTES,64+2*(128+4096+9024)
.section .text,"ax",@progbits
.code64
.global __wrap_native_vfs_exec_pio_syscalls
.type __wrap_native_vfs_exec_pio_syscalls,@function
__wrap_native_vfs_exec_pio_syscalls:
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
    incq exec_pio_observation_count(%rip)
    movq exec_pio_observation_count(%rip),%rax
    movq %rax,exec_pio_observation(%rip)
    movq %rsi,exec_pio_observation+8(%rip)
    movq %rcx,exec_pio_observation+16(%rip)
    movq %r9,exec_pio_observation+24(%rip)
    movq %r12,exec_pio_observation+40(%rip)
    movq %r13,exec_pio_observation+48(%rip)
    movq %r14,exec_pio_observation+56(%rip)
    movq %r12,%rsi
    leaq exec_pio_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    movq %r12,%rdi
    movq exec_pio_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq exec_pio_observation+16(%rip),%rcx
    movq %r14,%r8
    movq exec_pio_observation+24(%rip),%r9
#ifdef HEPTAKERNEL_EXEC_PIO_CONTROL
    /* TEST-ONLY function selection after an actual exec publication. The
     * original native owner creates the executable; only the post-exec
     * control calls use separately compiled, byte-bound erroneous code. */
    cmpq $0, 9008(%r14)
    je 90f
    call native_vfs_exec_pio_control
    jmp 91f
90:
#endif
    call __real_native_vfs_exec_pio_syscalls
91:
    movl %eax,%r15d
    movq %r15,exec_pio_observation+32(%rip)
    movq %r12,%rsi
    leaq exec_pio_observation+13312(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    leaq exec_pio_observation(%rip),%rsi
    movl $EXEC_PIO_RECORD_BYTES,%ecx
    movw $0xe8,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    movl %r15d,%eax
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size __wrap_native_vfs_exec_pio_syscalls,.-__wrap_native_vfs_exec_pio_syscalls

.section .bss,"aw",@nobits
.balign 16
exec_pio_observation_count: .skip 8
.balign 16
exec_pio_observation: .skip EXEC_PIO_RECORD_BYTES
.section .note.GNU-stack,"",@progbits
