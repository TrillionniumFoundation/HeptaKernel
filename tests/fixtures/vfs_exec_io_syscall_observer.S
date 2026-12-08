/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and independent full-state observation. Linker wrapping
 * retains the exact native symbol and machine code. This code makes no syscall,
 * FD, permission, cursor, generation, or result decision and never writes owned state. */
.set EXEC_IO_RECORD_BYTES,64+2*(128+4096+9024)
.section .text,"ax",@progbits
.code64
.global __wrap_native_vfs_exec_io_syscalls
.type __wrap_native_vfs_exec_io_syscalls,@function
__wrap_native_vfs_exec_io_syscalls:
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
    incq exec_io_observation_count(%rip)
    movq exec_io_observation_count(%rip),%rax
    movq %rax,exec_io_observation(%rip)
    movq %rsi,exec_io_observation+8(%rip)
    movq %rcx,exec_io_observation+16(%rip)
    movq %r9,exec_io_observation+24(%rip)
    movq %r12,exec_io_observation+40(%rip)
    movq %r13,exec_io_observation+48(%rip)
    movq %r14,exec_io_observation+56(%rip)
    movq %r12,%rsi
    leaq exec_io_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    movq %r12,%rdi
    movq exec_io_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq exec_io_observation+16(%rip),%rcx
    movq %r14,%r8
    movq exec_io_observation+24(%rip),%r9
    call __real_native_vfs_exec_io_syscalls
    movl %eax,%r15d
    movq %r15,exec_io_observation+32(%rip)
    movq %r12,%rsi
    leaq exec_io_observation+13312(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $512,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    leaq exec_io_observation(%rip),%rsi
    movl $EXEC_IO_RECORD_BYTES,%ecx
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
.size __wrap_native_vfs_exec_io_syscalls,.-__wrap_native_vfs_exec_io_syscalls

.section .bss,"aw",@nobits
.balign 16
exec_io_observation_count: .skip 8
.balign 16
exec_io_observation: .skip EXEC_IO_RECORD_BYTES
.section .note.GNU-stack,"",@progbits
