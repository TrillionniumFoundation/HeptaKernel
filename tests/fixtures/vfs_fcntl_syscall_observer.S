/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and independent full-state observation. Linker wrapping
 * retains the exact native symbol and machine code. This code makes no syscall,
 * FD, flag, generation, owner or result decision and never writes owned state. */
#ifndef FCNTL_OBSERVED_STATE_BYTES
#define FCNTL_OBSERVED_STATE_BYTES 8992
#endif
.set FCNTL_RECORD_BYTES,512+2*FCNTL_OBSERVED_STATE_BYTES
.section .text,"ax",@progbits
.code64
.global __wrap_native_vfs_scalar_syscalls
.type __wrap_native_vfs_scalar_syscalls,@function
__wrap_native_vfs_scalar_syscalls:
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
    incq fcntl_observation_count(%rip)
    movq fcntl_observation_count(%rip),%rax
    movq %rax,fcntl_observation(%rip)
    movq %rsi,fcntl_observation+8(%rip)
    movq %rcx,fcntl_observation+16(%rip)
    movq %r9,fcntl_observation+24(%rip)
    movq %r12,fcntl_observation+40(%rip)
    movq %r13,fcntl_observation+48(%rip)
    movq %r14,fcntl_observation+56(%rip)
    movq %r12,%rsi
    leaq fcntl_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $12,%ecx
    rep movsq
    movq %r14,%rsi
    movl $(FCNTL_OBSERVED_STATE_BYTES/8),%ecx
    rep movsq
    movq %r12,%rdi
    movq fcntl_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq fcntl_observation+16(%rip),%rcx
    movq %r14,%r8
    movq fcntl_observation+24(%rip),%r9
    call __real_native_vfs_scalar_syscalls
    movl %eax,%r15d
    movq %r15,fcntl_observation+32(%rip)
    movq %r12,%rsi
    leaq fcntl_observation+288+FCNTL_OBSERVED_STATE_BYTES(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $12,%ecx
    rep movsq
    movq %r14,%rsi
    movl $(FCNTL_OBSERVED_STATE_BYTES/8),%ecx
    rep movsq
    leaq fcntl_observation(%rip),%rsi
    movl $FCNTL_RECORD_BYTES,%ecx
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
.size __wrap_native_vfs_scalar_syscalls,.-__wrap_native_vfs_scalar_syscalls

/* Optional independent final-state output for the existing exec observer.
 * The caller supplies its state address. No field is interpreted or written. */
.global fcntl_final_state
.type fcntl_final_state,@function
fcntl_final_state:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    movq %rdi,%rsi
    movl $FCNTL_OBSERVED_STATE_BYTES,%ecx
    movw $0xe7,%dx
2:  lodsb
    outb %al,%dx
    loop 2b
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    ret
.size fcntl_final_state,.-fcntl_final_state
.section .bss,"aw",@nobits
.balign 16
fcntl_observation_count: .skip 8
.balign 16
fcntl_observation: .skip FCNTL_RECORD_BYTES
.section .note.GNU-stack,"",@progbits
