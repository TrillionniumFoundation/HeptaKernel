/* SPDX-License-Identifier: GPL-2.0-only
 * Independent NON-HIA observer. It copies complete request/reply/state and the
 * existing user window around the actual native call without writing owners.
 * This observer is explicitly the 9024-byte actual-file-exec test profile.
 */
.set TRUNCATE_RECORD_BYTES,64+2*(128+96+9024+4096)
.section .text,"ax",@progbits
.code64
.global __wrap_native_vfs_truncate_syscalls
.type __wrap_native_vfs_truncate_syscalls,@function
__wrap_native_vfs_truncate_syscalls:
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
    incq truncate_observation_count(%rip)
    movq truncate_observation_count(%rip),%rax
    movq %rax,truncate_observation(%rip)
    movq %rsi,truncate_observation+8(%rip)
    movq %rcx,truncate_observation+16(%rip)
    movq %r9,truncate_observation+24(%rip)
    movq %r12,truncate_observation+40(%rip)
    movq %r13,truncate_observation+48(%rip)
    movq %r14,truncate_observation+56(%rip)
    movq %r12,%rsi
    leaq truncate_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $12,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    movl $0x600000,%esi
    movl $512,%ecx
    rep movsq
    movq %r12,%rdi
    movq truncate_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq truncate_observation+16(%rip),%rcx
    movq %r14,%r8
    movq truncate_observation+24(%rip),%r9
#ifdef HEPTAKERNEL_TRUNCATE_CONTROL
    /* The original entry constructs the real executable first. The selected
     * incorrect object runs only after publication, including injected pins. */
    cmpq $0, 9008(%r14)
    je 2f
    call native_vfs_truncate_control
    jmp 3f
2:  call __real_native_vfs_truncate_syscalls
3:
#else
    call __real_native_vfs_truncate_syscalls
#endif
    movl %eax,%r15d
    movq %r15,truncate_observation+32(%rip)
    movq %r12,%rsi
    leaq truncate_observation+13408(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r13,%rsi
    movl $12,%ecx
    rep movsq
    movq %r14,%rsi
    movl $1128,%ecx
    rep movsq
    movl $0x600000,%esi
    movl $512,%ecx
    rep movsq
    leaq truncate_observation(%rip),%rsi
    movl $TRUNCATE_RECORD_BYTES,%ecx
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
.size __wrap_native_vfs_truncate_syscalls,.-__wrap_native_vfs_truncate_syscalls
.section .bss,"aw",@nobits
.balign 16
truncate_observation_count: .skip 8
.balign 16
truncate_observation: .skip TRUNCATE_RECORD_BYTES
.section .note.GNU-stack,"",@progbits
