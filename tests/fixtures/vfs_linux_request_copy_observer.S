/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA ABI transport and complete independent observation only.
 * The production HIA helper owns all 128 destination writes. */
.set LINUX_COPY_RECORD_BYTES,608
.section .text,"ax",@progbits
.code64
.global __wrap_native_vfs_request_copy
.type __wrap_native_vfs_request_copy,@function
__wrap_native_vfs_request_copy:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,%r12
    movq %rdx,%r13
    incq linux_copy_observation_count(%rip)
    movq linux_copy_observation_count(%rip),%rax
    movq %rax,linux_copy_observation(%rip)
    movq %rsi,linux_copy_observation+8(%rip)
    movq %rcx,linux_copy_observation+16(%rip)
    movq %r12,linux_copy_observation+32(%rip)
    movq %r13,linux_copy_observation+40(%rip)
    movq gopen_state+9008(%rip),%rax
    movq %rax,linux_copy_observation+48(%rip)
    movq gopen_phase(%rip),%rax
    movq %rax,linux_copy_observation+56(%rip)
    movq %r12,%rsi
    leaq linux_copy_observation+64(%rip),%rdi
    movl $16,%ecx
    rep movsq
    leaq -8(%r13),%rsi
    movl $18,%ecx
    rep movsq
    movq %r12,%rdi
    movq linux_copy_observation+8(%rip),%rsi
    movq %r13,%rdx
    movq linux_copy_observation+16(%rip),%rcx
#ifdef HEPTAKERNEL_LINUX_IO_COPY_CONTROL
    /* TEST-ONLY selection after actual exec; no production state write. */
    cmpq $0,gopen_state+9008(%rip)
    je 90f
    call native_vfs_request_copy_control
    jmp 91f
90:
#endif
    call __real_native_vfs_request_copy
91:
    movl %eax,%r15d
    movq %r15,linux_copy_observation+24(%rip)
    movq %r12,%rsi
    leaq linux_copy_observation+336(%rip),%rdi
    movl $16,%ecx
    rep movsq
    leaq -8(%r13),%rsi
    movl $18,%ecx
    rep movsq
    leaq linux_copy_observation(%rip),%rsi
    movl $LINUX_COPY_RECORD_BYTES,%ecx
    movw $0xe7,%dx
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
.size __wrap_native_vfs_request_copy,.-__wrap_native_vfs_request_copy
.section .bss,"aw",@nobits
.balign 16
linux_copy_observation_count: .skip 8
.balign 16
linux_copy_observation: .skip LINUX_COPY_RECORD_BYTES
.section .note.GNU-stack,"",@progbits
