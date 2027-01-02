.section .text,"ax",@progbits
.code64
.global directory_capture_callback,directory_capture_callback_end,directory_cpl3_stopped
directory_capture_callback:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    leaq directory_stack_top-160(%rip),%rax
    cmpq %rax,%rdi
    jne directory_cpl3_stopped
    pushfq
    popq %rax
    testq $0x600,%rax
    jne directory_cpl3_stopped
    movq %rdi,%r12
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    leaq directory_capture_descriptor(%rip),%rdx
    cmpq %rdx,%rax
    jne directory_cpl3_stopped
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    testq %rax,%rax
    jne directory_cpl3_stopped
    xorl %eax,%eax
    movw %cs,%ax
    cmpq $8,%rax
    jne directory_cpl3_stopped
    movw %ss,%ax
    cmpq $16,%rax
    jne directory_cpl3_stopped
    movq %r12,%rdi
.global directory_callback_call,directory_callback_return
directory_callback_call:
    call directory327_fd_cpl3_callback
directory_callback_return:
    testq %rax,%rax
    je directory_cpl3_stopped
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
directory_capture_callback_end:
directory_cpl3_stopped:
    cli
    hlt
    jmp directory_cpl3_stopped
.section .note.GNU-stack,"",@progbits
