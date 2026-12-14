syscall_callback:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    cld
    /* Preserve the incoming frame and current callback RSP as full scalars.
     * Ordinary HIA owns the captured slot and ordered runtime observations. */
callback_observe_arguments_site:
    movq %rdi,%r8
    movq %rsp,%r9
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
    leaq captured_frame(%rip),%rdx
    movl $8,%ecx
callback_observe_call_site:
    call native_disk_init_callback_observe
callback_observe_call_return:
    testq %rax,%rax
    jne fatal_status
callback_observe_guard_return:
    /* The original capture has entered kernel GS and selected its owned stack.
     * Register or validate the protected singleton before any TLS request. */
tls_owner_enter_arguments_site:
    leaq system_context(%rip),%rdi
    movl $122880,%esi
    leaq gs_descriptor(%rip),%rdx
tls_owner_enter_call_site:
    call native_disk_init_tls_owner_enter
tls_owner_enter_call_return:
    testq %rax,%rax
    jne fatal_status
tls_owner_enter_guard_return:
    /* Pair every original frame invocation, including failures and exec/exit,
     * with the ordinary shared-OFD transaction owner. */
nonblock_begin_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context(%rip),%rdx
    movl $122880,%ecx
nonblock_begin_call_site:
    call native_disk_init_nonblock_begin
nonblock_begin_call_return:
    testq %rax,%rax
    jne fatal_status
nonblock_begin_guard_return:
tls_dispatch_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
tls_dispatch_call_site:
    call native_disk_init_tls_dispatch
tls_dispatch_call_return:
    cmpq $1,%rax
    je bridge_arguments_site
    testq %rax,%rax
    jne fatal_status
tls_dispatch_handled_site:
    xorl %ebx,%ebx
    jmp tls_complete_arguments_site
bridge_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
bridge_call_site:
    call native_disk_init_usercopy_frame
bridge_call_return:
    /* RBX is already saved by the callback and preserved by every public callee.
     * Keep the original u32 result across the completion owner's u64 status. */
    movl %eax,%ebx
tls_complete_arguments_site:
    movl %ebx,%r8d
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context(%rip),%rdx
    movl $122880,%ecx
tls_complete_call_site:
    call native_disk_init_tls_complete
tls_complete_call_return:
    testq %rax,%rax
    jne fatal_status
tls_complete_guard_return:
nonblock_end_arguments_site:
    /* Reconcile the original result only after complete owner admission. */
    movl %ebx,%r8d
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context(%rip),%rdx
    movl $122880,%ecx
nonblock_end_call_site:
    call native_disk_init_nonblock_end
nonblock_end_call_return:
    cmpq $16,%rax
    je process_exit
    testq %rax,%rax
    jne fatal_status
    /* Ordinary HIA owns normal completion observations. Its zero status is
     * admission only: the architectural callback still returns a frame pointer. */
callback_finish_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    movq %rdi,%r8
callback_finish_call_site:
    call native_disk_init_callback_finish
callback_finish_call_return:
    testq %rax,%rax
    jne fatal_status
callback_finish_guard_return:
    movq captured_frame(%rip),%rax
callback_finish_frame_reload_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
callback_finish_return_site:
    ret
