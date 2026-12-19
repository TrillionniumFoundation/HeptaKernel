/* Exact runtime97 suffix retained from 5111d624b523273dd7194faa69100e74ef027278. */
bridge_call_return:
    cmpl $16,%eax
    je process_exit
    testl %eax,%eax
    jne fatal_status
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
callback_finish_restore_frame_site:
    /* The HIA result is status; architectural capture expects the frame. */
    movq captured_frame(%rip),%rax
callback_finish_restore_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
callback_finish_return_end:
