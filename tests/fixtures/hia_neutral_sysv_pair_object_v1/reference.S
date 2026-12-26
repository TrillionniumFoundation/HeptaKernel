/* Independent ordinary System V AMD64 two-register result example. */
.text
.globl native_hia_neutral_sysv_pair_v1
.type native_hia_neutral_sysv_pair_v1,@function
native_hia_neutral_sysv_pair_v1:
    mov %rdi,%rax
    add %rsi,%rax
    add %rdx,%rax
    add %rcx,%rax
    add %r8,%rax
    add %r9,%rax
    add 8(%rsp),%rax
    add 16(%rsp),%rax
    mov %rdi,%r10
#if MODE == 0
    xor %rsi,%r10
    xor %rdx,%r10
    xor %rcx,%r10
    xor %r8,%r10
    xor %r9,%r10
    xor 8(%rsp),%r10
    xor 16(%rsp),%r10
#else
    or %rsi,%r10
    or %rdx,%r10
    or %rcx,%r10
    or %r8,%r10
    or %r9,%r10
    or 8(%rsp),%r10
    or 16(%rsp),%r10
#endif
    mov %r10,%rdx
    ret
.size native_hia_neutral_sysv_pair_v1,.-native_hia_neutral_sysv_pair_v1
.section .note.GNU-stack,"",@progbits
