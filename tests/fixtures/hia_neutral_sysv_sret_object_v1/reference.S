/* Independent anonymous ordinary aggregate-return ABI example. */
.text
.globl native_hia_neutral_sysv_sret_v1
.type native_hia_neutral_sysv_sret_v1,@function
native_hia_neutral_sysv_sret_v1:
    mov %rsi,%r10
    add %rdx,%r10
    add %rcx,%r10
    add %r8,%r10
    add %r9,%r10
    add 8(%rsp),%r10
    add 16(%rsp),%r10
    add 24(%rsp),%r10
    mov %r10,0(%rdi)
    mov %rsi,%r11
    xor %rdx,%r11
    xor %rcx,%r11
    xor %r8,%r11
    xor %r9,%r11
    xor 8(%rsp),%r11
    xor 16(%rsp),%r11
    xor 24(%rsp),%r11
    mov %r11,8(%rdi)
    mov %rsi,%rax
    or %rdx,%rax
    or %rcx,%rax
    or %r8,%rax
    or %r9,%rax
    or 8(%rsp),%rax
    or 16(%rsp),%rax
    or 24(%rsp),%rax
    mov %rax,16(%rdi)
    mov %rdi,%rax
    ret
.size native_hia_neutral_sysv_sret_v1,.-native_hia_neutral_sysv_sret_v1
.section .note.GNU-stack,"",@progbits
