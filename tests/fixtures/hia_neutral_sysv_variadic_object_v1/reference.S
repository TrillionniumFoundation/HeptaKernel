/* Fixed ordinary integer-only variadic ABI example, count 0..8. */
.text
.globl native_hia_neutral_sysv_variadic_v1
.type native_hia_neutral_sysv_variadic_v1,@function
native_hia_neutral_sysv_variadic_v1:
    xor %eax,%eax
    cmp $8,%rdi
    ja bad
    test %rdi,%rdi
    je done
    add %rsi,%rax
    cmp $1,%rdi
    je done
    add %rdx,%rax
    cmp $2,%rdi
    je done
    add %rcx,%rax
    cmp $3,%rdi
    je done
    add %r8,%rax
    cmp $4,%rdi
    je done
    add %r9,%rax
    cmp $5,%rdi
    je done
    add 8(%rsp),%rax
    cmp $6,%rdi
    je done
    add 16(%rsp),%rax
    cmp $7,%rdi
    je done
    add 24(%rsp),%rax
done:
    xor %edx,%edx
    ret
bad:
    mov $1,%edx
    ret
.size native_hia_neutral_sysv_variadic_v1,.-native_hia_neutral_sysv_variadic_v1
.section .note.GNU-stack,"",@progbits
