/* Independent ordinary bounded loop machine layout, initial no-op chain. */
.text
.globl native_hia_neutral_i386_loop_v1
.type native_hia_neutral_i386_loop_v1,@function
native_hia_neutral_i386_loop_v1:
    mov 4(%esp),%eax
    mov 8(%esp),%ecx
    xor %edx,%edx
    cmp $16,%ecx
    ja bad
    test %ecx,%ecx
    je done
loop:
    .rept 40
    nop
    .endr
    dec %ecx
    jne loop
done:
    ret
bad:
    xor %eax,%eax
    mov $1,%edx
    ret
.size native_hia_neutral_i386_loop_v1,.-native_hia_neutral_i386_loop_v1
.section .note.GNU-stack,"",@progbits
