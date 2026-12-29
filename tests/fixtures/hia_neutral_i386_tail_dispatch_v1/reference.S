/* Independent ordinary AMD64 tail dispatcher for fixed neutral target emitters.
 * No stack frame, no indirect branch, no actual kernel entry. */
.text
.globl native_hia_neutral_i386_tail_dispatch_v1
.type native_hia_neutral_i386_tail_dispatch_v1,@function
native_hia_neutral_i386_tail_dispatch_v1:
    cmp $0,%rdi
    je .Lchain
    cmp $1,%rdi
    je .Lbranch
    cmp $2,%rdi
    je .Lloop
    cmp $3,%rdi
    je .Lscalar
    cmp $4,%rdi
    je .Lbinary
    cmp $5,%rdi
    je .Lcall
    cmp $6,%rdi
    je .Ldataref
    cmp $7,%rdi
    je .Ldata
.Lbad:
    movabs $0x8000000000000000,%rax
    ret
.Lchain:
    mov %rdx,%r9
    mov %rdx,%rax
    xor %edx,%edx
    mov $5,%r10d
    div %r10
    mov %rax,%rdi
    mov %r9,%rdx
    jmp native_hia_neutral_i386_chain_object_compact_v1
.Lbranch:
    mov %rsi,%rdi
    mov %rdx,%rsi
    mov %rcx,%rdx
    mov %r8,%rcx
    jmp native_hia_neutral_i386_branch_object_direct_v1
.Lloop:
    mov %rdx,%r9
    mov %rdx,%rax
    xor %edx,%edx
    mov $5,%r10d
    div %r10
    mov %rax,%rdi
    mov %r9,%rdx
    jmp native_hia_neutral_i386_loop_object_v1
.Lscalar:
    cmp $5,%rdx
    jne .Lbad
    movzbl (%rsi),%edi
    mov 1(%rsi),%esi
    mov %rcx,%rdx
    mov %r8,%rcx
    jmp native_hia_neutral_i386_scalar_object_v1
.Lbinary:
    cmp $1,%rdx
    jne .Lbad
    movzbl (%rsi),%edi
    mov %rcx,%rsi
    mov %r8,%rdx
    jmp native_hia_neutral_i386_binary_object_v1
.Lcall:
    cmp $4,%rdx
    jne .Lbad
    mov (%rsi),%edi
    mov %rcx,%rsi
    mov %r8,%rdx
    jmp native_hia_neutral_i386_call_object_v1
.Ldataref:
    test %rdx,%rdx
    jne .Lbad
    mov %rcx,%rdi
    mov %r8,%rsi
    jmp native_hia_neutral_i386_dataref_object_v1
.Ldata:
    mov %rsi,%rdi
    mov %rdx,%rsi
    mov %rcx,%rdx
    mov %r8,%rcx
    jmp native_hia_neutral_rodata_elf32_object_v1
.size native_hia_neutral_i386_tail_dispatch_v1,.-native_hia_neutral_i386_tail_dispatch_v1
.section .note.GNU-stack,"",@progbits
