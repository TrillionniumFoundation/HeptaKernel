/* SPDX-License-Identifier: GPL-2.0-only */
/* The selected HIA object owns the four setup WRMSRs. This observer binds
 * its table to the actual GDTR and its target to the provisioned supervisor
 * alias, then independently reads all four live MSRs and the entire GDT.
 * The single-BSP fixture owns the mapped table and code for the whole call. */
#if !defined(HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP) && !defined(HEPTAKERNEL_TEST_SYSCALL_MSR_STALE)
#error "Native SYSCALL setup requires the provisioned SYSCALL guest"
#endif
.macro native_msr_read index, destination
    movl $\index, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, \destination(%rip)
.endm
.macro native_msr_arguments
    leaq gdt(%rip), %rdi
    movq syscall_expected_lstar(%rip), %rsi
    movq native_msr_before(%rip), %rdx
    movq native_msr_before+8(%rip), %rcx
    movq native_msr_before+16(%rip), %r8
    movq native_msr_before+24(%rip), %r9
.endm
.macro native_msr_print address
    movq \address(%rip), %rax
    call hex64
    leaq native_msr_space(%rip), %rsi
    call puts64
.endm

.section .text.boot,"ax",@progbits
.type guest_native_syscall_setup64,@function
guest_native_syscall_setup64:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    andq $-16, %rsp
    sgdt native_msr_gdtr(%rip)
    cmpw $(gdt_end-gdt-1), native_msr_gdtr(%rip)
    jne guest_native_msr_bad64
    leaq gdt(%rip), %rax
    cmpq %rax, native_msr_gdtr+2(%rip)
    jne guest_native_msr_bad64
    movw %cs, %ax
    cmpw $8, %ax
    jne guest_native_msr_bad64
    movw %ss, %ax
    cmpw $16, %ax
    jne guest_native_msr_bad64
    leaq pdpt(%rip), %rax
    orq $3, %rax
    cmpq %rax, pml4+2048(%rip)
    jne guest_native_msr_bad64
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
    leaq native_syscall_capture(%rip), %rax
#else
    leaq syscall_kernel_entry64(%rip), %rax
#endif
    movabsq $0xffff800000000000, %rdx
    addq %rdx, %rax
    cmpq %rax, syscall_expected_lstar(%rip)
    jne guest_native_msr_bad64
    pushfq
    popq %rax
    testq $0x200, %rax
    jnz guest_native_msr_bad64
#ifdef HEPTAKERNEL_TEST_NATIVE_MSR_GDT_KERNEL_CODE
    xorq $1, gdt+8(%rip)
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_KERNEL_DATA)
    xorq $1, gdt+16(%rip)
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_USER_DATA)
    xorq $1, gdt+56(%rip)
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_USER_CODE)
    xorq $1, gdt+64(%rip)
#endif
    leaq gdt(%rip), %rsi
    leaq native_msr_gdt_before(%rip), %rdi
    movl $9, %ecx
    rep movsq
    native_msr_read 0xc0000081, native_msr_before
    native_msr_read 0xc0000084, native_msr_before+8
    native_msr_read 0xc0000082, native_msr_before+16
    native_msr_read 0xc0000080, native_msr_before+24
    native_msr_arguments
#ifdef HEPTAKERNEL_TEST_NATIVE_MSR_IF
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    sti
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_NULL)
    xorl %edi, %edi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_ALIGN)
    incq %rdi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_GDT_END)
    movl $0x3ffff8, %edi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_TARGET_NULL)
    xorl %esi, %esi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_TARGET_LOW)
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE
    leaq native_syscall_capture(%rip), %rsi
#else
    leaq syscall_kernel_entry64(%rip), %rsi
#endif
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_TARGET_NONCANONICAL)
    movabsq $0x0000800000100000, %rsi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_TARGET_END)
    movabsq $0xffff800000400000, %rsi
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_STALE_STAR)
    xorq $1, %rdx
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_STALE_FMASK)
    btcq $63, %rcx
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_STALE_LSTAR)
    xorq $16, %r8
#elif defined(HEPTAKERNEL_TEST_NATIVE_MSR_STALE_EFER)
    btcq $63, %r9
#endif
    call native_syscall_setup
    movq %rax, native_msr_status(%rip)
    pushfq
    popq %rax
    movq %rax, native_msr_return_flags(%rip)
    cli
    call guest_native_msr_observe64
#ifdef HEPTAKERNEL_TEST_NATIVE_MSR_REFUSAL
    cmpq $HEPTAKERNEL_TEST_NATIVE_MSR_REFUSAL, native_msr_status(%rip)
    jne guest_native_msr_bad64
#ifdef HEPTAKERNEL_TEST_NATIVE_MSR_IF
    testq $0x200, native_msr_return_flags(%rip)
    jz guest_native_msr_bad64
#else
    testq $0x200, native_msr_return_flags(%rip)
    jnz guest_native_msr_bad64
#endif
    call guest_native_msr_unchanged64
    jmp guest_native_msr_refusal_pass64
#else
    cmpq $0, native_msr_status(%rip)
    jne guest_native_msr_bad64
    testq $0x200, native_msr_return_flags(%rip)
    jnz guest_native_msr_bad64
    movabsq $0x0030000800000000, %rax
    cmpq %rax, native_msr_after(%rip)
    jne guest_native_msr_bad64
    cmpq $0x47700, native_msr_after+8(%rip)
    jne guest_native_msr_bad64
    movq syscall_expected_lstar(%rip), %rax
    cmpq %rax, native_msr_after+16(%rip)
    jne guest_native_msr_bad64
    movq native_msr_before+24(%rip), %rax
    orq $1, %rax
    cmpq %rax, native_msr_after+24(%rip)
    jne guest_native_msr_bad64
#ifdef HEPTAKERNEL_TEST_NATIVE_MSR_REPEAT
    leaq native_msr_after(%rip), %rsi
    leaq native_msr_before(%rip), %rdi
    movl $4, %ecx
    rep movsq
    native_msr_arguments
    call native_syscall_setup
    cmpq $6, %rax
    jne guest_native_msr_bad64
    call guest_native_msr_observe64
    call guest_native_msr_unchanged64
    jmp guest_native_msr_refusal_pass64
#else
    call guest_native_msr_print64
    leaq native_msr_pass(%rip), %rsi
    call puts64
    leaq -72(%rbp), %rsp
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    popq %rbp
    ret
#endif
#endif
.size guest_native_syscall_setup64,.-guest_native_syscall_setup64

guest_native_msr_observe64:
    native_msr_read 0xc0000081, native_msr_after
    native_msr_read 0xc0000084, native_msr_after+8
    native_msr_read 0xc0000082, native_msr_after+16
    native_msr_read 0xc0000080, native_msr_after+24
    leaq gdt(%rip), %rsi
    leaq native_msr_gdt_before(%rip), %rdi
    movl $9, %ecx
    repe cmpsq
    jne guest_native_msr_bad64
    ret
guest_native_msr_unchanged64:
    leaq native_msr_before(%rip), %rsi
    leaq native_msr_after(%rip), %rdi
    movl $4, %ecx
    repe cmpsq
    jne guest_native_msr_bad64
    ret
guest_native_msr_print64:
    leaq native_msr_old_label(%rip), %rsi
    call puts64
    native_msr_print native_msr_before
    native_msr_print native_msr_before+8
    native_msr_print native_msr_before+16
    native_msr_print native_msr_before+24
    leaq native_msr_new_label(%rip), %rsi
    call puts64
    native_msr_print native_msr_after
    native_msr_print native_msr_after+8
    native_msr_print native_msr_after+16
    native_msr_print native_msr_after+24
    leaq native_msr_newline(%rip), %rsi
    call puts64
    ret
guest_native_msr_refusal_pass64:
    call guest_native_msr_print64
    leaq native_msr_refusal_pass(%rip), %rsi
    call puts64
    movl $34, %eax
    jmp debug_exit64
guest_native_msr_bad64:
    cli
    leaq native_msr_bad(%rip), %rsi
    call puts64
    movl $33, %eax
    jmp debug_exit64

.section .rodata.boot,"a",@progbits
native_msr_pass: .asciz "HIA NATIVE SYSCALL MSR SETUP READBACK PASS\r\n"
native_msr_refusal_pass: .asciz "HIA NATIVE SYSCALL MSR INPUT REFUSAL PASS\r\n"
native_msr_bad: .asciz "HIA NATIVE SYSCALL MSR OBSERVER REJECTED\r\n"
native_msr_old_label: .asciz "HIA NATIVE SYSCALL MSR OLD "
native_msr_new_label: .asciz "\r\nHIA NATIVE SYSCALL MSR NEW "
native_msr_space: .asciz " "
native_msr_newline: .asciz "\r\n"
.section .bss.boot,"aw",@nobits
.balign 8
native_msr_gdtr: .skip 16
native_msr_gdt_before: .skip 72
native_msr_before: .skip 32
native_msr_after: .skip 32
native_msr_status: .skip 8
native_msr_return_flags: .skip 8
