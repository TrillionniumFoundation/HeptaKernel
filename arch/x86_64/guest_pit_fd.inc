/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only CPL3 #UD/IRETQ read bridge, not a syscall ABI. */
pit_fd_read64:
    cmpq $0x33, 8(%rsp)
    jne pit_fd_bad64
    cmpq $0x3b, 32(%rsp)
    jne pit_fd_bad64
    testq $0x200, 16(%rsp)
    jz pit_fd_bad64
    testq %rdi, %rdi                    /* user submitted fd 0 */
    jne pit_fd_bad64
    movq pit_fd_calls(%rip), %r8
    cmpq $2, %r8
    ja pit_fd_bad64
    leaq pit_fd_trap_rips(%rip), %rdx
    movq (%rdx,%r8,8), %rdx
    cmpq %rdx, 0(%rsp)
    jne pit_fd_bad64
    cmpb %r8b, pit_cpl3_request(%rip)
    jne pit_fd_bad64
    leaq pml4(%rip), %rdx
    movq $PC3_A_STACK, %rcx
    leaq pit_fd_a(%rip), %r9
    leaq pit_fd_file_a(%rip), %r10
    movq $101, %r11
    cmpq $1, %r8
    jne 1f
    leaq pit_cpl3_b_root(%rip), %rdx
    movq $PC3_B_STACK, %rcx
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_FD_TABLE
    leaq pit_fd_b(%rip), %r9
#endif
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_FD_BACKING
    leaq pit_fd_file_b(%rip), %r10
#endif
    movq $202, %r11
1:
    cmpq %rcx, 24(%rsp)
    jne pit_fd_bad64
    movq %cr3, %rcx
    cmpq %rdx, %rcx
    jne pit_fd_bad64
    /* The bounded user fixture keeps RAX and R12 as context canaries.
     * Other call-clobbered GPRs are scratch registers in this trap ABI. */
    movq %rdi, pit_fd_route_q(%rip)
    pushq %rax
    pushq %r10
    pushq %r11
    leaq pit_fd_route_q(%rip), %rdi
    movl $24, %esi
    leaq pit_fd_route_r(%rip), %rdx
    movl $40, %ecx
    movq %r9, %r8
    movl $32, %r9d
    call pit_fd_route_f0
    testl %eax, %eax
    jne pit_fd_bad64
    cmpq $0, pit_fd_route_r+8(%rip)
    jne pit_fd_bad64
    popq %r11
    cmpq %r11, pit_fd_route_r+16(%rip)
    jne pit_fd_bad64
    popq %r8
    movq (%r8), %rax
    movq %rax, pit_fd_read_q+8(%rip)
    leaq pit_fd_read_q(%rip), %rdi
    movl $24, %esi
    leaq pit_fd_read_r(%rip), %rdx
    movl $33, %ecx
    movl $32, %r9d
    call pit_fd_read_f0
    testl %eax, %eax
    jne pit_fd_bad64
    cmpq $1, pit_fd_read_r+8(%rip)
    jne pit_fd_bad64
    movzbq pit_fd_read_r+32(%rip), %r13
    incq pit_fd_calls(%rip)
    popq %rax
    addq $2, 0(%rsp)                    /* fixed UD2 length, not user input */
    iretq

pit_fd_bad64:
    leaq pit_fd_bad(%rip), %rsi
    jmp pit_cpl3_refuse64

.pushsection .rodata.boot,"a",@progbits
pit_fd_bad: .asciz "HIA PIT CR3 FD OWNER REFUSED\r\n"
.popsection
.pushsection .data.boot,"aw",@progbits
.balign 8
pit_fd_calls: .quad 0
pit_fd_trap_rips:
    .quad ARENA_MIN+pit_fd_a_first-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_b_read-pit_cpl3_user_a
    .quad ARENA_MIN+pit_fd_a_second-pit_cpl3_user_a
pit_fd_a: .quad 7, 101, 1, 0
pit_fd_b: .quad 7, 202, 1, 0
pit_fd_file_a: .quad 1000, 2, 0, 0x6261 /* a, b */
pit_fd_file_b: .quad 2000, 2, 1, 0x7978 /* x, y; start at y */
pit_fd_route_q: .quad 0, 7, 0
pit_fd_route_r: .zero 40
pit_fd_read_q: .quad 0, 0, 1
pit_fd_read_r: .zero 33
.popsection
