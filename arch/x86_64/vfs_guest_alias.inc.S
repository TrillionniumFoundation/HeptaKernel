/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated NON-HIA bootstrap, syscall adapter and oracle. The native HIA
 * route, occupied replacement and ordinary RAM-file subjects do the work.
 * This fixed-size fixture is serialized and has no general user-copy API.
 */

/* Called after stack and return-frame admission. */
guest_alias_dispatch:
    cmpq $2, guest_alias_phase(%rip)
    je guest_alias_dup
    movq guest_alias_fd(%rip), %rax
    leaq guest_alias_table(%rip), %r8
    shlq $5, %rax
    movq (%r8,%rax), %rax               /* current kernel-side cookie */
    movq %rax, guest_alias_route_q+8(%rip)
    movq guest_alias_fd(%rip), %rax
    movq %rax, guest_alias_route_q(%rip)
    call guest_alias_route
    cmpq $0, guest_alias_route_r+8(%rip)
    jne guest_alias_bad_route
    cmpq $1, guest_alias_route_r+32(%rip)
    jne guest_alias_bad_route
    movq guest_alias_route_r+16(%rip), %rax
    leaq guest_alias_a(%rip), %r8
    cmpq $101, %rax
    je 1f
    cmpq $102, %rax
    jne guest_alias_bad_route
    leaq guest_alias_b(%rip), %r8
1:
    movq (%r8), %rax                    /* expected current native file gen */
    movq %rax, guest_alias_io_q+8(%rip)
    leaq guest_alias_io_q(%rip), %rdi
    movl $24, %esi
    leaq guest_alias_io_r(%rip), %rdx
    movl $33, %ecx
    movl $32, %r9d                     /* header + eight backing bytes */
    call guest_alias_io_f0
    testl %eax, %eax
    jne guest_alias_bad_route
    cmpq $0, guest_alias_io_r(%rip)
    jne guest_alias_bad_route
    incq guest_alias_reads(%rip)
    movq guest_alias_io_r+8(%rip), %rax
    testq %rax, %rax
    je 2f                              /* EOF: leave user canary alone */
    cmpq $1, %rax
    jne guest_alias_bad_route
    movb guest_alias_io_r+32(%rip), %dl
    movb %dl, 0x601000                 /* bounded 1-byte fixture copy only */
2:
    ret

guest_alias_dup:
    leaq guest_alias_dup_q(%rip), %rdi
    movl $32, %esi
    leaq guest_alias_dup_r(%rip), %rdx
    movl $40, %ecx
    leaq guest_alias_table(%rip), %r8
    movl $96, %r9d
    call guest_alias_dup_f0
    testl %eax, %eax
    jne guest_alias_bad_route
    cmpq $0, guest_alias_dup_r(%rip)
    jne guest_alias_bad_route
    cmpq $0, guest_alias_dup_r+8(%rip)
    jne guest_alias_bad_route
    cmpq $101, guest_alias_dup_r+16(%rip)
    jne guest_alias_bad_route
    cmpq $21, guest_alias_dup_r+24(%rip)
    jne guest_alias_bad_route
    cmpq $1, guest_alias_dup_r+32(%rip)
    jne guest_alias_bad_route
    /* A current lookup is performed by the next actual guest read. The
     * superseded cookie must already be rejected by the same native route. */
    movq $1, guest_alias_route_q(%rip)
    movq $20, guest_alias_route_q+8(%rip)
    call guest_alias_route
    cmpq $-9, guest_alias_route_r+8(%rip)
    jne guest_alias_bad_route
    cmpq $0, guest_alias_route_r+16(%rip)
    jne guest_alias_bad_route
    incq guest_alias_replaces(%rip)
    movl $1, %eax                       /* Linux dup2 returns destination fd */
    ret

guest_alias_route:
    leaq guest_alias_route_q(%rip), %rdi
    movl $24, %esi
    leaq guest_alias_route_r(%rip), %rdx
    movl $40, %ecx
    leaq guest_alias_table(%rip), %r8
    movl $96, %r9d
    call guest_alias_route_f0
    testl %eax, %eax
    jne guest_alias_bad_route
    cmpq $0, guest_alias_route_r(%rip)
    jne guest_alias_bad_route
    ret

guest_alias_bad_route:
    leaq guest_alias_route_error(%rip), %rsi
    call puts64
    jmp fail64
guest_alias_bad_user:
    leaq guest_alias_user_error(%rip), %rsi
    call puts64
    jmp fail64

/* Preserve the independent stack canary at RSP-8 while making the exact
 * expected arithmetic flags reproducible before each SYSCALL. CPL3 cannot
 * alter IF here; the initial SYSRET already supplied IF=1. */
.macro guest_alias_user_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm

.macro guest_alias_read fd, phase, value, amount
    movl $0x5a5a5a5a, 0x601000
    movl $\fd, %edi
    movl $0x601000, %esi
    movl $1, %edx
    xorl %eax, %eax                     /* Linux x86-64 read */
    guest_alias_user_flags
    syscall
guest_alias_ret_\phase:
    cmpq $\amount, %rax
    jne guest_alias_user_bad_ud
    cmpl $(0x5a5a5a00 | \value), 0x601000
    jne guest_alias_user_bad_ud
.endm
guest_alias_user_start:
    guest_alias_read 0, 0, 0x61, 1       /* A first byte */
    guest_alias_read 1, 1, 0x55, 1       /* B first byte */
    xorl %edi, %edi
    movl $1, %esi
    movl $33, %eax                      /* Linux x86-64 dup2 */
    guest_alias_user_flags
    syscall
guest_alias_ret_2:
    cmpq $1, %rax
    jne guest_alias_user_bad_ud
    guest_alias_read 1, 3, 0x62, 1       /* replaced slot shares A cursor */
    guest_alias_read 2, 4, 0x56, 1       /* displaced B survives via old alias */
    guest_alias_read 0, 5, 0x63, 1       /* source sees replaced slot's advance */
    guest_alias_read 1, 6, 0x5a, 0       /* A EOF seen by replaced slot */
    guest_alias_read 2, 7, 0x5a, 0       /* B EOF, independent from A */
guest_alias_user_ok_ud:
    ud2
guest_alias_user_bad_ud:
    ud2
guest_alias_user_end:

.pushsection .data.boot,"aw",@progbits
.balign 8
guest_alias_ret_addr:
    .quad ARENA_MIN + guest_alias_ret_0 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_1 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_2 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_3 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_4 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_5 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_6 - guest_alias_user_start
    .quad ARENA_MIN + guest_alias_ret_7 - guest_alias_user_start
guest_alias_phase: .quad 0
guest_alias_fd: .quad 0
guest_alias_reads: .quad 0
guest_alias_replaces: .quad 0
guest_alias_table:
    .quad 10, 101, 1, 0
    .quad 20, 102, 1, 0
    .quad 30, 102, 1, 0
guest_alias_route_q: .quad 0, 0, 0
guest_alias_route_r: .zero 40
guest_alias_dup_q: .quad 0, 10, 1, 20
guest_alias_dup_r: .zero 40
guest_alias_io_q: .quad 0, 0, 1
guest_alias_io_r: .zero 33
.balign 8
guest_alias_a: .quad 1000, 3, 0, 0x7a7a7a7a7a636261
guest_alias_b: .quad 2000, 2, 0, 0x7a7a7a7a7a7a5655
guest_alias_route_error: .asciz "HIA GUEST ALIAS ROUTE MISMATCH\n"
guest_alias_user_error: .asciz "HIA GUEST ALIAS USER MISMATCH\n"
guest_alias_pass: .asciz "HIA CPL3 ALIAS CURSORS PASS\n"
.popsection
