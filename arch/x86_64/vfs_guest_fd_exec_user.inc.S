/* SPDX-License-Identifier: GPL-2.0-only */
/* Explicit non-HIA user observer macros shared by two actual images. */
.macro gfx_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm

/* User checks every GPR that Linux SYSCALL preserves, including all supplied
 * argument registers. RAX, RCX and R11 are the three documented clobbers. */
.macro gfx_call phase, nr, fd, cmd, arg, expected
    movabsq $0x1011121314151617, %rbx
    movabsq $0x2021222324252627, %rbp
    movabsq $0x3031323334353637, %r8
    movabsq $0x4041424344454647, %r9
    movabsq $0x5051525354555657, %r10
    movabsq $0x6061626364656667, %r12
    movabsq $0x7071727374757677, %r13
    movabsq $0x18191a1b1c1d1e1f, %r14
    movabsq $0x28292a2b2c2d2e2f, %r15
    movabsq $\fd, %rdi
    movabsq $\cmd, %rsi
    movabsq $\arg, %rdx
    movl $\nr, %eax
    gfx_flags
gfx_site_\phase:
    syscall
gfx_return_\phase:
    cmpq $\expected, %rax
    jne GFX_USER_BAD
    movabsq $\fd, %rax
    cmpq %rax, %rdi
    jne GFX_USER_BAD
    movabsq $\cmd, %rax
    cmpq %rax, %rsi
    jne GFX_USER_BAD
    movabsq $\arg, %rax
    cmpq %rax, %rdx
    jne GFX_USER_BAD
    movabsq $0x1011121314151617, %rax
    cmpq %rax, %rbx
    jne GFX_USER_BAD
    movabsq $0x2021222324252627, %rax
    cmpq %rax, %rbp
    jne GFX_USER_BAD
    movabsq $0x3031323334353637, %rax
    cmpq %rax, %r8
    jne GFX_USER_BAD
    movabsq $0x4041424344454647, %rax
    cmpq %rax, %r9
    jne GFX_USER_BAD
    movabsq $0x5051525354555657, %rax
    cmpq %rax, %r10
    jne GFX_USER_BAD
    movabsq $0x6061626364656667, %rax
    cmpq %rax, %r12
    jne GFX_USER_BAD
    movabsq $0x7071727374757677, %rax
    cmpq %rax, %r13
    jne GFX_USER_BAD
    movabsq $0x18191a1b1c1d1e1f, %rax
    cmpq %rax, %r14
    jne GFX_USER_BAD
    movabsq $0x28292a2b2c2d2e2f, %rax
    cmpq %rax, %r15
    jne GFX_USER_BAD
    cmpq $0x602000, %rsp
    jne GFX_USER_BAD
    movabsq $0x735441434b475541, %rax
    cmpq %rax, -8(%rsp)
    jne GFX_USER_BAD
#ifndef GFX_BUILD_ELF_B
.pushsection .data.boot,"aw",@progbits
    .quad ARENA_MIN + gfx_return_\phase - gfdexec_user_start
.popsection
#endif
.endm

.macro gfx_read_user phase, fd, value, amount
    movl $0x5a5a5a5a, 0x600019
    gfx_call \phase, 0, \fd, 0x600019, 1, \amount
    cmpl $(0x5a5a5a00 | \value), 0x600019
    jne GFX_USER_BAD
.endm
