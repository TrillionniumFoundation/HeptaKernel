/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent actual CPL3 observer: no kernel implementation is reused. */
.macro gio_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm

.macro gio_fill value=0x5a
    movl $0x600000, %edi
    movl $4096, %ecx
    movb $\value, %al
    rep stosb
.endm
.macro gio_same address, length, value
    movl $\address, %edi
    movl $\length, %ecx
    movb $\value, %al
    repe scasb
    jne gio_user_bad
.endm
.macro gio_bytes address, label, length
    movl $\address, %edi
    leaq \label(%rip), %rsi
    movl $\length, %ecx
    repe cmpsb
    jne gio_user_bad
.endm

/* User checks every GPR that Linux SYSCALL preserves, including all supplied
 * argument registers. RAX, RCX and R11 are the three documented clobbers. */
.macro gio_call phase, nr, fd, cmd, arg, expected, fourth=0x5051525354555657
    movabsq $0x1011121314151617, %rbx
    movabsq $0x2021222324252627, %rbp
    movabsq $0x3031323334353637, %r8
    movabsq $0x4041424344454647, %r9
    movabsq $\fourth, %r10
    movabsq $0x6061626364656667, %r12
    movabsq $0x7071727374757677, %r13
    movabsq $0x18191a1b1c1d1e1f, %r14
    movabsq $0x28292a2b2c2d2e2f, %r15
    movabsq $\fd, %rdi
    movabsq $\cmd, %rsi
    movabsq $\arg, %rdx
    movl $\nr, %eax
    gio_flags
gio_site_\phase:
    syscall
gio_return_\phase:
    cmpq $\expected, %rax
    jne gio_user_bad
    movabsq $\fd, %rax
    cmpq %rax, %rdi
    jne gio_user_bad
    movabsq $\cmd, %rax
    cmpq %rax, %rsi
    jne gio_user_bad
    movabsq $\arg, %rax
    cmpq %rax, %rdx
    jne gio_user_bad
    movabsq $0x1011121314151617, %rax
    cmpq %rax, %rbx
    jne gio_user_bad
    movabsq $0x2021222324252627, %rax
    cmpq %rax, %rbp
    jne gio_user_bad
    movabsq $0x3031323334353637, %rax
    cmpq %rax, %r8
    jne gio_user_bad
    movabsq $0x4041424344454647, %rax
    cmpq %rax, %r9
    jne gio_user_bad
    movabsq $\fourth, %rax
    cmpq %rax, %r10
    jne gio_user_bad
    movabsq $0x6061626364656667, %rax
    cmpq %rax, %r12
    jne gio_user_bad
    movabsq $0x7071727374757677, %rax
    cmpq %rax, %r13
    jne gio_user_bad
    movabsq $0x18191a1b1c1d1e1f, %rax
    cmpq %rax, %r14
    jne gio_user_bad
    movabsq $0x28292a2b2c2d2e2f, %rax
    cmpq %rax, %r15
    jne gio_user_bad
    cmpq $0x602000, %rsp
    jne gio_user_bad
    movabsq $0x735441434b475541, %rax
    cmpq %rax, -8(%rsp)
    jne gio_user_bad
.pushsection .data.boot,"aw",@progbits
    .quad ARENA_MIN + gio_return_\phase - gio_user_start
.popsection
.endm

#ifdef HEPTAKERNEL_TEST_GIO_POSITIONAL
#include "vfs_guest_pio_user.inc.S"
#else
.pushsection .data.boot,"aw",@progbits
.balign 8
gio_return_sites:
.popsection
gio_user_start:
    gio_fill
    gio_call 0, 0, 0, 0, 0, 0
    gio_call 1, 1, 1, 0, 0, 0
    movl $0x4c4c4548, 0x600000
    movb $0x4f, 0x600004
    gio_call 2, 1, 0, 0x600000, 5, 5
    gio_bytes 0x600000, gio_hello, 5
    gio_same 0x600005, 4091, 0x5a
    gio_fill
    gio_call 3, 0, 1, 0x600010, 7, 7
    gio_bytes 0x600010, gio_part_f, 7
    gio_same 0x600000, 16, 0x5a
    gio_same 0x600017, 4073, 0x5a
    gio_call 4, 8, 1, 0, 0, 0
    gio_fill
    gio_call 5, 0, (GIO_HIGH|0), 0x600020, 8, 8
    gio_bytes 0x600020, gio_after_write, 8
    gio_same 0x600000, 32, 0x5a
    gio_same 0x600028, 4056, 0x5a
    gio_fill
    gio_call 6, 0, 1, 0x600100, 32, 24
    gio_bytes 0x600100, gio_part_i, 24
    gio_same 0x600000, 256, 0x5a
    gio_same 0x600118, 3816, 0x5a
    gio_fill
    gio_call 7, 0, 0, 0x600000, 16, 0
    gio_same 0x600000, 4096, 0x5a
    gio_call 8, 0, 0, 0x5fffff, 2, -14
    gio_call 9, 1, 0, 0x600fff, 2, -14
    gio_call 10, 0, 0, -2, 4, -14
    gio_call 11, 1, 0, -1, -1, -22
    gio_call 12, 0, 0, 0x600000, 4097, -22
    gio_call 13, 0, 4, -1, 1, -9
    gio_call 14, 1, 2, -1, 1, -9
    gio_call 15, 0, 0xffffffff, -1, 0, -9
    gio_call 16, 999, 0, 0, 0, -38
    gio_same 0x600000, 4096, 0x5a
    gio_call 17, 0, 2, 0x600000, 4096, 4096
    xorl %ecx, %ecx
1:
    imull $17, %ecx, %eax
    addl $3, %eax
    cmpb %al, 0x600000(%rcx)
    jne gio_user_bad
    incl %ecx
    cmpl $4096, %ecx
    jb 1b
    gio_call 18, 0, 2, 0x600fff, 1, 0
    cmpb $0xf2, 0x600fff
    jne gio_user_bad
    gio_fill
    gio_call 19, 0, 3, 0x600ffa, 6, 0
    gio_same 0x600000, 4096, 0x5a
    xorl %ecx, %ecx
2:
    leal 0x80(%rcx), %eax
    movb %al, 0x600000(%rcx)
    incl %ecx
    cmpl $16, %ecx
    jb 2b
    gio_call 20, 1, 3, 0x600000, 16, 6
    gio_bytes 0x600000, gio_input_c, 16
    gio_same 0x600010, 4080, 0x5a
    gio_call 21, 1, 3, 0x600000, 1, -28
    gio_call 22, 1, 3, 0, 0, 0
    gio_call 23, 8, 3, 4088, 0, 4088
    gio_fill
    gio_call 24, 0, 3, 0x600100, 16, 8
    gio_bytes 0x600100, gio_tail_c, 8
    gio_same 0x600000, 256, 0x5a
    gio_same 0x600108, 3832, 0x5a
    gio_call 25, 8, 1, 64, 0, 64
    movb $0x58, 0x600fff
    gio_call 26, 1, 0, 0x600fff, 1, 1
    cmpb $0x58, 0x600fff
    jne gio_user_bad
    gio_call 27, 8, 0, 30, 0, 30
    gio_fill
    gio_call 28, 0, 1, 0x600040, 64, 35
    gio_bytes 0x600040, gio_gap_a, 35
    gio_same 0x600000, 64, 0x5a
    gio_same 0x600063, 3997, 0x5a
    gio_call 29, 0, 0, 0x600000, 0, 0
    gio_call 30, 8, 0, 0, 1, 65
    gio_call 31, 8, 0, -1, 0, -22
    gio_call 32, 8, 4, 0, 0, -9
    gio_call 33, 8, 0, 0, 5, -22
    gio_call 34, 0, 0, 0x601000, 1, -14
    gio_call 35, 0, 0, 0, 1, -14
    gio_fill 0x6b
    gio_call 36, 1, 0, 0x600000, 4096, 4031
    gio_same 0x600000, 4096, 0x6b
    gio_call 37, 8, 1, 64, 0, 64
    gio_fill
    gio_call 38, 0, 0, 0x600000, 4096, 4032
    cmpb $0x58, 0x600000
    jne gio_user_bad
    gio_same 0x600001, 4031, 0x6b
    gio_same 0x600fc0, 64, 0x5a
    gio_call 39, 0, 0, -1, 0, -14
    gio_call 40, 1, 3, 0x601000, 1, -14
    gio_call 41, 8, 0, 0, 2, 4096
    gio_call 42, 0, 1, 0x600fff, 1, 0
    cmpb $0x5a, 0x600fff
    jne gio_user_bad
gio_user_ok:
    ud2
gio_user_bad:
    ud2
gio_hello: .ascii "HELLO"
gio_part_f: .ascii "fghijkl"
gio_after_write: .ascii "HELLOfgh"
gio_part_i: .ascii "ijklmnopqrstuvwxyz012345"
gio_input_c: .byte 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87
             .byte 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f
gio_tail_c: .byte 0x63, 0x63, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85
gio_gap_a: .ascii "45"
           .zero 32
           .byte 0x58
gio_user_end:
#endif
