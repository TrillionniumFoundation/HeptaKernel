/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent actual CPL3 observer: no kernel implementation is reused. */
.macro gopen_flags
    leaq -16(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 16(%rsp), %rsp
.endm

.macro gopen_fill value=0x5a
    movl $0x600000, %edi
    movl $4096, %ecx
    movb $\value, %al
    rep stosb
.endm
.macro gopen_same address, length, value
    movl $\address, %edi
    movl $\length, %ecx
    movb $\value, %al
    repe scasb
    jne gopen_user_bad
.endm
.macro gopen_bytes address, label, length
    movl $\address, %edi
    leaq \label(%rip), %rsi
    movl $\length, %ecx
    repe cmpsb
    jne gopen_user_bad
.endm

/* User checks every GPR that Linux SYSCALL preserves, including all supplied
 * argument registers. RAX, RCX and R11 are the three documented clobbers. */
.macro gopen_call phase, nr, fd, cmd, arg, expected, fourth=0x5051525354555657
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
    gopen_flags
gopen_site_\phase:
    syscall
gopen_return_\phase:
    movabsq $\expected, %rcx
    cmpq %rcx, %rax
    jne gopen_user_bad
    movabsq $\fd, %rax
    cmpq %rax, %rdi
    jne gopen_user_bad
    movabsq $\cmd, %rax
    cmpq %rax, %rsi
    jne gopen_user_bad
    movabsq $\arg, %rax
    cmpq %rax, %rdx
    jne gopen_user_bad
    movabsq $0x1011121314151617, %rax
    cmpq %rax, %rbx
    jne gopen_user_bad
    movabsq $0x2021222324252627, %rax
    cmpq %rax, %rbp
    jne gopen_user_bad
    movabsq $0x3031323334353637, %rax
    cmpq %rax, %r8
    jne gopen_user_bad
    movabsq $0x4041424344454647, %rax
    cmpq %rax, %r9
    jne gopen_user_bad
    movabsq $\fourth, %rax
    cmpq %rax, %r10
    jne gopen_user_bad
    movabsq $0x6061626364656667, %rax
    cmpq %rax, %r12
    jne gopen_user_bad
    movabsq $0x7071727374757677, %rax
    cmpq %rax, %r13
    jne gopen_user_bad
    movabsq $0x18191a1b1c1d1e1f, %rax
    cmpq %rax, %r14
    jne gopen_user_bad
    movabsq $0x28292a2b2c2d2e2f, %rax
    cmpq %rax, %r15
    jne gopen_user_bad
    cmpq $0x602000, %rsp
    jne gopen_user_bad
    movabsq $0x735441434b475541, %rax
    cmpq %rax, -8(%rsp)
    jne gopen_user_bad
.pushsection .data.boot,"aw",@progbits
    .quad ARENA_MIN + gopen_return_\phase - gopen_user_start
.popsection
.endm

.pushsection .data.boot,"aw",@progbits
.balign 8
gopen_return_sites:
.popsection

gopen_user_start:
    gopen_fill
    movb $97, 0x600000
    movb $108, 0x600001
    movb $112, 0x600002
    movb $104, 0x600003
    movb $97, 0x600004
    movb $0, 0x600005
    movb $98, 0x600010
    movb $101, 0x600011
    movb $116, 0x600012
    movb $97, 0x600013
    movb $0, 0x600014
    movb $97, 0x600020
    movb $108, 0x600021
    movb $112, 0x600022
    movb $104, 0x600023
    movb $98, 0x600024
    movb $0, 0x600025
    movb $47, 0x600030
    movb $97, 0x600031
    movb $108, 0x600032
    movb $112, 0x600033
    movb $104, 0x600034
    movb $97, 0x600035
    movb $0, 0x600036

    /* 0: open */
    gopen_call 0, 257, -100, 6291456, 524290, 0, 0
    /* 1: open */
    gopen_call 1, 257, -100, 6291456, 2, 1, 0
    /* 2: dup */
    gopen_call 2, 32, 0, 0, 0, 2, 0
    /* 3: seek */
    gopen_call 3, 8, 0, 2, 0, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 4: read */
    gopen_call 4, 0, 2, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_4, 2
    gopen_same 6291714, 3838, 0x5a
    /* 5: seek */
    gopen_call 5, 8, 0, 0, 1, 4, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 6: read */
    gopen_call 6, 0, 1, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_6, 1
    gopen_same 6291713, 3839, 0x5a
    /* 7: seek */
    gopen_call 7, 8, 2, -2, 2, 4, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $88, 6291712
    movb $89, 6291713
    /* 8: write */
    gopen_call 8, 1, 0, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_8, 2
    gopen_same 6291714, 3838, 0x5a
    /* 9: seek */
    gopen_call 9, 8, 1, 12, 0, 12, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $90, 6291712
    movb $33, 6291713
    /* 10: write */
    gopen_call 10, 1, 1, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_10, 2
    gopen_same 6291714, 3838, 0x5a
    /* 11: seek */
    gopen_call 11, 8, 0, 0, 2, 14, 0
    /* 12: seek */
    gopen_call 12, 8, 2, -14, 1, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 13: read */
    gopen_call 13, 0, 0, 6291712, 14, 14, 0
    gopen_bytes 0x600100, gopen_observe_13, 14
    gopen_same 6291726, 3826, 0x5a
    /* 14: seek */
    gopen_call 14, 8, 0, 9223372036854775807, 0, 9223372036854775807, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 15: rawio */
    gopen_call 15, 0, 2, 6291712, 3, -22, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 16: pread */
    gopen_call 16, 17, 2, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_16, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $81, 6291712
    /* 17: pwrite */
    gopen_call 17, 18, 2, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_17, 1
    gopen_same 6291713, 3839, 0x5a
    /* 18: seek */
    gopen_call 18, 8, 0, 0, 1, 9223372036854775807, 0
    /* 19: seek */
    gopen_call 19, 8, 2, 1, 1, -22, 0
    /* 20: seek */
    gopen_call 20, 8, 2, -9223372036854775808, 1, -22, 0
    /* 21: seek */
    gopen_call 21, 8, 0, -9223372036854775807, 1, 0, 0
    /* 22: seek */
    gopen_call 22, 8, 2, 4294967296, 0, 4294967296, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 23: read */
    gopen_call 23, 0, 0, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 24: seek */
    gopen_call 24, 8, 0, -1, 0, -22, 0
    /* 25: seek */
    gopen_call 25, 8, -1, -1, 5, -9, 0
    /* 26: seek */
    gopen_call 26, 8, 0, 0, 5, -22, 0
    /* 27: seek */
    gopen_call 27, 8, 11944425030814793728, 0, 11944425030814793729, 4294967296, 0
    /* 28: open */
    gopen_call 28, 257, -100, 6291456, 1026, 3, 0
    /* 29: seek */
    gopen_call 29, 8, 3, 9223372036854775807, 0, 9223372036854775807, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $43, 6291712
    /* 30: pwrite */
    gopen_call 30, 18, 3, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_30, 1
    gopen_same 6291713, 3839, 0x5a
    /* 31: seek */
    gopen_call 31, 8, 3, 0, 1, 9223372036854775807, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 32: rawio */
    gopen_call 32, 1, 3, 6291712, 1, -22, 0
    gopen_same 6291712, 3840, 0x5a
    /* 33: seek */
    gopen_call 33, 8, 3, 0, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $33, 6291712
    /* 34: write */
    gopen_call 34, 1, 3, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_34, 1
    gopen_same 6291713, 3839, 0x5a
    /* 35: seek */
    gopen_call 35, 8, 3, 0, 1, 16, 0
    /* 36: seek */
    gopen_call 36, 8, 2, 0, 2, 16, 0
    /* 37: close */
    gopen_call 37, 3, 0, 0, 0, 0, 0
    /* 38: open */
    gopen_call 38, 257, -100, 6291472, 2, 0, 0
    /* 39: seek */
    gopen_call 39, 8, 0, 1, 0, 1, 0
    /* 40: seek */
    gopen_call 40, 8, 2, 0, 1, 16, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 41: read */
    gopen_call 41, 0, 0, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_41, 2
    gopen_same 6291714, 3838, 0x5a
    /* 42: seek */
    gopen_call 42, 8, 0, -1, 2, 5, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 43: read */
    gopen_call 43, 0, 0, 6291712, 2, 1, 0
    gopen_bytes 0x600100, gopen_observe_43, 1
    gopen_same 6291713, 3839, 0x5a
    /* 44: seek */
    gopen_call 44, 8, 1, 0, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 45: read */
    gopen_call 45, 0, 1, 6291712, 16, 16, 0
    gopen_bytes 0x600100, gopen_observe_45, 16
    gopen_same 6291728, 3824, 0x5a
    /* 46: fcntl */
    gopen_call 46, 72, 2, 1, 0, 0, 0
    /* 47: close */
    gopen_call 47, 3, 2, 0, 0, 0, 0
    /* 48: seek */
    gopen_call 48, 8, 2, 0, 1, -9, 0
    /* 49: open */
    gopen_call 49, 257, -100, 6291456, 0, 2, 0
    /* 50: seek */
    gopen_call 50, 8, 2, -2, 2, 14, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 51: read */
    gopen_call 51, 0, 2, 6291712, 3, 2, 0
    gopen_bytes 0x600100, gopen_observe_51, 2
    gopen_same 6291714, 3838, 0x5a
    /* 52: seek */
    gopen_call 52, 8, 2, 0, 1, 16, 0
gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gopen_observe_4:
    .byte 99,100
gopen_observe_6:
    .byte 97
gopen_observe_8:
    .byte 88,89
gopen_observe_10:
    .byte 90,33
gopen_observe_13:
    .byte 97,98,99,100,88,89,0,0,0,0,0,0,90,33
gopen_observe_16:
    .byte 97,98,99
gopen_observe_17:
    .byte 81
gopen_observe_30:
    .byte 43
gopen_observe_34:
    .byte 33
gopen_observe_41:
    .byte 86,87
gopen_observe_43:
    .byte 90
gopen_observe_45:
    .byte 81,98,99,100,88,89,0,0,0,0,0,0,90,33,43,33
gopen_observe_51:
    .byte 43,33
gopen_user_end:
