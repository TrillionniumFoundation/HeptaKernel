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
    cmpq $\expected, %rax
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
    gopen_call 0, 257, -100, 6291456, 524290, 0
    /* 1: fcntl */
    gopen_call 1, 72, 0, 1, 0, 1
    /* 2: open */
    gopen_call 2, 257, -100, 6291456, 2, 1
    /* 3: dup */
    gopen_call 3, 32, 0, 0, 0, 2
    /* 4: fcntl */
    gopen_call 4, 72, 2, 1, 0, 0
    /* 5: fcntl */
    gopen_call 5, 72, 0, 1, 0, 1
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 6: read */
    gopen_call 6, 0, 0, 6291712, 2, 2
    gopen_bytes 0x600100, gopen_observe_6, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 7: read */
    gopen_call 7, 0, 1, 6291712, 1, 1
    gopen_bytes 0x600100, gopen_observe_7, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $88, 0x600100
    movb $89, 0x600101
    movb $90, 0x600102
    /* 8: write */
    gopen_call 8, 1, 1, 6291712, 3, 3
    gopen_bytes 0x600100, gopen_observe_8, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 9: read */
    gopen_call 9, 0, 2, 6291712, 4, 4
    gopen_bytes 0x600100, gopen_observe_9, 4
    gopen_same 6291716, 3836, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 10: read */
    gopen_call 10, 0, 0, 6291712, 1, 0
    gopen_same 6291712, 3840, 0x5a
    /* 11: close */
    gopen_call 11, 3, 0, 0, 0, 0
    /* 12: open */
    gopen_call 12, 257, -100, 6291472, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 13: read */
    gopen_call 13, 0, 0, 6291712, 2, 2
    gopen_bytes 0x600100, gopen_observe_13, 2
    gopen_same 6291714, 3838, 0x5a
    /* 14: close */
    gopen_call 14, 3, 2, 0, 0, 0
    /* 15: open */
    gopen_call 15, 257, -100, 6291456, 525314, 2
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 16: read */
    gopen_call 16, 0, 2, 6291712, 2, 2
    gopen_bytes 0x600100, gopen_observe_16, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $43, 0x600100
    movb $43, 0x600101
    /* 17: write */
    gopen_call 17, 1, 2, 6291712, 2, 2
    gopen_bytes 0x600100, gopen_observe_17, 2
    gopen_same 6291714, 3838, 0x5a
    /* 18: dup */
    gopen_call 18, 32, 2, 0, 0, 3
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 19: read */
    gopen_call 19, 0, 3, 6291712, 1, 0
    gopen_same 6291712, 3840, 0x5a
    /* 20: fcntl */
    gopen_call 20, 72, 3, 1, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $33, 0x600100
    /* 21: write */
    gopen_call 21, 1, 3, 6291712, 1, 1
    gopen_bytes 0x600100, gopen_observe_21, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 22: read */
    gopen_call 22, 0, 1, 6291712, 16, 5
    gopen_bytes 0x600100, gopen_observe_22, 5
    gopen_same 6291717, 3835, 0x5a
    /* 23: open */
    gopen_call 23, 257, -100, 6291456, 0, 4
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 24: read */
    gopen_call 24, 0, 4, 6291712, 9, 9
    gopen_bytes 0x600100, gopen_observe_24, 9
    gopen_same 6291721, 3831, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 25: badwrite */
    gopen_call 25, 1, 4, 6291712, 1, -9
    gopen_same 0x600100, 3840, 0x5a
    /* 26: open */
    gopen_call 26, 257, -100, 6291472, 1, 5
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 27: badread */
    gopen_call 27, 0, 5, 6291712, 1, -9
    gopen_same 0x600100, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $120, 0x600100
    movb $121, 0x600101
    /* 28: write */
    gopen_call 28, 1, 5, 6291712, 2, 2
    gopen_bytes 0x600100, gopen_observe_28, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 29: read */
    gopen_call 29, 0, 0, 6291712, 4, 4
    gopen_bytes 0x600100, gopen_observe_29, 4
    gopen_same 6291716, 3836, 0x5a
    /* 30: open */
    gopen_call 30, 257, -100, 6291488, 2, -2
    /* 31: open */
    gopen_call 31, 257, -100, 6291456, 3, -22
    /* 32: open */
    gopen_call 32, 257, -100, 6291456, 66, -95
    /* 33: open */
    gopen_call 33, 257, -100, 6291456, 514, -95
    /* 34: open */
    gopen_call 34, 257, 7, 6291504, 0, 6
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 35: read */
    gopen_call 35, 0, 6, 6291712, 1, 1
    gopen_bytes 0x600100, gopen_observe_35, 1
    gopen_same 6291713, 3839, 0x5a
    /* 36: open */
    gopen_call 36, 257, 7, 6291456, 0, -95
    /* 37: badpath */
    gopen_call 37, 257, -100, -1, 2, -14
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 38: badread */
    gopen_call 38, 0, 0, 6295551, 2, -14
    gopen_same 0x600100, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 39: badwrite */
    gopen_call 39, 1, 1, 6295551, 2, -14
    gopen_same 0x600100, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 40: badread */
    gopen_call 40, 0, 1, 0, 0, 0
    gopen_same 0x600100, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 41: badwrite */
    gopen_call 41, 1, 2, 0, 0, 0
    gopen_same 0x600100, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 42: badread */
    gopen_call 42, 0, 7, 6291712, 1, -9
    gopen_same 0x600100, 3840, 0x5a
    /* 43: dup */
    gopen_call 43, 32, 7, 0, 0, -9
    /* 44: close */
    gopen_call 44, 3, 7, 0, 0, -9
    /* 45: open */
    gopen_call 45, 257, -100, 6291472, 0, 7
    /* 46: open */
    gopen_call 46, 257, -100, 6291456, 2, -24
    /* 47: dup */
    gopen_call 47, 32, 0, 0, 0, -24
    /* 48: close */
    gopen_call 48, 3, 1, 0, 0, 0
    /* 49: open */
    gopen_call 49, 257, -100, 6291456, 2, 1
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 50: read */
    gopen_call 50, 0, 1, 6291712, 3, 3
    gopen_bytes 0x600100, gopen_observe_50, 3
    gopen_same 6291715, 3837, 0x5a
    /* 51: close */
    gopen_call 51, 3, 3, 0, 0, 0
    /* 52: close */
    gopen_call 52, 3, 2, 0, 0, 0
    /* 53: open */
    gopen_call 53, 257, -100, 6291456, 1026, 2
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 54: read */
    gopen_call 54, 0, 2, 6291712, 1, 1
    gopen_bytes 0x600100, gopen_observe_54, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $63, 0x600100
    /* 55: write */
    gopen_call 55, 1, 2, 6291712, 1, 1
    gopen_bytes 0x600100, gopen_observe_55, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 56: read */
    gopen_call 56, 0, 6, 6291712, 16, 9
    gopen_bytes 0x600100, gopen_observe_56, 9
    gopen_same 6291721, 3831, 0x5a
    /* 57: close */
    gopen_call 57, 3, 0, 0, 0, 0
    /* 58: close */
    gopen_call 58, 3, 1, 0, 0, 0
    /* 59: close */
    gopen_call 59, 3, 2, 0, 0, 0
    /* 60: close */
    gopen_call 60, 3, 4, 0, 0, 0
    /* 61: close */
    gopen_call 61, 3, 5, 0, 0, 0
    /* 62: close */
    gopen_call 62, 3, 6, 0, 0, 0
    /* 63: close */
    gopen_call 63, 3, 7, 0, 0, 0
    /* 64: open */
    gopen_call 64, 257, -100, 6291472, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 65: read */
    gopen_call 65, 0, 0, 6291712, 6, 6
    gopen_bytes 0x600100, gopen_observe_65, 6
    gopen_same 6291718, 3834, 0x5a
    /* 66: close */
    gopen_call 66, 3, 0, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 67: badread */
    gopen_call 67, 0, 0, 6291712, 1, -9
    gopen_same 0x600100, 3840, 0x5a
    /* 68: unknown */
    gopen_call 68, 999, 0, 0, 0, -38
    movb $0x78, 0x600fff
    /* 69: endpath */
    gopen_call 69, 257, -100, 6295551, 2, -14
    movl $0x600080, %edi
    movl $64, %ecx
    movb $0x78, %al
    rep stosb
    /* 70: longpath */
    gopen_call 70, 257, -100, 6291584, 2, -36
    /* 71: open */
    gopen_call 71, 257, -100, 6291456, 11944425030814793730, 0
    /* 72: dup */
    gopen_call 72, 32, 11944425030814793728, 0, 0, 1
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 73: read */
    gopen_call 73, 0, 0, 6291712, 10, 10
    gopen_bytes 0x600100, gopen_observe_73, 10
    gopen_same 6291722, 3830, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 74: read */
    gopen_call 74, 0, 1, 6291712, 1, 0
    gopen_same 6291712, 3840, 0x5a
    /* 75: close */
    gopen_call 75, 3, 11944425030814793728, 0, 0, 0
    /* 76: close */
    gopen_call 76, 3, 1, 0, 0, 0
    gopen_flags
gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gopen_observe_6: .byte 97,98
gopen_observe_7: .byte 97
gopen_observe_8: .byte 88,89,90
gopen_observe_9: .byte 89,90,101,102
gopen_observe_13: .byte 85,86
gopen_observe_16: .byte 97,88
gopen_observe_17: .byte 43,43
gopen_observe_21: .byte 33
gopen_observe_22: .byte 101,102,43,43,33
gopen_observe_24: .byte 97,88,89,90,101,102,43,43,33
gopen_observe_28: .byte 120,121
gopen_observe_29: .byte 87,88,89,90
gopen_observe_35: .byte 97
gopen_observe_50: .byte 97,88,89
gopen_observe_54: .byte 97
gopen_observe_55: .byte 63
gopen_observe_56: .byte 88,89,90,101,102,43,43,33,63
gopen_observe_65: .byte 120,121,87,88,89,90
gopen_observe_73: .byte 97,88,89,90,101,102,43,43,33,63
gopen_user_end:
