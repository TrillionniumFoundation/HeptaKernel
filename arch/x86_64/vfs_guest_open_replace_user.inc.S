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
    gopen_call 1, 257, -100, 6291472, 525314, 1, 0
    /* 2: dup */
    gopen_call 2, 32, 0, 0, 0, 2, 0
    /* 3: dup */
    gopen_call 3, 32, 1, 0, 0, 3, 0
    /* 4: open */
    gopen_call 4, 257, -100, 6291456, 2, 4, 0
    /* 5: seek */
    gopen_call 5, 8, 0, 2, 0, 2, 0
    /* 6: seek */
    gopen_call 6, 8, 1, 3, 0, 3, 0
    /* 7: seek */
    gopen_call 7, 8, 4, 9223372036854775807, 0, 9223372036854775807, 0
    /* 8: dup3 */
    gopen_call 8, 292, 0, 1, 524288, 1, 0
    /* 9: fcntl */
    gopen_call 9, 72, 1, 1, 0, 1, 0
    /* 10: fcntl */
    gopen_call 10, 72, 0, 1, 0, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 11: read */
    gopen_call 11, 0, 1, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_11, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 12: read */
    gopen_call 12, 0, 3, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_12, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 13: pread */
    gopen_call 13, 17, 4, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_13, 6
    gopen_same 6291718, 3834, 0x5a
    /* 14: seek */
    gopen_call 14, 8, 4, 0, 1, 9223372036854775807, 0
    /* 15: dup3 */
    gopen_call 15, 292, 0, 2, 524288, 2, 0
    /* 16: fcntl */
    gopen_call 16, 72, 2, 1, 0, 1, 0
    /* 17: dup2 */
    gopen_call 17, 33, 0, 2, 524288, 2, 0
    /* 18: fcntl */
    gopen_call 18, 72, 2, 1, 0, 0, 0
    /* 19: seek */
    gopen_call 19, 8, 0, 0, 1, 4, 0
    /* 20: seek */
    gopen_call 20, 8, 2, 0, 1, 4, 0
    /* 21: dup2 */
    gopen_call 21, 33, 0, 0, -1, 0, 0
    /* 22: fcntl */
    gopen_call 22, 72, 0, 1, 0, 1, 0
    /* 23: dup3 */
    gopen_call 23, 292, 0, 0, 0, -22, 0
    /* 24: dup3 */
    gopen_call 24, 292, -1, 7, 1, -22, 0
    /* 25: dup3 */
    gopen_call 25, 292, -1, -1, 0, -22, 0
    /* 26: dup2 */
    gopen_call 26, 33, -1, -1, -1, -9, 0
    /* 27: dup2 */
    gopen_call 27, 33, 0, 8, 0, -9, 0
    /* 28: dup3 */
    gopen_call 28, 292, 11944425030814793728, 11944425030814793735, 11944425030815318016, 7, 0
    /* 29: fcntl */
    gopen_call 29, 72, 7, 1, 0, 1, 0
    /* 30: seek */
    gopen_call 30, 8, 7, 0, 1, 4, 0
    /* 31: close */
    gopen_call 31, 3, 0, 0, 0, 0, 0
    /* 32: open */
    gopen_call 32, 257, -100, 6291472, 2, 0, 0
    /* 33: seek */
    gopen_call 33, 8, 0, 1, 0, 1, 0
    /* 34: dup2 */
    gopen_call 34, 33, 7, 3, 0, 3, 0
    /* 35: open */
    gopen_call 35, 257, -100, 6291472, 2, 5, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 36: read */
    gopen_call 36, 0, 5, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_36, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 37: read */
    gopen_call 37, 0, 0, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_37, 2
    gopen_same 6291714, 3838, 0x5a
    /* 38: seek */
    gopen_call 38, 8, 4, 0, 1, 9223372036854775807, 0
    /* 39: truncate */
    gopen_call 39, 77, 1, 2, 0, 0, 0
    /* 40: seek */
    gopen_call 40, 8, 3, 0, 1, 4, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 41: read */
    gopen_call 41, 0, 2, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 42: read */
    gopen_call 42, 0, 4, 6291712, 0, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 43: truncate */
    gopen_call 43, 77, 7, 6, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 44: pread */
    gopen_call 44, 17, 2, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_44, 6
    gopen_same 6291718, 3834, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $90, 6291712
    /* 45: pwrite */
    gopen_call 45, 18, 7, 6291712, 1, 1, 4
    gopen_bytes 0x600100, gopen_observe_45, 1
    gopen_same 6291713, 3839, 0x5a
    /* 46: seek */
    gopen_call 46, 8, 1, 0, 1, 4, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 47: read */
    gopen_call 47, 0, 3, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_47, 2
    gopen_same 6291714, 3838, 0x5a
    /* 48: dup2 */
    gopen_call 48, 33, 5, 4, 0, 4, 0
    /* 49: open */
    gopen_call 49, 257, -100, 6291456, 2, 6, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 50: read */
    gopen_call 50, 0, 6, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_50, 2
    gopen_same 6291714, 3838, 0x5a
    /* 51: dup3 */
    gopen_call 51, 292, 5, 0, 0, 0, 0
    /* 52: seek */
    gopen_call 52, 8, 0, 0, 1, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $33, 6291712
    /* 53: write */
    gopen_call 53, 1, 0, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_53, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 54: pread */
    gopen_call 54, 17, 4, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_54, 6
    gopen_same 6291718, 3834, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 55: pread */
    gopen_call 55, 17, 6, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_55, 6
    gopen_same 6291718, 3834, 0x5a
    /* 56: open */
    gopen_call 56, 257, -100, 6291472, 2, -24, 0
    /* 57: dup2 */
    gopen_call 57, 33, 6, 7, 0, 7, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 58: read */
    gopen_call 58, 0, 7, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_58, 2
    gopen_same 6291714, 3838, 0x5a
    /* 59: seek */
    gopen_call 59, 8, 6, 0, 1, 4, 0
    /* 60: dup2 */
    gopen_call 60, 33, 7, 7, 0, 7, 0
    /* 61: fcntl */
    gopen_call 61, 72, 7, 1, 0, 0, 0
    /* 62: close */
    gopen_call 62, 3, 2, 0, 0, 0, 0
    /* 63: close */
    gopen_call 63, 3, 1, 0, 0, 0, 0
    /* 64: close */
    gopen_call 64, 3, 3, 0, 0, 0, 0
    /* 65: close */
    gopen_call 65, 3, 7, 0, 0, 0, 0
    /* 66: close */
    gopen_call 66, 3, 6, 0, 0, 0, 0
    /* 67: open */
    gopen_call 67, 257, -100, 6291456, 2, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 68: pread */
    gopen_call 68, 17, 1, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_68, 6
    gopen_same 6291718, 3834, 0x5a
    /* 69: seek */
    gopen_call 69, 8, 1, 0, 1, 0, 0
    /* 70: close */
    gopen_call 70, 3, 1, 0, 0, 0, 0
    /* 71: close */
    gopen_call 71, 3, 4, 0, 0, 0, 0
    /* 72: close */
    gopen_call 72, 3, 5, 0, 0, 0, 0
    /* 73: close */
    gopen_call 73, 3, 0, 0, 0, 0, 0
    /* 74: dup2 */
    gopen_call 74, 33, 1, 2, 0, -9, 0
    /* 75: dup3 */
    gopen_call 75, 292, 1, 2, 524288, -9, 0
    /* 76: dup2 */
    gopen_call 76, 33, 1, 1, 0, -9, 0
    /* 77: open */
    gopen_call 77, 257, -100, 6291456, 0, 0, 0
    /* 78: dup2 */
    gopen_call 78, 33, 0, 1, 0, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 79: read */
    gopen_call 79, 0, 1, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_79, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $63, 6291712
    /* 80: write */
    gopen_call 80, 1, 1, 6291712, 1, -9, 0
    gopen_bytes 0x600100, gopen_observe_80, 1
    gopen_same 6291713, 3839, 0x5a
    /* 81: truncate */
    gopen_call 81, 77, 1, 0, 0, -22, 0
    /* 82: fcntl */
    gopen_call 82, 72, 1, 1, 0, 0, 0
    /* 83: close */
    gopen_call 83, 3, 0, 0, 0, 0, 0
    /* 84: close */
    gopen_call 84, 3, 1, 0, 0, 0, 0

gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gopen_observe_11: .byte 99,100
gopen_observe_12: .byte 88,89
gopen_observe_13: .byte 97,98,99,100,101,102
gopen_observe_36: .byte 85,86
gopen_observe_37: .byte 86,87
gopen_observe_44: .byte 97,98,0,0,0,0
gopen_observe_45: .byte 90
gopen_observe_47: .byte 90,0
gopen_observe_50: .byte 97,98
gopen_observe_53: .byte 33
gopen_observe_54: .byte 85,86,33,88,89,90
gopen_observe_55: .byte 97,98,0,0,90,0
gopen_observe_58: .byte 0,0
gopen_observe_68: .byte 97,98,0,0,90,0
gopen_observe_79: .byte 97,98
gopen_observe_80: .byte 63
gopen_user_end:
