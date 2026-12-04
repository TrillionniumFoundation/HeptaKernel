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
    gopen_call 0, 257, -100, 6291456, 524290, 0, 0
    /* 1: open */
    gopen_call 1, 257, -100, 6291456, 2, 1, 0
    /* 2: dup */
    gopen_call 2, 32, 0, 0, 0, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 3: read */
    gopen_call 3, 0, 0, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_3, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 4: pread */
    gopen_call 4, 17, 2, 6291712, 3, 3, 1
    gopen_bytes 0x600100, gopen_observe_4, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 5: read */
    gopen_call 5, 0, 2, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_5, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $88, 0x600100
    movb $89, 0x600101
    /* 6: pwrite */
    gopen_call 6, 18, 1, 6291712, 2, 2, 3
    gopen_bytes 0x600100, gopen_observe_6, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 7: read */
    gopen_call 7, 0, 0, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_7, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 8: read */
    gopen_call 8, 0, 1, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_8, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 9: pread */
    gopen_call 9, 17, 0, 6291712, 5, 5, 1
    gopen_bytes 0x600100, gopen_observe_9, 5
    gopen_same 6291717, 3835, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $90, 0x600100
    movb $33, 0x600101
    /* 10: pwrite */
    gopen_call 10, 18, 0, 6291712, 2, 2, 10
    gopen_bytes 0x600100, gopen_observe_10, 2
    gopen_same 6291714, 3838, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 11: read */
    gopen_call 11, 0, 0, 6291712, 8, 6, 0
    gopen_bytes 0x600100, gopen_observe_11, 6
    gopen_same 6291718, 3834, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 12: read */
    gopen_call 12, 0, 1, 6291712, 12, 10, 0
    gopen_bytes 0x600100, gopen_observe_12, 10
    gopen_same 6291722, 3830, 0x5a
    /* 13: open */
    gopen_call 13, 257, -100, 6291456, 525314, 3, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 14: read */
    gopen_call 14, 0, 3, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_14, 2
    gopen_same 6291714, 3838, 0x5a
    /* 15: dup */
    gopen_call 15, 32, 3, 0, 0, 4, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $43, 0x600100
    /* 16: pwrite */
    gopen_call 16, 18, 4, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_16, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 17: read */
    gopen_call 17, 0, 3, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_17, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 18: pread */
    gopen_call 18, 17, 4, 6291712, 13, 13, 0
    gopen_bytes 0x600100, gopen_observe_18, 13
    gopen_same 6291725, 3827, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $33, 0x600100
    /* 19: pwrite */
    gopen_call 19, 18, 3, 6291712, 1, 1, 4096
    gopen_bytes 0x600100, gopen_observe_19, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 20: read */
    gopen_call 20, 0, 4, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_20, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $63, 0x600100
    /* 21: write */
    gopen_call 21, 1, 4, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_21, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 22: read */
    gopen_call 22, 0, 3, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $113, 0x600100
    /* 23: pwrite */
    gopen_call 23, 18, 1, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_23, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 24: read */
    gopen_call 24, 0, 1, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_24, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 25: pread */
    gopen_call 25, 17, 0, 6291712, 15, 15, 0
    gopen_bytes 0x600100, gopen_observe_25, 15
    gopen_same 6291727, 3825, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 26: read */
    gopen_call 26, 0, 0, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_26, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 27: rawpio */
    gopen_call 27, 18, 0, 0, 0, 0, 9223372036854775807
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 28: rawpio */
    gopen_call 28, 17, 2, 0, 0, 0, 9223372036854775807
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 29: rawpio */
    gopen_call 29, 18, -1, 0, 0, -22, -1
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 30: rawpio */
    gopen_call 30, 17, 0, 0, 0, -22, -1
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 31: rawpio */
    gopen_call 31, 18, 0, 6291712, 1, -22, 9223372036854775807
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 32: rawpio */
    gopen_call 32, 17, 0, 6291712, 2, -22, 9223372036854775806
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 33: rawpio */
    gopen_call 33, 18, -1, 6291712, 1, -9, 9223372036854775807
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 34: rawpio */
    gopen_call 34, 17, 0, 6295551, 2, -14, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 35: rawpio */
    gopen_call 35, 18, 1, 6295551, 2, -14, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 36: rawpio */
    gopen_call 36, 17, 0, -1, 1, -14, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 37: rawpio */
    gopen_call 37, 18, 1, -1, 1, -14, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 38: pread */
    gopen_call 38, 17, 11944425030814793728, 6291712, 3, 3, 1
    gopen_bytes 0x600100, gopen_observe_38, 3
    gopen_same 6291715, 3837, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $113, 0x600100
    /* 39: pwrite */
    gopen_call 39, 18, 11944425030814793729, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_39, 1
    gopen_same 6291713, 3839, 0x5a
    /* 40: open */
    gopen_call 40, 257, -100, 6291472, 1, 5, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 41: rawpio */
    gopen_call 41, 17, 5, 6291712, 1, -9, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $117, 0x600100
    movb $118, 0x600101
    /* 42: pwrite */
    gopen_call 42, 18, 5, 6291712, 2, 2, 1
    gopen_bytes 0x600100, gopen_observe_42, 2
    gopen_same 6291714, 3838, 0x5a
    /* 43: open */
    gopen_call 43, 257, -100, 6291472, 0, 6, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 44: rawpio */
    gopen_call 44, 18, 6, 6291712, 1, -9, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 45: pread */
    gopen_call 45, 17, 6, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_45, 6
    gopen_same 6291718, 3834, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 46: read */
    gopen_call 46, 0, 6, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_46, 2
    gopen_same 6291714, 3838, 0x5a
    /* 47: close */
    gopen_call 47, 3, 0, 0, 0, 0, 0
    /* 48: open */
    gopen_call 48, 257, -100, 6291472, 2, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 49: pread */
    gopen_call 49, 17, 2, 6291712, 15, 15, 0
    gopen_bytes 0x600100, gopen_observe_49, 15
    gopen_same 6291727, 3825, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $87, 0x600100
    /* 50: pwrite */
    gopen_call 50, 18, 0, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_50, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 51: read */
    gopen_call 51, 0, 6, 6291712, 4, 4, 0
    gopen_bytes 0x600100, gopen_observe_51, 4
    gopen_same 6291716, 3836, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 52: read */
    gopen_call 52, 0, 0, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_52, 6
    gopen_same 6291718, 3834, 0x5a
    /* 53: close */
    gopen_call 53, 3, 2, 0, 0, 0, 0
    /* 54: open */
    gopen_call 54, 257, -100, 6291456, 0, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 55: pread */
    gopen_call 55, 17, 2, 6291712, 8, 8, 5
    gopen_bytes 0x600100, gopen_observe_55, 8
    gopen_same 6291720, 3832, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 56: read */
    gopen_call 56, 0, 2, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_56, 1
    gopen_same 6291713, 3839, 0x5a
    /* 57: fcntl */
    gopen_call 57, 72, 3, 1, 0, 1, 0
    /* 58: fcntl */
    gopen_call 58, 72, 4, 1, 0, 0, 0
    /* 59: close */
    gopen_call 59, 3, 0, 0, 0, 0, 0
    /* 60: close */
    gopen_call 60, 3, 1, 0, 0, 0, 0
    /* 61: close */
    gopen_call 61, 3, 2, 0, 0, 0, 0
    /* 62: close */
    gopen_call 62, 3, 3, 0, 0, 0, 0
    /* 63: close */
    gopen_call 63, 3, 4, 0, 0, 0, 0
    /* 64: close */
    gopen_call 64, 3, 5, 0, 0, 0, 0
    /* 65: close */
    gopen_call 65, 3, 6, 0, 0, 0, 0
    /* 66: open */
    gopen_call 66, 257, -100, 6291456, 2, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 67: pread */
    gopen_call 67, 17, 0, 6291712, 15, 15, 0
    gopen_bytes 0x600100, gopen_observe_67, 15
    gopen_same 6291727, 3825, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 68: read */
    gopen_call 68, 0, 0, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_68, 1
    gopen_same 6291713, 3839, 0x5a
    /* 69: close */
    gopen_call 69, 3, 0, 0, 0, 0, 0
    /* 70: open */
    gopen_call 70, 257, -100, 6291472, 1026, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $88, 0x600100
    /* 71: pwrite */
    gopen_call 71, 18, 0, 6291712, 1, 1, 8192
    gopen_bytes 0x600100, gopen_observe_71, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 72: read */
    gopen_call 72, 0, 0, 6291712, 7, 7, 0
    gopen_bytes 0x600100, gopen_observe_72, 7
    gopen_same 6291719, 3833, 0x5a
    /* 73: close */
    gopen_call 73, 3, 0, 0, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 74: rawpio */
    gopen_call 74, 17, 0, 6291712, 1, -9, 0
    gopen_same 6291712, 3840, 0x5a
    /* 75: open */
    gopen_call 75, 257, -100, 6291472, 2, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 76: pread */
    gopen_call 76, 17, 0, 6291712, 2, 0, 8192
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 77: pread */
    gopen_call 77, 17, 0, 6291712, 1, 0, 9223372036854775806
    gopen_same 6291712, 3840, 0x5a
    /* 78: close */
    gopen_call 78, 3, 0, 0, 0, 0, 0
    /* 79: open */
    gopen_call 79, 257, -100, 6291472, 2, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $117, 0x600100
    movb $118, 0x600101
    movb $119, 0x600102
    movb $120, 0x600103
    /* 80: pwrite */
    gopen_call 80, 18, 0, 6291712, 4, 2, 4094
    gopen_bytes 0x600100, gopen_observe_80, 4
    gopen_same 6291716, 3836, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 81: pread */
    gopen_call 81, 17, 0, 6291712, 4, 4, 4092
    gopen_bytes 0x600100, gopen_observe_81, 4
    gopen_same 6291716, 3836, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 82: rawpio */
    gopen_call 82, 18, 0, 6291712, 1, -28, 4096
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 83: pread */
    gopen_call 83, 17, 0, 6291712, 8, 1, 4095
    gopen_bytes 0x600100, gopen_observe_83, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 84: read */
    gopen_call 84, 0, 0, 6291712, 7, 7, 0
    gopen_bytes 0x600100, gopen_observe_84, 7
    gopen_same 6291719, 3833, 0x5a
    /* 85: dup */
    gopen_call 85, 32, 0, 0, 0, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 86: pread */
    gopen_call 86, 17, 1, 6291712, 7, 7, 0
    gopen_bytes 0x600100, gopen_observe_86, 7
    gopen_same 6291719, 3833, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 87: read */
    gopen_call 87, 0, 1, 6291712, 3, 3, 0
    gopen_bytes 0x600100, gopen_observe_87, 3
    gopen_same 6291715, 3837, 0x5a
    /* 88: open */
    gopen_call 88, 257, -100, 6291472, 1026, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 89: rawpio */
    gopen_call 89, 18, 2, 6291712, 1, -28, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 90: rawpio */
    gopen_call 90, 18, 2, 0, 0, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 91: close */
    gopen_call 91, 3, 0, 0, 0, 0, 0
    /* 92: close */
    gopen_call 92, 3, 1, 0, 0, 0, 0
    /* 93: close */
    gopen_call 93, 3, 2, 0, 0, 0, 0
    gopen_flags
gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gopen_observe_3: .byte 97,98
gopen_observe_4: .byte 98,99,100
gopen_observe_5: .byte 99
gopen_observe_6: .byte 88,89
gopen_observe_7: .byte 88,89,102
gopen_observe_8: .byte 97,98
gopen_observe_9: .byte 98,99,88,89,102
gopen_observe_10: .byte 90,33
gopen_observe_11: .byte 0,0,0,0,90,33
gopen_observe_12: .byte 99,88,89,102,0,0,0,0,90,33
gopen_observe_14: .byte 97,98
gopen_observe_16: .byte 43
gopen_observe_17: .byte 99,88,89
gopen_observe_18: .byte 97,98,99,88,89,102,0,0,0,0,90,33,43
gopen_observe_19: .byte 33
gopen_observe_20: .byte 102
gopen_observe_21: .byte 63
gopen_observe_23: .byte 113
gopen_observe_24: .byte 43,33,63
gopen_observe_25: .byte 113,98,99,88,89,102,0,0,0,0,90,33,43,33,63
gopen_observe_26: .byte 43,33,63
gopen_observe_38: .byte 98,99,88
gopen_observe_39: .byte 113
gopen_observe_42: .byte 117,118
gopen_observe_45: .byte 85,117,118,88,89,90
gopen_observe_46: .byte 85,117
gopen_observe_49: .byte 113,98,99,88,89,102,0,0,0,0,90,33,43,33,63
gopen_observe_50: .byte 87
gopen_observe_51: .byte 118,88,89,90
gopen_observe_52: .byte 87,117,118,88,89,90
gopen_observe_55: .byte 102,0,0,0,0,90,33,43
gopen_observe_56: .byte 113
gopen_observe_67: .byte 113,98,99,88,89,102,0,0,0,0,90,33,43,33,63
gopen_observe_68: .byte 113
gopen_observe_71: .byte 88
gopen_observe_72: .byte 87,117,118,88,89,90,88
gopen_observe_80: .byte 117,118,119,120
gopen_observe_81: .byte 0,0,117,118
gopen_observe_83: .byte 118
gopen_observe_84: .byte 87,117,118,88,89,90,88
gopen_observe_86: .byte 87,117,118,88,89,90,88
gopen_observe_87: .byte 0,0,0
gopen_user_end:
