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
#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_HANDOFF
    .if \phase == 0
        jmp .Lgopen_native_original_return
gopen_native_handoff_user:
        pushfq
        popq %r11
        cmpq $0x246, %r11
        jne gopen_user_bad
        cmpq $0x601f40, %rsp
        jne gopen_user_bad
        leaq 0xc0(%rsp), %rsp
        jmp gopen_return_0
.Lgopen_native_original_return:
    .endif
#endif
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
#ifdef HEPTAKERNEL_TEST_GOPEN_NATIVE_PF
    .if \phase == 0
        gopen_native_probe
    .endif
#endif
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
    /* 1: dup */
    gopen_call 1, 32, 0, 0, 0, 1, 0
    /* 2: open */
    gopen_call 2, 257, -100, 6291456, 0, 2, 0
    /* 3: open */
    gopen_call 3, 257, -100, 6291472, 2, 3, 0
    /* 4: seek */
    gopen_call 4, 8, 0, 5, 0, 5, 0
    /* 5: seek */
    gopen_call 5, 8, 2, 9223372036854775807, 0, 9223372036854775807, 0
    /* 6: seek */
    gopen_call 6, 8, 3, 2, 0, 2, 0
    /* 7: open */
    gopen_call 7, 257, -100, 6291456, 524800, 4, 0
    /* 8: fcntl */
    gopen_call 8, 72, 4, 1, 0, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 9: read */
    gopen_call 9, 0, 1, 6291712, 2, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 10: seek */
    gopen_call 10, 8, 1, 0, 1, 5, 0
    /* 11: seek */
    gopen_call 11, 8, 2, 0, 1, 9223372036854775807, 0
    /* 12: seek */
    gopen_call 12, 8, 4, 0, 1, 0, 0
    /* 13: truncate */
    gopen_call 13, 77, 4, 8, 0, -22, 0
    /* 14: truncate */
    gopen_call 14, 77, 0, 8, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 15: pread */
    gopen_call 15, 17, 2, 6291712, 8, 8, 0
    gopen_bytes 0x600100, gopen_observe_15, 8
    gopen_same 6291720, 3832, 0x5a
    /* 16: open */
    gopen_call 16, 257, -100, 6291456, 1537, 5, 0
    /* 17: fcntl */
    gopen_call 17, 72, 5, 1, 0, 0, 0
    /* 18: seek */
    gopen_call 18, 8, 0, 0, 1, 5, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $88, 6291712
    movb $89, 6291713
    /* 19: write */
    gopen_call 19, 1, 5, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_19, 2
    gopen_same 6291714, 3838, 0x5a
    /* 20: seek */
    gopen_call 20, 8, 5, 9223372036854775807, 0, 9223372036854775807, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $90, 6291712
    /* 21: pwrite */
    gopen_call 21, 18, 5, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_21, 1
    gopen_same 6291713, 3839, 0x5a
    /* 22: seek */
    gopen_call 22, 8, 5, 0, 1, 9223372036854775807, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 23: pread */
    gopen_call 23, 17, 4, 6291712, 4, 3, 0
    gopen_bytes 0x600100, gopen_observe_23, 3
    gopen_same 6291715, 3837, 0x5a
    /* 24: open */
    gopen_call 24, 257, -100, 6291456, 514, 6, 0
    /* 25: seek */
    gopen_call 25, 8, 5, 0, 1, 9223372036854775807, 0
    /* 26: seek */
    gopen_call 26, 8, 0, 0, 1, 5, 0
    /* 27: seek */
    gopen_call 27, 8, 4, 0, 1, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 28: read */
    gopen_call 28, 0, 4, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 29: open */
    gopen_call 29, 257, -100, 6291472, 0, 7, 0
    /* 30: open */
    gopen_call 30, 257, -100, 6291456, 512, -24, 0
    /* 31: open */
    gopen_call 31, 257, -100, 6291488, 512, -24, 0
    /* 32: badpath */
    gopen_call 32, 257, -100, 0, 512, -24, 0
    /* 33: badpath */
    gopen_call 33, 257, -100, 6291461, 512, -24, 0
    /* 34: badpath */
    gopen_call 34, 257, -100, -1, 512, -24, 0
    /* 35: open */
    gopen_call 35, 257, -100, 6291456, 524802, -24, 0
    /* 36: seek */
    gopen_call 36, 8, 0, 0, 1, 5, 0
    /* 37: seek */
    gopen_call 37, 8, 3, 0, 1, 2, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 38: pread */
    gopen_call 38, 17, 3, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_38, 6
    gopen_same 6291718, 3834, 0x5a
    /* 39: close */
    gopen_call 39, 3, 4, 0, 0, 0, 0
    /* 40: open */
    gopen_call 40, 257, -100, 6291488, 512, -2, 0
    /* 41: open */
    gopen_call 41, 257, -100, 6291472, 524800, 4, 0
    /* 42: seek */
    gopen_call 42, 8, 3, 0, 1, 2, 0
    /* 43: seek */
    gopen_call 43, 8, 7, 0, 1, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 44: read */
    gopen_call 44, 0, 7, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 45: truncate */
    gopen_call 45, 77, 3, 6, 0, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $33, 6291712
    /* 46: write */
    gopen_call 46, 1, 3, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_46, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 47: pread */
    gopen_call 47, 17, 7, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_47, 6
    gopen_same 6291718, 3834, 0x5a
    /* 48: dup3 */
    gopen_call 48, 292, 6, 4, 524288, 4, 0
    /* 49: fcntl */
    gopen_call 49, 72, 4, 1, 0, 1, 0
    /* 50: seek */
    gopen_call 50, 8, 4, 0, 1, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $65, 6291712
    /* 51: write */
    gopen_call 51, 1, 4, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_51, 1
    gopen_same 6291713, 3839, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 52: read */
    gopen_call 52, 0, 0, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 53: seek */
    gopen_call 53, 8, 1, 0, 1, 5, 0
    /* 54: close */
    gopen_call 54, 3, 5, 0, 0, 0, 0
    /* 55: open */
    gopen_call 55, 257, -100, 6291456, 1538, 5, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $66, 6291712
    movb $67, 6291713
    /* 56: write */
    gopen_call 56, 1, 5, 6291712, 2, 2, 0
    gopen_bytes 0x600100, gopen_observe_56, 2
    gopen_same 6291714, 3838, 0x5a
    /* 57: seek */
    gopen_call 57, 8, 6, 0, 1, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 58: pread */
    gopen_call 58, 17, 2, 6291712, 3, 2, 0
    gopen_bytes 0x600100, gopen_observe_58, 2
    gopen_same 6291714, 3838, 0x5a
    /* 59: dup2 */
    gopen_call 59, 33, 4, 7, 0, 7, 0
    /* 60: seek */
    gopen_call 60, 8, 7, 0, 1, 1, 0
    /* 61: open */
    gopen_call 61, 257, -100, 6291456, 512, -24, 0
    /* 62: close */
    gopen_call 62, 3, 0, 0, 0, 0, 0
    /* 63: open */
    gopen_call 63, 257, -100, 6291456, 11944425030814794240, 0, 0
    /* 64: seek */
    gopen_call 64, 8, 1, 0, 1, 5, 0
    /* 65: seek */
    gopen_call 65, 8, 2, 0, 1, 9223372036854775807, 0
    /* 66: seek */
    gopen_call 66, 8, 6, 0, 1, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 67: read */
    gopen_call 67, 0, 7, 6291712, 2, 0, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 68: pread */
    gopen_call 68, 17, 3, 6291712, 6, 6, 0
    gopen_bytes 0x600100, gopen_observe_68, 6
    gopen_same 6291718, 3834, 0x5a
    /* 69: close */
    gopen_call 69, 3, 3, 0, 0, 0, 0
    /* 70: open */
    gopen_call 70, 257, -100, 6291472, 514, 3, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 71: read */
    gopen_call 71, 0, 3, 6291712, 1, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 72: open */
    gopen_call 72, 257, -100, 6291488, 512, -24, 0
    /* 73: close */
    gopen_call 73, 3, 0, 0, 0, 0, 0
    /* 74: close */
    gopen_call 74, 3, 1, 0, 0, 0, 0
    /* 75: close */
    gopen_call 75, 3, 2, 0, 0, 0, 0
    /* 76: close */
    gopen_call 76, 3, 3, 0, 0, 0, 0
    /* 77: close */
    gopen_call 77, 3, 4, 0, 0, 0, 0
    /* 78: close */
    gopen_call 78, 3, 5, 0, 0, 0, 0
    /* 79: close */
    gopen_call 79, 3, 6, 0, 0, 0, 0
    /* 80: close */
    gopen_call 80, 3, 7, 0, 0, 0, 0
    /* 81: open */
    gopen_call 81, 257, -100, 6291456, 2, 0, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 82: read */
    gopen_call 82, 0, 0, 6291712, 4, 0, 0
    gopen_same 6291712, 3840, 0x5a
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    movb $82, 6291712
    /* 83: write */
    gopen_call 83, 1, 0, 6291712, 1, 1, 0
    gopen_bytes 0x600100, gopen_observe_83, 1
    gopen_same 6291713, 3839, 0x5a
    /* 84: open */
    gopen_call 84, 257, -100, 6291456, 512, 1, 0
    movl $0x600100, %edi
    movl $3840, %ecx
    movb $0x5a, %al
    rep stosb
    /* 85: read */
    gopen_call 85, 0, 0, 6291712, 2, 0, 0
    gopen_same 6291712, 3840, 0x5a
    /* 86: seek */
    gopen_call 86, 8, 0, 0, 1, 1, 0
    /* 87: close */
    gopen_call 87, 3, 0, 0, 0, 0, 0
    /* 88: close */
    gopen_call 88, 3, 1, 0, 0, 0, 0

gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gopen_observe_15: .byte 0,0,0,0,0,0,0,0
gopen_observe_19: .byte 88,89
gopen_observe_21: .byte 90
gopen_observe_23: .byte 88,89,90
gopen_observe_38: .byte 85,86,87,88,89,90
gopen_observe_46: .byte 33
gopen_observe_47: .byte 0,0,33,0,0,0
gopen_observe_51: .byte 65
gopen_observe_56: .byte 66,67
gopen_observe_58: .byte 66,67
gopen_observe_68: .byte 0,0,33,0,0,0
gopen_observe_83: .byte 82
gopen_user_end:
