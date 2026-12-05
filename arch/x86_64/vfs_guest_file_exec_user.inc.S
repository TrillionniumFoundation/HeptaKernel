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
#include "../../build/guest-file-exec-user-calls.inc.S"
gopen_user_ok:
    ud2
gopen_user_bad:
    ud2
gexec_payload:
    .incbin "build/guest-file-exec-program.bin"
gopen_user_end:
.pushsection .data.boot,"aw",@progbits
#include "../../build/guest-file-exec-return-sites.inc.S"
.popsection
