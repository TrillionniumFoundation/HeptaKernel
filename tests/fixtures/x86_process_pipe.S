/* SPDX-License-Identifier: GPL-2.0-only */
.macro pipe_call nr, fd, result
    movl $\nr,%eax
    movl $\fd,%edi
    movl $USER_DATA+112,%esi
    movl $8,%edx
    syscall
    cmpq $\result,%rax
    jne pipe_bad
.endm
.macro open_pipe
    movl $293,%eax
    movl $USER_DATA+112,%edi
    movl $2048,%esi
    syscall
    testq %rax,%rax
    jne pipe_bad
    cmpl $3,USER_DATA+112
    jne pipe_bad
    cmpl $4,USER_DATA+116
    jne pipe_bad
.endm
.macro split_pipe
    cmpq $1,%r15
    jne write_child
    pipe_call 3,4,0
    pipe_call 1,4,-9
    pipe_call 0,3,-11
    jmp pipe_ready
write_child:
    pipe_call 3,3,0
    pipe_call 0,3,-9
    movabsq $0x1234abcd85fedcba,%rax
    movq %rax,USER_DATA+112
    pipe_call 1,4,8
    movq $0,USER_DATA+112
    jmp pipe_ready
pipe_bad:
    ud2
pipe_ready:
.endm
.macro collect_pipe
    pipe_call 0,3,8
    movabsq $0x1234abcd85fedcba,%rax
    cmpq %rax,USER_DATA+112
    jne pipe_bad
    pipe_call 0,3,0
    pipe_call 3,3,0
    pipe_call 0,3,-9
.endm
