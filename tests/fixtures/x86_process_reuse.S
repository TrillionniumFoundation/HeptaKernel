/* SPDX-License-Identifier: GPL-2.0-only */
    jmp begin_reuse
reuse_bad:
    ud2
.macro child_lifetime pid, previous, code
    movq $0,USER_DATA+16
    movq $\pid,USER_DATA+112
    movq $\pid,-24(%rsp)
    movl $57,%eax
    syscall
    testq %rax,%rax
    jz child_\@
    cmpq $\pid,%rax
    jne reuse_bad
    movl $57,%eax
    syscall
    cmpq $-11,%rax
    jne reuse_bad
    movl $\previous,%edi
    movl $USER_DATA+80,%esi
    movl $1,%edx
    xorl %r10d,%r10d
    movl $61,%eax
    syscall
    cmpq $-10,%rax
    jne reuse_bad
    movl $\pid,%edi
    xorl %edx,%edx
    movl $61,%eax
    syscall
    cmpq $\pid,%rax
    jne reuse_bad
    cmpl $(\code*256),USER_DATA+80
    jne reuse_bad
    cmpq $\pid,USER_DATA+112
    jne reuse_bad
    cmpq $\pid,-24(%rsp)
    jne reuse_bad
    jmp parent_\@
child_\@:
    cmpq $\pid,USER_DATA+112
    jne reuse_bad
    cmpq $\pid,-24(%rsp)
    jne reuse_bad
    movl $39,%eax
    syscall
    cmpq $\pid,%rax
    jne reuse_bad
    movq $-1,USER_DATA+112
    movq $-1,-24(%rsp)
    movl $\code,%edi
    movl $231,%eax
    syscall
    ud2
parent_\@:
.endm
begin_reuse:
    child_lifetime 3,2,44
    child_lifetime 4,3,51
