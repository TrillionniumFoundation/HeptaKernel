/* SPDX-License-Identifier: GPL-2.0-only */
    xorl %eax,%eax
    movl $3,%edi
    movl $USER_DATA+112,%esi
    movl $8,%edx
    syscall
    movq %rax,USER_DATA+24
    cmpq $EXPECT_READ,%rax
    jne exec_bad
    testq %rax,%rax
    js skip_payload
    movabsq $0x1234abcd85fedcba,%rcx
    cmpq %rcx,USER_DATA+112
    jne exec_bad
skip_payload:
    movl $3,%eax
    movl $4,%edi
    syscall
    movq %rax,USER_DATA+32
    cmpq $EXPECT_CLOSE,%rax
    jne exec_bad
