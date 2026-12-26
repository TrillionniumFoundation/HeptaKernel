/* SPDX-License-Identifier: GPL-2.0-only */
    xorl %esi,%esi
    xorl %edx,%edx
    movl $1,%edi
    movl $59,%eax
    syscall
    cmpq $-14,%rax
    jne user_bad
    movl $USER_DATA+112,%edi
    movl $59,%eax
    syscall
    cmpq $-2,%rax
    jne user_bad
    movabsq $0x00646e6f6365732f,%rax
    movq %rax,USER_DATA+112
    movl $59,%eax
    syscall
    ud2
