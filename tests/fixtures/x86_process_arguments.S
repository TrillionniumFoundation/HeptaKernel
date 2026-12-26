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
    movl $USER_DATA+128,%esi
    movl $USER_DATA+4080,%edx
    movq $USER_DATA+112,USER_DATA+128
    movq $USER_DATA+4096,USER_DATA+136
    movq $0,USER_DATA+144
    movq $USER_DATA+168,USER_DATA+4080
    movq $0,USER_DATA+4088
    movl $59,%eax
    syscall
    cmpq $-14,%rax
    jne user_bad
    movq $USER_DATA+160,USER_DATA+136
    movabsq $0x6867666564636261,%rax
    movq %rax,USER_DATA+160
    movabsq $0xaabbcc003d413d4b,%rax
    movq %rax,USER_DATA+168
    movl $59,%eax
    syscall
    cmpq $-7,%rax
    jne user_bad
    movabsq $0xabcdef0061746562,%rax
    movq %rax,USER_DATA+160
    movq %rdx,USER_DATA+144
    movl $59,%eax
    syscall
    cmpq $-7,%rax
    jne user_bad
    movq $0,USER_DATA+144
    movl $USER_DATA+4088,%edx
    movl $59,%eax
    syscall
    cmpq $-14,%rax
    jne user_bad
    movl $USER_DATA+4080,%edx
    movabsq $0x00646e6f6365732f,%rax
    cmpq %rax,USER_DATA+112
    jne user_bad
    movl $59,%eax
    syscall
    ud2
