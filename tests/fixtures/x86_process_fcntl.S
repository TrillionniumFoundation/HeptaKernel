/* SPDX-License-Identifier: GPL-2.0-only */
.macro fd_flag fd, command, argument, expected
    movl $72,%eax
    movl $\fd,%edi
    movl $\command,%esi
    movl $\argument,%edx
    syscall
    cmpq $\expected,%rax
    jne user_bad
.endm
