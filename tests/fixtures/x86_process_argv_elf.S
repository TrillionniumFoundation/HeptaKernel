/* SPDX-License-Identifier: GPL-2.0-only */
/* ELF64 ET_EXEC. RX file page followed by one zero-filled RW page. */
.balign 4096
exec_file:
    .quad 0x10102464c457f
    .quad 0x0
    .quad 0x1003e0002
    .quad 0x400000c0
    .quad 0x40
    .quad 0x0
    .quad 0x38004000000000
    .quad 0x2
    .quad 0x500000001
    .quad 0x0
    .quad 0x40000000
    .quad 0x40000000
    .quad 0x1000
    .quad 0x1000
    .quad 0x1000
    .quad 0x600000001
    .quad 0x1000
    .quad 0x40001000
    .quad 0x40001000
    .quad 0x0
    .quad 0x1000
    .quad 0x1000
    .fill 192-(.-exec_file),1,0
exec_entry:
    testq $15,%rsp
    jne exec_bad
    cmpq $2,(%rsp)
    jne exec_bad
    movq 8(%rsp),%rax
    movabsq $0x00646e6f6365732f,%rdx
    cmpq %rdx,(%rax)
    jne exec_bad
    movq 16(%rsp),%rax
    cmpl $0x61746562,(%rax)
    jne exec_bad
    cmpb $0,4(%rax)
    jne exec_bad
    cmpq $0,24(%rsp)
    jne exec_bad
    movq 32(%rsp),%rax
    cmpl $0x3d413d4b,(%rax)
    jne exec_bad
    cmpb $0,4(%rax)
    jne exec_bad
    cmpq $0,40(%rsp)
    jne exec_bad
    movl $USER_DATA,%edi
    xorl %eax,%eax
    movl $512,%ecx
    repe scasq
    jne exec_bad
    movl $39,%eax
    syscall
    testq %rax,%rax
    jle exec_bad
    movq %rax,USER_DATA
    movl $110,%eax
    syscall
    testq %rax,%rax
    jle exec_bad
    movq %rax,USER_DATA+8
    movabsq $0x4c49564545584543,%rax
    movq %rax,USER_DATA+16
    movl $0x25,%edi
    movl $231,%eax
    syscall
exec_bad:
    ud2
    .fill 4096-(.-exec_file),1,0xcc
