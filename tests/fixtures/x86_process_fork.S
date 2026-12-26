/* SPDX-License-Identifier: GPL-2.0-only */
    movabsq $0x13245768a5b6c7d8,%rax
    movl $USER_DATA,%edi
    movl $1024,%ecx
    rep stosq
    movabsq $0x7a2b3c4d5e6f0011,%rbp
    movl $57,%eax
    syscall
    movq %rax,%rbx
    cmpq $1,%r15
    jne fork_bad
    movabsq $0x7a2b3c4d5e6f0011,%rdx
    cmpq %rdx,%rbp
    jne fork_bad
    cmpq $USER_STACK,%rsp
    jne fork_bad
    movabsq $0x13245768a5b6c7d8,%rax
    movl $USER_DATA,%edi
    movl $1024,%ecx
    repe scasq
    jne fork_bad
    testq %rbx,%rbx
    je fork_child
    cmpq $2,%rbx
    jne fork_bad
    movabsq $0x3a4b5c6d7e8faa01,%rax
    jmp fill_private
fork_child:
    movq $2,%r15
    movabsq $0x4a5b6c7d8e9fbb02,%rax
fill_private:
    movl $USER_DATA,%edi
    movl $1024,%ecx
    rep stosq
    movl $USER_DATA,%edi
    movl $16,%ecx
    xorq %rax,%rax
    rep stosq
    movq %rbx,USER_DATA+96
    movl $57,%eax
    syscall
    cmpq $-11,%rax
    jne fork_bad
    movq %rax,USER_DATA+104
    xorq %rbp,%rbp
    xorq %rbx,%rbx
    jmp fork_ready
fork_bad:
    ud2
fork_ready:
