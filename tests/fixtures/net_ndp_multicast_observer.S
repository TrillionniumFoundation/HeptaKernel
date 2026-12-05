/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA independent observer. Seeds unrelated MTA bits, snapshots all 128
 * words and RCTL, then calls the native typed-MMIO multicast helper.
 * No received packets or reply bytes are constructed by this observer.
 */
.section .text,"ax",@progbits
.code64
.global native_ndp_mcast_observe
.type native_ndp_mcast_observe,@function
native_ndp_mcast_observe:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,%r12
    movl $0x04000002,0x5200(%r12)
    movl $0x80008000,0x5204(%r12)
    movl $0x4000,0x53fc(%r12)
    leaq mta_magic(%rip),%rsi
    movl $4,%ecx
    call mta_emit
    movl $1,%ebp
mta_next:
    movq %rbp,mta_record(%rip)
    movq %r12,%r13
    xorl %r14d,%r14d
    cmpq $1,%rbp
    jne 1f
    movq $-16,%r14
    jmp 4f
1:
    cmpq $5,%rbp
    jae 4f
    movq $-22,%r14
    cmpq $2,%rbp
    jne 2f
    incq %r13
    jmp 4f
2:
    cmpq $3,%rbp
    jne 3f
    xorl %r13d,%r13d
    jmp 4f
3:
    movabsq $0x1f0000000,%r13
4:
    movq %r14,mta_record+8(%rip)
    movq %r13,mta_record+40(%rip)
    movl 0x100(%r12),%eax
    movl %eax,mta_record+48(%rip)
    leaq mta_record+56(%rip),%rdi
    call mta_snapshot
    cmpq $1,%rbp
    jne 5f
    sti
5:
    pushfq
    popq mta_record+24(%rip)
    movq %r13,%rdi
    call native_ndp_multicast
    movq %rax,mta_record+16(%rip)
    pushfq
    popq mta_record+32(%rip)
    cli
    movl 0x100(%r12),%eax
    movl %eax,mta_record+52(%rip)
    leaq mta_record+568(%rip),%rdi
    call mta_snapshot
    leaq mta_record(%rip),%rsi
    movl $1080,%ecx
    call mta_emit
    cmpq mta_record+16(%rip),%r14
    jne mta_failed
    movq mta_record+24(%rip),%rax
    xorq mta_record+32(%rip),%rax
    testq $512,%rax
    jnz mta_failed
    movl mta_record+48(%rip),%eax
    cmpl mta_record+52(%rip),%eax
    jne mta_failed
    leaq mta_record+56(%rip),%rsi
    leaq mta_record+568(%rip),%rdi
    xorl %ecx,%ecx
6:
    movl (%rsi,%rcx,4),%eax
    testq %r14,%r14
    jne 8f
    cmpl $0,%ecx
    jne 7f
    orl $0x10000,%eax
7:
    cmpl $1,%ecx
    jne 8f
    orl $1,%eax
8:
    cmpl (%rdi,%rcx,4),%eax
    jne mta_failed
    incl %ecx
    cmpl $128,%ecx
    jb 6b
    incq %rbp
    cmpq $6,%rbp
    jbe mta_next
    xorl %eax,%eax
    jmp mta_return
mta_failed:
    movl $1,%eax
mta_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size native_ndp_mcast_observe,.-native_ndp_mcast_observe
mta_snapshot:
    xorl %ecx,%ecx
1:
    movl 0x5200(%r12,%rcx,4),%eax
    movl %eax,(%rdi,%rcx,4)
    incl %ecx
    cmpl $128,%ecx
    jb 1b
    ret
mta_emit:
1:
    lodsb
    outb %al,$0xeb
    loop 1b
    ret
.section .rodata,"a",@progbits
mta_magic: .ascii "MTA1"
.section .bss,"aw",@nobits
.balign 16
mta_record: .skip 1080
.section .note.GNU-stack,"",@progbits
