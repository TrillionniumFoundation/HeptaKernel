/* SPDX-License-Identifier: GPL-2.0-only
 * Independent NON-HIA bootstrap and ABI observer for native diagnostic output.
 * Only the linked f0 owns port 0xe9 output. Port 0xf4 is test termination.
 */
#ifndef HIA_TEST_PHASE
#define HIA_TEST_PHASE 0
#endif
#ifndef HIA_TEST_STATUS
#define HIA_TEST_STATUS 0
#endif
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne abort32
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    movl $pml4,%edi
    xorl %eax,%eax
    movl $3072,%ecx
    rep stosl
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl %cr4,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml4,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x100,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
abort32:
    movl $0x12,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    /* Keep real interrupts masked in the IF-admission case. */
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x1032547698badcfe,%rbx
    movabsq $0x0123456789abcdef,%rbp
    movabsq $0xfedcba9876543210,%r12
    movabsq $0x8877665544332211,%r13
    movabsq $0x55aa55aa55aa55aa,%r14
    movabsq $0xaa55aa55aa55aa55,%r15
    movabsq $HIA_TEST_PHASE,%rdi
    movabsq $HIA_TEST_STATUS,%rsi
#ifdef HIA_TEST_IF_ENABLED
    sti
#endif
subject_call_site:
    call f0
subject_call_return:
    pushfq
    popq %r10
    cli
#ifdef HIA_TEST_IF_ENABLED
    cmpq $16,%rax
    jne abort64
    andq $512,%r10
    cmpq $512,%r10
    jne abort64
#else
    testq %rax,%rax
    jne abort64
    testq $512,%r10
    jne abort64
#endif
    leaq stack_top(%rip),%rdx
    cmpq %rdx,%rsp
    jne abort64
    movabsq $0x1032547698badcfe,%rdx
    cmpq %rdx,%rbx
    jne abort64
    movabsq $0x0123456789abcdef,%rdx
    cmpq %rdx,%rbp
    jne abort64
    movabsq $0xfedcba9876543210,%rdx
    cmpq %rdx,%r12
    jne abort64
    movabsq $0x8877665544332211,%rdx
    cmpq %rdx,%r13
    jne abort64
    movabsq $0x55aa55aa55aa55aa,%rdx
    cmpq %rdx,%r14
    jne abort64
    movabsq $0xaa55aa55aa55aa55,%rdx
    cmpq %rdx,%r15
    jne abort64
    movl $0x10,%eax
    jmp terminate
abort64:
    movl $0x12,%eax
terminate:
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.section .rodata,"a",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr:
    .word 31
    .quad gdt
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.balign 16
stack: .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
