/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot transport and independent observation of the HIA subject.
 * This fixture never decides what a subject result ought to be. It sends
 * complete captured flags, statuses and actual PIC IMRs to an external oracle.
 */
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
    jne failed32
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    movl $pml4,%edi
    xorl %eax,%eax
    movl $(4096*3/4),%ecx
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
    movl $0,4(%edi)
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
failed32:
    movl $0x12,%eax
    outl %eax,$0xf4
1:  hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    call read_masks
    movq %rax,header+24(%rip)
    leaq records(%rip),%r14
    leaq seeds(%rip),%r15
    xorl %r12d,%r12d
seed_loop:
    movb (%r15,%r12,2),%al
    outb %al,$0x21
    movb 1(%r15,%r12,2),%al
    outb %al,$0xa1
    xorl %r13d,%r13d
repeat_loop:
    movq %r12,0(%r14)
    movq %r13,8(%r14)
    movq $0,16(%r14)
    call read_masks
    movq %rax,48(%r14)
    call observe_call
    addq $64,%r14
    incq %r13
    cmpq $2,%r13
    jb repeat_loop
    incq %r12
    cmpq $10,%r12
    jb seed_loop

    /* All legacy IRQ lines stay masked for the IF=1 refusal observation.
     * No ordinary IRQ-delivery or APIC/NMI contract is exercised here. */
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movq $10,0(%r14)
    movq $0,8(%r14)
    movq $1,16(%r14)
    call read_masks
    movq %rax,48(%r14)
    sti
    call observe_call
    cli

    movq header+24(%rip),%rax
    outb %al,$0x21
    shrq $8,%rax
    outb %al,$0xa1
    call read_masks
    movq %rax,header+32(%rip)
    leaq header(%rip),%rsi
    movl $40,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(21*64),%ecx
    call emit
    movl $0x10,%eax
    outl %eax,$0xf4
halt_forever:
    cli
    hlt
    jmp halt_forever

/* SysV alignment is restored before the sole native call. */
observe_call:
    subq $8,%rsp
    pushfq
    popq %rax
    movq %rax,24(%r14)
.global pic_call_site,pic_call_return
pic_call_site:
    call f0
pic_call_return:
    movq %rax,32(%r14)
    pushfq
    popq %rax
    movq %rax,40(%r14)
    call read_masks
    movq %rax,56(%r14)
    addq $8,%rsp
    ret
read_masks:
    xorl %eax,%eax
    inb $0xa1,%al
    shlq $8,%rax
    inb $0x21,%al
    ret
emit:
    lodsb
    outb %al,$0xe9
    loop emit
    ret

.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr: .word 31
    .quad gdt
seeds:
    .byte 0x00,0x00,0x55,0xaa,0xaa,0x55,0xfe,0xfd,0x7f,0xbf
    .byte 0xff,0xff,0x80,0x01,0x01,0x80,0xff,0x00,0x00,0xff
.section .data,"aw",@progbits
.balign 8
header:
    .ascii "HPICMSK1"
    .quad 1,21,0,0
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.balign 16
records: .skip 21*64
stack: .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
