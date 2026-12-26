/* SPDX-License-Identifier: GPL-2.0-only
 * Sequential lease observer: boot/control stack only; owned task stacks never run.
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
    jne boot_failure
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $16,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $control_stack_top,%esp
    xorl %eax,%eax
    movl $pml4,%edi
    movl $4096,%ecx
    rep stosl
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd0,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd3,%eax
    orl $3,%eax
    movl %eax,pdpt+24
    movl $pd0,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $0xfee0009b,pd3+503*8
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
    ljmp $24,$long64
boot_failure:
    movl $0x12,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $16,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq control_stack_top(%rip),%rsp
    movb $255,%al
    outb %al,$0x21
    outb %al,$0xa1
    leaq exception_stop(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  movw %ax,(%rdi)
    movw $24,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    addq $16,%rdi
    loop 1b
    lidt idt_ptr(%rip)
    movabsq $0xfee00000,%r12
    movl $0x10051,0x320(%r12)
    movl $0,0x380(%r12)
    movl $0x1ff,0xf0(%r12)
    movl $0,0x80(%r12)
    call owner_lifecycle_main
.global owner_lifecycle_done
owner_lifecycle_done:
    cli
    movb $'L',%al
    outb %al,$0xe9
.global owner_lifecycle_halt
owner_lifecycle_halt:
    hlt
    jmp owner_lifecycle_halt
.global exception_stop
.global owner_lifecycle_unused_task
owner_lifecycle_unused_task:
    jmp exception_stop
exception_stop:
    cli
    movq $1,owner_lifecycle_fault(%rip)
    movb $'F',%al
    outb %al,$0xe9
1:  hlt
    jmp 1b

/* SysV wrapper: full arguments and RAX are observed at native entry/return. */
.global owner_lifecycle_invoke
.type owner_lifecycle_invoke,@function
owner_lifecycle_invoke:
    pushq %rbp
    movq %rsp,%rbp
    movq %rdi,%r11
    movq %rsi,%r10
    movq 0(%r10),%rdi
    movq 8(%r10),%rsi
    movq 16(%r10),%rdx
    movq 24(%r10),%rcx
    movq 32(%r10),%r8
    movq 40(%r10),%r9
.global owner_lifecycle_indirect_call
owner_lifecycle_indirect_call:
    call *%r11
.global owner_lifecycle_call_return
owner_lifecycle_call_return:
    cli
    popq %rbp
    retq
.size owner_lifecycle_invoke,.-owner_lifecycle_invoke

.section .rodata,"a",@progbits
.balign 8
.global gdt,gdt_end
gdt:
.quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr:
.word gdt_end-gdt-1
.long gdt
idt_ptr:
.word 4095
.quad idt

.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd0,pd3,idt,control_stack,control_stack_top
pml4: .skip 4096
pdpt: .skip 4096
pd0: .skip 4096
pd3: .skip 4096
idt: .skip 4096
.balign 16
control_stack: .skip 65536
control_stack_top:
.skip 32
.section .note.GNU-stack,"",@progbits

