/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent CPU-event observer, not target HIA implementation. */
.section .multiboot,"a"
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text,"ax"
.code32
.global _start
_start:
 cli
 movl $stack_top,%esp
 movl $pdpt+3,pml4
 movl $pd+3,pdpt
 movl $0x83,pd
 movl %cr4,%eax
 orl $0x20,%eax
 movl %eax,%cr4
 movl $0xc0000080,%ecx
 rdmsr
 orl $0x100,%eax
 wrmsr
 movl $pml4,%eax
 movl %eax,%cr3
 lgdt gdt_pointer
 movl %cr0,%eax
 orl $0x80000001,%eax
 movl %eax,%cr0
 ljmp $8,$long_mode
.code64
long_mode:
 movw $16,%ax
 movw %ax,%ds
 movw %ax,%es
 movw %ax,%ss
 leaq stack_top(%rip),%rsp
 cld
 leaq idt(%rip),%rdi
 movl $256,%ecx
 leaq fail_handler(%rip),%rax
1:
 call set_gate
 addq $16,%rdi
 decl %ecx
 jnz 1b
 leaq idt+3*16(%rip),%rdi
 leaq breakpoint(%rip),%rax
 call set_gate
 leaq idt+6*16(%rip),%rdi
 leaq undefined(%rip),%rax
 call set_gate
 leaq idt+14*16(%rip),%rdi
 leaq page_fault(%rip),%rax
 call set_gate
 leaq idt+0x50*16(%rip),%rdi
 leaq irq(%rip),%rax
 call set_gate
 lidt idt_pointer(%rip)
 /* IRQ0 uses vector 0x50; all other PIC lines stay masked. */
 movb $0x11,%al
 outb %al,$0x20
 outb %al,$0xa0
 movb $0x50,%al
 outb %al,$0x21
 movb $0x58,%al
 outb %al,$0xa1
 movb $4,%al
 outb %al,$0x21
 movb $2,%al
 outb %al,$0xa1
 movb $1,%al
 outb %al,$0x21
 outb %al,$0xa1
 movb $0xff,%al
 outb %al,$0x21
 outb %al,$0xa1
 movb $0x34,%al
 outb %al,$0x43
 movb $0x9c,%al
 outb %al,$0x40
 movb $0x2e,%al
 outb %al,$0x40
 movb $0xfe,%al
 outb %al,$0x21
 pushq $0x46
 popfq
 sti
 hlt
irq_return:
 cmpl $1,irq_seen(%rip)
 jne fail_handler
 pushq $0x46
 popfq
 int3
breakpoint_return:
 cmpl $1,breakpoint_seen(%rip)
 jne fail_handler
 pushq $0x46
 popfq
undefined_instruction:
 ud2
undefined_return:
 cmpl $1,undefined_seen(%rip)
 jne fail_handler
 movq $0x400000,%rax
 pushq $0x46
 popfq
page_fault_instruction:
 movq (%rax),%rax
page_fault_return:
 cmpl $1,page_fault_seen(%rip)
 jne fail_handler
 movb $'I',%al
 outb %al,$0xe9
 movq irq_flags(%rip),%rax
 call hex64
 movb $'B',%al
 outb %al,$0xe9
 movq breakpoint_flags(%rip),%rax
 call hex64
 movb $'U',%al
 outb %al,$0xe9
 movq undefined_flags(%rip),%rax
 call hex64
 movb $'F',%al
 outb %al,$0xe9
 movq page_fault_flags(%rip),%rax
 call hex64
 movb $'P',%al
 outb %al,$0xe9
 movl $16,%eax
 outl %eax,$0xf4
 cli
2: hlt
 jmp 2b
set_gate:
 movw %ax,0(%rdi)
 movw $8,2(%rdi)
 movw $0x8e00,4(%rdi)
 movq %rax,%rdx
 shrq $16,%rdx
 movw %dx,6(%rdi)
 shrq $16,%rdx
 movl %edx,8(%rdi)
 movl $0,12(%rdi)
 ret
irq:
 movq 16(%rsp),%rax
 movq %rax,irq_flags(%rip)
 cmpq $8,8(%rsp)
 jne fail_handler
 leaq irq_return(%rip),%rax
 cmpq %rax,(%rsp)
 jne fail_handler
 andq $-513,16(%rsp)
 movb $0xff,%al
 outb %al,$0x21
 movb $0x20,%al
 outb %al,$0x20
 movl $1,irq_seen(%rip)
 iretq
breakpoint:
 movq 16(%rsp),%rax
 movq %rax,breakpoint_flags(%rip)
 leaq breakpoint_return(%rip),%rax
 cmpq %rax,(%rsp)
 jne fail_handler
 movl $1,breakpoint_seen(%rip)
 iretq
undefined:
 movq 16(%rsp),%rax
 movq %rax,undefined_flags(%rip)
 leaq undefined_instruction(%rip),%rax
 cmpq %rax,(%rsp)
 jne fail_handler
 leaq undefined_return(%rip),%rax
 movq %rax,(%rsp)
 movl $1,undefined_seen(%rip)
 iretq
page_fault:
 movq 24(%rsp),%rax
 movq %rax,page_fault_flags(%rip)
 cmpq $0,(%rsp)
 jne fail_handler
 movq %cr2,%rax
 cmpq $0x400000,%rax
 jne fail_handler
 leaq page_fault_instruction(%rip),%rax
 cmpq %rax,8(%rsp)
 jne fail_handler
 leaq page_fault_return(%rip),%rax
 movq %rax,8(%rsp)
 movl $1,page_fault_seen(%rip)
 addq $8,%rsp
 iretq
hex64:
 movq %rax,%rbx
 movl $16,%ecx
 leaq digits(%rip),%rsi
3:
 movq %rbx,%rax
 shrq $60,%rax
 movb (%rsi,%rax),%al
 outb %al,$0xe9
 shlq $4,%rbx
 decl %ecx
 jnz 3b
 ret
fail_handler:
 movb $'X',%al
 outb %al,$0xe9
 movl $17,%eax
 outl %eax,$0xf4
 cli
4: hlt
 jmp 4b
.section .rodata,"a"
.balign 8
gdt:
 .quad 0,0x00af9a000000ffff,0x00cf92000000ffff
gdt_end:
gdt_pointer:
 .word gdt_end-gdt-1
 .long gdt
idt_pointer:
 .word 4095
 .quad idt
digits: .ascii "0123456789abcdef"
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.balign 16
stack: .skip 32768
stack_top:
irq_flags: .skip 8
breakpoint_flags: .skip 8
undefined_flags: .skip 8
page_fault_flags: .skip 8
irq_seen: .skip 4
breakpoint_seen: .skip 4
undefined_seen: .skip 4
page_fault_seen: .skip 4
.section .note.GNU-stack,"",@progbits
