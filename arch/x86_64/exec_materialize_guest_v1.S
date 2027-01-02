/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated HIA hardware transport; controlled lease data, no production handoff.
 */
.include "fixture.inc"
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    movl %eax,observation+16
    movl $stack_top,%esp
    movl $bootstrap_pdpt+3,bootstrap_root
    movl $bootstrap_pd+3,bootstrap_pdpt
    xorl %ecx,%ecx
1:  movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,bootstrap_pd(,%ecx,8)
    incl %ecx
    cmpl $512,%ecx
    jne 1b
    lgdt gdt_pointer
    movl %cr4,%eax
    andl $~0x21080,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl $bootstrap_root,%eax
    movl %eax,%cr3
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long_start
.code64
long_start:
    movw $0x10,%ax
    movw %ax,%ss
    movw %ax,%ds
    movw %ax,%es
    movq $stack_top,%rsp
    xorq %rbp,%rbp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    inb $0x70,%al
    orb $0x80,%al
    outb %al,$0x70
    .macro gate number,target
    leaq \target(%rip),%rax
    movw %ax,idt+\number*16(%rip)
    movw $0x18,idt+\number*16+2(%rip)
    movb $0x8e,idt+\number*16+5(%rip)
    shrq $16,%rax
    movw %ax,idt+\number*16+6(%rip)
    shrq $16,%rax
    movl %eax,idt+\number*16+8(%rip)
    .endm
    gate 6,invalid_opcode
    gate 13,general_protection
    gate 14,page_fault
    lidt idt_pointer(%rip)
    movabsq $0x313052474d584b48,%rax
    movq %rax,observation
    movq $1,observation+8
    SNAPSHOT_REGIONS
    movq $CASE_CR3,%rax
    movq %rax,%cr3
    .if CASE_NO_WP
    movq %cr0,%rax
    andq $~0x10000,%rax
    movq %rax,%cr0
    .endif
    .if CASE_NO_NX
    movl $0xc0000080,%ecx
    rdmsr
    andl $~0x800,%eax
    wrmsr
    .endif
    .if CASE_PGE
    movq %cr4,%rax
    orq $0x80,%rax
    movq %rax,%cr4
    .endif
    movabsq $CASE_ARG0,%rdi
    movabsq $CASE_ARG1,%rsi
    movabsq $CASE_ARG2,%rdx
    movabsq $CASE_ARG3,%rcx
    movabsq $CASE_ARG4,%r8
    movabsq $CASE_ARG5,%r9
    movq %rdi,observation+128
    movq %rsi,observation+136
    movq %rdx,observation+144
    movq %rcx,observation+152
    movq %r8,observation+160
    movq %r9,observation+168
    movq %cr0,%rax
    movq %rax,observation+48
    movq %cr3,%rax
    movq %rax,observation+56
    movq %cr4,%rax
    movq %rax,observation+64
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,observation+72
    movabsq $CASE_ARG2,%rdx
    movabsq $CASE_ARG3,%rcx
    pushq $CASE_FLAGS
    popfq
    pushfq
    popq %rax
    movq %rax,observation+80
    movq %rsp,observation+88
    movq $materialize_call,observation+104
    movq $materialize_return,observation+112
    movq $native_disk_init_exec_materialize_v1,observation+120
    movq $2,observation+8
    movq $1,observation+24
.global materialize_call
materialize_call:
    call native_disk_init_exec_materialize_v1
.global materialize_return
materialize_return:
    movq %rax,observation+40
    movq %rsp,observation+96
    movq $1,observation+32
    cli
    cld
    movq $4,observation+8
.global guest_halt
guest_halt:
    cli
    hlt
    jmp guest_halt
invalid_opcode:
    pushq $0
    pushq $6
    jmp fault
general_protection:
    pushq $13
    jmp fault
page_fault:
    pushq $14
fault:
    cli
    cld
    movq (%rsp),%rax
    movq %rax,observation+192
    movq 8(%rsp),%rax
    movq %rax,observation+200
    movq 16(%rsp),%rax
    movq %rax,observation+208
    movq %cr2,%rax
    movq %rax,observation+216
    movq $255,observation+8
    jmp guest_halt
.section .harness,"aw",@progbits
.balign 4096
.global observation
observation: .zero 256
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_pointer: .word 31
    .quad gdt
.balign 16
idt: .zero 4096
idt_pointer: .word 4095
    .quad idt
.section .bootstrap,"aw",@nobits
.balign 4096
bootstrap_root: .skip 4096
bootstrap_pdpt: .skip 4096
bootstrap_pd: .skip 4096
.section .stack,"aw",@nobits
.balign 4096
.global stack_base,stack_top
stack_base: .skip 65536
stack_top:
.section .snapshots,"aw",@nobits
.balign 4096
.skip SNAPSHOT_BYTES
.section .note.GNU-stack,"",@progbits
