/* SPDX-License-Identifier: GPL-2.0-only
 * Non-HIA isolated Multiboot and hardware-fault observation transport.
 * The sixteen linked HIA objects perform admission, ownership and transitions.
 */
.section .multiboot,"a"
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax"
.code32
.global _start
_start:
    cli
    cld
    movl %eax,%esi
    movl %ebx,%ebp
    movl $__bss_start,%edi
    xorl %eax,%eax
    movl $resident_end,%ecx
    subl %edi,%ecx
    shrl $2,%ecx
    rep stosl
    movl %esi,multiboot_magic
    movl %ebp,multiboot_info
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
    /* Disable the external NMI source for this isolated BSP fixture. */
    inb $0x70,%al
    orb $0x80,%al
    outb %al,$0x70
    leaq page_fault(%rip),%rax
    movw %ax,idt+14*16(%rip)
    movw $0x18,idt+14*16+2(%rip)
    movb $0x8e,idt+14*16+5(%rip)
    shrq $16,%rax
    movw %ax,idt+14*16+6(%rip)
    shrq $16,%rax
    movl %eax,idt+14*16+8(%rip)
    lidt idt_pointer(%rip)
.global guest_call
 guest_call:
    call directory327_guest_main
.global guest_return
 guest_return:
    movb $10,%al
    outb %al,$0xe9
.global guest_halt
 guest_halt:
    cli
    hlt
    jmp guest_halt

/* The only accepted page faults are explicit single-instruction probes.
 * Same-CPL exception hardware frame = error,RIP,CS,RFLAGS,RSP,SS on this CPU.
 * No HIA call or payload mutation is made by this bounded handler.
 */
page_fault:
    pushq %rax
    pushq %rcx
    movq %cr2,%rax
    cmpq probe_address(%rip),%rax
    jne fault_unexpected
    cmpq $1,probe_armed(%rip)
    jne fault_unexpected
    movq 24(%rsp),%rcx
    cmpq probe_site(%rip),%rcx
    jne fault_unexpected
    movq %rax,probe_cr2(%rip)
    movq 16(%rsp),%rax
    movq %rax,probe_error(%rip)
    movq %rcx,probe_rip(%rip)
    movq probe_resume(%rip),%rax
    movq %rax,24(%rsp)
    movq $1,probe_faulted(%rip)
    popq %rcx
    popq %rax
    addq $8,%rsp
    iretq
fault_unexpected:
    movb $'!',%al
    outb %al,$0xe9
    jmp guest_halt

.global probe_read
.type probe_read,@function
probe_read:
    pushq %rbp
    movq %rsp,%rbp
    movq %rdi,probe_address(%rip)
    leaq probe_read_site(%rip),%rax
    movq %rax,probe_site(%rip)
    leaq probe_read_resume(%rip),%rax
    movq %rax,probe_resume(%rip)
    movq $0,probe_faulted(%rip)
    movq $1,probe_armed(%rip)
probe_read_site:
    movq (%rdi),%rax
probe_read_resume:
    movq $0,probe_armed(%rip)
    movq probe_faulted(%rip),%rax
    leave
    ret
.size probe_read,.-probe_read

.global probe_nx
.type probe_nx,@function
probe_nx:
    pushq %rbp
    movq %rsp,%rbp
    movq %rdi,probe_address(%rip)
    movq %rdi,probe_site(%rip)
    leaq probe_nx_return(%rip),%rax
    movq %rax,probe_resume(%rip)
    movq $0,probe_faulted(%rip)
    movq $1,probe_armed(%rip)
    /* Intentional, bounded hardware fetch probe. The target must fault. */
    call *%rdi
probe_nx_after:
    movq $0,probe_armed(%rip)
    movq probe_faulted(%rip),%rax
    leave
    ret
probe_nx_return:
    ret
.size probe_nx,.-probe_nx

.section .rodata,"a"
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_pointer: .word 31
    .long gdt
idt_pointer: .word 4095
    .quad idt
.section .bss.bootstrap,"aw",@nobits
.balign 4096
.global bootstrap_root
bootstrap_root: .skip 4096
bootstrap_pdpt: .skip 4096
bootstrap_pd: .skip 4096
idt: .skip 4096
.balign 16
.global stack_bottom,stack_top
stack_bottom: .skip 65536
stack_top:
.global multiboot_magic,multiboot_info
multiboot_magic: .skip 8
multiboot_info: .skip 8
.global probe_address,probe_armed,probe_faulted,probe_cr2,probe_error,probe_rip
probe_address: .skip 8
probe_armed: .skip 8
probe_faulted: .skip 8
probe_cr2: .skip 8
probe_error: .skip 8
probe_rip: .skip 8
probe_site: .skip 8
probe_resume: .skip 8
.section .note.GNU-stack,"",@progbits
