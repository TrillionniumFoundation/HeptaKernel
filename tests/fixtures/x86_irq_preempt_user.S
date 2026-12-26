/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA bootstrap mappings, two user workloads and final exception observer.
 * IRQ0 enters the compiled HIA gate directly. No switching in this fixture.
 */
.ifndef extent
.set extent,4096
.endif
.set USER_BASE,0x40000000
.set USER_DATA,0x40001000
.set USER_STACK,0x40003000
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
    jne failure32
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $boot_top,%esp
    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $user_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,user_pd
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt
    movl $user_data,%eax
    orl $7,%eax
    movl %eax,user_pt+8
    movl $0x80000000,user_pt+12
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+16
    movl $0x80000000,user_pt+20
    movl $pdpt_b,%eax
    orl $7,%eax
    movl %eax,pml4_b
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt_b
    movl $user_pd_b,%eax
    orl $7,%eax
    movl %eax,pdpt_b+8
    movl $user_pt_b,%eax
    orl $7,%eax
    movl %eax,user_pd_b
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt_b
    movl $user_data_b,%eax
    orl $7,%eax
    movl %eax,user_pt_b+8
    movl $0x80000000,user_pt_b+12
    movl $user_stack_b,%eax
    orl $7,%eax
    movl %eax,user_pt_b+16
    movl $0x80000000,user_pt_b+20
    movl %cr4,%eax
    andl $~0x10000,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml4,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
failure32:
    movl $0x12,%eax
    outl %eax,$0xf4
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq boot_top(%rip),%rsp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
    leaq handler_bad(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  call write_gate
    addq $16,%rdi
    loop 1b
    leaq native_irq_user(%rip),%rax
    leaq idt+32*16(%rip),%rdi
    call write_gate
    leaq handler_ud(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    call write_gate
    lidt idt_ptr(%rip)
    leaq tss(%rip),%rax
    movw $103,gdt+32(%rip)
    movw %ax,gdt+34(%rip)
    shrq $16,%rax
    movb %al,gdt+36(%rip)
    movb $0x89,gdt+37(%rip)
    movb $0,gdt+38(%rip)
    movb %ah,gdt+39(%rip)
    shrq $16,%rax
    movl %eax,gdt+40(%rip)
    movl $0,gdt+44(%rip)
    leaq irq_top(%rip),%rax
    movq %rax,tss+4(%rip)
    leaq fault_top(%rip),%rax
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    movabsq $0xfeedcafe11223344,%rax
    movq %rax,irq_stack-8(%rip)
    movq %rax,irq_top(%rip)
    leaq arena(%rip),%rdi
    movl $extent,%esi
    leaq pml4(%rip),%rdx
.ifdef same_root
    movq %rdx,%rcx
.else
    leaq pml4_b(%rip),%rcx
.endif
    leaq f10(%rip),%r8
    leaq irq_top-160(%rip),%r9
    call f9
    cmpq $-19,%rax
    je refused
    cmpq $arena+512,%rax
    jne handler_bad
    movq %rax,%rdi
    call native_enter_user
handler_bad:
    movl $0x13,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt
write_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret

.macro emit ptr,bytes
    leaq \ptr(%rip),%rsi
    movl $\bytes,%ecx
    rep outsb
.endm
refused:
    movw $0xe9,%dx
    emit arena,4096
    movl $0x11,%eax
    outl %eax,$0xf4
    jmp halt
handler_ud:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movw $0xe9,%dx
    emit arena,4096
    emit user_data,32
    emit user_data_b,32
    emit user_stack+4080,16
    emit user_stack_b+4080,16
    emit irq_stack-8,8
    emit irq_top,8
    movq %rsp,%rsi
    movl $160,%ecx
    rep outsb
    movq %cr3,%rax
    pushq %rax
    movq %rsp,%rsi
    movl $8,%ecx
    rep outsb
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
.balign 16
gdt_ptr: .word 87
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
    .quad 0x40cff2003ff8ffff,0x00cf92000000ffff
.section .user,"ax",@progbits
.balign 4096
user_page:
user_spin:
    movq %r15,USER_DATA
    incq %r14
    movq %r14,USER_DATA+8
    movq %r15,-16(%rsp)
    movq %r14,-8(%rsp)
    cmpq $0,USER_DATA+16
    je user_spin
user_done:
    ud2
    .fill 4096-(.-user_page),1,0xcc
.section .bss,"aw",@nobits
.balign 4096
pd: .skip 4096
pdpt: .skip 4096
pdpt_b: .skip 4096
user_pd: .skip 4096
user_pd_b: .skip 4096
user_pt: .skip 4096
user_pt_b: .skip 4096
idt: .skip 4096
user_data: .skip 4096
user_data_b: .skip 4096
user_stack: .skip 4096
user_stack_b: .skip 4096
tss: .skip 104
.balign 16
boot_stack: .skip 65536
boot_top:
fault_stack: .skip 16384
fault_top:
.section .fixed,"aw",@nobits
arena: .skip 4096
pml4: .skip 4096
pml4_b: .skip 4096
    .skip 4096
irq_stack: .skip 65536
irq_top: .skip 16
