/* SPDX-License-Identifier: GPL-2.0-only
 * Non-HIA real Multiboot, INIT/SIPI trampoline and PIT/guard transport.
 * All lease decisions execute the exact linked HIA f0 machine code.
 */
.section .multiboot,"a"
.align 4
.long 0x1badb002, 0x3, -(0x1badb002+0x3)
.section .text,"ax"
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne boot_fail32
    movl %ebx,mb_info
    movl $bsp_stack_top,%esp
    movl $tables,%edi
    xorl %eax,%eax
    movl $5120,%ecx
    rep stosl
    movl $pdpt+3,tables
    movl $pd+3,pdpt
    movl $apic_pd+3,pdpt+3*8
    movl $0xfee0009b,apic_pd+503*8
    movl $pd,%edi
    xorl %ecx,%ecx
1:  movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,(%edi,%ecx,8)
    incl %ecx
    cmpl $512,%ecx
    jne 1b
    movl $stack_pt+3,pd+3*8
    movl $stack_pt,%edi
    movl $0x600003,%eax
    xorl %ecx,%ecx
2:  movl %eax,(%edi,%ecx,8)
    movl $0x80000000,4(%edi,%ecx,8)
    addl $4096,%eax
    incl %ecx
    cmpl $512,%ecx
    jne 2b
    movl $0,stack_pt
    movl $0,stack_pt+4
    movl $0,stack_pt+5*8
    movl $0,stack_pt+5*8+4
#ifndef SMP_NO_AP_GUARD
    movl $0,stack_pt+6*8
    movl $0,stack_pt+6*8+4
#endif
    movl $0,stack_pt+11*8
    movl $0,stack_pt+11*8+4
    lgdt gdt_pointer
    movl %cr4,%eax
    andl $~0x21080,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl $tables,%eax
    movl %eax,%cr3
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$bsp_long
boot_fail32:
    movl $0x11,%eax
    outl %eax,$0xf4
    hlt
    jmp boot_fail32

/* Actual AP reset/SIPI vector at physical 0x8000. Only this tiny real-mode
 * code is copied; the far jump targets the linked protected-mode observer. */
.code16
.global ap_trampoline_start,ap_trampoline_end
ap_trampoline_start:
    cli
    cld
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $gdt_pointer,%eax
    lgdtl (%eax)
    movl %cr0,%eax
    orl $1,%eax
    movl %eax,%cr0
    .byte 0x66,0xea
    .long ap32_entry
    .word 0x08
ap_trampoline_end:
.code32
ap32_entry:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $ap_stack_top,%esp
    movl %cr4,%eax
    andl $~0x21080,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl $tables,%eax
    movl %eax,%cr3
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$ap_long

.code64
.macro IDT_ENTRY vector,handler
    leaq \handler(%rip),%rax
    movw %ax,idt+\vector*16(%rip)
    movw $0x18,idt+\vector*16+2(%rip)
    movb $0,idt+\vector*16+4(%rip)
    movb $0x8e,idt+\vector*16+5(%rip)
    shrq $16,%rax
    movw %ax,idt+\vector*16+6(%rip)
    shrq $16,%rax
    movl %eax,idt+\vector*16+8(%rip)
.endm
.macro INIT_STACK bottom,top
    movq $\top,%rsp
    xorq %rbp,%rbp
    leaq \bottom(%rip),%rdi
    movabsq $0x5af0cafe13579bdf,%rax
    movq $2048,%rcx
    rep stosq
    subq $4096,%rsp
    movq %rsp,%rdi
    movabsq $0xa55a784312345678,%rax
    movq $512,%rcx
    rep stosq
.endm
bsp_long:
    movw $0x10,%ax
    movw %ax,%ss
    movw %ax,%ds
    movw %ax,%es
    INIT_STACK bsp_stack_bottom,bsp_stack_top
    IDT_ENTRY 14,page_fault
    IDT_ENTRY 32,pit_interrupt
    lidt idt_pointer(%rip)
    movq $0x600000,%rdi
    call guard_probe
    movq $0x605000,%rdi
    call guard_probe
    cmpq $2,guard_faults(%rip)
    jne asm_failure
    movl mb_info(%rip),%edi
    call bsp_prepare
    sti
    xorq %rdi,%rdi
    call smp_worker
    cli
    movb $0xff,%al
    outb %al,$0x21
    leaq bsp_stack_top(%rip),%rdi
    leaq bsp_stack_bottom(%rip),%rsi
    xorq %rdx,%rdx
    call check_stack
    call bsp_report
    jmp asm_failure
ap_long:
    movw $0x10,%ax
    movw %ax,%ss
    movw %ax,%ds
    movw %ax,%es
    INIT_STACK ap_stack_bottom,ap_stack_top
    lidt idt_pointer(%rip)
    movq $0x606000,%rdi
    call guard_probe
    movq $0x60b000,%rdi
    call guard_probe
    cmpq $2,guard_faults+8(%rip)
    jne asm_failure
    movq $1,%rdi
    call smp_worker
    leaq ap_stack_top(%rip),%rdi
    leaq ap_stack_bottom(%rip),%rsi
    movq $1,%rdx
    call check_stack
    movq $1,%rdi
    call ap_done
    cli
3:  hlt
    jmp 3b
/* Both CPUs use this ordinary SysV bridge to the exact HIA symbol. */
.global smp_native_call,smp_native_call_site,smp_native_return
smp_native_call:
    subq $8,%rsp
smp_native_call_site:
    call f0
smp_native_return:
    addq $8,%rsp
    ret
/* Genuine lower and upper no-present probes on each CPU's private stack. */
guard_probe:
guard_instruction:
    movq (%rdi),%rax
    jmp asm_failure
guard_return:
    ret
page_fault:
    pushq %rax
    pushq %rcx
    movq %cr2,%rax
    cmpq %rdi,%rax
    jne asm_failure
    testq $1,16(%rsp)
    jnz asm_failure
    cmpq $guard_instruction,24(%rsp)
    jne asm_failure
    cmpq $0x600000,%rax
    je 4f
    cmpq $0x605000,%rax
    je 4f
    cmpq $0x606000,%rax
    je 5f
    cmpq $0x60b000,%rax
    jne asm_failure
5:  incq guard_faults+8(%rip)
    jmp 6f
4:  incq guard_faults(%rip)
6:  movq $guard_return,24(%rsp)
    popq %rcx
    popq %rax
    addq $8,%rsp
    iretq
/* check_stack(top,bottom,cpu), called after its worker and with IF clear.
 * At entry rsp is top-4096-8; reserve stays strictly above return address. */
check_stack:
    leaq 8(%rsp),%r10
    leaq -4096(%rdi),%rax
    cmpq %rax,%r10
    jne asm_failure
    movq %r10,%rdi
    movabsq $0xa55a784312345678,%rax
    movq $512,%rcx
    repe scasq
    jne asm_failure
    movq %rsi,%rdi
    movabsq $0x5af0cafe13579bdf,%rax
    movq $1536,%rcx
    repe scasq
    je asm_failure
    subq %rsi,%rdi
    subq $8,%rdi
    cmpq $0,%rdi
    je asm_failure
    leaq low_untouched_bytes(%rip),%rax
    movq %rdi,(%rax,%rdx,8)
    ret
/* On this SMP guest, only the BSP enables legacy PIT delivery. To avoid
 * incorrectly assuming the BSP owns a lock held by the other core, require
 * the interrupted RIP in the statically proven leaf claim/release/recover
 * bodies, reachable only after THIS CPU acquired and validated its lock.
 * Their exact linked range is supplied from the original emitted object. */
pit_interrupt:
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
    incq irq_total(%rip)
    movq 120(%rsp),%rax
    leaq native_text_start(%rip),%r10
    cmpq %r10,%rax
    jb irq_finish
    leaq native_text_end(%rip),%r10
    cmpq %r10,%rax
    jae irq_finish
    incq irq_inside(%rip)
    leaq native_text_start+SMP_HELD_START(%rip),%r10
    cmpq %r10,%rax
    jb irq_finish
    leaq native_text_start+SMP_HELD_END(%rip),%r10
    cmpq %r10,%rax
    jae irq_finish
    cmpq $1,owner(%rip)
    jne asm_failure
    movq %rsp,%r15
    subq $176,%rsp
    movq %rsp,%r14
    leaq owner(%rip),%rsi
    movq %rsp,%rdi
    movq $22,%rcx
    rep movsq
    andq $-16,%rsp
    leaq owner(%rip),%rdi
    movq $176,%rsi
    movq $2,%rdx
    xorq %rcx,%rcx
    xorq %r8,%r8
    xorq %r9,%r9
.global smp_irq_native_call,smp_irq_native_return
smp_irq_native_call:
    call f0
smp_irq_native_return:
    movabsq $(7 << 52),%r10
    cmpq %r10,%rax
    jne asm_failure
    leaq owner(%rip),%rsi
    movq %r14,%rdi
    movq $22,%rcx
    repe cmpsq
    jne asm_failure
    incq irq_nested_busy(%rip)
    movq %r15,%rsp
irq_finish:
    movb $0x20,%al
    outb %al,$0x20
    movabsq $0xfee000b0,%r10
    movl $0,(%r10)
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    iretq
asm_failure:
    cli
    leaq failure_msg(%rip),%rsi
7:  lodsb
    testb %al,%al
    jz 8f
    outb %al,$0xe9
    jmp 7b
8:  movl $0x11,%eax
    outl %eax,$0xf4
    hlt
    jmp asm_failure
.section .rodata,"a"
gdt_pointer: .word gdt_end-gdt-1
    .long gdt
idt_pointer: .word 4095
    .quad idt
failure_msg: .asciz "LEASESMP:FAIL\n"
.section .data,"aw"
.align 8
 .global gdt,gdt_end
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
mb_info: .long 0
.align 8
.global guard_faults,low_untouched_bytes,irq_total,irq_inside,irq_nested_busy
guard_faults: .quad 0,0
low_untouched_bytes: .quad 0,0
irq_total: .quad 0
irq_inside: .quad 0
irq_nested_busy: .quad 0
.section .bss,"aw",@nobits
.balign 4096
.global tables,idt
tables: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
stack_pt: .skip 4096
apic_pd: .skip 4096
idt: .skip 4096
.section .stack,"aw",@nobits
.balign 4096
.global bsp_stack_bottom,bsp_stack_top,ap_stack_bottom,ap_stack_top
.skip 4096
bsp_stack_bottom: .skip 16384
bsp_stack_top:
.skip 4096
.skip 4096
ap_stack_bottom: .skip 16384
ap_stack_top:
.skip 4096
