/* SPDX-License-Identifier: GPL-2.0-only
 * Independent non-HIA multiboot/physical-frame/PIT interrupt observer.
 * The native HIA candidate is unmodified, linked in its own exact text.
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
    movl $stack_top,%esp
    movl $tables,%edi
    xorl %eax,%eax
    movl $4096,%ecx
    rep stosl
    movl $pdpt+3,tables
    movl $pd+3,pdpt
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
    ljmp $0x18,$long_start
boot_fail32:
    movl $0x11,%eax
    outl %eax,$0xf4
    hlt
    jmp boot_fail32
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
.macro LEASE op,addr,cred,cancel
    leaq owner(%rip),%rdi
    movq $176,%rsi
    movq $\op,%rdx
    movq \addr,%rcx
    movq \cred,%r8
    movq $\cancel,%r9
    call f0
.endm
long_start:
    movw $0x10,%ax
    movw %ax,%ss
    movw %ax,%ds
    movw %ax,%es
    movq $stack_top,%rsp
    xorq %rbp,%rbp
    leaq stack_bottom(%rip),%rdi
    movabsq $0x5af0cafe13579bdf,%rax
    movq $2048,%rcx
    rep stosq
    subq $4096,%rsp
    movq %rsp,%rdi
    movabsq $0xa55a784312345678,%rax
    movq $512,%rcx
    rep stosq
    IDT_ENTRY 14,page_fault
    IDT_ENTRY 32,pit_interrupt
    lidt idt_pointer(%rip)
    /* Explicit hardware lower and upper page-guard faults. */
    movq $0x600000,expected_guard(%rip)
guard_probe_low:
    movq 0x600000,%rax
    jmp failure
guard_low_return:
    movq $0x605000,expected_guard(%rip)
guard_probe_high:
    movq 0x605000,%rax
    jmp failure
guard_high_return:
    movq $0,expected_guard(%rip)
    cmpq $2,guard_faults(%rip)
    jne failure
    call verify_multiboot_ram
    /* Remap the legacy PIC and enable only the actual channel-0 PIT interrupt. */
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movb $0x11,%al
    outb %al,$0x20
    outb %al,$0xa0
    movb $0x20,%al
    outb %al,$0x21
    movb $0x28,%al
    outb %al,$0xa1
    movb $4,%al
    outb %al,$0x21
    movb $2,%al
    outb %al,$0xa1
    movb $1,%al
    outb %al,$0x21
    outb %al,$0xa1
    movb $0x34,%al
    outb %al,$0x43
    movw $1193,%ax
    outb %al,$0x40
    movb %ah,%al
    outb %al,$0x40
    movb $0xfe,%al
    outb %al,$0x21
    movb $0xff,%al
    outb %al,$0xa1
    movq $20000,%r14
    sti
main_loop:
    leaq owner(%rip),%rdi
    movq $176,%rsi
    movq $2,%rdx
    xorq %rcx,%rcx
    xorq %r8,%r8
    xorq %r9,%r9
.global foreground_native_call,foreground_native_return
foreground_native_call:
    call f0
foreground_native_return:
    movq %rax,%r12
    movq owner+40(%rip),%r10
    shlq $40,%r10
    movq expected_epoch(%rip),%r11
    incq %r11
    orq %r11,%r10
    cmpq %r10,%r12
    jne failure
    LEASE 0,$0,%r12,0
    cmpq $0x802000,%rax
    jne failure
    movq %rax,%r13
    incq expected_epoch(%rip)
    movq expected_epoch(%rip),%rax
    shlq $24,%rax
    orq $0x750107,%rax
    cmpq owner+8(%rip),%rax
    jne failure
    cmpq %r12,owner+64(%rip)
    jne failure
    cmpq $0,owner(%rip)
    jne failure
    /* The observer actually writes and reads the allocated identity-mapped
       physical page, after the Multiboot E820 checks. */
    movabsq $0x89abcdef01234567,%rax
    xorq %r14,%rax
    movq %rax,(%r13)
    cmpq %rax,(%r13)
    jne failure
    incq physical_checks(%rip)
    leaq 1(%r12),%r10
    LEASE 1,%r13,%r10,0
    movabsq $(9 << 52),%r10
    cmpq %r10,%rax
    jne failure
    cmpq %r12,owner+64(%rip)
    jne failure
    LEASE 1,%r13,%r12,1
    movabsq $(10 << 52),%r10
    cmpq %r10,%rax
    jne failure
    LEASE 1,%r13,%r12,0
    cmpq %r13,%rax
    jne failure
    incq expected_epoch(%rip)
    movq expected_epoch(%rip),%rax
    shlq $24,%rax
    orq $0x760103,%rax
    cmpq owner+8(%rip),%rax
    jne failure
    call verify_drained
    LEASE 1,%r13,%r12,0
    movabsq $(9 << 52),%r10
    cmpq %r10,%rax
    jne failure
    incq foreground_rounds(%rip)
    decq %r14
    jnz main_loop
    cli
    movb $0xff,%al
    outb %al,$0x21
    cmpq $0,irq_total(%rip)
    je failure
    cmpq $0,irq_inside(%rip)
    je failure
    cmpq $0,irq_nested_busy(%rip)
    je failure
    /* Traverse the thirteen real nonreserved frames, crossing into zone 1.
       The original first-fit and no-space contract is checked by the physical observer. */
    movq $2,%r14
claim_all:
    LEASE 2,$0,$0,0
    movq %rax,%r12
    LEASE 0,$0,%r12,0
    movq %rax,%r13
    call expected_physical
    cmpq %rax,%r13
    jne failure
    movq %r14,%rax
    movabsq $0x13579bdf89abcdef,%r10
    xorq %r10,%rax
    movq %rax,(%r13)
    cmpq %rax,(%r13)
    jne failure
    incq physical_checks(%rip)
    incq cross_zone_checks(%rip)
    incq %r14
    cmpq $8,%r14
    jne 20f
    incq %r14
20: cmpq $16,%r14
    jb claim_all
    movq owner+8(%rip),%rax
    andq $0xffffff,%rax
    cmpq $0xffff,%rax
    jne failure
    LEASE 2,$0,$0,0
    movq %rax,%r12
    LEASE 0,$0,%r12,0
    movabsq $(5 << 52),%r10
    cmpq %r10,%rax
    jne failure
    movq $2,%r14
release_all:
    leaq owner+48(%rip),%r10
    movq (%r10,%r14,8),%r12
    call expected_physical
    movq %rax,%r13
    LEASE 1,%r13,%r12,0
    cmpq %r13,%rax
    jne failure
    incq %r14
    cmpq $8,%r14
    jne 21f
    incq %r14
21: cmpq $16,%r14
    jb release_all
    call verify_drained
    /* Drained reset, then near-epoch recovery with live credentials. */
    LEASE 3,$0,$1,0
    cmpq $2,%rax
    jne failure
    cmpq $0x760103,owner+8(%rip)
    jne failure
    cmpq $2,owner+40(%rip)
    jne failure
    movq $7,owner+40(%rip)
    movabsq $0xfffffffffd650307,%rax
    movq %rax,owner+8(%rip)
    movabsq $0x7000000000b,%rax
    movq %rax,owner+64(%rip)
    movabsq $0x7000000000c,%rax
    movq %rax,owner+120(%rip)
    LEASE 2,$0,$0,0
    movabsq $(8 << 52),%r10
    cmpq %r10,%rax
    jne failure
    movabsq $0x7fffffffffe,%r12
    LEASE 0,$0,%r12,0
    movabsq $(8 << 52),%r10
    cmpq %r10,%rax
    jne failure
    movq owner+64(%rip),%r12
    LEASE 1,$0x802000,%r12,0
    cmpq $0x802000,%rax
    jne failure
    movq owner+120(%rip),%r12
    LEASE 1,$0x901000,%r12,0
    cmpq $0x901000,%rax
    jne failure
    movabsq $0xffffffffff760103,%r10
    cmpq %r10,owner+8(%rip)
    jne failure
    call verify_drained
    LEASE 3,$0,$7,0
    cmpq $8,%rax
    jne failure
    cmpq $8,owner+40(%rip)
    jne failure
    LEASE 2,$0,$0,0
    movq %rax,%r12
    movabsq $0x80000000001,%r10
    cmpq %r10,%r12
    jne failure
    LEASE 0,$0,%r12,0
    cmpq $0x802000,%rax
    jne failure
    movabsq $0x7000000000b,%r10
    LEASE 1,$0x802000,%r10,0
    movabsq $(9 << 52),%r10
    cmpq %r10,%rax
    jne failure
    LEASE 1,$0x802000,%r12,0
    cmpq $0x802000,%rax
    jne failure
    call verify_drained
    /* Full caller reserve has never been written by the native/IRQ chain. */
    leaq stack_top-4096(%rip),%rax
    cmpq %rax,%rsp
    jne failure
    movq %rsp,%rdi
    movabsq $0xa55a784312345678,%rax
    movq $512,%rcx
    repe scasq
    jne failure
    leaq stack_bottom(%rip),%rdi
    movabsq $0x5af0cafe13579bdf,%rax
    movq $1536,%rcx
    repe scasq
    je failure
    leaq stack_bottom(%rip),%rax
    subq %rax,%rdi
    subq $8,%rdi
    cmpq $0,%rdi
    je failure
    movq %rdi,low_untouched_bytes(%rip)
    movabsq $0x13579bdf2468ace0,%r10
    cmpq %r10,owner_pre(%rip)
    jne failure
    movabsq $0xfedcba9876543210,%r10
    cmpq %r10,owner_post(%rip)
    jne failure
    cmpq $0x800000,owner+16(%rip)
    jne failure
    cmpq $0x900000,owner+24(%rip)
    jne failure
    cmpq $0x102,owner+32(%rip)
    jne failure
    leaq irq_label(%rip),%rsi
    call print
    movq irq_total(%rip),%rax
    call print_hex
    leaq inside_label(%rip),%rsi
    call print
    movq irq_inside(%rip),%rax
    call print_hex
    leaq busy_label(%rip),%rsi
    call print
    movq irq_nested_busy(%rip),%rax
    call print_hex
    leaq stack_label(%rip),%rsi
    call print
    movq low_untouched_bytes(%rip),%rax
    call print_hex
    leaq frames_label(%rip),%rsi
    call print
    movq physical_checks(%rip),%rax
    call print_hex
    leaq cross_label(%rip),%rsi
    call print
    movq cross_zone_checks(%rip),%rax
    call print_hex
    leaq guard_label(%rip),%rsi
    call print
    movq guard_faults(%rip),%rax
    call print_hex
    leaq rounds_label(%rip),%rsi
    call print
    movq foreground_rounds(%rip),%rax
    call print_hex
    leaq ok_message(%rip),%rsi
    call print
    movl $0x10,%eax
    outl %eax,$0xf4
    hlt
    jmp failure

expected_physical:
    movq %r14,%rax
    andq $7,%rax
    shlq $12,%rax
    cmpq $8,%r14
    jae 22f
    addq $0x800000,%rax
    ret
22: addq $0x900000,%rax
    ret
verify_drained:
    cmpq $0,owner(%rip)
    jne failure
    leaq owner+48(%rip),%rdi
    xorq %rax,%rax
    movq $16,%rcx
    repe scasq
    jne failure
    ret
/* Check real Multiboot E820 supplied by QEMU. Reject overlaps with any
   non-available entry; require both complete 32KiB ranges in type 1. */
verify_multiboot_ram:
    movl mb_info(%rip),%eax
    testl $0x40,(%rax)
    jz failure
    movl 44(%rax),%ecx
    movl 48(%rax),%esi
    testl %ecx,%ecx
    jz failure
    cmpl $65536,%ecx
    ja failure
    leaq (%rsi,%rcx),%rdi
    cmpq $0x40000000,%rdi
    ja failure
    xorq %r8,%r8
3:  cmpq %rdi,%rsi
    je 8f
    ja failure
    movl (%rsi),%ecx
    cmpl $20,%ecx
    jb failure
    leaq 4(%rsi,%rcx),%rdx
    cmpq %rdi,%rdx
    ja failure
    movq 4(%rsi),%rax
    movq 12(%rsi),%rbx
    addq %rax,%rbx
    jc failure
    cmpl $1,20(%rsi)
    jne 6f
    cmpq $0x800000,%rax
    ja 4f
    cmpq $0x808000,%rbx
    jb 4f
    orq $1,%r8
4:  cmpq $0x900000,%rax
    ja 7f
    cmpq $0x908000,%rbx
    jb 7f
    orq $2,%r8
    jmp 7f
6:  cmpq $0x808000,%rax
    jae 5f
    cmpq $0x800000,%rbx
    ja failure
5:  cmpq $0x908000,%rax
    jae 7f
    cmpq $0x900000,%rbx
    ja failure
7:  movq %rdx,%rsi
    jmp 3b
8:  cmpq $3,%r8
    jne failure
    ret

/* Real page-fault delivery on deliberately probed absent PTEs. */
page_fault:
    pushq %rax
    pushq %rcx
    movq %cr2,%rax
    cmpq expected_guard(%rip),%rax
    jne failure
    testq $1,16(%rsp)
    jnz failure
    cmpq $0x600000,%rax
    jne 9f
    cmpq $guard_probe_low,24(%rsp)
    jne failure
    movq $guard_low_return,24(%rsp)
    jmp 10f
9:  cmpq $0x605000,%rax
    jne failure
    cmpq $guard_probe_high,24(%rsp)
    jne failure
    movq $guard_high_return,24(%rsp)
10: incq guard_faults(%rip)
    popq %rcx
    popq %rax
    addq $8,%rsp
    iretq

/* Actual asynchronous hardware PIT IRQ, on the foreground 16KiB stack.
 * If interrupted RIP is in exact native text and native owner lock is
 * held, nest an actual HIA query and require BUSY and an entirely
 * byte-identical owner. The interrupted HIA call resumes after iretq. */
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
    cmpq $1,owner(%rip)
    jne irq_finish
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
.global irq_native_call,irq_native_return
irq_native_call:
    call f0
irq_native_return:
    movabsq $(7 << 52),%r10
    cmpq %r10,%rax
    jne failure
    leaq owner(%rip),%rsi
    movq %r14,%rdi
    movq $22,%rcx
    repe cmpsq
    jne failure
    incq irq_nested_busy(%rip)
    movq %r15,%rsp
irq_finish:
    movb $0x20,%al
    outb %al,$0x20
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
print:
    lodsb
    testb %al,%al
    jz 11f
    outb %al,$0xe9
    jmp print
11: ret
print_hex:
    movq %rax,%rbx
    movq $16,%rcx
12: rolq $4,%rbx
    movq %rbx,%rax
    andq $15,%rax
    cmpb $9,%al
    jbe 13f
    addb $87,%al
    jmp 14f
13: addb $48,%al
14: outb %al,$0xe9
    loop 12b
    ret
failure:
    cli
    leaq fail_message(%rip),%rsi
    call print
    movl $0x11,%eax
    outl %eax,$0xf4
    hlt
    jmp failure
.section .rodata,"a"
irq_label: .asciz "LEASE:IRQ="
inside_label: .asciz "\nLEASE:INSIDE="
busy_label: .asciz "\nLEASE:NESTED_BUSY="
stack_label: .asciz "\nLEASE:LOW_UNTOUCHED="
frames_label: .asciz "\nLEASE:PHYSICAL="
cross_label: .asciz "\nLEASE:CROSS_ZONE="
guard_label: .asciz "\nLEASE:GUARDS="
rounds_label: .asciz "\nLEASE:ROUNDS="
ok_message: .asciz "\nLEASE:PASS\n"
fail_message: .asciz "LEASE:FAIL\n"
gdt_pointer: .word gdt_end-gdt-1
    .long gdt
idt_pointer: .word 4095
    .quad idt
.section .data,"aw"
.align 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
mb_info: .long 0
.align 8
expected_guard: .quad 0
guard_faults: .quad 0
irq_total: .quad 0
irq_inside: .quad 0
irq_nested_busy: .quad 0
expected_epoch: .quad 0
foreground_rounds: .quad 0
physical_checks: .quad 0
cross_zone_checks: .quad 0
low_untouched_bytes: .quad 0
owner_pre: .quad 0x13579bdf2468ace0
.global owner
owner:
    .quad 0,0x760103,0x800000,0x900000,0x102,1
    .fill 16,8,0
owner_post: .quad 0xfedcba9876543210
.section .bss,"aw",@nobits
.balign 4096
tables: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
stack_pt: .skip 4096
idt: .skip 4096
.section .stack,"aw",@nobits
.balign 4096
.global stack_bottom,stack_top
stack_guard_low: .skip 4096
stack_bottom: .skip 16384
stack_top:
stack_guard_high: .skip 4096
