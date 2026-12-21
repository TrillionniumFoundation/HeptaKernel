/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated non-HIA Multiboot/observer transport for the native HIA terminal.
 * One BSP, no APs, interrupts masked. No default runtime source is replaced.
 */
#ifndef WA_CASE
#define WA_CASE 0
#endif
#ifndef WA_EXPECTED
#define WA_EXPECTED 0
#endif
.section .multiboot,"a"
.align 4
.long 0x1badb002, 0x3, -(0x1badb002+0x3)
.section .text,"ax"
.code32
.global _start
_start:
    cli
    cld
    movl $stack_top,%esp
    movl $tables,%edi
    xorl %eax,%eax
    movl $(resident_end-tables)/4,%ecx
    rep stosl
    movl $pdpt+7,tables
    movl $pdpt+3,tables+256*8
    movl $pd+7,pdpt
    movl $user_pd+7,pdpt+8
    movl $user_pt+7,user_pd
    movl $pd,%edi
    xorl %ecx,%ecx
1:  movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,(%edi,%ecx,8)
    incl %ecx
    cmpl $512,%ecx
    jne 1b
    movl $low_pt+7,pd+3*8
    movl $0x800005,user_pt
    movl $0x810007,user_pt+2*8
    movl $0x80000000,user_pt+2*8+4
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
    leaq page_fault(%rip),%rax
    movw %ax,idt+14*16(%rip)
    movw $0x18,idt+14*16+2(%rip)
    movb $0,idt+14*16+4(%rip)
    movb $0x8e,idt+14*16+5(%rip)
    shrq $16,%rax
    movw %ax,idt+14*16+6(%rip)
    shrq $16,%rax
    movl %eax,idt+14*16+8(%rip)
    lidt idt_pointer(%rip)
    leaq user_code(%rip),%rsi
    movq $0x800000,%rdi
    movq $(user_code_end-user_code),%rcx
    rep movsb
    leaq tables(%rip),%rsi
    leaq before_tables(%rip),%rdi
    movq $3072,%rcx
    rep movsq
#if WA_CASE == 16
    leaq before_tables(%rip),%rdi
    movq $3072,%rcx
2:  testq $1,(%rdi)
    jz 3f
    andq $~96,(%rdi)
3:  addq $8,%rdi
    loop 2b
#endif
    leaq before_tables(%rip),%rsi
    leaq candidate_tables(%rip),%rdi
    movq $3072,%rcx
    rep movsq
    leaq candidate_tables+1568*8(%rip),%rdi
    movq $0x620000,%r8
    movabsq $0x8000000000000003,%r9
    movq $256,%rcx
4:  movq %r8,%rax
    orq %r9,%rax
    stosq
    addq $4096,%r8
    loop 4b
#if WA_CASE == 3
    movq $1,candidate_tables+3000*8(%rip)
#elif WA_CASE == 4
    movabsq $0x800000000061f003,%rax
    movq %rax,tables+1567*8(%rip)
    movq %rax,before_tables+1567*8(%rip)
    movq %rax,candidate_tables+1567*8(%rip)
#elif WA_CASE == 5
    orq $4,candidate_tables+1568*8(%rip)
#elif WA_CASE == 6
    btrq $63,candidate_tables+1568*8(%rip)
#elif WA_CASE == 7
    movq $1,before_tables+3000*8(%rip)
    movq $1,candidate_tables+3000*8(%rip)
#elif WA_CASE == 19
    orq $4,candidate_tables+1823*8(%rip)
#elif WA_CASE == 20
    movq $1,candidate_tables+3071*8(%rip)
#elif WA_CASE == 21
    movabsq $0x8000000000620003,%rax
    movq %rax,tables+1568*8(%rip)
    movq %rax,before_tables+1568*8(%rip)
#elif WA_CASE == 22
    movq $0x220,tables+3000*8(%rip)
    movq $0x200,before_tables+3000*8(%rip)
    movq $0x200,candidate_tables+3000*8(%rip)
#elif WA_CASE == 23
    movq $0x500043,tables+1100*8(%rip)
    movq $0x500003,before_tables+1100*8(%rip)
    movq $0x500003,candidate_tables+1100*8(%rip)
#endif
    leaq tables(%rip),%rsi
    leaq live_before(%rip),%rdi
    movq $3072,%rcx
    rep movsq
    leaq before_tables(%rip),%rsi
    leaq before_copy(%rip),%rdi
    movq $3072,%rcx
    rep movsq
    leaq candidate_tables(%rip),%rsi
    leaq candidate_copy(%rip),%rdi
    movq $3072,%rcx
    rep movsq
    leaq tables(%rip),%rdi
    leaq before_tables(%rip),%rsi
    leaq candidate_tables(%rip),%rdx
    leaq resident_end(%rip),%rcx
#if WA_CASE == 1
    leaq live_before(%rip),%rdi
#elif WA_CASE == 2
    leaq tables(%rip),%rsi
#elif WA_CASE == 8
    sti
#elif WA_CASE == 9
    movq %cr4,%rax
    orq $128,%rax
    movq %rax,%cr4
#elif WA_CASE == 10
    incq %rdi
#elif WA_CASE == 17
    leaq tables+4096(%rip),%rsi
#elif WA_CASE == 18
    leaq candidate_tables+20480(%rip),%rcx
#elif WA_CASE == 24
    movq %cr0,%rax
    andq $~0x10000,%rax
    movq %rax,%cr0
#elif WA_CASE == 25
    movq %rcx,%r11
    movq %rdx,%r10
    movl $0xc0000080,%ecx
    rdmsr
    andl $~0x800,%eax
    wrmsr
    movq %r10,%rdx
    movq %r11,%rcx
#endif
.global activation_call
activation_call:
    call f0
.global activation_return
activation_return:
    cli
#if WA_CASE == 9
    movq %cr4,%r8
    andq $~128,%r8
    movq %r8,%cr4
#elif WA_CASE == 24
    movq %cr0,%r8
    orq $0x10000,%r8
    movq %r8,%cr0
#elif WA_CASE == 25
    movq %rax,%r9
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x800,%eax
    wrmsr
    movq %r9,%rax
#endif
    cmpq $WA_EXPECTED,%rax
    jne fail
    movq %cr3,%rax
    leaq tables(%rip),%r8
    cmpq %r8,%rax
    jne fail
    leaq before_tables(%rip),%rsi
    leaq before_copy(%rip),%rdi
    movq $3072,%rcx
    repe cmpsq
    jne fail
    leaq candidate_tables(%rip),%rsi
    leaq candidate_copy(%rip),%rdi
    movq $3072,%rcx
    repe cmpsq
    jne fail
#if WA_EXPECTED != 0
    leaq tables(%rip),%rsi
    leaq live_before(%rip),%rdi
    movq $3072,%rcx
    repe cmpsq
    jne fail
    leaq refused_text(%rip),%rsi
    jmp pass
#else
    xorq %rcx,%rcx
    leaq tables(%rip),%rsi
    leaq live_before(%rip),%rdi
5:  movq (%rsi,%rcx,8),%rax
    cmpq $1568,%rcx
    jb 6f
    cmpq $1824,%rcx
    jae 6f
    movq %rcx,%r8
    subq $1568,%r8
    shlq $12,%r8
    addq $0x620000,%r8
    movabsq $0x8000000000000003,%r9
    orq %r9,%r8
    cmpq %r8,%rax
    jne fail
    jmp 7f
6:  cmpq (%rdi,%rcx,8),%rax
    jne fail
7:  incq %rcx
    cmpq $3072,%rcx
    jne 5b
#if WA_CASE == 11
    leaq tables(%rip),%rdi
    leaq before_tables(%rip),%rsi
    leaq candidate_tables(%rip),%rdx
    leaq resident_end(%rip),%rcx
    call f0
    cmpq $9,%rax
    jne fail
#endif
    movq $0x620000,%r8
    movabsq $0x7f39a6b45c080000,%r10
8:  movq %r8,%rdi
    movq %r8,%rax
    xorq %r10,%rax
    movq $512,%rcx
    rep stosq
    addq $4096,%r8
    cmpq $0x720000,%r8
    jne 8b
    movq $0x620000,%r8
9:  movq %r8,%rdi
    movq %r8,%rax
    xorq %r10,%rax
    movq $512,%rcx
    repe scasq
    jne fail
    addq $4096,%r8
    cmpq $0x720000,%r8
    jne 9b
    leaq tables+1568*8(%rip),%rsi
    movq $0x620000,%r8
    movabsq $0x8000000000000063,%r9
    movq $256,%rcx
10: lodsq
    movq %r8,%r10
    orq %r9,%r10
    cmpq %r10,%rax
    jne fail
    addq $4096,%r8
    loop 10b
#if WA_CASE == 12
    movq $0x61f000,fault_address(%rip)
    movq $0,fault_error(%rip)
    leaq guard_probe(%rip),%rax
    movq %rax,fault_rip(%rip)
    movq $0x61f000,%rax
#elif WA_CASE == 13
    movq $0x720000,fault_address(%rip)
    movq $0,fault_error(%rip)
    leaq guard_probe(%rip),%rax
    movq %rax,fault_rip(%rip)
    movq $0x720000,%rax
#elif WA_CASE == 14
    movq $0x620000,fault_address(%rip)
    movq $17,fault_error(%rip)
    movq $0x620000,fault_rip(%rip)
    movb $0xc3,0x620000
    movq $0x620000,%rax
    jmp *%rax
#elif WA_CASE == 15
    leaq tss(%rip),%rax
    movq %rax,%r8
    andq $0xffffff,%rax
    shlq $16,%rax
    movabsq $0x0000890000000067,%r9
    orq %r9,%rax
    movq %r8,%r9
    shrq $24,%r9
    andq $0xff,%r9
    shlq $56,%r9
    orq %r9,%rax
    movq %rax,gdt_tss(%rip)
    shrq $32,%r8
    movq %r8,gdt_tss+8(%rip)
    leaq stack_top(%rip),%rax
    movq %rax,tss+4(%rip)
    movw $104,tss+102(%rip)
    movw $0x30,%ax
    ltr %ax
    movq $0x620000,fault_address(%rip)
    movq $5,fault_error(%rip)
    movq $(0x40000000+user_fault-user_code),fault_rip(%rip)
    movq $0x23,fault_cs(%rip)
    pushq $0x2b
    pushq $0x40002ff0
    pushq $2
    pushq $0x23
    pushq $0x40000000
    iretq
#else
    leaq pass_text(%rip),%rsi
    jmp pass
#endif
#if WA_CASE == 12 || WA_CASE == 13
guard_probe:
    movq (%rax),%rax
    jmp fail
#endif
#endif
page_fault:
    cli
    cld
    movq %cr2,%rax
    cmpq fault_address(%rip),%rax
    jne fail
    movq (%rsp),%rax
    cmpq fault_error(%rip),%rax
    jne fail
    movq 8(%rsp),%rax
    cmpq fault_rip(%rip),%rax
    jne fail
    movq 16(%rsp),%rax
    cmpq fault_cs(%rip),%rax
    jne fail
    movq %cr3,%rax
    leaq tables(%rip),%r8
    cmpq %r8,%rax
    jne fail
    leaq fault_text(%rip),%rsi
pass:
    lodsb
    testb %al,%al
    jz success_exit
    outb %al,$0xe9
    jmp pass
success_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp success_exit
fail:
    leaq fail_text(%rip),%rsi
11: lodsb
    testb %al,%al
    jz failure_exit
    outb %al,$0xe9
    jmp 11b
failure_exit:
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp failure_exit
user_code:
    movabsq $0x620000,%rax
user_fault:
    movq (%rax),%rax
    ud2
user_code_end:
.section .rodata,"a"
pass_text: .asciz "WA:PASS\n"
refused_text: .asciz "WA:REFUSE\n"
fault_text: .asciz "WA:FAULT\n"
fail_text: .asciz "WA:FAIL\n"
.align 8
gdt_pointer: .word 63
    .long gdt
idt_pointer: .word 4095
    .quad idt
.section .data,"aw"
.align 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0x00affa000000ffff,0x00cff2000000ffff
gdt_tss: .quad 0,0
fault_address: .quad 0
fault_error: .quad -1
fault_rip: .quad 0
fault_cs: .quad 0x18
.section .bss,"aw",@nobits
.balign 4096
.global tables,before_tables,candidate_tables,live_before,resident_end,stack_top
tables: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
low_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
before_tables: .skip 24576
candidate_tables: .skip 24576
live_before: .skip 24576
before_copy: .skip 24576
candidate_copy: .skip 24576
idt: .skip 4096
tss: .skip 104
.balign 16
stack_bottom: .skip 65536
stack_top:
.balign 4096
resident_end:
.section .note.GNU-stack,"",@progbits
