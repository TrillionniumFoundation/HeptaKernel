/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA bootstrap and final observation only. IDT[14] points directly at
 * the queried native HIA recovery entry. No assembly PF/copy/IRET fallback.
 */
#ifndef UC_DIRECTION
#define UC_DIRECTION 0
#endif
#ifndef UC_OFFSET
#define UC_OFFSET 128
#endif
#ifndef UC_COUNT
#define UC_COUNT 64
#endif
#ifndef UC_SECOND_PTE
#define UC_SECOND_PTE 0
#endif
.set USER_BASE,0x600000
.set UNMAPPED_KERNEL,0x80000000
.macro DUMP name,size
    leaq \name(%rip),%rsi
    movl $\size,%ecx
    call emit_bytes
.endm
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
    movl $kernel_pd,%eax
    orl $7,%eax
    movl %eax,pdpt
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,kernel_pd+3*8
    movl $user_first,%eax
    orl $7,%eax
    movl %eax,user_pt
    movl $0x80000000,user_pt+4
#if UC_SECOND_PTE
    movl $user_second,%eax
    orl $UC_SECOND_PTE,%eax
    movl %eax,user_pt+8
    movl $0x80000000,user_pt+12
#endif
    movl %cr4,%eax
    andl $~0x211000,%eax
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
    leaq handler_bad(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  call write_gate
    addq $16,%rdi
    loop 1b
    leaq handler_ud(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    call write_gate
    leaq handler_gp(%rip),%rax
    leaq idt+13*16(%rip),%rdi
    call write_gate
    leaq handler_df(%rip),%rax
    leaq idt+8*16(%rip),%rdi
    call write_gate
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
    leaq fault_top(%rip),%rax
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    lidt idt_ptr(%rip)
    xorl %edi,%edi
    xorl %esi,%esi
    xorl %edx,%edx
    movl $2,%ecx
    call native_usercopy
    movq %rax,metadata+64(%rip)
    leaq idt+14*16(%rip),%rdi
    call write_gate
    movb $0,idt+14*16+4(%rip)
    leaq gs_marker(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr
    leaq kgs_marker(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000102,%ecx
    wrmsr
    /* Initialize disjoint physical buffers, never the aliased user mapping. */
    leaq user_first(%rip),%rdi
    movl $8192,%ecx
    movb $7,%al
1:  movb %al,(%rdi)
    addb $19,%al
    incq %rdi
    loop 1b
    leaq kernel_first(%rip),%rdi
    movl $8192,%ecx
    movb $0xa5,%al
    rep stosb
    movabsq $0x1111222233334444,%rax
    movq %rax,boot_guard(%rip)
    movq %rax,boot_end_guard(%rip)
    movq %rax,fault_guard(%rip)
    movq %rax,fault_end_guard(%rip)
    movq %rax,user_guard(%rip)
    movq %rax,user_end_guard(%rip)
    movq %rax,kernel_guard(%rip)
    movq %rax,kernel_end_guard(%rip)
#ifdef UC_STACK_SKEW
    subq $UC_STACK_SKEW,%rsp
#endif
    movq %rsp,metadata+32(%rip)
    movq $(USER_BASE+UC_OFFSET),%rdi
#ifdef UC_USER_NUMERIC
    movabsq $UC_USER_NUMERIC,%rdi
#endif
    leaq kernel_first+128(%rip),%rsi
#ifdef UC_KERNEL_BAD
    movq $UNMAPPED_KERNEL,%rsi
#endif
#ifdef UC_KERNEL_ALIAS
    movq $(USER_BASE+256),%rsi
#endif
    movq $UC_COUNT,%rdx
    movq $UC_DIRECTION,%rcx
    movabsq $0x1515151515151515,%r15
    movabsq $0x1414141414141414,%r14
    movabsq $0x1313131313131313,%r13
    movabsq $0x1212121212121212,%r12
    movabsq $0xbebebebebebebebe,%rbp
    movabsq $0xbcbcbcbcbcbcbcbc,%rbx
    movabsq $0x1111111111111111,%r11
    movabsq $0x1010101010101010,%r10
    movabsq $0x9999999999999999,%r9
    movabsq $0x8888888888888888,%r8
#ifdef UC_DF_SET
    std
#endif
#ifdef UC_IF_ENABLED
    sti
#endif
#ifdef UC_UNRELATED
unrelated_fault:
    movq UNMAPPED_KERNEL,%rax
#elif defined(UC_UNRELATED_USER)
    xorl %r8d,%r8d
unrelated_user_fault:
    movzbl (%rdi),%eax
#else
    call native_usercopy
#endif
returned:
    movq %r15,observed_regs(%rip)
    movq %r14,observed_regs+8(%rip)
    movq %r13,observed_regs+16(%rip)
    movq %r12,observed_regs+24(%rip)
    movq %r11,observed_regs+32(%rip)
    movq %r10,observed_regs+40(%rip)
    movq %r9,observed_regs+48(%rip)
    movq %r8,observed_regs+56(%rip)
    movq %rbp,observed_regs+64(%rip)
    movq %rdi,observed_regs+72(%rip)
    movq %rsi,observed_regs+80(%rip)
    movq %rdx,observed_regs+88(%rip)
    movq %rcx,observed_regs+96(%rip)
    movq %rbx,observed_regs+104(%rip)
    movq %rax,observed_regs+112(%rip)
    movq %rsp,observed_regs+120(%rip)
    movq %rax,metadata+24(%rip)
    pushfq
    popq %rax
    movq %rax,metadata+40(%rip)
#ifdef UC_RETRY
    /* A completed recovery must not affect a later ordinary copy. */
    movq $(USER_BASE+256),%rdi
    leaq kernel_first+384(%rip),%rsi
    movq $32,%rdx
    movq $UC_DIRECTION,%rcx
    call native_usercopy
    movq %r15,metadata+128(%rip)
    movq %r14,metadata+136(%rip)
    movq %r13,metadata+144(%rip)
    movq %r12,metadata+152(%rip)
    movq %r11,metadata+160(%rip)
    movq %r10,metadata+168(%rip)
    movq %r9,metadata+176(%rip)
    movq %r8,metadata+184(%rip)
    movq %rbp,metadata+192(%rip)
    movq %rdi,metadata+200(%rip)
    movq %rsi,metadata+208(%rip)
    movq %rdx,metadata+216(%rip)
    movq %rcx,metadata+224(%rip)
    movq %rbx,metadata+232(%rip)
    movq %rax,metadata+240(%rip)
    movq %rsp,metadata+248(%rip)
#endif
    jmp emit_observations
write_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $1,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret
handler_ud:
    pushq $0
    pushq $6
    jmp observe_terminal
handler_gp:
    pushq $13
    jmp observe_terminal
handler_df:
    pushq $8
observe_terminal:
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
    movq %rsp,%rbp
    movq %rsp,%rsi
    leaq terminal_frame(%rip),%rdi
    movl $15,%ecx
    rep movsq
    addq $16,%rsi
    movl $5,%ecx
    rep movsq
    movq 120(%rbp),%rax
    movq %rax,metadata(%rip)
    movq 128(%rbp),%rax
    movq %rax,metadata+8(%rip)
emit_observations:
    cli
    cld
    movq %cr2,%rax
    movq %rax,metadata+16(%rip)
    movq %cr0,%rax
    movq %rax,metadata+72(%rip)
    movq %cr3,%rax
    movq %rax,metadata+80(%rip)
    movq %cr4,%rax
    movq %rax,metadata+88(%rip)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+48(%rip)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+56(%rip)
    movq user_pt(%rip),%rax
    movq %rax,metadata+96(%rip)
    movq user_pt+8(%rip),%rax
    movq %rax,metadata+104(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,metadata+112(%rip)
    movw %ss,%ax
    movq %rax,metadata+120(%rip)
    DUMP record_magic,5
    DUMP metadata,256
    DUMP observed_regs,128
    DUMP terminal_frame,160
    DUMP user_first,8192
    DUMP kernel_first,8192
    DUMP boot_guard,8
    DUMP boot_end_guard,8
    DUMP fault_guard,8
    DUMP fault_end_guard,8
    DUMP user_guard,8
    DUMP user_end_guard,8
    DUMP kernel_guard,8
    DUMP kernel_end_guard,8
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
emit_bytes:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
handler_bad:
    movb $'F',%al
    outb %al,$0xe9
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt
.section .rodata,"a",@progbits
record_magic: .ascii "UCP01"
.balign 8
gdt_ptr: .word 47
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,0,0
gs_marker: .quad 0xfeedface12345678
kgs_marker: .quad 0x1122334455667788
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
.balign 16
tss: .skip 104
.balign 16
boot_guard: .skip 8
.balign 16
boot_stack: .skip 16384
boot_top:
boot_end_guard: .skip 8
.balign 16
fault_guard: .skip 8
.balign 16
fault_stack: .skip 16384
fault_top:
fault_end_guard: .skip 8
.balign 4096
user_guard: .skip 8
.balign 4096
user_first: .skip 4096
user_second: .skip 4096
user_end_guard: .skip 8
.balign 4096
kernel_guard: .skip 8
.balign 4096
kernel_first: .skip 4096
kernel_second: .skip 4096
kernel_end_guard: .skip 8
.balign 16
metadata: .skip 256
observed_regs: .skip 128
terminal_frame: .skip 160
.section .note.GNU-stack,"",@progbits
