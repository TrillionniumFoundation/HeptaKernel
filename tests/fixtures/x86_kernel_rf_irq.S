/* SPDX-License-Identifier: GPL-2.0-only
 * Independent CPL0 raw-entry contract observer. These cases deliberately
 * construct the five hardware-frame words; real external delivery is tested
 * separately by net_irq_observer.S. Capture/dispatch/return uses the native
 * entry directly. This observer has no IRET or SYSRET instruction.
 */
#ifndef KR_FLAGS
#define KR_FLAGS 0x202
#endif
#ifndef KR_FRAME_SHIFT
#define KR_FRAME_SHIFT 0
#endif
#ifndef KR_CALLER_CS
#define KR_CALLER_CS 0x18
#endif
#ifndef KR_CALLER_SS
#define KR_CALLER_SS 0x10
#endif
#ifndef KR_CALLER_FLAGS
#define KR_CALLER_FLAGS 2
#endif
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
    orl $3,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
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
    leaq handler_db(%rip),%rax
    leaq idt+1*16(%rip),%rdi
    call write_gate
    leaq handler_pf(%rip),%rax
    leaq idt+14*16(%rip),%rdi
    call write_gate
    lidt idt_ptr(%rip)
    leaq canaries(%rip),%rsi
    leaq live_frame(%rip),%rdi
    movl $15,%ecx
    rep movsq
    leaq resumed(%rip),%rax
    movq %rax,live_frame+120(%rip)
    movq $0x18,live_frame+128(%rip)
    movq $KR_FLAGS,live_frame+136(%rip)
    leaq return_top(%rip),%rax
    movq %rax,live_frame+144(%rip)
    movq $0x10,live_frame+152(%rip)
#ifdef KR_PRE_FIELD
    movabsq $KR_PRE_VALUE,%rax
    movq %rax,live_frame+KR_PRE_FIELD(%rip)
#endif
    leaq live_frame(%rip),%rsi
    leaq original_shadow(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq live_frame(%rip),%rsi
    leaq selected_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
#ifdef KR_SELECTED
    /* A distinct complete task frame proves selection, not just identity. */
    movabsq $0x9988776655443322,%rax
    movq %rax,selected_frame+112(%rip)
    leaq selected_resumed(%rip),%rax
    movq %rax,selected_frame+120(%rip)
    leaq selected_top(%rip),%rax
    movq %rax,selected_frame+144(%rip)
#endif
#ifdef KR_POST_FIELD
    movabsq $KR_POST_VALUE,%rax
    movq %rax,selected_frame+KR_POST_FIELD(%rip)
#endif
    leaq selected_frame(%rip),%rsi
    leaq selected_shadow(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq dispatch(%rip),%rax
#ifdef KR_CALLBACK
    movabsq $KR_CALLBACK,%rax
#endif
    movq %rax,descriptor(%rip)
    leaq descriptor(%rip),%rax
#ifdef KR_DESCRIPTOR
    movabsq $KR_DESCRIPTOR,%rax
#endif
#ifdef KR_DESCRIPTOR_DELTA
    addq $KR_DESCRIPTOR_DELTA,%rax
#endif
    movq %rax,metadata+48(%rip)
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr
    leaq live_frame(%rip),%rax
    movq %rax,metadata+32(%rip)
    leaq selected_frame(%rip),%rax
    movq %rax,metadata+40(%rip)
#ifdef KR_BREAKPOINT
    leaq resumed(%rip),%rax
    movq %rax,%dr0
    movq $0x401,%rax
    movq %rax,%dr7
#endif
    movw $KR_CALLER_SS,%ax
    movw %ax,%ss
#if KR_CALLER_CS != 0x18
    pushq $KR_CALLER_CS
    leaq invoke(%rip),%rax
    pushq %rax
    lretq
#endif
invoke:
    pushq $KR_CALLER_FLAGS
    popfq
    leaq live_frame+120(%rip),%rsp
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movabsq $0x5555000050505050,%r11
    movabsq $0x6666000060606060,%r10
    movabsq $0x7777000070707070,%r9
    movabsq $0x8888000080808080,%r8
    movabsq $0x9999000090909090,%rbp
    movabsq $0xaaaa0000a0a0a0a0,%rdi
    movabsq $0xbbbb0000b0b0b0b0,%rsi
    movabsq $0xcccc0000c0c0c0c0,%rdx
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    movabsq $0x8877665544332211,%rax
    jmp native_kernel_rf_irq
resumed:
    nop
completed:
    ud2
selected_resumed:
    nop
selected_completed:
    ud2

/* Independent callback observer. It never restores a frame or executes IRET. */
dispatch:
    movq %rdi,%r8
    incq metadata+24(%rip)
    pushfq
    popq %rax
    andq $0x400,%rax
    movq %rax,metadata+56(%rip)
    movq %rdi,%rsi
    leaq callback_original(%rip),%rdi
    movl $20,%ecx
    rep movsq
    movq %r8,%rax
#ifdef KR_SELECTED
    leaq selected_frame(%rip),%rax
#endif
#ifdef KR_POST_POINTER
    movabsq $KR_POST_POINTER,%rax
#endif
#ifdef KR_POST_POINTER_DELTA
    addq $KR_POST_POINTER_DELTA,%rax
#endif
#ifdef KR_POST_SS
    movw $KR_POST_SS,%dx
    movw %dx,%ss
#endif
#ifdef KR_POST_CS
    pushq $KR_POST_CS
    leaq dispatch_return(%rip),%rdx
    pushq %rdx
    lretq
#endif
dispatch_return:
#ifdef KR_POST_IF
    sti
#endif
    ret
write_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movw $0x8e00,4(%rdi)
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
    jmp capture
handler_db:
    pushq $0
    pushq $1
    jmp capture
handler_pf:
    pushq $14
capture:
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
    leaq captured(%rip),%rdi
    movl $15,%ecx
    rep movsq
    addq $16,%rsi
    movl $5,%ecx
    rep movsq
    movq 120(%rbp),%rax
    movq %rax,metadata(%rip)
    movq 128(%rbp),%rax
    movq %rax,metadata+8(%rip)
    movq %cr2,%rax
    movq %rax,metadata+16(%rip)
    leaq magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $64,%ecx
    call emit_bytes
    leaq live_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq original_shadow(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq selected_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq selected_shadow(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq captured(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq callback_original(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    movb $'T',%al
    outb %al,$0xe9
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
magic: .ascii "KR01T"
.balign 8
canaries:
    .quad 0x1111000010101010,0x2222000020202020,0x3333000030303030
    .quad 0x4444000040404040,0x5555000050505050,0x6666000060606060
    .quad 0x7777000070707070,0x8888000080808080,0x9999000090909090
    .quad 0xaaaa0000a0a0a0a0,0xbbbb0000b0b0b0b0,0xcccc0000c0c0c0c0
    .quad 0xdddd0000d0d0d0d0,0xeeee0000e0e0e0e0,0x8877665544332211
gdt_ptr: .word 55
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.balign 16
boot_stack: .skip 16384
boot_top:
return_stack: .skip 16384
return_top:
selected_stack: .skip 16384
selected_top:
capture_stack: .skip 16384
    .skip KR_FRAME_SHIFT
live_frame: .skip 160
.balign 16
original_shadow: .skip 160
selected_frame: .skip 160
selected_shadow: .skip 160
captured: .skip 160
callback_original: .skip 160
metadata: .skip 64
descriptor: .skip 16
.section .note.GNU-stack,"",@progbits
