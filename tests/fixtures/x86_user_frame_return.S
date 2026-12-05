/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot transport and independent integer-frame observer.
 * The only transition to CPL3 is the original compiled HIA terminal.
 * An absent user page plus an execution breakpoint makes saved RF observable:
 * the resumed store must bypass that breakpoint once and really complete.
 */
#ifndef UF_FLAGS
#define UF_FLAGS 0x202
#endif
#ifndef UF_RSP_DELTA
#define UF_RSP_DELTA 0
#endif
#ifndef UF_CALLER_CS
#define UF_CALLER_CS 0x18
#endif
#ifndef UF_CALLER_SS
#define UF_CALLER_SS 0x10
#endif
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
    jne fail32
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $kernel_top,%esp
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
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+16
    movl $0x80000000,user_pt+20
    movl %cr4,%eax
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
fail32:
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
    leaq kernel_top(%rip),%rsp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    /* Make an independently usable second long-mode code selector after
     * the 32-bit bootstrap; actual SYSCALL CS=8 is covered by its caller. */
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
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
    leaq trap_top(%rip),%rax
    movq %rax,tss+4(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    leaq canaries(%rip),%rsi
    leaq live_frame(%rip),%rdi
    movl $15,%ecx
    rep movsq
    movq $USER_BASE,live_frame+120(%rip)
    movq $0x43,live_frame+128(%rip)
    movq $UF_FLAGS,live_frame+136(%rip)
    movq $USER_STACK+UF_RSP_DELTA,live_frame+144(%rip)
    movq $0x3b,live_frame+152(%rip)
    movabsq $0xfedcba9876543210,%rax
    movq %rax,frame_before(%rip)
    movq %rax,frame_after(%rip)
#ifdef UF_FIELD_OFFSET
    movabsq $UF_FIELD_VALUE,%rax
    movq %rax,live_frame+UF_FIELD_OFFSET(%rip)
#endif
    call snapshot
    movw $UF_CALLER_SS,%ax
    movw %ax,%ss
#if UF_CALLER_CS != 0x18
    pushq $UF_CALLER_CS
    leaq invoke(%rip),%rax
    pushq %rax
    lretq
#endif
invoke:
    leaq live_frame(%rip),%rdi
#ifdef UF_POINTER
    movabsq $UF_POINTER,%rdi
#endif
#ifdef UF_POINTER_DELTA
    addq $UF_POINTER_DELTA,%rdi
#endif
    movq %rdi,metadata+48(%rip)
#ifdef UF_CALLER_IF
    sti
#endif
    call native_restore_user_frame
    jmp failure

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
snapshot:
    leaq live_frame(%rip),%rsi
    leaq shadow_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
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
    leaq captured_frame(%rip),%rdi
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
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,metadata+24(%rip)
    movw %ss,%ax
    movq %rax,metadata+32(%rip)
    /* Record hardware state before interpreting any success condition. */
    call emit_record
    leaq live_frame(%rip),%rsi
    leaq shadow_frame(%rip),%rdi
    movl $20,%ecx
    repe cmpsq
    jne failure
    movabsq $0xfedcba9876543210,%rax
    cmpq %rax,frame_before(%rip)
    jne failure
    cmpq %rax,frame_after(%rip)
    jne failure
#ifdef UF_EXPECT_GUARD
    cmpq $6,metadata(%rip)
    jne failure
    cmpq $UF_CALLER_CS,captured_frame+128(%rip)
    jne failure
    leaq native_restore_user_frame+UF_TRAP_DELTA(%rip),%rax
    cmpq %rax,captured_frame+120(%rip)
    jne failure
    movb $'G',%al
    outb %al,$0xe9
    movl $0x11,%eax
    outl %eax,$0xf4
    jmp halt
#else
    cmpq $0x43,captured_frame+128(%rip)
    jne failure
    cmpq $0x3b,captured_frame+152(%rip)
    jne failure
    movq live_frame+144(%rip),%rax
    cmpq %rax,captured_frame+144(%rip)
    jne failure
    leaq live_frame(%rip),%rsi
    leaq captured_frame(%rip),%rdi
    movl $15,%ecx
    repe cmpsq
    jne failure
    movq captured_frame+136(%rip),%rax
    xorq live_frame+136(%rip),%rax
    andq $~0x10000,%rax
    jne failure
#ifdef UF_FAULT
    cmpq $14,metadata(%rip)
    je fault_return
    cmpq $1,metadata+40(%rip)
    jne failure
    cmpq $6,metadata(%rip)
    jne failure
    movq live_frame+112(%rip),%rax
    cmpq %rax,fault_page(%rip)
    jne failure
#elif (UF_FLAGS & 0x100)
    cmpq $1,metadata(%rip)
    jne failure
#else
    cmpq $6,metadata(%rip)
    jne failure
#endif
    movq $USER_BASE+(user_done-user_page),%rax
    cmpq %rax,captured_frame+120(%rip)
    jne failure
    movb $'P',%al
    outb %al,$0xe9
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
#endif

fault_return:
    cmpq $0,metadata+40(%rip)
    jne failure
    cmpq $6,metadata+8(%rip)
    jne failure
    cmpq $USER_DATA,metadata+16(%rip)
    jne failure
    cmpq $USER_BASE,captured_frame+120(%rip)
    jne failure
    testq $0x10000,captured_frame+136(%rip)
    jz failure
    incq metadata+40(%rip)
    leaq captured_frame(%rip),%rsi
    leaq live_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
#ifdef UF_DROP_PF_RF
    /* Deliberately wrong test input: the unchanged native terminal must
     * now hit the newly installed execution breakpoint on resumption. */
    andq $~0x10000,live_frame+136(%rip)
#endif
    call snapshot
    leaq fault_page(%rip),%rax
    orq $7,%rax
    movabsq $0x8000000000000000,%rdx
    orq %rdx,%rax
    movq %rax,user_pt+8(%rip)
    movq $USER_DATA,%rax
    invlpg (%rax)
    /* Breakpoint is installed only after the real #PF. Preserved RF must
     * suppress it for the resumed faulting store; clearing RF gives #DB. */
    movq $USER_BASE,%rax
    movq %rax,%dr0
    movq $0x401,%rax
    movq %rax,%dr7
#ifdef UF_FORCE_SS10
    movw $0x10,%ax
    movw %ax,%ss
#endif
    leaq live_frame(%rip),%rdi
    movq %rdi,metadata+48(%rip)
    call native_restore_user_frame
    jmp failure

emit_record:
    leaq record_magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $64,%ecx
    call emit_bytes
    leaq live_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq shadow_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq captured_frame(%rip),%rsi
    movl $160,%ecx
emit_bytes:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
handler_bad:
failure:
    movb $'F',%al
    outb %al,$0xe9
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt

.section .rodata,"a",@progbits
record_magic: .ascii "UF01T"
.balign 8
canaries:
    .quad 0x1111000010101010,0x2222000020202020,0x3333000030303030
    .quad 0x4444000040404040,0x5555000050505050,0x6666000060606060
    .quad 0x7777000070707070,0x8888000080808080,0x9999000090909090
    .quad 0xaaaa0000a0a0a0a0,0xbbbb0000b0b0b0b0,0xcccc0000c0c0c0c0
    .quad 0xdddd0000d0d0d0d0,0xeeee0000e0e0e0e0,0x8877665544332211
gdt_ptr: .word 87
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
    .quad 0x00af9a000000ffff,0x00cf92000000ffff
.section .user,"ax",@progbits
.balign 4096
user_page:
#ifdef UF_FAULT
    movq %rax,USER_DATA
#else
    nop
#endif
user_done:
    ud2
    .fill 4096-(.-user_page),1,0xcc
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
user_stack: .skip 4096
fault_page: .skip 4096
.balign 16
tss: .skip 104
.balign 16
kernel_stack: .skip 16384
kernel_top:
trap_stack: .skip 16384
trap_top:
.balign 16
    .skip 8
frame_before: .skip 8
live_frame: .skip 160
frame_after: .skip 8
.balign 16
shadow_frame: .skip 160
captured_frame: .skip 160
metadata: .skip 64
