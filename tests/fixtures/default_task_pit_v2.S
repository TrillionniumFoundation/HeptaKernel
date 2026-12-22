/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed BSP transport; native HIA owns IRQ capture/return and task selection.
 */
#ifndef PIT_ROUNDS
#define PIT_ROUNDS 8
#endif
#ifndef PIT_FLAGS
#define PIT_FLAGS 0x202
#endif
#ifndef PIT_USER_RSP
#define PIT_USER_RSP 0x40002ff3
#endif
#ifndef PIT_BYPASS_ROOT_SWITCH
#define PIT_BYPASS_ROOT_SWITCH 0
#endif
#ifndef PIT_RETURN_ORIGINAL_FRAME
#define PIT_RETURN_ORIGINAL_FRAME 0
#endif
#if PIT_ROUNDS < 2 || PIT_ROUNDS > 32
#error PIT_ROUNDS must be in 2..32
#endif
.set USER_CODE,0x40000000
.set USER_STACK_TOP,0x40003000
.set USER_DATA,0x40004000
.set GUARD,0xa5a5a5a5a5a5a5a5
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
    movl $pdpt0,%eax
    orl $7,%eax
    movl %eax,pml40
    movl $pdpt1,%eax
    orl $7,%eax
    movl %eax,pml41
    movl $kernel_pd,%eax
    orl $3,%eax
    movl %eax,pdpt0
    movl %eax,pdpt1
    movl $user_pd0,%eax
    orl $7,%eax
    movl %eax,pdpt0+8
    movl $user_pd1,%eax
    orl $7,%eax
    movl %eax,pdpt1+8
    movl $user_pt0,%eax
    orl $7,%eax
    movl %eax,user_pd0
    movl $user_pt1,%eax
    orl $7,%eax
    movl %eax,user_pd1
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt0
    movl %eax,user_pt1
    movl $user_stack0,%eax
    orl $7,%eax
    movl %eax,user_pt0+16
    movl $0x80000000,user_pt0+20
    movl $user_stack1,%eax
    orl $7,%eax
    movl %eax,user_pt1+16
    movl $0x80000000,user_pt1+20
    movl $user_data0,%eax
    orl $7,%eax
    movl %eax,user_pt0+32
    movl $0x80000000,user_pt0+36
    movl $user_data1,%eax
    orl $7,%eax
    movl %eax,user_pt1+32
    movl $0x80000000,user_pt1+36
    movl %cr4,%eax
    andl $~0x10000,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml40,%eax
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
    xorl %eax,%eax
    movw %ax,%fs
    movw %ax,%gs
    leaq boot_top(%rip),%rsp
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
    leaq handler_bad(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  call write_gate
    addq $16,%rdi
    loop 1b
    leaq native_irq_switch(%rip),%rax
    leaq idt+32*16(%rip),%rdi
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
    leaq guard_addresses(%rip),%rsi
    movl $8,%ecx
    movabsq $GUARD,%rdx
1:  lodsq
    movq %rdx,(%rax)
    loop 1b
    movq $USER_CODE+(user_spin-user_page),user_data0(%rip)
    movq $USER_CODE+(user_spin-user_page),user_data1(%rip)
    leaq irq_callback(%rip),%rax
    movq %rax,gs_descriptor+16(%rip)
    leaq metadata(%rip),%rax
    movq %rax,gs_descriptor+24(%rip)
    movl $0xc0000100,%ecx
    xorl %eax,%eax
    xorl %edx,%edx
    wrmsr
    movl $0xc0000101,%ecx
    wrmsr
    leaq gs_descriptor(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000102,%ecx
    wrmsr
    leaq task_config(%rip),%rdi
    movl $256,%esi
    leaq initial_frames(%rip),%rdx
    movl $320,%ecx
    leaq authority(%rip),%r8
    movl $1408,%r9d
    call native_default_task_init
    movq %rax,metadata+24(%rip)
    testq %rax,%rax
    jne fatal_owner
    call native_pic_init
    testq %rax,%rax
    jne fatal_owner
    movl $10000,%edi
    call native_pit_arm
    testq %rax,%rax
    jne fatal_owner
    leaq authority(%rip),%rdi
    movl $1408,%esi
    call native_default_task_selected_frame
    movq %rax,%rdi
    call native_enter_user
    jmp handler_bad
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
.global irq_callback
irq_callback:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,%r12
    leaq metadata(%rip),%rax
    cmpq %rax,%rsi
    jne handler_bad
    movq metadata+8(%rip),%rbx
    cmpq $PIT_ROUNDS,%rbx
    ja handler_bad
    movq %rbx,%r13
    shlq $11,%r13
    leaq irq_rows(%rip),%rax
    addq %rax,%r13
    movq %rbx,0(%r13)
    movq authority+24(%rip),%r14
    movq %r14,8(%r13)
    leaq 8(%rbp),%rcx
    movq %rcx,40(%r13)
    leaq 224(%r13),%rsi
    leaq tss(%rip),%rdx
    xorl %r8d,%r8d
    movw %fs,%r8w
    xorl %r9d,%r9d
    movw %gs,%r9w
    call native_irq_observe
    testq %rax,%rax
    jne fatal_owner
    movq %r12,%rsi
    leaq 64(%r13),%rdi
    movl $20,%ecx
    rep movsq
    leaq user_data0(%rip),%rsi
    testq %r14,%r14
    je 1f
    leaq user_data1(%rip),%rsi
1:  addq $16,%rsi
    leaq 1904(%r13),%rdi
    movl $18,%ecx
    rep movsq
    movq $0,-8(%rsi)
    movb $0x0b,%al
    outb %al,$0x20
    xorl %eax,%eax
    inb $0x20,%al
    movq %rax,48(%r13)
    cmpq $1,%rax
    jne handler_bad
    call native_pic_eoi
    movb $0x0b,%al
    outb %al,$0x20
    xorl %eax,%eax
    inb $0x20,%al
    movq %rax,56(%r13)
    testq %rax,%rax
    jne handler_bad
    cmpq $PIT_ROUNDS,%rbx
    je terminal_observation
    movq %r12,%rdi
    movl $160,%esi
    leaq 224(%r13),%rdx
    movl $112,%ecx
    leaq authority(%rip),%r8
    movl $1408,%r9d
    call native_default_task_pit_capture_v2
    movq %rax,16(%r13)
    cmpq $1,%rax
    ja fatal_owner
    movq %rax,%r15
    leaq authority(%rip),%rsi
    leaq 336(%r13),%rdi
    movl $176,%ecx
    rep movsq
    leaq authority(%rip),%rdi
    movl $1408,%esi
    call native_default_task_selected_frame
    movq %rax,24(%r13)
    movq %rax,%rsi
    leaq 1744(%r13),%rdi
    movl $20,%ecx
    rep movsq
    movq 240(%r13),%rdi
    movq %r15,%rax
    shlq $6,%rax
    leaq authority(%rip),%rdx
    movq 240(%rdx,%rax),%rsi
    movl $36,%edx
#if !PIT_BYPASS_ROOT_SWITCH
    call native_cr3_switch
    testq %rax,%rax
    jne fatal_owner
#endif
    movq %cr3,%rax
    movq %rax,32(%r13)
    leaq user_data0(%rip),%rdx
    testq %r15,%r15
    je 2f
    leaq user_data1(%rip),%rdx
2:  movq $USER_CODE+(user_probe-user_page),(%rdx)
    incq metadata+8(%rip)
    movl $10000,%edi
    call native_pit_arm
    testq %rax,%rax
    jne fatal_owner
#if PIT_RETURN_ORIGINAL_FRAME
    movq %r12,%rax
#else
    movq 24(%r13),%rax
#endif
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
terminal_observation:
    movq $-1,16(%r13)
    leaq authority(%rip),%rsi
    leaq 336(%r13),%rdi
    movl $176,%ecx
    rep movsq
    leaq authority(%rip),%rdi
    movl $1408,%esi
    call native_default_task_selected_frame
    movq %rax,24(%r13)
    movq %rax,%rsi
    leaq 1744(%r13),%rdi
    movl $20,%ecx
    rep movsq
    movq %cr3,%rax
    movq %rax,32(%r13)
    movq $1,metadata(%rip)
    movq %r14,metadata+40(%rip)
    movq %rax,metadata+48(%rip)
    jmp publish
fatal_owner:
    movq %rax,metadata+32(%rip)
    jmp publish
handler_bad:
    movq $0xbad,metadata+32(%rip)
publish:
    cli
    cld
    movq %rsp,metadata+56(%rip)
    leaq record_magic(%rip),%rsi
    movl $8,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $64,%ecx
    call emit_bytes
    leaq task_config(%rip),%rsi
    movl $256,%ecx
    call emit_bytes
    leaq initial_frames(%rip),%rsi
    movl $320,%ecx
    call emit_bytes
    leaq authority(%rip),%rsi
    movl $1408,%ecx
    call emit_bytes
    leaq gs_descriptor(%rip),%rsi
    movl $32,%ecx
    call emit_bytes
    leaq tss(%rip),%rsi
    movl $104,%ecx
    call emit_bytes
    leaq guard_addresses(%rip),%rdi
    movl $8,%ebx
1:  movq (%rdi),%rsi
    movl $8,%ecx
    call emit_bytes
    addq $8,%rdi
    decl %ebx
    jnz 1b
    leaq user_data0(%rip),%rsi
    movl $8192,%ecx
    call emit_bytes
    leaq user_stack0(%rip),%rsi
    movl $8192,%ecx
    call emit_bytes
    leaq page_tables(%rip),%rsi
    movl $36864,%ecx
    call emit_bytes
    leaq irq_rows(%rip),%rsi
    movl $(PIT_ROUNDS+1)*2048,%ecx
    call emit_bytes
    movl $0x10,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt
emit_bytes:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
.section .rodata,"a",@progbits
record_magic: .ascii "DPITV2\0\0"
.balign 8
gdt_ptr: .word 71
    .quad gdt
idt_ptr: .word 4095
    .quad idt
guard_addresses:
    .quad authority_guard_before,authority_guard_after
    .quad descriptor_guard_before,descriptor_guard_after
    .quad irq_guard_before,irq_guard_after
    .quad boot_guard_before,boot_guard_after
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
task_config:
    .quad 3544410161413375048,1,17,0x100000001,29,0x8000000000000001
    .quad pml40,pml41,USER_STACK_TOP,USER_STACK_TOP
    .quad USER_CODE+(user_probe-user_page),USER_CODE+(user_probe-user_page)
    .quad USER_DATA,USER_DATA+256,USER_CODE,USER_CODE+4096
    .quad authority,context0,context1,gs_descriptor
    .quad syscall_stack,syscall_top,irq_stack,irq_top,fault_stack,fault_top
    .quad tss,32,user_data0,user_data0,1,0
.macro initial tag
    .quad 0x1111000010101010+\tag,0x2222000020202020+\tag
    .quad 0x3333000030303030+\tag,0x4444000040404040+\tag
    .quad 0x5555000050505050+\tag,0x6666000060606060+\tag
    .quad 0x7777000070707070+\tag,0x8888000080808080+\tag
    .quad 0x9999000090909090+\tag,0xaaaa0000a0a0a0a0+\tag
    .quad 0xbbbb0000b0b0b0b0+\tag,0xcccc0000c0c0c0c0+\tag
    .quad 0xdddd0000d0d0d0d0+\tag,0xeeee0000e0e0e0e0+\tag
    .quad 0x8877665544332211+\tag
    .quad USER_CODE+(user_probe-user_page),0x43,PIT_FLAGS,PIT_USER_RSP,0x3b
.endm
.balign 16
initial_frames:
    initial 0
    initial 1
metadata: .quad 0,0,PIT_ROUNDS,0,0,0,0,0
.section .user,"ax",@progbits
.balign 4096
user_page:
user_probe:
    movq %r15,USER_DATA+16
    movq %r14,USER_DATA+24
    movq %r13,USER_DATA+32
    movq %r12,USER_DATA+40
    movq %r11,USER_DATA+48
    movq %r10,USER_DATA+56
    movq %r9,USER_DATA+64
    movq %r8,USER_DATA+72
    movq %rbp,USER_DATA+80
    movq %rdi,USER_DATA+88
    movq %rsi,USER_DATA+96
    movq %rdx,USER_DATA+104
    movq %rcx,USER_DATA+112
    movq %rbx,USER_DATA+120
    movq %rax,USER_DATA+128
    movq %rsp,USER_DATA+136
    pushfq
    popq USER_DATA+144
    movq $1,USER_DATA+152
    movq $USER_CODE+(user_spin-user_page),USER_DATA
user_spin:
    jmp *USER_DATA
    .fill 4096-(.-user_page),1,0xcc
.section .bss,"aw",@nobits
.balign 4096
page_tables:
pml40: .skip 4096
pml41: .skip 4096
pdpt0: .skip 4096
pdpt1: .skip 4096
kernel_pd: .skip 4096
user_pd0: .skip 4096
user_pd1: .skip 4096
user_pt0: .skip 4096
user_pt1: .skip 4096
idt: .skip 4096
user_data0: .skip 4096
user_data1: .skip 4096
user_stack0: .skip 4096
user_stack1: .skip 4096
context0: .skip 122880
context1: .skip 122880
.balign 16
tss: .skip 104
.balign 16
    .skip 8
boot_guard_before: .skip 8
boot_stack: .skip 65536
boot_top:
boot_guard_after: .skip 8
.balign 16
fault_stack: .skip 16384
fault_top:
.balign 16
    .skip 8
irq_guard_before: .skip 8
irq_stack: .skip 262144
irq_top:
irq_guard_after: .skip 8
.balign 16
syscall_stack: .skip 262144
syscall_top:
.balign 16
    .skip 8
descriptor_guard_before: .skip 8
gs_descriptor: .skip 32
descriptor_guard_after: .skip 8
.balign 16
    .skip 8
authority_guard_before: .skip 8
authority: .skip 1408
authority_guard_after: .skip 8
.balign 16
irq_rows: .skip (PIT_ROUNDS+1)*2048
