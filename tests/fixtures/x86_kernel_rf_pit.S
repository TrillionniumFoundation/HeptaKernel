/* SPDX-License-Identifier: GPL-2.0-only
 * Independent boot and observation fixture. Vector 0x20 points directly to
 * the native HIA IRQ entry; no assembly IRQ capture or IRET fallback exists.
 * Only the final diagnostic exception is captured by this observer.
 */
#ifndef PIT_QUOTA
#define PIT_QUOTA 3
#endif
#ifndef PIT_DIVISOR
#define PIT_DIVISOR 32768
#endif
#ifndef PIT_STATE_QUOTA
#define PIT_STATE_QUOTA PIT_QUOTA
#endif
#ifndef PIT_STATE_COUNT
#define PIT_STATE_COUNT 0
#endif
#ifndef PIT_STATE_DIVISOR
#define PIT_STATE_DIVISOR PIT_DIVISOR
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
    leaq handler_gp(%rip),%rax
    leaq idt+13*16(%rip),%rdi
    call write_gate
    leaq handler_pf(%rip),%rax
    leaq idt+14*16(%rip),%rdi
    call write_gate
    leaq native_kernel_rf_irq(%rip),%rax
    leaq idt+32*16(%rip),%rdi
    call write_gate
    leaq idt_ptr(%rip),%rdi
    call native_idt_activate
    testq %rax,%rax
    jnz handler_bad
    sidt observed_idt(%rip)
    cmpw $4095,observed_idt(%rip)
    jne handler_bad
    leaq idt(%rip),%rax
    cmpq %rax,observed_idt+2(%rip)
    jne handler_bad
    leaq dispatcher_state+64(%rip),%rdi
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movl $160,%ecx
    rep stosq
    movabsq $0x1122334455667788,%rax
    movq %rax,state_guard_lo(%rip)
    movabsq $0x8877665544332211,%rax
    movq %rax,state_guard_hi(%rip)
    movabsq $0x13579bdf2468ace0,%rax
    movq %rax,dispatcher_state+24(%rip)
    movabsq $0xfedcba9876543210,%rax
    movq %rax,dispatcher_state+56(%rip)
    leaq native_pic_irq0_dispatch(%rip),%rax
    movq %rax,dispatcher_state(%rip)
    movabsq $PIT_STATE_QUOTA,%rax
    movq %rax,dispatcher_state+8(%rip)
    movabsq $PIT_STATE_COUNT,%rax
    movq %rax,dispatcher_state+16(%rip)
    movabsq $PIT_STATE_DIVISOR,%rax
    movq %rax,dispatcher_state+32(%rip)
    leaq dispatcher_state(%rip),%rsi
    leaq initial_header(%rip),%rdi
    movl $8,%ecx
    rep movsq
    leaq dispatcher_state(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr
    call native_pic_init
    testq %rax,%rax
    jnz handler_bad
    inb $0x21,%al
    cmpb $0xfe,%al
    jne handler_bad
    inb $0xa1,%al
    cmpb $0xff,%al
    jne handler_bad
#ifndef PIT_SOFTWARE_ONLY
    movl $PIT_DIVISOR,%edi
    call native_pit_arm
    testq %rax,%rax
    jnz handler_bad
#endif
    movq $1000000,watchdog(%rip)
    leaq task_top(%rip),%rsp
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
#ifdef PIT_SOFTWARE_ONLY
software_invoke:
    int $0x20
software_returned:
    ud2
#else
    sti
task_loop:
    incq progress(%rip)
#ifndef PIT_EXPECT_REFUSAL
    cmpq $PIT_QUOTA,dispatcher_state+16(%rip)
    jae completed
#endif
    decq watchdog(%rip)
    jz watchdog_expired
    pause
    jmp task_loop
task_end:
completed:
    cli
completion_fault:
    ud2
watchdog_expired:
    cli
watchdog_fault:
    ud2
#endif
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
handler_gp:
    pushq $13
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
    leaq final_frame(%rip),%rdi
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
    movb $0x0b,%al
    outb %al,$0x20
    inb $0x20,%al
    movzbl %al,%eax
    movq %rax,metadata+24(%rip)
    leaq task_top-160(%rip),%rsi
    leaq raw_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
    leaq magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $32,%ecx
    call emit_bytes
    leaq initial_header(%rip),%rsi
    movl $64,%ecx
    call emit_bytes
    leaq state_guard_lo(%rip),%rsi
    movl $1376,%ecx
    call emit_bytes
    leaq final_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq raw_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq progress(%rip),%rsi
    movl $16,%ecx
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
magic: .ascii "KP01T"
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr: .word 31
    .quad gdt
.balign 16
idt_ptr: .word 4095
    .quad idt
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.balign 16
boot_stack: .skip 16384
boot_top:
task_stack: .skip 32768
task_top:
state_guard_lo: .skip 16
dispatcher_state: .skip 1344
state_guard_hi: .skip 16
initial_header: .skip 64
final_frame: .skip 160
raw_frame: .skip 160
metadata: .skip 32
progress: .skip 8
watchdog: .skip 8
observed_idt: .skip 16
.section .note.GNU-stack,"",@progbits
