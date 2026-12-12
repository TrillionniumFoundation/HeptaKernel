/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only mode entry, resident fixture roots, and complete observations. */
#include "case.inc"
.section .multiboot,"a"
.align 4
.long 0x1badb002, 3, -(0x1badb002 + 3)
.section .text,"ax"
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002, %eax
    jne abort32
    lgdt gdt_pointer
    ljmp $0x08, $protected32
protected32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $stack_top, %esp
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl $0x200000, %eax
    movl %eax, %cr3
    movl $0xc0000080, %ecx
    rdmsr
    orl $0x900, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80010000, %eax
    movl %eax, %cr0
    ljmp $0x18, $long64
abort32:
    movw $0xf4, %dx
    movb $0x12, %al
    outb %al, %dx
1:  hlt
    jmp 1b
.code64
long64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq $stack_top, %rsp
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    leaq physical_initializers(%rip), %r12
    movq $PHYSICAL_COUNT, %r13
2:  testq %r13, %r13
    jz 3f
    movq 0(%r12), %rdi
    movq 8(%r12), %rcx
    movq 16(%r12), %rsi
    rep movsb
    addq $24, %r12
    decq %r13
    jmp 2b
3:  leaq stream_header(%rip), %rdi
    movq $16, %rcx
    call out_buffer
    call dump_roots
    movq %cr3, %rax
    movq %rax, observed+16(%rip)
    movabsq $0x1032547698badcfe, %rbx
    movabsq $0x0123456789abcdef, %rbp
    movabsq $0xfedcba9876543210, %r12
    movabsq $0x8877665544332211, %r13
    movabsq $0x55aa55aa55aa55aa, %r14
    movabsq $0xaa55aa55aa55aa55, %r15
    movq $ARG_PLAN, %rdi
    movq $ARG_PLAN_BYTES, %rsi
    movq $ARG_OWNERS, %rdx
    movq $ARG_OWNERS_BYTES, %rcx
    movq $ARG_STAGE, %r8
    movq $ARG_STAGE_BYTES, %r9
#if INPUT_DF
    std
#endif
#if INPUT_IF
    sti
#endif
.global subject_call_site
subject_call_site:
    call f0
.global subject_call_return
subject_call_return:
    movq %rax, observed(%rip)
    movq %rsp, observed+8(%rip)
    movq %cr3, %rax
    movq %rax, observed+24(%rip)
    pushfq
    popq %rax
    movq %rax, observed+32(%rip)
    movq %rbx, observed+40(%rip)
    movq %rbp, observed+48(%rip)
    movq %r12, observed+56(%rip)
    movq %r13, observed+64(%rip)
    movq %r14, observed+72(%rip)
    movq %r15, observed+80(%rip)
    incq observed+88(%rip)
    cli
    cld
#if CONTROL_CORRUPT_TAIL
    xorb $1, 0x2c0fff
#endif
    leaq observed(%rip), %rdi
    movq $96, %rcx
    call out_buffer
    call dump_roots
    leaq stream_footer(%rip), %rdi
    movq $8, %rcx
    call out_buffer
    movw $0xf4, %dx
    movb $0x10, %al
    outb %al, %dx
4:  hlt
    jmp 4b
out_buffer:
    movw $0xe9, %dx
5:  testq %rcx, %rcx
    jz 6f
    movb (%rdi), %al
    outb %al, %dx
    incq %rdi
    decq %rcx
    jmp 5b
6:  ret
dump_roots:
    pushq %r12
    pushq %r13
    leaq observed_roots(%rip), %r12
    movq $OBSERVED_ROOT_COUNT, %r13
7:  testq %r13, %r13
    jz 8f
    movq 0(%r12), %rdi
    movq 8(%r12), %rcx
    call out_buffer
    addq $16, %r12
    decq %r13
    jmp 7b
8:  popq %r13
    popq %r12
    ret
.section .rodata,"a"
.align 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
gdt_end:
gdt_pointer:
    .word gdt_end-gdt-1
    .long gdt
stream_header:
    .ascii "HKUCT001"
    .quad CASE_INDEX
stream_footer:
    .ascii "HKUCTEND"
#include "payloads.inc"
.section .data,"aw"
.align 8
observed:
    .zero 96
.section .bss,"aw",@nobits
.align 16
    .skip 131072
.global stack_top
stack_top:
.section .paging,"aw"
.incbin "tables.bin"
.section .owners,"aw"
.incbin "owners.bin"
.section .plan,"aw"
.incbin "plan.bin"
.section .stage,"aw"
.incbin "stage.bin"
.section .end_guard,"aw",@nobits
    .skip 4096
.section .note.GNU-stack,"",@progbits
