/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated observer transport for the HIA fault-control capture component.
 * Single BSP, masked interrupts. The target executes on its actual 16 KiB
 * private stack. This is not an architectural exception-entry campaign.
 */
.section .multiboot,"a"
.align 4
.long 0x1badb002, 3, -(0x1badb002+3)
.section .text,"ax"
.code32
.global _start
_start:
    cli
    cld
    movl $bootstrap_top,%esp
    movl $pml4,%edi
    xorl %eax,%eax
    movl $(resident_end-pml4)/4,%ecx
    rep stosl
    movl $pdpt+3,pml4
    movl $pd+3,pdpt
    xorl %ecx,%ecx
1:
    movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,pd(,%ecx,8)
    incl %ecx
    cmpl $512,%ecx
    jne 1b
    lgdt gdt_pointer
    movl %cr4,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x100,%eax
    wrmsr
    movl $pml4,%eax
    movl %eax,%cr3
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $8,$long_start
.code64
long_start:
    movw $16,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    xorq %rbp,%rbp
    movb $255,%al
    outb %al,$0x21
    outb %al,$0xa1
    movq $fault_top-208,%rsp
capture_round:
    /* No live return frame is in this region while it is initialized. */
    leaq outside_before(%rip),%rdi
    movl $(outside_end-outside_before),%ecx
    movb $0xa5,%al
    rep stosb
    movq round_index(%rip),%rcx
    xorq %rax,%rax
    testq %rcx,%rcx
    jz set_cr2
    movq $-1,%rax
    cmpq $1,%rcx
    je set_cr2
    subq $2,%rcx
    movq $1,%rax
    shlq %cl,%rax
set_cr2:
    movq %rax,%cr2
    movq %cr2,%rax
    movq %rax,expected(%rip)
    movq %cr3,%rax
    movq %rax,expected+8(%rip)
    movq %cr0,%rax
    movq %rax,expected+16(%rip)
    movq %cr4,%rax
    movq %rax,expected+24(%rip)
    leaq fault_top-208(%rip),%rdi
    leaq fault_stack(%rip),%rsi
    leaq fault_top(%rip),%rdx
    call native_disk_init_fault_controls
    testq %rax,%rax
    jne fail
    leaq fault_top-208(%rip),%rax
    cmpq %rax,%rsp
    jne fail
    leaq expected(%rip),%rsi
    leaq fault_top-208(%rip),%rdi
    movl $32,%ecx
    repe cmpsb
    jne fail
    /* Original 176-byte captured frame must survive the new prefix writer. */
    leaq fault_top-176(%rip),%rdi
    movl $176,%ecx
check_frame:
    cmpb $0xa5,(%rdi)
    jne fail
    incq %rdi
    loop check_frame
    /* 64-byte bottom guard and adjacent allocations are observed separately. */
    leaq outside_before(%rip),%rdi
    movl $128,%ecx
check_bottom:
    cmpb $0xa5,(%rdi)
    jne fail
    incq %rdi
    loop check_bottom
    leaq fault_top(%rip),%rdi
    movl $64,%ecx
check_after:
    cmpb $0xa5,(%rdi)
    jne fail
    incq %rdi
    loop check_after
    incq round_index(%rip)
    cmpq $66,round_index(%rip)
    jne capture_round
    leaq pass_message(%rip),%rsi
    movl $16,%ebx
    jmp message
fail:
    leaq fail_message(%rip),%rsi
    movl $17,%ebx
message:
    lodsb
    testb %al,%al
    jz exit
    outb %al,$0xe9
    jmp message
exit:
    movl %ebx,%eax
    movw $0xf4,%dx
    outl %eax,%dx
    cli
2:
    hlt
    jmp 2b
.section .rodata,"a"
.align 8
gdt:
    .quad 0
    .quad 0x00af9a000000ffff
    .quad 0x00cf92000000ffff
gdt_end:
gdt_pointer:
    .word gdt_end-gdt-1
    .long gdt
pass_message: .asciz "HKFAULT:PASS calls=66\n"
fail_message: .asciz "HKFAULT:FAIL\n"
.section .bss,"aw",@nobits
.align 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.align 16
bootstrap_stack: .skip 65536
bootstrap_top:
outside_before: .skip 64
.global fault_stack
fault_stack: .skip 16384
.global fault_top
fault_top:
outside_after: .skip 64
outside_end:
expected: .skip 32
round_index: .skip 8
.align 4
resident_end:
.section .note.GNU-stack,"",@progbits
