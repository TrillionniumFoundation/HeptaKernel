/* SPDX-License-Identifier: GPL-2.0-only
 * Independent multiboot CPU-state and readback observer. Only the linked HIA
 * arena terminal zeroes the selected physical frame. */
.set MB_MAGIC,0x1badb002
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC,3,-(MB_MAGIC+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    xorl %eax,%eax
    movl $ROOT_ADDR,%edi
    movl $(6*1024),%ecx
    rep stosl
    movl $(ROOT_ADDR+4096+7),ROOT_ADDR
    movl $(ROOT_ADDR+4096+3),ROOT_ADDR+2048
    movl $(ROOT_ADDR+8192+7),ROOT_ADDR+4096
    movl $(ROOT_ADDR+8192),%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl %cr4,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $ROOT_ADDR,%eax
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
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    /* Independent dirty selected page and two complete neighboring guards. */
    movl $(TARGET_PA-4096),%edi
    movl $1024,%ecx
    movl $0x37bce951,%eax
    rep stosl
    movl $TARGET_PA,%edi
    movl $1024,%ecx
    movl $0x9e18d427,%eax
    rep stosl
    movl $(TARGET_PA+4096),%edi
    movl $1024,%ecx
    movl $0xe7b6a531,%eax
    rep stosl
    leaq current(%rip),%rdi
    movl $122880,%esi
    leaq proposal(%rip),%rdx
    movl $524288,%ecx
    leaq packet(%rip),%r8
    movl $72,%r9d
    call native_linux_x86_domain_zero_row_project_v1
    movq %rax,record_project(%rip)
    testq %rax,%rax
    jne done
    /* The packet projector must not claim that the original privileged
     * terminal or its actual CR3/IF/PMM checks have run. */
#ifdef MODE_METADATA
    xorb $1,proposal+AFTER_OFF+4095(%rip)
    /* Use a byte inside metadata's used prefix, not just its ignored tail. */
    xorb $1,proposal+AFTER_OFF+0(%rip)
#endif
#ifdef MODE_STALE
    movl $0,ROOT_ADDR+2048
#endif
#ifdef MODE_NO_WP
    movq %cr0,%rax
    andq $-65537,%rax
    movq %rax,%cr0
#endif
#ifdef MODE_BUSY
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    sti
#endif
    pushfq
    popq record_flags(%rip)
    movq %cr0,%rax
    movq %rax,record_cr0(%rip)
    movq %cr3,%rax
    movq %rax,record_cr3(%rip)
    movq %cr4,%rax
    movq %rax,record_cr4(%rip)
    leaq packet+8(%rip),%rdi
    movl $64,%esi
#ifdef MODE_SHAPE
    movl $63,%esi
#endif
    leaq proposal+BEFORE_OFF(%rip),%rdx
    movl $4096,%ecx
    leaq proposal+AFTER_OFF(%rip),%r8
    movl $4096,%r9d
    call hia_arena_zero
    cli
    movq %rax,record_terminal(%rip)
    movq %cr3,%rax
    movq %rax,record_after_cr3(%rip)
#ifdef MODE_METADATA
    xorb $1,proposal+AFTER_OFF+0(%rip)
    xorb $1,proposal+AFTER_OFF+4095(%rip)
#endif
 done:
    /* Compare every byte in both allocated input roots to a frozen copy. */
    leaq current(%rip),%rsi
    leaq current_ref(%rip),%rdi
    movl $122880,%ecx
    repe cmpsb
    sete record_current_equal(%rip)
    leaq proposal(%rip),%rsi
    leaq proposal_ref(%rip),%rdi
    movl $524288,%ecx
    repe cmpsb
    sete record_proposal_equal(%rip)
    leaq record(%rip),%rsi
    movl $(record_end-record),%ecx
    call dump
    leaq packet(%rip),%rsi
    movl $72,%ecx
    call dump
    movl $(TARGET_PA-4096),%esi
    movl $(3*4096),%ecx
    call dump
    movl $0x10,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
dump:
    movw $0xe9,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    ret
.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
.balign 8
current_ref: .incbin "current.bin"
.balign 8
proposal_ref: .incbin "proposal.bin"
.section .data,"aw",@progbits
.balign 8
record:
    .ascii "HKDZERO1"
record_project: .quad -1
record_terminal: .quad -1
record_flags: .quad 0
record_cr0: .quad 0
record_cr3: .quad 0
record_cr4: .quad 0
record_after_cr3: .quad 0
record_current_equal: .quad 0
record_proposal_equal: .quad 0
record_end:
.balign 8
packet:
    .quad ROW_INDEX
    .fill 64,1,0xcc
.balign 8
current: .incbin "current.bin"
.balign 8
proposal: .incbin "proposal.bin"
.section .bss,"aw",@nobits
.balign 16
    .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
