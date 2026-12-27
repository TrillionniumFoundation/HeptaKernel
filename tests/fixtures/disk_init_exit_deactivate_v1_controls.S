/* SPDX-License-Identifier: GPL-2.0-only */
/* Bounded privileged refusal controls. This is not a production process. */
.set ROOT_BYTES,29280
.set SAMPLE_BYTES,58640
.set CASES,11
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,0,-0x1badb002
.section .text,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    movl $stack_top,%esp
    movl $bss_start,%edi
    movl $(bss_end-bss_start)/4,%ecx
    xorl %eax,%eax
    rep stosl
    movl $pdpt+7,pml4
    movl $pdpt+3,pml4+2048
    movl $kernel_pd+7,pdpt
    xorl %ecx,%ecx
1:  movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,kernel_pd(,%ecx,8)
    incl %ecx
    cmpl $512,%ecx
    jne 1b
    lgdt gdt_pointer
    movl $32,%eax
    movl %eax,%cr4
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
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
    leaq stack_top(%rip),%rsp
    movb $255,%al
    outb %al,$0x21
    outb %al,$0xa1
    xorl %r12d,%r12d
    leaq samples(%rip),%r13
case_start:
    cli
    movq %cr4,%rax
    andq $-129,%rax
    movq %rax,%cr4
    leaq pdpt(%rip),%rax
    orq $7,%rax
    movq %rax,pml4(%rip)
    andq $-5,%rax
    movq %rax,pml4+2048(%rip)
    movq $0,pml4+4088(%rip)
    movq $0,pml4+2056(%rip)
    leaq receipt(%rip),%rdi
    xorl %eax,%eax
    movl $8,%ecx
    rep stosq
    movq $16,runtime+16(%rip)
    movq $7,runtime+216(%rip)
    movq $60,runtime+224(%rip)
    movq $1,process(%rip)
    movq $7,process+8(%rip)
    movq $60,process+16(%rip)
    leaq pml4(%rip),%rax
    movq %rax,%cr3
    cmpq $1,%r12
    jne 2f
    movq $1,receipt+8(%rip)
2:  cmpq $3,%r12
    jne 3f
    movq $1,pml4+4088(%rip)
3:  cmpq $4,%r12
    jne 4f
    andq $-5,pml4(%rip)
4:  cmpq $5,%r12
    jne 5f
    orq $4,pml4+2048(%rip)
5:  cmpq $6,%r12
    jne 6f
    movq $8,runtime+216(%rip)
6:  cmpq $7,%r12
    jne 7f
    movq $231,process+16(%rip)
7:  cmpq $8,%r12
    jne 8f
    movq %cr4,%rax
    orq $128,%rax
    movq %rax,%cr4
8:  cmpq $10,%r12
    jne 9f
    movq $32,pml4+2056(%rip)
9:  cmpq $9,%r12
    jne capture_before
    sti
capture_before:
    leaq pml4(%rip),%rsi
    movq %r13,%rdi
    movl $ROOT_BYTES/8,%ecx
    rep movsq
    movq %r12,ROOT_BYTES*2+8(%r13)
    movq %cr0,%rax
    movq %rax,ROOT_BYTES*2+16(%r13)
    movq %cr4,%rax
    movq %rax,ROOT_BYTES*2+24(%r13)
    movq %cr3,%rax
    movq %rax,ROOT_BYTES*2+32(%r13)
    pushfq
    popq %rax
    movq %rax,ROOT_BYTES*2+40(%r13)
    leaq runtime(%rip),%rdi
    leaq process(%rip),%rsi
    leaq pml4(%rip),%rdx
    cmpq $2,%r12
    jne arguments_ready
    addq $4096,%rdx
arguments_ready:
    leaq receipt(%rip),%rcx
    leaq __kernel_start(%rip),%r8
    leaq __kernel_end(%rip),%r9
.global control_call,control_return
control_call:
    call native_disk_init_exit_deactivate_v1
control_return:
    movq %rax,ROOT_BYTES*2(%r13)
    movq %cr0,%rax
    movq %rax,ROOT_BYTES*2+48(%r13)
    movq %cr4,%rax
    movq %rax,ROOT_BYTES*2+56(%r13)
    movq %cr3,%rax
    movq %rax,ROOT_BYTES*2+64(%r13)
    pushfq
    popq %rax
    movq %rax,ROOT_BYTES*2+72(%r13)
    cli
    leaq pml4(%rip),%rsi
    leaq ROOT_BYTES(%r13),%rdi
    movl $ROOT_BYTES/8,%ecx
    rep movsq
    incq %r12
    addq $SAMPLE_BYTES,%r13
    cmpq $CASES,%r12
    jne case_start
    movabsq $0x31304c5443584b48,%rax
    movq %rax,done(%rip)
.global controls_halt
controls_halt:
    hlt
    jmp controls_halt
.section .data,"aw",@progbits
.balign 8
gdt:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff
gdt_pointer:
    .word 23
    .long gdt
.section .bss,"aw",@nobits
.balign 4096
.global bss_start,pml4,pdpt,kernel_pd,runtime,process,receipt,samples,done,stack_top,bss_end
bss_start:
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
unused_lower_tables: .skip 12288
candidate_table_extent_padding: .skip 4096
runtime: .skip 512
process: .skip 32
receipt: .skip 64
.balign 4096
samples: .skip SAMPLE_BYTES*CASES
done: .skip 8
.balign 16
stack: .skip 65536
stack_top:
.balign 4096
bss_end:
.section .note.GNU-stack,"",@progbits
