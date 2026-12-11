/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot/stimulus/observation; HIA owns every sector request and copy.
 * Scalar cases are assembled before independent disk bytes exist.
 */
.ifndef CASE_ID
.set CASE_ID, 1
.endif
.ifndef FIRST_SECTOR
.set FIRST_SECTOR, 5
.endif
.ifndef SECTOR_COUNT
.set SECTOR_COUNT, 17
.endif
.ifndef CAPACITY
.set CAPACITY, 64
.endif
.ifndef EXPECT_RESULT
.set EXPECT_RESULT, 0
.endif
.set IMAGE_BASE, 0x800000
.set IMAGE_BYTES, SECTOR_COUNT*512
.set PREFIX_BASE, IMAGE_BASE-64
.set SUFFIX_BASE, IMAGE_BASE+IMAGE_BYTES
.set CTX_BASE, 0x500000
.set POLL_BUDGET, 1000000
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
    xorl %eax,%eax
    movl $__bss_start,%edi
    movl $__bss_end,%ecx
    subl %edi,%ecx
    shrl $2,%ecx
    rep stosl
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd_low,%eax
    orl $3,%eax
    movl %eax,pdpt
    xorl %ecx,%ecx
1:
    movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,pd_low(,%ecx,8)
    incl %ecx
    cmpl $16,%ecx
    jne 1b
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
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long_entry
fail32:
    movb $'B',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail32
.code64
.global long_entry
long_entry:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    leaq idt(%rip),%rdi
    leaq fault64(%rip),%rsi
    movl $256,%ecx
1:
    movw %si,0(%rdi)
    movw $0x18,2(%rdi)
    movw $0x8e00,4(%rdi)
    movq %rsi,%rax
    shrq $16,%rax
    movw %ax,6(%rdi)
    shrq $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    addq $16,%rdi
    loop 1b
    lidt idt_ptr(%rip)
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movl $CTX_BASE,%edi
    movl $32,%ecx
    xorl %eax,%eax
    rep stosq
    movl $PREFIX_BASE,%edi
    movl $8,%ecx
    movabsq $0xa6a6a6a6a6a6a6a6,%rax
    rep stosq
    movl $IMAGE_BASE,%edi
    movl $(IMAGE_BYTES/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movl $SUFFIX_BASE,%edi
    movl $8,%ecx
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    rep stosq
    movabsq $0x1122334455667788,%rbx
    movabsq $0x2233445566778899,%rbp
    movabsq $0x33445566778899aa,%r12
    movabsq $0x445566778899aabb,%r13
    movabsq $0x5566778899aabbcc,%r14
    movabsq $0x66778899aabbccdd,%r15
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $FIRST_SECTOR,%edx
    movl $SECTOR_COUNT,%ecx
    movl $POLL_BUDGET,%r8d
    movq %rsp,saved_rsp(%rip)
    incq attempts(%rip)
.global snapshot_call_site,snapshot_return_site
snapshot_call_site:
    call native_snapshot_control
snapshot_return_site:
    incq returns(%rip)
    movq %rax,result(%rip)
    movq %rsp,returned_rsp(%rip)
    cmpq saved_rsp(%rip),%rsp
    jne fail64
    cmpq $EXPECT_RESULT,%rax
    jne fail64
    pushfq
    popq %rax
    testq $0x600,%rax
    jne fail64
    movabsq $0x1122334455667788,%rax
    cmpq %rax,%rbx
    jne fail64
    movabsq $0x2233445566778899,%rax
    cmpq %rax,%rbp
    jne fail64
    movabsq $0x33445566778899aa,%rax
    cmpq %rax,%r12
    jne fail64
    movabsq $0x445566778899aabb,%rax
    cmpq %rax,%r13
    jne fail64
    movabsq $0x5566778899aabbcc,%rax
    cmpq %rax,%r14
    jne fail64
    movabsq $0x66778899aabbccdd,%rax
    cmpq %rax,%r15
    jne fail64
    call emit_result
    leaq pass_text(%rip),%rsi
    movl $14,%ecx
1:
    lodsb
    outb %al,$0xe9
    loop 1b
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit
emit_result:
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movabsq $0x31304c5443534256,%rax
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $(256+256+36864+64+IMAGE_BYTES+64),record+16(%rip)
    movq $CASE_ID,record+24(%rip)
    movq $FIRST_SECTOR,record+32(%rip)
    movq $SECTOR_COUNT,record+40(%rip)
    movq $IMAGE_BYTES,record+48(%rip)
    movq $CAPACITY,record+56(%rip)
    movq $POLL_BUDGET,record+64(%rip)
    movq result(%rip),%rax
    movq %rax,record+72(%rip)
    movq attempts(%rip),%rax
    movq %rax,record+80(%rip)
    movq returns(%rip),%rax
    movq %rax,record+88(%rip)
    movq faults(%rip),%rax
    movq %rax,record+96(%rip)
    leaq snapshot_call_site(%rip),%rax
    movq %rax,record+104(%rip)
    leaq snapshot_return_site(%rip),%rax
    movq %rax,record+112(%rip)
    movq $IMAGE_BASE,record+120(%rip)
    movq $PREFIX_BASE,record+128(%rip)
    movq $SUFFIX_BASE,record+136(%rip)
    movq $64,record+144(%rip)
    movq $64,record+152(%rip)
    movq saved_rsp(%rip),%rax
    movq %rax,record+160(%rip)
    movq returned_rsp(%rip),%rax
    movq %rax,record+168(%rip)
    movq $1,record+176(%rip)
    movq $EXPECT_RESULT,record+184(%rip)
    movq $CTX_BASE,record+192(%rip)
    movq $0x400000,record+200(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
    call emit_trace
    movl $CTX_BASE,%esi
    movl $256,%ecx
    call emit_trace
    movl $0x400000,%esi
    movl $36864,%ecx
    call emit_trace
    movl $PREFIX_BASE,%esi
    movl $(64+IMAGE_BYTES+64),%ecx
    call emit_trace
    ret
emit_trace:
1:
    lodsb
    outb %al,$0xea
    loop 1b
    ret
fault64:
    cli
    incq faults(%rip)
fail64:
    cli
    cld
    movb $'F',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail64
.section .rodata,"a",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr: .word 31
    .long gdt
idt_ptr: .word 4095
    .quad idt
pass_text: .ascii "SNAPSHOT_PASS\n"
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd_low: .skip 4096
idt: .skip 4096
.balign 16
saved_rsp: .skip 8
returned_rsp: .skip 8
result: .skip 8
attempts: .skip 8
returns: .skip 8
faults: .skip 8
record: .skip 256
.balign 16
.global stack,stack_top
stack: .skip 262144
stack_top:
.section .note.GNU-stack,"",@progbits
