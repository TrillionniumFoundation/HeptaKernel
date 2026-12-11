/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, geometry-only requests, ABI guards and byte observation.
 * Native HIA owns all virtio I/O, ext2 traversal and pointer-tree decisions.
 * No file payload or expected result is present in the boot image.
 */
.set CTX_BASE, 0x500000
.set CTX_BYTES, 256
.set DMA_BASE, 0x400000
.set DMA_BYTES, 0x9000
.set OUTPUT_BASE, 0x600000
.set OUTPUT_MAX, 1048613
.set REQUEST_BASE, 0x720000
.set REQUEST_MAX, 128
.set IMAGE_BASE, 0x800000
.set IMAGE_BYTES, 4194304
.ifndef BLOCK_SIZE
.set BLOCK_SIZE, 1024
.endif
.macro FILL address,count,value
    movl $\address,%edi
    movl $\count,%ecx
    movb $\value,%al
    rep stosb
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
    movabsq $0x1122334455667788,%rbx
    movabsq $0x2233445566778899,%rbp
    movabsq $0x33445566778899aa,%r12
    movabsq $0x445566778899aabb,%r13
    movabsq $0x5566778899aabbcc,%r14
    movabsq $0x66778899aabbccdd,%r15
    FILL (DMA_BASE-32),32,0xf1
    FILL (DMA_BASE+DMA_BYTES),32,0xf2
    FILL (CTX_BASE-32),32,0xa1
    FILL (CTX_BASE+CTX_BYTES),32,0xa2
    FILL (IMAGE_BASE-32),32,0x91
    FILL (IMAGE_BASE+IMAGE_BYTES),32,0x92
    FILL (OUTPUT_BASE-32),32,0xb1
    FILL (OUTPUT_BASE+OUTPUT_MAX),32,0xb2
    FILL (REQUEST_BASE-32),32,0xe1
    FILL (REQUEST_BASE+REQUEST_MAX),32,0xe2
    FILL stack_guard_low,32,0x71
    FILL stack_guard_high,32,0x72
    movb $'S',stage(%rip)
    call invoke_snapshot
    testq %rax,%rax
    jne fail64
    cmpq $(IMAGE_BYTES/512),CTX_BASE+80
    jne fail64
    cmpq $(IMAGE_BYTES/512),CTX_BASE+120
    jne fail64
    cmpq $(IMAGE_BYTES/512),CTX_BASE+128
    jne fail64
    movb $'I',stage(%rip)
request_loop:
    FILL OUTPUT_BASE,OUTPUT_MAX,0xa5
    FILL REQUEST_BASE,REQUEST_MAX,0xcc
    movq request_index(%rip),%rax
    shlq $5,%rax
    leaq request_table(%rip),%rdx
    addq %rax,%rdx
    movq 8(%rdx),%rcx
    movq %rcx,current_request_bytes(%rip)
    movq 16(%rdx),%rax
    cmpq $OUTPUT_MAX,%rax
    ja fail64
    movq %rax,current_capacity(%rip)
    movq 24(%rdx),%rax
    movq %rax,current_operation(%rip)
    movq 0(%rdx),%rsi
    movl $REQUEST_BASE,%edi
    rep movsb
    movq current_capacity(%rip),%rdi
    addq $OUTPUT_BASE,%rdi
    movl $32,%ecx
    movb $0xb2,%al
    rep stosb
    movq $0,saved_result(%rip)
    movq $0,saved_rsp(%rip)
    movq $0,returned_rsp(%rip)
    movq $0,returned_flags(%rip)
    movq $0,record_phase(%rip)
    call emit_record
    call invoke_parser
    movq $1,record_phase(%rip)
    call emit_record
    incq request_index(%rip)
    movq request_index(%rip),%rax
    shlq $5,%rax
    leaq request_table(%rip),%rdx
    addq %rax,%rdx
    leaq request_table_end(%rip),%rax
    cmpq %rax,%rdx
    jb request_loop
    call emit_final
    leaq pass_text(%rip),%rsi
    movl $(pass_text_end-pass_text),%ecx
    call emit_debug
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

invoke_snapshot:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    xorl %edx,%edx
    movl $(IMAGE_BYTES/512),%ecx
    movl $1000000,%r8d
    incq snapshot_attempts(%rip)
.global snapshot_call_site,snapshot_return_site
snapshot_call_site:
    call native_indirect_snapshot
snapshot_return_site:
    incq snapshot_returns(%rip)
    jmp verify_return
invoke_parser:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $REQUEST_BASE,%edx
    movq current_request_bytes(%rip),%rcx
    movl $OUTPUT_BASE,%r8d
    movq current_capacity(%rip),%r9
    incq parser_attempts(%rip)
.global ext2_call_site,ext2_return_site
ext2_call_site:
    call native_indirect_ext2
ext2_return_site:
    incq parser_returns(%rip)
verify_return:
    movq %rax,saved_result(%rip)
    movq %rsp,returned_rsp(%rip)
    cmpq saved_rsp(%rip),%rsp
    jne fail64
    pushfq
    popq %rax
    movq %rax,returned_flags(%rip)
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
    movq saved_result(%rip),%rax
    addq $8,%rsp
    ret

emit_record:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movabsq $0x313030524e495848,%rax
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq current_capacity(%rip),%rax
    addq $512,%rax
    movq %rax,record+16(%rip)
    movq request_index(%rip),%rax
    movq %rax,record+24(%rip)
    movq current_request_bytes(%rip),%rax
    movq %rax,record+32(%rip)
    movq current_capacity(%rip),%rax
    movq %rax,record+40(%rip)
    movq saved_result(%rip),%rax
    movq %rax,record+48(%rip)
    movq parser_attempts(%rip),%rax
    movq %rax,record+56(%rip)
    movq parser_returns(%rip),%rax
    movq %rax,record+64(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+72(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+80(%rip)
    leaq ext2_call_site(%rip),%rax
    movq %rax,record+88(%rip)
    leaq ext2_return_site(%rip),%rax
    movq %rax,record+96(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+104(%rip)
    movq saved_rsp(%rip),%rax
    movq %rax,record+112(%rip)
    movq returned_rsp(%rip),%rax
    movq %rax,record+120(%rip)
    movq returned_flags(%rip),%rax
    movq %rax,record+128(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,record+136(%rip)
    movq $OUTPUT_BASE,record+144(%rip)
    movq $REQUEST_BASE,record+152(%rip)
    movq %rbx,record+160(%rip)
    movq %rbp,record+168(%rip)
    movq %r12,record+176(%rip)
    movq %r13,record+184(%rip)
    movq %r14,record+192(%rip)
    movq %r15,record+200(%rip)
    movq $BLOCK_SIZE,record+208(%rip)
    movq current_operation(%rip),%rax
    movq %rax,record+216(%rip)
    movq $IMAGE_BYTES,record+224(%rip)
    movq record_phase(%rip),%rax
    movq %rax,record+240(%rip)
    movq $256,record+248(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
    call emit_trace
    movl $(REQUEST_BASE-32),%esi
    movl $(REQUEST_MAX+64),%ecx
    call emit_trace
    movl $(OUTPUT_BASE-32),%esi
    movq current_capacity(%rip),%rcx
    addq $64,%rcx
    call emit_trace
    addq $8,%rsp
    ret

emit_final:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movabsq $0x31444e454e495848,%rax
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $(256+320+64+IMAGE_BYTES+64+64+64+12288),record+16(%rip)
    movq $IMAGE_BYTES,record+24(%rip)
    movq $(IMAGE_BYTES/512),record+32(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+40(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+48(%rip)
    movq parser_attempts(%rip),%rax
    movq %rax,record+56(%rip)
    movq parser_returns(%rip),%rax
    movq %rax,record+64(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+72(%rip)
    movq CTX_BASE+136,%rax
    movq %rax,record+80(%rip)
    movq request_index(%rip),%rax
    movq %rax,record+88(%rip)
    leaq pml4(%rip),%rax
    movq %rax,record+96(%rip)
    leaq pdpt(%rip),%rax
    movq %rax,record+104(%rip)
    leaq pd_low(%rip),%rax
    movq %rax,record+112(%rip)
    leaq stack(%rip),%rax
    movq %rax,record+120(%rip)
    leaq stack_top(%rip),%rax
    movq %rax,record+128(%rip)
    leaq snapshot_call_site(%rip),%rax
    movq %rax,record+136(%rip)
    leaq snapshot_return_site(%rip),%rax
    movq %rax,record+144(%rip)
    movq %cr3,%rax
    movq %rax,record+152(%rip)
    movq $BLOCK_SIZE,record+160(%rip)
    movq $OUTPUT_MAX,record+168(%rip)
    movq $OUTPUT_BASE,record+176(%rip)
    movq $REQUEST_BASE,record+184(%rip)
    movq $IMAGE_BASE,record+192(%rip)
    movq %cr0,%rax
    movq %rax,record+200(%rip)
    movq $0,record+240(%rip)
    movq $256,record+248(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
    call emit_trace
    movl $(CTX_BASE-32),%esi
    movl $(CTX_BYTES+64),%ecx
    call emit_trace
    movl $(DMA_BASE-32),%esi
    movl $32,%ecx
    call emit_trace
    movl $(DMA_BASE+DMA_BYTES),%esi
    movl $32,%ecx
    call emit_trace
    movl $(IMAGE_BASE-32),%esi
    movl $(IMAGE_BYTES+64),%ecx
    call emit_trace
    movl $(OUTPUT_BASE-32),%esi
    movl $32,%ecx
    call emit_trace
    movl $(OUTPUT_BASE+OUTPUT_MAX),%esi
    movl $32,%ecx
    call emit_trace
    leaq stack_guard_low(%rip),%rsi
    movl $32,%ecx
    call emit_trace
    leaq stack_guard_high(%rip),%rsi
    movl $32,%ecx
    call emit_trace
    leaq pml4(%rip),%rsi
    movl $12288,%ecx
    call emit_trace
    addq $8,%rsp
    ret

emit_trace:
    testq %rcx,%rcx
    jz 2f
1:
    lodsb
    outb %al,$0xea
    loop 1b
2:
    ret
emit_debug:
1:
    lodsb
    outb %al,$0xe9
    loop 1b
    ret
fault64:
    cli
    incq fault_count(%rip)
    movb $'X',stage(%rip)
fail64:
    cli
    cld
    movb $'F',%al
    outb %al,$0xe9
    movb stage(%rip),%al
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
pass_text: .ascii "INDIRECT_PASS\n"
pass_text_end:
.include "request-data.inc"
.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd_low,idt
pml4: .skip 4096
pdpt: .skip 4096
pd_low: .skip 4096
idt: .skip 4096
.balign 16
stage: .skip 8
snapshot_attempts: .skip 8
snapshot_returns: .skip 8
parser_attempts: .skip 8
parser_returns: .skip 8
request_index: .skip 8
current_request_bytes: .skip 8
current_capacity: .skip 8
current_operation: .skip 8
saved_result: .skip 8
saved_rsp: .skip 8
returned_rsp: .skip 8
returned_flags: .skip 8
record_phase: .skip 8
fault_count: .skip 8
record: .skip 256
.balign 16
.global stack,stack_top,stack_guard_low,stack_guard_high
stack_guard_low: .skip 32
stack: .skip 262144
stack_top:
stack_guard_high: .skip 32
.section .note.GNU-stack,"",@progbits
