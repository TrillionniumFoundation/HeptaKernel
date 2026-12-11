/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot entry, request stimulus and byte observation.
 * Native HIA owns block I/O, the resident disk snapshot, and ext2 parsing.
 * Expected file bytes and metadata are never embedded in this image.
 */
.set CTX_BASE, 0x500000
.set CTX_BYTES, 256
.set OUTPUT_BASE, 0x600000
.set OUTPUT_BYTES, 131072
.set IMAGE_BASE, 0x800000
.set IMAGE_BYTES, 4194304
.set REQUEST_COUNT, 8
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
    movb $'E',stage(%rip)
request_loop:
    movl $OUTPUT_BASE,%edi
    movl $(OUTPUT_BYTES/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movq request_index(%rip),%rax
    shlq $4,%rax
    leaq request_table(%rip),%rdx
    movq 0(%rdx,%rax),%rcx
    movq %rcx,current_request(%rip)
    movq 8(%rdx,%rax),%rcx
    movq %rcx,current_request_bytes(%rip)
    call invoke_parser
    movq %rax,parser_result(%rip)
    cmpq $6,request_index(%rip)
    je expect_missing
    testq %rax,%rax
    js fail64
    cmpq $OUTPUT_BYTES,%rax
    ja fail64
    cmpq $0,request_index(%rip)
    jne emit_parser_result
    cmpq $48,%rax
    jne fail64
    movq OUTPUT_BASE+24,%rax
    imulq $12,%rax,%rax
    subq $7,%rax
    movq %rax,request_cross+8(%rip)
    movq OUTPUT_BASE+16,%rax
    cmpq $31,%rax
    jb fail64
    subq $31,%rax
    movq %rax,request_tail+8(%rip)
    addq $44,%rax
    movq %rax,request_eof+8(%rip)
    jmp emit_parser_result
expect_missing:
    cmpq $-2,%rax
    jne fail64
emit_parser_result:
    call emit_result
    incq request_index(%rip)
    cmpq $REQUEST_COUNT,request_index(%rip)
    jne request_loop
    call emit_final
    leaq pass_text(%rip),%rsi
    movl $10,%ecx
    call emit_debug
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

/* Both direct native call targets are independently inspected after linking. */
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
    call native_ext2_snapshot
snapshot_return_site:
    incq snapshot_returns(%rip)
    jmp verify_return
invoke_parser:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movq current_request(%rip),%rdx
    movq current_request_bytes(%rip),%rcx
    movl $OUTPUT_BASE,%r8d
    movl $OUTPUT_BYTES,%r9d
    incq parser_attempts(%rip)
.global ext2_call_site,ext2_return_site
ext2_call_site:
    call native_ext2_readonly
ext2_return_site:
    incq parser_returns(%rip)
verify_return:
    movq %rax,saved_result(%rip)
    cmpq saved_rsp(%rip),%rsp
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
    movq saved_result(%rip),%rax
    addq $8,%rsp
    ret

emit_result:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $16,%ecx
    rep stosq
    movabsq $0x3130305232584548,%rax /* HEX2R001 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq current_request_bytes(%rip),%rax
    addq $(128+OUTPUT_BYTES),%rax
    movq %rax,record+16(%rip)
    movq request_index(%rip),%rax
    movq %rax,record+24(%rip)
    movq current_request_bytes(%rip),%rax
    movq %rax,record+32(%rip)
    movq $OUTPUT_BYTES,record+40(%rip)
    movq parser_result(%rip),%rax
    movq %rax,record+48(%rip)
    movq parser_attempts(%rip),%rax
    movq %rax,record+56(%rip)
    movq parser_returns(%rip),%rax
    movq %rax,record+64(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+72(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+80(%rip)
    movq CTX_BASE+128,%rax
    movq %rax,record+88(%rip)
    leaq ext2_call_site(%rip),%rax
    movq %rax,record+96(%rip)
    leaq ext2_return_site(%rip),%rax
    movq %rax,record+104(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+112(%rip)
    leaq record(%rip),%rsi
    movl $128,%ecx
    call emit_trace
    movq current_request(%rip),%rsi
    movq current_request_bytes(%rip),%rcx
    call emit_trace
    movl $OUTPUT_BASE,%esi
    movl $OUTPUT_BYTES,%ecx
    call emit_trace
    addq $8,%rsp
    ret
emit_final:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $16,%ecx
    rep stosq
    movabsq $0x31444e4532584548,%rax /* HEX2END1 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $(128+CTX_BYTES+IMAGE_BYTES),record+16(%rip)
    movq $IMAGE_BYTES,record+24(%rip)
    movq $(IMAGE_BYTES/512),record+32(%rip)
    movq CTX_BASE+120,%rax
    movq %rax,record+40(%rip)
    movq CTX_BASE+128,%rax
    movq %rax,record+48(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+56(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+64(%rip)
    movq CTX_BASE+136,%rax
    movq %rax,record+72(%rip)
    movq parser_attempts(%rip),%rax
    movq %rax,record+80(%rip)
    movq parser_returns(%rip),%rax
    movq %rax,record+88(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+96(%rip)
    movq $IMAGE_BASE,record+104(%rip)
    movq $OUTPUT_BASE,record+112(%rip)
    leaq snapshot_call_site(%rip),%rax
    movq %rax,record+120(%rip)
    leaq record(%rip),%rsi
    movl $128,%ecx
    call emit_trace
    movl $CTX_BASE,%esi
    movl $CTX_BYTES,%ecx
    call emit_trace
    movl $IMAGE_BASE,%esi
    movl $IMAGE_BYTES,%ecx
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
pass_text: .ascii "EXT2_PASS\n"
.section .data,"aw",@progbits
.balign 8
request_stat:
    .quad 0,0,0,path_stat_end-path_stat
path_stat: .ascii "/nested/deeper/payload.bin"
path_stat_end:
request_stat_end:
request_all:
    .quad 1,0,OUTPUT_BYTES,path_all_end-path_all
path_all: .ascii "/nested/deeper/payload.bin"
path_all_end:
request_all_end:
request_cross:
    .quad 1,0,8192,path_cross_end-path_cross
path_cross: .ascii "/nested/deeper/payload.bin"
path_cross_end:
request_cross_end:
request_tail:
    .quad 1,0,64,path_tail_end-path_tail
path_tail: .ascii "/nested/deeper/payload.bin"
path_tail_end:
request_tail_end:
request_eof:
    .quad 1,0,128,path_eof_end-path_eof
path_eof: .ascii "/nested/deeper/payload.bin"
path_eof_end:
request_eof_end:
request_sparse:
    .quad 1,0,OUTPUT_BYTES,path_sparse_end-path_sparse
path_sparse: .ascii "/sparse.bin"
path_sparse_end:
request_sparse_end:
request_missing:
    .quad 1,0,4096,path_missing_end-path_missing
path_missing: .ascii "/nested/no-such-entry"
path_missing_end:
request_missing_end:
request_root:
    .quad 0,0,0,1
    .ascii "/"
request_root_end:
.balign 8
request_table:
    .quad request_stat,request_stat_end-request_stat
    .quad request_all,request_all_end-request_all
    .quad request_cross,request_cross_end-request_cross
    .quad request_tail,request_tail_end-request_tail
    .quad request_eof,request_eof_end-request_eof
    .quad request_sparse,request_sparse_end-request_sparse
    .quad request_missing,request_missing_end-request_missing
    .quad request_root,request_root_end-request_root
.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd_low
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
parser_result: .skip 8
request_index: .skip 8
current_request: .skip 8
current_request_bytes: .skip 8
saved_rsp: .skip 8
saved_result: .skip 8
fault_count: .skip 8
record: .skip 128
.balign 16
.global stack,stack_top
stack: .skip 262144
stack_top:
.section .note.GNU-stack,"",@progbits
