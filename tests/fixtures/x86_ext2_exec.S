/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, bounded mapping/descriptor bridge and independent observation.
 * Native HIA reads /bin/init from ext2, admits and fills ELF pages, constructs
 * its initial stack, and performs the actual IRET transition to CPL3.
 */
.ifndef EXPECT_REJECT
.set EXPECT_REJECT, 0
.endif
.set DISK_BASE, 0x800000
.set DISK_BYTES, 4194304
.set CTX_BASE, 0x500000
.set ENV_BASE, 0x620000
.set ELF_BASE, ENV_BASE+40
.set ELF_MAX, 65536
.set USER_CODE, 0x1000000
.set USER_DATA, 0x1001000
.set USER_STACK, 0x1003000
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
    orl $7,%eax
    movl %eax,pml4
    movl $pd_low,%eax
    orl $7,%eax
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
    orl $0x900,%eax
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
    movl $USER_CODE,%edi
    call poison_page
    movl $USER_DATA,%edi
    call poison_page
    movl $USER_STACK,%edi
    call poison_page
    call capture_pages
    movabsq $0x1122334455667788,%rbx
    movabsq $0x2233445566778899,%rbp
    movabsq $0x33445566778899aa,%r12
    movabsq $0x445566778899aabb,%r13
    movabsq $0x5566778899aabbcc,%r14
    movabsq $0x66778899aabbccdd,%r15
    movb $'S',stage(%rip)
    movl $DISK_BASE,%edi
    movl $DISK_BYTES,%esi
    xorl %edx,%edx
    movl $(DISK_BYTES/512),%ecx
    movl $1000000,%r8d
    call invoke_snapshot
    testq %rax,%rax
    jne fail64
    movb $'F',stage(%rip)
    movl $DISK_BASE,%edi
    movl $DISK_BYTES,%esi
    leaq stat_request(%rip),%rdx
    movl $(stat_request_end-stat_request),%ecx
    leaq file_stat(%rip),%r8
    movl $48,%r9d
    call invoke_parser
    cmpq $48,%rax
    jne fail64
    movq file_stat+16(%rip),%rax
    cmpq $64,%rax
    jb fail64
    cmpq $ELF_MAX,%rax
    ja fail64
    movq %rax,elf_bytes(%rip)
    movl $DISK_BASE,%edi
    movl $DISK_BYTES,%esi
    leaq read_request(%rip),%rdx
    movl $(read_request_end-read_request),%ecx
    movl $ELF_BASE,%r8d
    movl $ELF_MAX,%r9d
    call invoke_parser
    cmpq elf_bytes(%rip),%rax
    jne fail64
    movb $'L',stage(%rip)
    movl $ELF_BASE,%edi
    movq elf_bytes(%rip),%rsi
    leaq unused_reply(%rip),%rdx
    movl $64,%ecx
    leaq unused_scratch(%rip),%r8
    movl $64,%r9d
    call invoke_load
    movq %rax,load_result(%rip)
.if EXPECT_REJECT
    cmpl $2,%eax
    jne fail64
    movq $2,outcome(%rip)
    call emit_all
    leaq reject_text(%rip),%rsi
    movl $12,%ecx
    call emit_debug
    jmp pass_exit

.else
    testl %eax,%eax
    jne fail64
.endif
    /* Additional bounded placement policy follows full native ELF admission. */
    cmpw $2,ELF_BASE+16
    jne fail64
    cmpq $64,ELF_BASE+32
    jne fail64
    cmpw $2,ELF_BASE+56
    jne fail64
    cmpl $1,ELF_BASE+64
    jne fail64
    cmpl $5,ELF_BASE+68
    jne fail64
    cmpq $0,ELF_BASE+72
    jne fail64
    cmpq $USER_CODE,ELF_BASE+80
    jne fail64
    cmpq $4096,ELF_BASE+104
    jne fail64
    cmpl $1,ELF_BASE+120
    jne fail64
    cmpl $6,ELF_BASE+124
    jne fail64
    cmpq $4096,ELF_BASE+128
    jne fail64
    cmpq $USER_DATA,ELF_BASE+136
    jne fail64
    cmpq $4096,ELF_BASE+160
    jne fail64
    movq ELF_BASE+24,%rax
    movq %rax,user_entry(%rip)
    movb $'P',stage(%rip)
segment_loop:
    movq segment_index(%rip),%rax
    movq %rax,selector(%rip)
    movl $ELF_BASE,%edi
    movq elf_bytes(%rip),%rsi
    leaq selector(%rip),%rdx
    movl $16,%ecx
    movl $ENV_BASE,%r8d
    movl $40,%r9d
    call invoke_plan
    testl %eax,%eax
    jne fail64
    movl $ENV_BASE,%edi
    movq elf_bytes(%rip),%rsi
    addq $40,%rsi
    leaq fill_receipt(%rip),%rdx
    movl $16,%ecx
    movq segment_index(%rip),%r8
    shlq $12,%r8
    addq $USER_CODE,%r8
    movl $4096,%r9d
    call invoke_fill
    testl %eax,%eax
    jne fail64
    incq segment_index(%rip)
    cmpq $2,segment_index(%rip)
    jne segment_loop
    movb $'K',stage(%rip)
    movq user_entry(%rip),%rax
    movq %rax,stack_request+8(%rip)
    leaq stack_request(%rip),%rdi
    movl $40,%esi
    movl $USER_STACK,%edx
    movl $4096,%ecx
    leaq stack_receipt(%rip),%r8
    movl $16,%r9d
    call invoke_stack
    testl %eax,%eax
    jne fail64
    cmpq $(USER_STACK+3968),stack_receipt(%rip)
    jne fail64
    cmpq $128,stack_receipt+8(%rip)
    jne fail64
    call capture_pages
    /* This fixture owns these exclusive tables and descriptor slots. */
    movq $(USER_CODE+5),user_pt(%rip)
    movabsq $0x8000000001001007,%rax
    movq %rax,user_pt+8(%rip)
    movabsq $0x8000000001003007,%rax
    movq %rax,user_pt+24(%rip)
    leaq user_pt(%rip),%rax
    orq $7,%rax
    movq %rax,pd_low+64(%rip)
    movq %cr3,%rax
    movq %rax,%cr3
    leaq stack_top(%rip),%rax
    movq %rax,tss+4(%rip)
    movw $104,tss+102(%rip)
    leaq tss(%rip),%rax
    movw $103,gdt+48(%rip)
    movw %ax,gdt+50(%rip)
    shrq $16,%rax
    movb %al,gdt+52(%rip)
    movb $0x89,gdt+53(%rip)
    movb $0,gdt+54(%rip)
    shrq $8,%rax
    movb %al,gdt+55(%rip)
    shrq $8,%rax
    movl %eax,gdt+56(%rip)
    movl $0,gdt+60(%rip)
    movw $0x30,%ax
    ltr %ax
    leaq user_trap(%rip),%rsi
    leaq idt+2048(%rip),%rdi
    movw %si,0(%rdi)
    movw $0x18,2(%rdi)
    movw $0xee00,4(%rdi)
    movq %rsi,%rax
    shrq $16,%rax
    movw %ax,6(%rdi)
    shrq $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    movw $0x23,%ax
    movw %ax,%ds
    movw %ax,%es
    movb $'U',stage(%rip)
    movq user_entry(%rip),%rdi
    movl $0x2b,%esi
    movl $0x202,%edx
    movq stack_receipt(%rip),%rcx
    movl $0x23,%r8d
    incq iret_calls(%rip)
.global iret_call_site,iret_return_site
iret_call_site:
    call native_exec_iret
iret_return_site:
    jmp fail64

poison_page:
    movl $512,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    ret
capture_pages:
    movl $USER_CODE,%esi
    leaq pre_code(%rip),%rdi
    movl $512,%ecx
    rep movsq
    movl $USER_DATA,%esi
    leaq pre_data(%rip),%rdi
    movl $512,%ecx
    rep movsq
    movl $USER_STACK,%esi
    leaq pre_stack(%rip),%rdi
    movl $512,%ecx
    rep movsq
    ret

.macro checked_call name,target
invoke_\name:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    incq \name\()_calls(%rip)
.global \name\()_call_site,\name\()_return_site
\name\()_call_site:
    call \target
\name\()_return_site:
    jmp verify_return
.endm
checked_call snapshot,native_exec_snapshot
checked_call parser,native_exec_parser
checked_call load,native_exec_load
checked_call plan,native_exec_plan
checked_call fill,native_exec_fill
checked_call stack,native_exec_stack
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

user_trap:
    cli
    cld
    movq %rax,record+168(%rip)
    movq %rbx,record+176(%rip)
    movq %rdx,record+184(%rip)
    movq %rsi,record+192(%rip)
    movq %r12,record+200(%rip)
    movq %r13,record+208(%rip)
    movq %r14,record+216(%rip)
    movq %r15,record+224(%rip)
    movq 0(%rsp),%rax
    movq %rax,record+144(%rip)
    movq 8(%rsp),%rax
    movq %rax,record+128(%rip)
    cmpq $0x2b,%rax
    jne fail64
    movq 16(%rsp),%rax
    movq %rax,record+160(%rip)
    movq 24(%rsp),%rax
    movq %rax,record+152(%rip)
    cmpq stack_receipt(%rip),%rax
    jne fail64
    movq 32(%rsp),%rax
    movq %rax,record+136(%rip)
    cmpq $0x23,%rax
    jne fail64
    leaq stack_top(%rip),%rsp
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    incq interrupt_calls(%rip)
    movq $1,outcome(%rip)
    call emit_all
    leaq pass_text(%rip),%rsi
    movl $10,%ecx
    call emit_debug
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

emit_all:
    subq $8,%rsp
    movabsq $0x3130303045584548,%rax /* HEXE0001 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq outcome(%rip),%rax
    movq %rax,record+16(%rip)
    movq elf_bytes(%rip),%rax
    movq %rax,record+32(%rip)
    addq $(256+48+7*4096+256+DISK_BYTES),%rax
    movq %rax,record+24(%rip)
    movq user_entry(%rip),%rax
    movq %rax,record+40(%rip)
    movq snapshot_calls(%rip),%rax
    movq %rax,record+48(%rip)
    movq parser_calls(%rip),%rax
    movq %rax,record+56(%rip)
    movq load_calls(%rip),%rax
    movq %rax,record+64(%rip)
    movq plan_calls(%rip),%rax
    movq %rax,record+72(%rip)
    movq fill_calls(%rip),%rax
    movq %rax,record+80(%rip)
    movq stack_calls(%rip),%rax
    movq %rax,record+88(%rip)
    movq iret_calls(%rip),%rax
    movq %rax,record+96(%rip)
    movq interrupt_calls(%rip),%rax
    movq %rax,record+104(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+112(%rip)
    movq load_result(%rip),%rax
    movq %rax,record+120(%rip)
    movq %cr3,%rax
    movq %rax,record+232(%rip)
    xorl %eax,%eax
    str %ax
    movq %rax,record+240(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
    call emit_trace
    leaq file_stat(%rip),%rsi
    movl $48,%ecx
    call emit_trace
    movl $ELF_BASE,%esi
    movq elf_bytes(%rip),%rcx
    call emit_trace
    leaq pre_code(%rip),%rsi
    movl $(3*4096),%ecx
    call emit_trace
    movl $USER_CODE,%esi
    movl $4096,%ecx
    call emit_trace
    movl $USER_DATA,%esi
    movl $4096,%ecx
    call emit_trace
    movl $USER_STACK,%esi
    movl $4096,%ecx
    call emit_trace
    leaq user_pt(%rip),%rsi
    movl $4096,%ecx
    call emit_trace
    movl $CTX_BASE,%esi
    movl $256,%ecx
    call emit_trace
    movl $DISK_BASE,%esi
    movl $DISK_BYTES,%ecx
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
gdt_ptr:
    .word 63
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
pass_text: .ascii "EXEC_PASS\n"
reject_text: .ascii "EXEC_REJECT\n"
stat_request:
    .quad 0,0,0,9
    .ascii "/bin/init"
stat_request_end:
read_request:
    .quad 1,0,ELF_MAX,9
    .ascii "/bin/init"
read_request_end:
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0x00cff2000000ffff,0x00affa000000ffff,0,0
stack_request:
    .quad USER_STACK,0,USER_CODE+64,56,2
.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd_low,user_pt
pml4: .skip 4096
pdpt: .skip 4096
pd_low: .skip 4096
idt: .skip 4096
user_pt: .skip 4096
.balign 16
tss: .skip 104
stage: .skip 8
outcome: .skip 8
elf_bytes: .skip 8
user_entry: .skip 8
segment_index: .skip 8
snapshot_calls: .skip 8
parser_calls: .skip 8
load_calls: .skip 8
plan_calls: .skip 8
fill_calls: .skip 8
stack_calls: .skip 8
iret_calls: .skip 8
interrupt_calls: .skip 8
fault_count: .skip 8
load_result: .skip 8
saved_rsp: .skip 8
saved_result: .skip 8
file_stat: .skip 48
selector: .skip 16
fill_receipt: .skip 16
stack_receipt: .skip 16
unused_reply: .skip 64
unused_scratch: .skip 64
record: .skip 256
.balign 16
pre_code: .skip 4096
pre_data: .skip 4096
pre_stack: .skip 4096
.balign 16
.global stack,stack_top
stack: .skip 262144
stack_top:
.section .note.GNU-stack,"",@progbits
