/* SPDX-License-Identifier: GPL-2.0-only
 * Non-HIA collector for native entry-owner boundary calls. Input records have
 * only kind/root/target/stack/mode. Expected results remain in the host oracle.
 * Harness storage is above 7 MiB; all subject roots are separate below 6 MiB.
 */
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
    jne abort32
    lgdt bootstrap_gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    movl $pml4,%edi
    xorl %eax,%eax
    movl $3072,%ecx
    rep stosl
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
    orl $0x900,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
abort32:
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
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x3130303041454b48,%rax
    movq %rax,results(%rip)
    movq $CASE_COUNT,results+8(%rip)
    leaq cases(%rip),%r12
    leaq records(%rip),%r13
    xorq %r14,%r14
next_case:
    cli
    xorl %eax,%eax
    xorl %edx,%edx
    movl $0xc0000081,%ecx
    wrmsr
    movl $0xc0000082,%ecx
    wrmsr
    movl $0xc0000084,%ecx
    wrmsr
    movl $0xc0000101,%ecx
    wrmsr
    movl $0xc0000102,%ecx
    wrmsr
    movl $0xc0000080,%ecx
    movl $0xd00,%eax
    wrmsr
    cmpq $2,32(%r12)
    jne prepare_memory
    movl $0xc0000102,%ecx
    cmpq $0,0(%r12)
    je seed_stale
    movl $0xc0000082,%ecx
seed_stale:
    movl $0x12340,%eax
    wrmsr
prepare_memory:
    movq 8(%r12),%rdi
    subq $16,%rdi
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movl $13,%ecx
    rep stosq
    movq 8(%r12),%rdi
    cmpq $0,0(%r12)
    jne prepare_gdt
    movq 16(%r12),%rax
    movq %rax,(%rdi)
    movq 24(%r12),%rax
    movq %rax,8(%rdi)
    jmp maybe_bad_words
prepare_gdt:
    leaq subject_gdt(%rip),%rsi
    movl $9,%ecx
    rep movsq
maybe_bad_words:
    cmpq $3,32(%r12)
    jne copy_input
    movq 8(%r12),%rdi
    xorq $8,8(%rdi)
copy_input:
    movq %r12,%rsi
    movq %r13,%rdi
    movl $5,%ecx
    rep movsq
    movabsq $0x1032547698badcfe,%rbx
    movabsq $0x0123456789abcdef,%rbp
    movabsq $0xaa55aa55aa55aa55,%r15
    movq 8(%r12),%rdi
    movq 16(%r12),%rsi
    movq 24(%r12),%rdx
    cmpq $1,32(%r12)
    jne choose_call
    sti
choose_call:
    cmpq $0,0(%r12)
    jne setup_call
.global gs_call_site,gs_call_return
gs_call_site:
    call native_vfs_syscall_gs
gs_call_return:
    jmp collect
setup_call:
    xorl %edx,%edx
    xorl %ecx,%ecx
    xorl %r8d,%r8d
    movl $0xd00,%r9d
.global setup_call_site,setup_call_return
setup_call_site:
    call native_syscall_setup
setup_call_return:
collect:
    movq %rax,40(%r13)
    pushfq
    popq %r11
    cli
    movq %r11,48(%r13)
    movq %rsp,56(%r13)
    movq %rbx,112(%r13)
    movq %rbp,120(%r13)
    movq %r12,128(%r13)
    movq %r13,136(%r13)
    movq %r14,144(%r13)
    movq %r15,152(%r13)
.macro READ_MSR index,offset
    movl $\index,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,\offset(%r13)
.endm
    READ_MSR 0xc0000081,64
    READ_MSR 0xc0000084,72
    READ_MSR 0xc0000082,80
    READ_MSR 0xc0000080,88
    READ_MSR 0xc0000101,96
    READ_MSR 0xc0000102,104
    movq 8(%r12),%rsi
    subq $16,%rsi
    leaq 160(%r13),%rdi
    movl $13,%ecx
    rep movsq
    addq $40,%r12
    addq $264,%r13
    incq %r14
    cmpq $CASE_COUNT,%r14
    jb next_case
    leaq results(%rip),%rsi
    movl $(16+CASE_COUNT*264),%ecx
    movw $0xe9,%dx
emit:
    lodsb
    outb %al,%dx
    loop emit
    movl $0x10,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.section .rodata,"a",@progbits
.balign 16
bootstrap_gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
bootstrap_gdt_ptr:
    .word 31
    .quad bootstrap_gdt
subject_gdt:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff,0,0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.global cases
cases:
    .incbin "cases.bin"
cases_end:
.if (cases_end-cases) != CASE_COUNT*40
    .error "case record size changed"
.endif
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.balign 16
stack: .skip 65536
.global stack_top,records
stack_top:
results: .skip 16
records: .skip CASE_COUNT*264
.section .note.GNU-stack,"",@progbits
