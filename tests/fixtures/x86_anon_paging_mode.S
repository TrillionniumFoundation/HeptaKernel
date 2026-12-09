/* SPDX-License-Identifier: GPL-2.0-only
 * Independent NON-HIA boot and observation fixture. The publication under
 * test is the separately compiled HIA object; no publication occurs here.
 */
.set MB_MAGIC,0x1badb002
.set MB_FLAGS,3
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC,MB_FLAGS,-(MB_MAGIC+MB_FLAGS)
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
    movl $tables,%edi
    movl $(7*1024),%ecx
    rep stosl
    movl $api_l3,%eax
    orl $7,%eax
    movl %eax,api_root
    movl $api_kernel_pd,%eax
    orl $3,%eax
    movl %eax,api_l3
    movl $api_user_pd,%eax
    orl $7,%eax
    movl %eax,api_l3+8
    movl $current_pt,%eax
    orl $7,%eax
    movl %eax,api_user_pd
#ifdef MODE_LA57
    /* Correct five-level low identity map. The old four-level publisher
     * mistakes api_user_pd (actually a PDPT) for a PD and still commits. */
    movl $identity_pd,%eax
    orl $3,%eax
    movl %eax,api_kernel_pd
    movl $identity_pd,%edi
#else
    movl $api_kernel_pd,%edi
#endif
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $0x401007,current_pt
    movl $0x80000000,current_pt+4
    movl $0x400007,candidate_pt
    movl $0x80000000,candidate_pt+4
    movl %cr4,%eax
    orl $0x20,%eax
#ifdef MODE_LA57
    orl $0x1000,%eax
#endif
#ifdef MODE_PGE
    orl $0x80,%eax
#endif
    movl %eax,%cr4
    movl $api_root,%eax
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
#ifdef MODE_NO_WP
    movq %cr0,%rax
    andq $-65537,%rax
    movq %rax,%cr0
#endif
#ifdef MODE_PCID
    movq %cr4,%rax
    orq $0x20000,%rax
    movq %rax,%cr4
#endif
#ifdef MODE_OTHER
    /* These unrelated features are not reasons to reject this supervisor
     * table operation: all its leaves are nonglobal and no user data is read. */
    movq %cr4,%rax
    orq $0x300080,%rax
    movq %rax,%cr4
#endif
#ifdef MODE_NO_NXE
    movl $0xc0000080,%ecx
    rdmsr
    andl $-2049,%eax
    wrmsr
#endif
    /* Warm and snapshot exactly the table region before the native call. */
    leaq tables(%rip),%rsi
    leaq before_tables(%rip),%rdi
    movl $(7*512),%ecx
    rep movsq
    movq %cr0,%rax
    movq %rax,record_cr0(%rip)
    movq %cr3,%rax
    movq %rax,record_cr3(%rip)
    movq %cr4,%rax
    movq %rax,record_cr4(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,record_efer(%rip)
    pushfq
    popq record_flags(%rip)
    leaq api_root(%rip),%rdi
    leaq api_l3(%rip),%rsi
    leaq api_kernel_pd(%rip),%rdx
    leaq api_user_pd(%rip),%rcx
    leaq current_pt(%rip),%r8
    leaq candidate_pt(%rip),%r9
    call hia_anon_publish
    movq %rax,record_result(%rip)
    movq %cr0,%rax
    movq %rax,after_cr0(%rip)
    movq %cr3,%rax
    movq %rax,after_cr3(%rip)
    movq %cr4,%rax
    movq %rax,after_cr4(%rip)
    leaq tables(%rip),%rsi
    leaq after_tables(%rip),%rdi
    movl $(7*512),%ecx
    rep movsq
    leaq record(%rip),%rsi
    movl $(record_end-record),%ecx
    call dump
    leaq before_tables(%rip),%rsi
    movl $(7*4096),%ecx
    call dump
    leaq after_tables(%rip),%rsi
    movl $(7*4096),%ecx
    call dump
    movl $0x10,%eax
    movw $0xf4,%dx
    outl %eax,%dx
2:  cli
    hlt
    jmp 2b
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
.section .data,"aw",@progbits
.balign 8
record:
    .ascii "HKMODE01"
record_result: .quad -1
record_cr0: .quad 0
record_cr3: .quad 0
record_cr4: .quad 0
record_efer: .quad 0
record_flags: .quad 0
after_cr0: .quad 0
after_cr3: .quad 0
after_cr4: .quad 0
    .quad api_root,api_l3,api_kernel_pd,api_user_pd,current_pt,candidate_pt,identity_pd
record_end:
.section .bss,"aw",@nobits
.balign 4096
tables:
api_root: .skip 4096
api_l3: .skip 4096
api_kernel_pd: .skip 4096
api_user_pd: .skip 4096
current_pt: .skip 4096
candidate_pt: .skip 4096
identity_pd: .skip 4096
before_tables: .skip 7*4096
after_tables: .skip 7*4096
.balign 16
stack: .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
