/* SPDX-License-Identifier: GPL-2.0-only
 * Independent observer of existing arena publish's actual partial-effect
 * boundary. No held lease or logical owner commit is asserted. */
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
    movl $initial_root,%esi
    movl $ROOT_ADDR,%edi
    movl $(6*1024),%ecx
    rep movsl
    movl $initial_current,%esi
    movl $CONTEXT_ADDR,%edi
    movl $(122880/4),%ecx
    rep movsl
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
    leaq virtual_observation(%rip),%rdi
    movl $2048,%ecx
    movl $0xcccccccc,%eax
    rep stosl
    /* Warm the actual root and preserve all 3072 words before publication. */
    movl $ROOT_ADDR,%esi
    leaq root_before(%rip),%rdi
    movl $3072,%ecx
    rep movsq
    movl $(TARGET0-4096),%edi
    movl $1024,%ecx
    movl $0x32ab4e19,%eax
    rep stosl
    movl $TARGET0,%edi
    movl $1024,%ecx
    movl $0x919ed427,%eax
    rep stosl
    movl $TARGET1,%edi
    movl $1024,%ecx
    movl $0xa8f192bc,%eax
    rep stosl
    movl $(TARGET1+4096),%edi
    movl $1024,%ecx
    movl $0xf7319984,%eax
    rep stosl
    /* Every selected page uses the actual row projection and old zero ABI. */
    movq $0,packet(%rip)
    call project
    movq %rax,rec_project0(%rip)
    testq %rax,%rax
    jne finish
    leaq proposal+123488(%rip),%rdx
    leaq proposal+251264(%rip),%r8
    call zero
    movq %rax,rec_zero0(%rip)
    testq %rax,%rax
    jne finish
    movq $1,packet(%rip)
    call project
    movq %rax,rec_project1(%rip)
    testq %rax,%rax
    jne finish
    leaq proposal+251264(%rip),%rdx
    leaq proposal+255488(%rip),%r8
    call zero
    movq %rax,rec_zero1(%rip)
    testq %rax,%rax
    jne finish
#ifdef MODE_DIRECT
    call stage
    /* A populated candidate fails the original initial-attach condition. */
    movq $0,publish_packet+16(%rip)
    call publish
    movq %rax,rec_first(%rip)
    call snapshot_first
    /* Replacement without an earlier attach is also refused. */
    movq $1,publish_packet+16(%rip)
    call publish
    movq %rax,rec_second(%rip)
#else
    /* Original prerequisite is empty banks, before stage. It writes PDE1. */
    movq $0,publish_packet+16(%rip)
    call publish
    movq %rax,rec_first(%rip)
    call snapshot_first
    testq %rax,%rax
    jne finish
    call stage
#ifdef MODE_PARTIAL
    /* Invalid duplicate physical leaf forces old replacement refusal. */
    movq CANDIDATE_BANK,%rax
    movq %rax,CANDIDATE_BANK+8
#endif
    movq $1,publish_packet+16(%rip)
    call publish
    movq %rax,rec_second(%rip)
#ifdef MODE_PARTIAL
    /* Original initial_attach cannot restore PDE1 absent. */
    movq $0,publish_packet+16(%rip)
    call publish
    movq %rax,rec_third(%rip)
#endif
#ifdef MODE_SUCCESS
    /* Actual hardware page walk through newly attached nonempty bank. */
    movl $0x40200000,%esi
    leaq virtual_observation(%rip),%rdi
    movl $1024,%ecx
    rep movsq
#endif
#endif
finish:
    movq %cr3,%rax
    movq %rax,rec_cr3(%rip)
    movq CONTEXT_ADDR+272,%rax
    movq %rax,rec_generation(%rip)
    /* Active and inactive banks plus full owner bytes except intentional
     * candidate-stage bank must remain the original current state. */
    movl $CONTEXT_ADDR,%esi
    leaq initial_current(%rip),%rdi
    movl $36864,%ecx
    repe cmpsb
    sete rec_context_prefix_equal(%rip)
    movl $(CONTEXT_ADDR+40960),%esi
    leaq initial_current+40960(%rip),%rdi
    movl $(122880-40960),%ecx
    repe cmpsb
    sete rec_context_suffix_equal(%rip)
    leaq proposal(%rip),%rsi
    leaq proposal_ref(%rip),%rdi
    movl $524288,%ecx
    repe cmpsb
    sete rec_proposal_equal(%rip)
    movq ROOT_ADDR+16384+8,%rax
    movq %rax,rec_final_pde(%rip)
    leaq record(%rip),%rsi
    movl $(record_end-record),%ecx
    call dump
    leaq root_before(%rip),%rsi
    movl $24576,%ecx
    call dump
    leaq root_first(%rip),%rsi
    movl $24576,%ecx
    call dump
    movl $ROOT_ADDR,%esi
    movl $24576,%ecx
    call dump
    movl $CURRENT_BANK,%esi
    movl $8192,%ecx
    call dump
    movl $(TARGET0-4096),%esi
    movl $4096,%ecx
    call dump
    movl $TARGET0,%esi
    movl $4096,%ecx
    call dump
    movl $TARGET1,%esi
    movl $4096,%ecx
    call dump
    movl $(TARGET1+4096),%esi
    movl $4096,%ecx
    call dump
    leaq virtual_observation(%rip),%rsi
    movl $8192,%ecx
    call dump
    movl $0x10,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
project:
    subq $8,%rsp
    movl $CONTEXT_ADDR,%edi
    movl $122880,%esi
    leaq proposal(%rip),%rdx
    movl $524288,%ecx
    leaq packet(%rip),%r8
    movl $72,%r9d
    call native_linux_x86_domain_zero_row_project_v1
    addq $8,%rsp
    ret
zero:
    subq $8,%rsp
    leaq packet+8(%rip),%rdi
    movl $64,%esi
    movl $4096,%ecx
    movl $4096,%r9d
    call hia_arena_zero
    addq $8,%rsp
    ret
stage:
    leaq proposal+128128+36864(%rip),%rsi
    movl $CANDIDATE_BANK,%edi
    movl $512,%ecx
    rep movsq
    ret
publish:
    subq $8,%rsp
    leaq publish_packet(%rip),%rdi
    movl $128,%esi
    movl $CURRENT_BANK,%edx
    movl $4096,%ecx
    movl $CANDIDATE_BANK,%r8d
    movl $4096,%r9d
    call hia_arena_publish
    addq $8,%rsp
    ret
snapshot_first:
    pushq %rax
    movq ROOT_ADDR+16384+8,%rax
    movq %rax,rec_first_pde(%rip)
    movl $ROOT_ADDR,%esi
    leaq root_first(%rip),%rdi
    movl $3072,%ecx
    rep movsq
    popq %rax
    ret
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
initial_current: .incbin "current.bin"
.balign 8
initial_root: .incbin "root.bin"
.balign 8
proposal_ref: .incbin "proposal.bin"
.section .data,"aw",@progbits
.balign 8
record:
    .ascii "HKDPUB01"
rec_project0: .quad -1
rec_zero0: .quad -1
rec_project1: .quad -1
rec_zero1: .quad -1
rec_first: .quad -1
rec_second: .quad -1
rec_third: .quad -1
rec_first_pde: .quad 0
rec_final_pde: .quad 0
rec_cr3: .quad 0
rec_generation: .quad 0
rec_context_prefix_equal: .quad 0
rec_context_suffix_equal: .quad 0
rec_proposal_equal: .quad 0
record_end:
.balign 8
packet: .quad 0
    .fill 64,1,0xcc
publish_packet: .incbin "publish.bin"
.balign 8
proposal: .incbin "proposal.bin"
.section .bss,"aw",@nobits
.balign 16
root_before: .skip 24576
root_first: .skip 24576
virtual_observation: .skip 8192
    .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
