/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot transport and independent physical-memory observer.
 * Cold owner, handoff, configuration and VM decisions execute in native HIA.
 * This separate single-BSP CPL0 fixture calls the actual native entrypoints.
 * It does not claim a CPL3 syscall-instruction or process-exit qualification.
 */
.set MB_MAGIC, 0x1badb002
.set MB_FLAGS, 3
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC, MB_FLAGS, -(MB_MAGIC+MB_FLAGS)
.section .text.boot,"ax",@progbits
.macro emit_range
.Lemit\@:
    movb (%rsi),%al
    outb %al,$0xe9
    incq %rsi
    decl %ecx
    jnz .Lemit\@
.endm
.macro emit label, count
    leaq \label(%rip),%rsi
    movl $\count,%ecx
    emit_range
.endm
.macro emit_sparse
    movq %rsi,%r12
    movq %rcx,%r13
.Lsparse_page\@:
    movq %r12,%rdi
    movl $512,%ecx
    xorl %eax,%eax
    repe scasq
    jne .Lsparse_present\@
    outb %al,$0xe9
    jmp .Lsparse_next\@
.Lsparse_present\@:
    movb $1,%al
    outb %al,$0xe9
    movq %r12,%rsi
    movl $4096,%ecx
    emit_range
.Lsparse_next\@:
    addq $4096,%r12
    subq $4096,%r13
    jnz .Lsparse_page\@
.endm
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    testl %ebx,%ebx
    jz fail32
    cmpl $0x3fff00,%ebx
    jae fail32
    xorl %eax,%eax
    movl $__bss_start,%edi
    movl $__bss_end,%ecx
    subl $__bss_start,%ecx
    shrl $2,%ecx
    rep stosl
    movl %ebx,boot_info
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    testl $0x40,(%ebx)
    jz fail32
    testl $8,(%ebx)
    jz no_modules
    cmpl $0,20(%ebx)
    jne fail32
no_modules:
    movl 44(%ebx),%ecx
    testl %ecx,%ecx
    jz fail32
    movl 48(%ebx),%esi
    testl %esi,%esi
    jz fail32
    movl %esi,%eax
    addl %ecx,%eax
    jc fail32
    cmpl $0x400000,%eax
    ja fail32
    movl %eax,map_end
    movl $e820_request+24,%edi
    xorl %edx,%edx
map_loop:
    cmpl map_end,%esi
    je map_done
    ja fail32
    movl map_end,%eax
    subl %esi,%eax
    cmpl $24,%eax
    jb fail32
    movl (%esi),%ecx
    cmpl $20,%ecx
    je map_size
    cmpl $24,%ecx
    jne fail32
map_size:
    subl $4,%eax
    cmpl %ecx,%eax
    jb fail32
    cmpl $128,%edx
    jae fail32
    movl 4(%esi),%eax
    movl %eax,0(%edi)
    movl 8(%esi),%eax
    movl %eax,4(%edi)
    movl 12(%esi),%eax
    movl %eax,8(%edi)
    movl 16(%esi),%eax
    movl %eax,12(%edi)
    movl 20(%esi),%eax
    movl %eax,16(%edi)
    movl $1,%eax
    cmpl $24,%ecx
    jne map_attrs
    movl 24(%esi),%eax
map_attrs:
    movl %eax,20(%edi)
    leal 4(%esi,%ecx),%esi
    addl $24,%edi
    incl %edx
    jmp map_loop
map_done:
    testl %edx,%edx
    jz fail32
    movl %edx,e820_request+16
    imull $24,%edx,%eax
    addl $24,%eax
    movl %eax,map_size_bytes
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4+2048
    orl $4,%eax
    movl %eax,pml4
    movl $kernel_pd,%eax
    orl $7,%eax
    movl %eax,pdpt
    movl $user_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,user_pd
    movl $kernel_pd,%edi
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
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
fail32:
    movb $'B',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
2:  cli
    hlt
    jmp 2b
.code64
.macro capture_guards output
    leaq \output(%rip),%rdi
    movq state_guard_before(%rip),%rax
    movq %rax,0(%rdi)
    movq state_guard_after(%rip),%rax
    movq %rax,8(%rdi)
    movq phase_guard_before(%rip),%rax
    movq %rax,16(%rdi)
    movq phase_guard_after(%rip),%rax
    movq %rax,24(%rdi)
    movq stack_guard_before(%rip),%rax
    movq %rax,32(%rdi)
    movq stack_guard_after(%rip),%rax
    movq %rax,40(%rdi)
.endm
.macro snapshot
    movq phase(%rip),%rax
    movq %rax,step_header+24(%rip)
    leaq state(%rip),%rsi
    leaq saved_state(%rip),%rdi
    movl $9740,%ecx
    rep movsq
    leaq pml4(%rip),%rsi
    leaq saved_tables(%rip),%rdi
    movl $3072,%ecx
    rep movsq
    capture_guards saved_guards
.endm
.macro publish_step marker=step_magic
    movq %rax,step_header+16(%rip)
    movq phase(%rip),%rax
    movq %rax,step_header+32(%rip)
    capture_guards current_guards
    emit \marker,8
    emit step_header,40
    emit saved_state,77920
    emit state,77920
    emit saved_tables,24576
    emit pml4,24576
    emit saved_guards,48
    emit current_guards,48
.endm
.macro next_step value
    movq $\value,step_header(%rip)
    movq $\value,step_header+8(%rip)
.endm
.macro anon_arguments
    leaq pmm_work(%rip),%rdi
    movl $12288,%esi
    leaq user_memory_work(%rip),%rdx
    movl $12288,%ecx
    leaq anon_context(%rip),%r8
    movl $40960,%r9d
.endm
.macro handoff_arguments
    leaq state(%rip),%rdi
    movl $77920,%esi
    leaq phase(%rip),%rdx
    movl $8,%ecx
    movq cold_status(%rip),%r8
.endm
.macro page_record kind, physical
    movq $\kind,page_header+32(%rip)
    emit page_magic,8
    emit page_header,40
.if \physical
    movq %r14,%rsi
.else
    movq %r15,%rsi
.endif
    movl $4096,%ecx
    emit_range
.endm
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    leaq idt(%rip),%rdi
    leaq exception64(%rip),%rax
    movl $256,%ecx
3:  movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    addq $16,%rdi
    loop 3b
    lidt idt_ptr(%rip)
    movq $-1,failure_stage(%rip)
    movabsq $0x9192939495969798,%rax
    movq %rax,state_guard_before(%rip)
    movq %rax,state_guard_after(%rip)
    movq %rax,phase_guard_before(%rip)
    movq %rax,phase_guard_after(%rip)
    movq %rax,stack_guard_before(%rip)
    movq %rax,stack_guard_after(%rip)
    movq $0x2badb002,boot_work(%rip)
    movl boot_info(%rip),%eax
    movq %rax,boot_work+8(%rip)
    movq $__kernel_start,boot_work+16(%rip)
    movq $__kernel_end,boot_work+24(%rip)
    leaq memory(%rip),%rdi
    movl $61504,%ecx
    movb $0xa5,%al
    rep stosb
    xorl %eax,%eax
    leaq memory(%rip),%rdi
    movl $4096,%ecx
    rep stosb
    leaq memory+36864(%rip),%rdi
    movl $12288,%ecx
    rep stosb
    leaq memory+49216(%rip),%rdi
    movl $12288,%ecx
    rep stosb
    movq $0,counters(%rip)
    movq $0x1234,counters+8(%rip)
    movq $0,counters+16(%rip)
    movq $0x5678,counters+24(%rip)
    movq $1048576,root_lengths(%rip)
    movq $0x5df000,%rax
    subq $__kernel_end,%rax
    movq %rax,root_lengths+8(%rip)
    emit trace_magic,8
    emit boot_work,32
    emit root_lengths,16
    xorl %esi,%esi
    movl $1048576,%ecx
    emit_sparse
    movl $__kernel_end,%esi
    movl root_lengths+8(%rip),%ecx
    emit_sparse
    next_step 0
    snapshot
    xorl %edi,%edi
    movl $1048576,%esi
    movl $__kernel_end,%edx
    movl root_lengths+8(%rip),%ecx
    leaq state(%rip),%r8
    movl $77920,%r9d
cold_call:
    call native_disk_boot_bitmap_memory_start
    movq %rax,cold_status(%rip)
    publish_step
    next_step 1
    snapshot
    handoff_arguments
handoff_call:
    call native_disk_init_bitmap_anon_handoff
    publish_step
    movq cold_status(%rip),%rax
    testq %rax,%rax
    jz expect_handoff_success
    cmpq step_header+16(%rip),%rax
    jne failure
    jmp complete
expect_handoff_success:
    cmpq $0,step_header+16(%rip)
    jne failure
    next_step 2
    movq $10,step_header+8(%rip)
    snapshot
    leaq config_request(%rip),%rsi
    leaq saved_config_request(%rip),%rdi
    movl $4,%ecx
    rep movsq
    movq config_request_guard_before(%rip),%rax
    movq %rax,saved_config_guards(%rip)
    movq config_request_guard_after(%rip),%rax
    movq %rax,saved_config_guards+8(%rip)
    leaq state(%rip),%rdi
    movl $77920,%esi
    leaq phase(%rip),%rdx
    movl $8,%ecx
    leaq config_request(%rip),%r8
    movl $32,%r9d
config_call:
    call native_disk_init_bitmap_anon_config
    publish_step config_magic
    emit saved_config_request,32
    emit config_request,32
    emit saved_config_guards,16
    emit config_request_guard_before,8
    emit config_request_guard_after,8
    cmpq $0,step_header+16(%rip)
    jne failure
    next_step 2
    snapshot
    anon_arguments
init_call:
    call native_disk_init_anon_init
    publish_step
    cmpq $0,step_header+16(%rip)
    jne failure
    next_step 3
    snapshot
    handoff_arguments
repeat_handoff_call:
    call native_disk_init_bitmap_anon_handoff
    publish_step
    cmpq $-16,step_header+16(%rip)
    jne failure
    next_step 4
request_loop:
    movq step_header(%rip),%rax
    subq $4,%rax
    shlq $6,%rax
    leaq requests(%rip),%rsi
    addq %rax,%rsi
    leaq anon_request(%rip),%rdi
    movl $8,%ecx
    rep movsq
    snapshot
    anon_arguments
syscall_entry_call:
    call native_disk_init_anon_syscall
    publish_step
    movq step_header(%rip),%rax
    subq $4,%rax
    leaq expected_results(%rip),%rdx
    movq (%rdx,%rax,8),%rax
    cmpq step_header+16(%rip),%rax
    jne failure
    cmpq $9,step_header(%rip)
    je complete
    movq $0,%r12
    movq $3,%r13
    cmpq $8,step_header(%rip)
    jne page_loop
    movq $1,%r12
    movq $2,%r13
page_loop:
    cmpq $7,step_header(%rip)
    jne page_selected
    cmpq $1,%r12
    je page_next
page_selected:
    leaq anon_book+32(%rip),%rax
    movq (%rax,%r12,8),%r14
    cmpq $0xc01000,%r14
    jb failure
    cmpq $0x4000000,%r14
    jae failure
    testq $4095,%r14
    jnz failure
    movq %r12,%r15
    shlq $12,%r15
    addq $0x40200000,%r15
    movq step_header(%rip),%rax
    movq %rax,page_header(%rip)
    movq %r15,page_header+8(%rip)
    movq %r14,page_header+16(%rip)
    movq $4096,page_header+24(%rip)
    cmpq $4,%rax
    je newly_mapped_page
    cmpq $8,%rax
    je newly_mapped_page
    page_record 4,0
    page_record 5,1
    jmp page_next
newly_mapped_page:
    page_record 0,0
    page_record 1,1
    movq step_header(%rip),%rax
    shlq $8,%rax
    orq %r12,%rax
    movabsq $0x3141592653580000,%rdx
    orq %rdx,%rax
    movq %r15,%rdi
    movl $512,%ecx
    rep stosq
    page_record 2,0
    page_record 3,1
page_next:
    incq %r12
    cmpq %r13,%r12
    jb page_loop
    incq step_header(%rip)
    incq step_header+8(%rip)
    jmp request_loop
failure:
    movq step_header(%rip),%rax
    movq %rax,failure_stage(%rip)
complete:
    emit end_magic,8
    emit failure_stage,8
    cmpq $-1,failure_stage(%rip)
    jne fail64
    movl $16,%eax
    outl %eax,$0xf4
4:  cli
    hlt
    jmp 4b
exception64:
    movb $'X',%al
    outb %al,$0xe9
fail64:
    movl $17,%eax
    outl %eax,$0xf4
5:  cli
    hlt
    jmp 5b
.section .rodata,"a",@progbits
.balign 8
gdt: .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr: .word gdt_end-gdt-1
.long gdt
idt_ptr: .word 4095
.quad idt
trace_magic: .ascii "HKANON02"
step_magic: .ascii "HKSTEP01"
config_magic: .ascii "HKCONF01"
page_magic: .ascii "HKPAGE01"
end_magic: .ascii "HKDONE01"
.balign 8
config_request_guard_before: .quad 0x9192939495969798
config_request:
    .quad state,pml4,__kernel_end,1
config_request_guard_after: .quad 0x9192939495969798
requests:
    .quad 0,9,0,12288,3,34,-1,0
    .quad 0,10,0x40200000,12288,1,34,-1,0
    .quad 0,10,0x40200000,12288,3,34,-1,0
    .quad 0,11,0x40201000,4096,3,34,-1,0
    .quad 0,9,0,4096,3,34,-1,0
    .quad 0,11,0x40200000,12288,3,34,-1,0
expected_results:
    .quad 0x40200000,0,0,0,0x40201000,0
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
kernel_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
boot_info: .skip 4
map_end: .skip 4
map_size_bytes: .skip 8
e820_request: .skip 24+128*24
.balign 4096
    .skip 4088
state_guard_before: .skip 8
state:
boot_work: .skip 16384
memory: .skip 61504
counters: .skip 32
state_guard_after: .skip 8
.set anon_context,state+12288
.set anon_state,anon_context+256
.set anon_request,anon_context+384
.set pmm_metadata,state+16384
.set anon_book,anon_context+8192
.set anon_pt_a,anon_context+32768
.set anon_pt_b,anon_context+36864
.set pmm_work,memory+36864
.set user_memory_work,memory+49216
.balign 8
phase_guard_before: .skip 8
phase: .skip 8
phase_guard_after: .skip 8
root_lengths: .skip 16
cold_status: .skip 8
step_header: .skip 40
page_header: .skip 40
saved_guards: .skip 48
current_guards: .skip 48
failure_stage: .skip 8
saved_state: .skip 77920
saved_tables: .skip 24576
saved_config_request: .skip 32
saved_config_guards: .skip 16
.balign 16
    .skip 8
stack_guard_before: .skip 8
stack: .skip 262144
stack_top:
stack_guard_after: .skip 8
.section .note.GNU-stack,"",@progbits
