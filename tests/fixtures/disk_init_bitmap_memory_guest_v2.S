/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot transport and independent physical-memory observer.
 * Linux zero-area claim/release decisions execute in native HIA.
 * Generation and live-state witnesses belong to this independent observer.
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
    orl $0x100,%eax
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
    movabsq $0x9192939495969798,%rax
    movq %rax,state_guard_before(%rip)
    movq %rax,state_guard_after(%rip)
    movq $0x2badb002,boot_work(%rip)
    movl boot_info(%rip),%eax
    movq %rax,boot_work+8(%rip)
    movq $__kernel_start,boot_work+16(%rip)
    movq $__kernel_end,boot_work+24(%rip)
#ifdef BAD_BOOT
    xorq $1,boot_work(%rip)
#endif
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
    movq $-1,counters(%rip)
    movq $0x1234,counters+8(%rip)
    movq $-1,counters+16(%rip)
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
    movq $0,call_index(%rip)
call_loop:
    emit call_magic,8
    emit call_index,8
    emit shape,8
    emit state,77920
    movq $-1,stage_statuses(%rip)
    movq $-1,stage_statuses+8(%rip)
#ifdef AGGREGATE_OWNER
    xorl %edi,%edi
    movl $1048576,%esi
    movl $__kernel_end,%edx
    movl root_lengths+8(%rip),%ecx
    leaq state(%rip),%r8
    movl shape(%rip),%r9d
aggregate_native_call:
    call native_disk_boot_bitmap_memory_start
#else
    cmpq $0,call_index(%rip)
    jne memory_call
    xorl %edi,%edi
    movl $1048576,%esi
    movl $__kernel_end,%edx
    movl root_lengths+8(%rip),%ecx
    leaq boot_work(%rip),%r8
    movl $16384,%r9d
boot_native_call:
    call native_disk_boot_memory
    movq %rax,stage_statuses(%rip)
    testq %rax,%rax
    jnz native_done
memory_call:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq memory(%rip),%rdx
    movl $61504,%ecx
    leaq counters(%rip),%r8
    movl $32,%r9d
memory_native_call:
    call native_disk_init_memory_start
    movq %rax,stage_statuses+8(%rip)
#endif
native_done:
#ifndef STALE_STATUS
    movq %rax,observed_status(%rip)
#else
    movq $123,observed_status(%rip)
#endif
    emit observed_status,8
    emit stage_statuses,16
    emit state,77920
    emit state_guard_before,8
    emit state_guard_after,8
    cmpq $0,call_index(%rip)
    jne complete
    emit physical_magic,8
    cmpq $0,observed_status(%rip)
    jne no_physical
    leaq memory+49216+128(%rip),%r12
    xorq %r13,%r13
geometry:
    movq (%r12,%r13,8),%rax
    cmpq $0xc01000,%rax
    jb geometry_failed
    cmpq $0x4000000,%rax
    jae geometry_failed
    testq $4095,%rax
    jnz geometry_failed
    xorq %r14,%r14
distinct:
    cmpq %r13,%r14
    je geometry_next
    cmpq (%r12,%r14,8),%rax
    je geometry_failed
    incq %r14
    jmp distinct
geometry_next:
    incq %r13
    cmpq $6,%r13
    jb geometry
    movq $6,physical_count(%rip)
    xorq %r13,%r13
fill_page:
    movq (%r12,%r13,8),%rdi
    movabsq $0x3141592653580000,%rax
    orq %r13,%rax
#ifdef SKIP_FILL
    cmpq $5,%r13
    je next_fill
#endif
    movl $512,%ecx
    rep stosq
    incq written(%rip)
next_fill:
    incq %r13
    cmpq $6,%r13
    jb fill_page
#ifdef CORRUPT_PHYSICAL
    movq (%r12),%rax
    xorq $1,64(%rax)
#endif
    xorq %r13,%r13
verify_page:
    movq (%r12,%r13,8),%rdi
    movabsq $0x3141592653580000,%rax
    orq %r13,%rax
    movl $512,%ecx
    repe scasq
    jne physical_failed
    incq verified(%rip)
    jmp next_verify
physical_failed:
    movq $91,failure_stage(%rip)
next_verify:
    incq %r13
    cmpq $6,%r13
    jb verify_page
    emit physical_count,32
    emit memory+49216+128,48
    xorq %r13,%r13
dump_page:
    movq (%r12,%r13,8),%rsi
    movl $4096,%ecx
    emit_range
    incq %r13
    cmpq $6,%r13
    jb dump_page
    jmp replay
geometry_failed:
    movq $90,failure_stage(%rip)
no_physical:
    emit physical_count,32
replay:
    incq call_index(%rip)
    jmp call_loop
complete:
    emit end_magic,8
    cmpq $0,failure_stage(%rip)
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
trace_magic: .ascii "HKMBG001"
call_magic: .ascii "HKCALL01"
physical_magic: .ascii "HKPHYS01"
end_magic: .ascii "HKEND001"
shape:
#ifdef SHORT_STATE
.quad 77919
#else
.quad 77920
#endif
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
boot_info: .skip 4
map_end: .skip 4
map_size_bytes: .skip 8
e820_request: .skip 24+128*24
.balign 16
state_guard_before: .skip 8
state:
boot_work: .skip 16384
memory: .skip 61504
counters: .skip 32
state_guard_after: .skip 8
root_lengths: .skip 16
observed_status: .skip 8
stage_statuses: .skip 16
call_index: .skip 8
physical_count: .skip 8
written: .skip 8
verified: .skip 8
failure_stage: .skip 8
.balign 16
stack: .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
