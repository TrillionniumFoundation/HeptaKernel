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
.macro emit_buffer label, count
    leaq \label(%rip),%rsi
    movl $\count,%ecx
.Lemit_loop\@:
    movb (%rsi),%al
    outb %al,$0xe9
    incq %rsi
    decl %ecx
    jnz .Lemit_loop\@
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
    leaq arenas(%rip),%r12
    movl $1,%r13d
admit_arena:
    movq $1,failure_stage(%rip)
    movq (%r12),%rax
    movq %rax,e820_request(%rip)
    movq 8(%r12),%rax
    movq %rax,e820_request+8(%rip)
    leaq e820_request(%rip),%rdi
    movl map_size_bytes(%rip),%esi
    leaq e820_reply(%rip),%rdx
    movl $16,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call e820_f0
    testl %eax,%eax
    jnz fail64
    cmpq $0,e820_reply(%rip)
    jne fail64
    movq 8(%r12),%rax
    cmpq %rax,e820_reply+8(%rip)
    jne fail64
    addq $16,%r12
    decl %r13d
    jnz admit_arena
    movb $'E',%al
    outb %al,$0xe9

    leaq initial_state(%rip),%rsi
    leaq state(%rip),%rdi
    movl $STATE_BYTES,%ecx
    rep movsb
    movabsq $0x9192939495969798,%rax
    movq %rax,state_guard_before(%rip)
    movq %rax,state_guard_after(%rip)
    movq %rax,request_guard_before(%rip)
    movq %rax,request_guard_after(%rip)
    movq %rax,reply_guard_before(%rip)
    movq %rax,reply_guard_after(%rip)
    leaq cases(%rip),%r12
    movl $CASE_COUNT,%r13d
case_loop:
    movq %r12,%rsi
    leaq request(%rip),%rdi
    movl $32,%ecx
    rep movsb
    leaq request(%rip),%rdi
    movl $32,%esi
    leaq reply(%rip),%rdx
    movl $24,%ecx
    leaq state(%rip),%r8
    movl $STATE_BYTES,%r9d
    /* Each call must publish this reply; a preceding refusal is no oracle. */
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,reply(%rip)
    movq %rax,reply+8(%rip)
    movq %rax,reply+16(%rip)
#ifdef STALE_REPLY
    /* Case 4 follows another status-4 reply. Skipping only this call would
     * pass with stale bytes if the per-call initialization above were absent.
     */
    cmpl $(CASE_COUNT-4),%r13d
    jne call_allocator
    movl $4,%eax
    jmp after_allocator
#endif
call_allocator:
    movq $10,failure_stage(%rip)
    call pmm_f0
after_allocator:
    movl %eax,last_status(%rip)
    movl $CASE_COUNT,%eax
    subl %r13d,%eax
    movl %eax,case_index(%rip)
    movb $'D',%al
    outb %al,$0xe9
    emit_buffer case_index, 8
    emit_buffer last_status, 8
    emit_buffer request, 32
    emit_buffer reply, 24
    emit_buffer state, STATE_BYTES
    emit_buffer state_guard_before, 8
    emit_buffer state_guard_after, 8
    emit_buffer request_guard_before, 8
    emit_buffer request_guard_after, 8
    emit_buffer reply_guard_before, 8
    emit_buffer reply_guard_after, 8
    movq $20,failure_stage(%rip)
    movl last_status(%rip),%eax
    cmpl 32(%r12),%eax
    jne fail64
    movq $30,failure_stage(%rip)
    movq %r12,%rsi
    leaq request(%rip),%rdi
    movl $32,%ecx
    repe cmpsb
    jne fail64
    movq $40,failure_stage(%rip)
    leaq 32(%r12),%rsi
    leaq reply(%rip),%rdi
    movl $24,%ecx
    repe cmpsb
    jne fail64
    movq $50,failure_stage(%rip)
    leaq 64(%r12),%rsi
    leaq state(%rip),%rdi
    movl $STATE_BYTES,%ecx
    repe cmpsb
    jne fail64
    movq $60,failure_stage(%rip)
    movabsq $0x9192939495969798,%rax
    cmpq %rax,state_guard_before(%rip)
    jne fail64
    cmpq %rax,state_guard_after(%rip)
    jne fail64
    cmpq %rax,request_guard_before(%rip)
    jne fail64
    cmpq %rax,request_guard_after(%rip)
    jne fail64
    cmpq %rax,reply_guard_before(%rip)
    jne fail64
    cmpq %rax,reply_guard_after(%rip)
    jne fail64
    movq $70,failure_stage(%rip)
    movq 56(%r12),%rax
    cmpq $1,%rax
    je fill_physical
    cmpq $2,%rax
    je verify_physical
    testq %rax,%rax
    jnz fail64
    jmp next_case
fill_physical:
    movq reply+8(%rip),%r14
    movq reply+16(%rip),%r15
    testq %r15,%r15
    jz fail64
fill_page:
    movq $80,failure_stage(%rip)
    movq %r14,%r8
    subq $0x601000,%r8
    shrq $12,%r8
    cmpq $3,%r8
    jb fail64
    cmpq $129,%r8
    jae fail64
    leaq page_live(%rip),%r9
    cmpq $0,(%r9,%r8,8)
    jne fail64
    movq $1,(%r9,%r8,8)
    leaq page_generation(%rip),%r9
    incq (%r9,%r8,8)
    movq (%r9,%r8,8),%r10
    testq %r10,%r10
    jz fail64
    cmpq $1,%r10
    je first_generation
    incq reused_pages(%rip)
first_generation:
    movq %r10,%rax
    shlq $32,%rax
    movabsq $0xa5b6c7d812345678,%r11
    xorq %r11,%rax
    xorq %r14,%rax
    movq %r14,%rdi
#ifdef SKIP_REUSE_FILL
    cmpq $1,%r10
    ja fill_skipped
#endif
    movl $512,%ecx
    rep stosq
    incq written_pages(%rip)
fill_skipped:
    addq $4096,%r14
    decq %r15
    jnz fill_page
#ifdef CORRUPT_PHYSICAL
    cmpq $0,corrupted(%rip)
    jne next_case
    movq reply+8(%rip),%rdi
    movq $1,(%rdi)
    movq $1,corrupted(%rip)
#endif
    jmp next_case
verify_physical:
    movq reply+8(%rip),%r14
    movq reply+16(%rip),%r15
    testq %r15,%r15
    jz fail64
verify_page:
    movq $90,failure_stage(%rip)
    movq %r14,%r8
    subq $0x601000,%r8
    shrq $12,%r8
    cmpq $3,%r8
    jb fail64
    cmpq $129,%r8
    jae fail64
    leaq page_live(%rip),%r9
    cmpq $1,(%r9,%r8,8)
    jne fail64
    leaq page_generation(%rip),%r9
    movq (%r9,%r8,8),%rax
    testq %rax,%rax
    jz fail64
    shlq $32,%rax
    movabsq $0xa5b6c7d812345678,%r11
    xorq %r11,%rax
    xorq %r14,%rax
    movq %r14,%rdi
    movq $91,failure_stage(%rip)
    movl $512,%ecx
4:  cmpq %rax,(%rdi)
    jne fail64
    addq $8,%rdi
    loop 4b
    leaq page_live(%rip),%r9
    movq $0,(%r9,%r8,8)
    incq verified_pages(%rip)
    addq $4096,%r14
    decq %r15
    jnz verify_page
next_case:
    addq $CASE_BYTES,%r12
    decl %r13d
    jnz case_loop
    movq $100,failure_stage(%rip)
    leaq page_live(%rip),%rdi
    movl $129,%ecx
    xorl %eax,%eax
    repe scasq
    jne fail64
    movq written_pages(%rip),%rax
    cmpq verified_pages(%rip),%rax
    jne fail64
    movb $'T',%al
    outb %al,$0xe9
    emit_buffer written_pages, 8
    emit_buffer verified_pages, 8
    emit_buffer reused_pages, 8
    emit_buffer page_generation, 1032
    emit_buffer page_live, 1032
#ifdef INVALID_STATE
    movb $'R',%al
#else
    movb $'C',%al
#endif
    outb %al,$0xe9
    movl $16,%eax
    outl %eax,$0xf4
5:  cli
    hlt
    jmp 5b
exception64:
    movq $250,failure_stage(%rip)
fail64:
    movb $'F',%al
    outb %al,$0xe9
    emit_buffer failure_stage, 8
    emit_buffer case_index, 8
    movl $17,%eax
    outl %eax,$0xf4
6:  cli
    hlt
    jmp 6b

.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
arenas:
    .quad 0x601000,129
initial_state:
    .incbin INITIAL_PATH
cases:
    .incbin CASES_PATH

.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.balign 16
boot_info: .skip 4
map_end: .skip 4
map_size_bytes: .skip 8
e820_request: .skip 24+128*24
e820_reply: .skip 16
state_guard_before: .skip 8
state: .skip STATE_BYTES
state_guard_after: .skip 8
.balign 8
request_guard_before: .skip 8
request: .skip 32
request_guard_after: .skip 8
reply_guard_before: .skip 8
reply: .skip 24
reply_guard_after: .skip 8
corrupted: .skip 8
case_index: .skip 8
last_status: .skip 8
failure_stage: .skip 8
written_pages: .skip 8
verified_pages: .skip 8
reused_pages: .skip 8
page_generation: .skip 1032
page_live: .skip 1032
.balign 16
stack: .skip 131072
stack_top:
.section .note.GNU-stack,"",@progbits
