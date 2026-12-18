/* SPDX-License-Identifier: GPL-2.0-only
 * Bounded architecture fixture for the real HIA brk coordinator.
 * Initial paging, input transport and observation only. Heap allocation,
 * clearing, book changes, PTE publication and break decisions belong to HIA.
 */
.include "guest-brk-layout.inc"
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002
.long 3
.long -(0x1badb002 + 3)

.section .boot,"ax",@progbits
.code32
.globl _start, bootstrap32_end, long_mode, boot_before_attach, boot_after_attach
_start:
    cli
    cld
    lgdt gdt_pointer32
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov $PAGING_BASE,%edi
    xor %eax,%eax
    mov $(PAGING_BYTES / 4),%ecx
    rep stosl
    movl $(PAGING_BASE + 4096 + 7),PAGING_BASE
    movl $(PAGING_BASE + 4096 + 3),PAGING_BASE+2048
    movl $(PAGING_BASE + 8192 + 7),PAGING_BASE+4096
    movl $(PAGING_BASE + 16384 + 7),PAGING_BASE+4104
    movl $(PAGING_BASE + 20480 + 7),PAGING_BASE+16384
    mov OWNER_BASE+280,%eax
    test %eax,%eax
    jnz 1f
    mov $(OWNER_BASE+32768+7),%eax
    jmp 2f
1:  mov $(OWNER_BASE+36864+7),%eax
2:  mov %eax,PAGING_BASE+16392
    mov $(PAGING_BASE+8192),%edi
    xor %ebx,%ebx
    mov $512,%ecx
3:  mov %ebx,%eax
    or $0x83,%eax
    mov %eax,(%edi)
    movl $0,4(%edi)
    add $0x200000,%ebx
    add $8,%edi
    loop 3b
    mov OWNER_BASE+CLAIM_OFFSET+136,%eax
    or $5,%eax
    mov %eax,PAGING_BASE+20480
    mov OWNER_BASE+CLAIM_OFFSET+128,%eax
    or $7,%eax
    mov %eax,PAGING_BASE+20496
    movl $0x80000000,PAGING_BASE+20500
    mov $(OWNER_BASE+CLAIM_OFFSET+144),%esi
    mov $(PAGING_BASE+20512),%edi
    mov $4,%ecx
4:  mov (%esi),%eax
    or $7,%eax
    mov %eax,(%edi)
    movl $0x80000000,4(%edi)
    add $8,%esi
    add $8,%edi
    loop 4b
    mov $0x20,%eax
    mov %eax,%cr4
    mov $0xc0000080,%ecx
    rdmsr
    or $0x901,%eax
    wrmsr
    mov $PAGING_BASE,%eax
    mov %eax,%cr3
    mov %cr0,%eax
    or $0x80010001,%eax
    mov %eax,%cr0
    ljmp $0x08,$long_mode
bootstrap32_end:

.code64
long_mode:
    mov $0x10,%eax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    xor %eax,%eax
    mov %ax,%fs
    mov %ax,%gs
    cld
    mov $KERNEL_STACK_BASE,%edi
    mov $KERNEL_STACK_BYTES,%ecx
    mov $0xcc,%eax
    rep stosb
    mov $FAULT_STACK_BASE,%edi
    mov $FAULT_STACK_BYTES,%ecx
    mov $0xa7,%eax
    rep stosb
    mov $KERNEL_STACK_TOP,%rsp
    mov $POOL_BASE,%edi
    mov $POOL_BYTES,%ecx
    mov $0xa5,%eax
    rep stosb
    mov $(OWNER_BASE+CLAIM_OFFSET+128),%r8
    mov $6,%r9d
5:  mov (%r8),%rdi
    xor %eax,%eax
    mov $4096,%ecx
    rep stosb
    add $8,%r8
    dec %r9d
    jnz 5b
    lea user_code_start(%rip),%rsi
    mov OWNER_BASE+CLAIM_OFFSET+136,%rdi
    mov $(user_code_end-user_code_start),%ecx
    rep movsb
    lea user_plan_start(%rip),%rsi
    mov OWNER_BASE+CLAIM_OFFSET+144,%rdi
    mov $(user_plan_end-user_plan_start),%ecx
    rep movsb
    lea tss64(%rip),%rax
    mov %ax,gdt_tss+2(%rip)
    shr $16,%rax
    mov %al,gdt_tss+4(%rip)
    shr $8,%rax
    mov %al,gdt_tss+7(%rip)
    shr $8,%rax
    mov %eax,gdt_tss+8(%rip)
    movq $KERNEL_STACK_TOP,tss64+4(%rip)
    movq $FAULT_STACK_TOP,tss64+36(%rip)
    movw $104,tss64+102(%rip)
    lgdt gdt_pointer64(%rip)
    mov $0x28,%eax
    ltr %ax
    lea idt64(%rip),%rdi
    lea fatal_handler(%rip),%rax
    mov $256,%ecx
6:  mov %ax,(%rdi)
    movw $8,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    mov %rax,%rdx
    shr $16,%rdx
    mov %dx,6(%rdi)
    shr $16,%rdx
    mov %edx,8(%rdi)
    movl $0,12(%rdi)
    add $16,%rdi
    dec %ecx
    jnz 6b
    lea page_fault_handler(%rip),%rax
    mov %ax,idt64+224(%rip)
    movb $1,idt64+228(%rip)
    mov %rax,%rdx
    shr $16,%rdx
    mov %dx,idt64+230(%rip)
    shr $16,%rdx
    mov %edx,idt64+232(%rip)
    lidt idt_pointer(%rip)
    mov $0xc0000081,%ecx
    xor %eax,%eax
    mov $0x00100008,%edx
    wrmsr
    mov $0xc0000082,%ecx
    lea syscall_entry(%rip),%rax
    mov %rax,%rdx
    shr $32,%rdx
    wrmsr
    mov $0xc0000084,%ecx
    mov $0x700,%eax
    xor %edx,%edx
    wrmsr
boot_before_attach:
    call invoke_attach
boot_after_attach:
    mov %rax,record_status(%rip)
    movq $1,record_kind(%rip)
    movq $-1,record_step(%rip)
    call emit_record
    cmpq $0,record_status(%rip)
    jne fatal_handler
    pushq $0x1b
    pushq $USER_STACK_TOP
    pushq $2
    pushq $0x23
    pushq $USER_CODE
    iretq

.globl invoke_attach, invoke_attach_end, attach_native_call, attach_native_return
invoke_attach:
    push %rbp
    mov %rsp,%rbp
    lea loader_ranges(%rip),%rdi
    mov $32,%esi
    mov $OWNER_BASE,%edx
    mov $OWNER_BYTES,%ecx
    mov $HEAP_CEILING,%r8d
    mov %rsp,last_native_rsp(%rip)
attach_native_call:
    call native_disk_init_brk_attach
attach_native_return:
    leave
    ret
invoke_attach_end:

.globl syscall_entry, syscall_entry_end, syscall_native_dispatch, syscall_native_done
syscall_entry:
    mov %rax,user_saved+0(%rip)
    mov %rbx,user_saved+8(%rip)
    mov %rcx,user_saved+16(%rip)
    mov %rdx,user_saved+24(%rip)
    mov %rsi,user_saved+32(%rip)
    mov %rdi,user_saved+40(%rip)
    mov %rbp,user_saved+48(%rip)
    mov %rsp,user_saved+56(%rip)
    mov %r8,user_saved+64(%rip)
    mov %r9,user_saved+72(%rip)
    mov %r10,user_saved+80(%rip)
    mov %r11,user_saved+88(%rip)
    mov %r12,user_saved+96(%rip)
    mov %r13,user_saved+104(%rip)
    mov %r14,user_saved+112(%rip)
    mov %r15,user_saved+120(%rip)
    mov $KERNEL_STACK_TOP,%rsp
    cmp $PRIVATE_DONE,%rax
    je guest_done
syscall_native_dispatch:
    call invoke_brk
syscall_native_done:
    mov %rax,record_status(%rip)
    mov %rax,native_result(%rip)
    movq $2,record_kind(%rip)
    mov user_saved+104(%rip),%rax
    mov %rax,record_step(%rip)
    mov user_saved+0(%rip),%rax
    mov %rax,record_number(%rip)
    mov user_saved+16(%rip),%rax
    mov %rax,record_rip(%rip)
    mov user_saved+56(%rip),%rax
    mov %rax,record_rsp(%rip)
    call emit_record
    mov user_saved+8(%rip),%rbx
    mov user_saved+16(%rip),%rcx
    mov user_saved+24(%rip),%rdx
    mov user_saved+32(%rip),%rsi
    mov user_saved+40(%rip),%rdi
    mov user_saved+48(%rip),%rbp
    mov user_saved+64(%rip),%r8
    mov user_saved+72(%rip),%r9
    mov user_saved+80(%rip),%r10
    mov user_saved+88(%rip),%r11
    mov user_saved+96(%rip),%r12
    mov user_saved+104(%rip),%r13
    mov user_saved+112(%rip),%r14
    mov user_saved+120(%rip),%r15
    mov native_result(%rip),%rax
    mov user_saved+56(%rip),%rsp
    sysretq
syscall_entry_end:

.globl invoke_brk, invoke_brk_end, brk_native_call, brk_native_return
invoke_brk:
    push %rbp
    mov %rsp,%rbp
    movq $0,OWNER_BASE+384
    mov user_saved+0(%rip),%rax
    mov %rax,OWNER_BASE+392
    mov user_saved+40(%rip),%rax
    mov %rax,OWNER_BASE+400
    movq $0,OWNER_BASE+408
    movq $0,OWNER_BASE+416
    movq $0,OWNER_BASE+424
    movq $0,OWNER_BASE+432
    movq $0,OWNER_BASE+440
    mov $(OWNER_BASE+POOL_OFFSET),%edi
    mov $12288,%esi
    mov $(OWNER_BASE+CLAIM_OFFSET),%edx
    mov $12288,%ecx
    mov $OWNER_BASE,%r8d
    mov $CONTEXT_BYTES,%r9d
    mov %rsp,last_native_rsp(%rip)
brk_native_call:
    call native_disk_init_brk_syscall
brk_native_return:
    leave
    ret
invoke_brk_end:

.globl guest_done, guest_halt
guest_done:
    movq $4,record_kind(%rip)
    mov user_saved+104(%rip),%rax
    mov %rax,record_step(%rip)
    mov user_saved+0(%rip),%rax
    mov %rax,record_number(%rip)
    mov user_saved+40(%rip),%rax
    mov %rax,record_status(%rip)
    mov user_saved+16(%rip),%rax
    mov %rax,record_rip(%rip)
    mov user_saved+56(%rip),%rax
    mov %rax,record_rsp(%rip)
    call emit_record
    mov $0x10,%eax
    mov $0xf4,%edx
    out %eax,%dx
guest_halt:
    cli
    hlt
    jmp guest_halt

.globl page_fault_handler, page_fault_return, fatal_handler
page_fault_handler:
    push %rbp
    mov %rsp,%rbp
    push %rax
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %r8
    push %r9
    push %r10
    push %r11
    cmpq $4,8(%rbp)
    jne fatal_handler
    mov $(USER_CODE+user_probe_fault-user_code_start),%eax
    cmp %rax,16(%rbp)
    jne fatal_handler
    mov %cr2,%rax
    mov %rax,record_fault_address(%rip)
    mov 8(%rbp),%rax
    mov %rax,record_fault_error(%rip)
    mov %rax,record_status(%rip)
    mov 16(%rbp),%rax
    mov %rax,record_fault_rip(%rip)
    mov %rax,record_rip(%rip)
    mov 40(%rbp),%rax
    mov %rax,record_rsp(%rip)
    movq $3,record_kind(%rip)
    movq $14,record_number(%rip)
    mov %r13,record_step(%rip)
    mov $(USER_CODE+user_probe_after-user_code_start),%eax
    mov %rax,16(%rbp)
    call emit_record
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rdi
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rax
    pop %rbp
    add $8,%rsp
page_fault_return:
    iretq
fatal_handler:
    cli
    mov $FAULT_STACK_TOP,%rsp
    movq $5,record_kind(%rip)
    movq $0x22,record_status(%rip)
    mov %cr2,%rax
    mov %rax,record_fault_address(%rip)
    call emit_record
    mov $0x22,%eax
    mov $0xf4,%edx
    out %eax,%dx
    jmp guest_halt

.globl emit_record, emit_record_end, emit_blob, emit_blob_end
emit_record:
    push %rbp
    mov %rsp,%rbp
    mov %cr3,%rax
    mov %rax,record_cr3(%rip)
    mov last_native_rsp(%rip),%rax
    mov %rax,record_native_rsp(%rip)
    lea record_header(%rip),%rdi
    mov $128,%esi
    call emit_blob
    mov $OWNER_BASE,%edi
    mov $OWNER_BYTES,%esi
    call emit_blob
    mov $PAGING_BASE,%edi
    mov $PAGING_BYTES,%esi
    call emit_blob
    mov $POOL_BASE,%edi
    mov $POOL_BYTES,%esi
    call emit_blob
    mov $KERNEL_STACK_BASE,%edi
    mov $KERNEL_STACK_BYTES,%esi
    call emit_blob
    mov $FAULT_STACK_BASE,%edi
    mov $FAULT_STACK_BYTES,%esi
    call emit_blob
    incq record_index(%rip)
    leave
    ret
emit_record_end:
emit_blob:
    push %rbp
    mov %rsp,%rbp
    mov %rsi,%rcx
    mov %rdi,%rsi
    mov $0xe9,%edx
    test %rcx,%rcx
    jz 8f
7:  movb (%rsi),%al
    outb %al,%dx
    inc %rsi
    sub $1,%rcx
    jnz 7b
8:  leave
    ret
emit_blob_end:

.section .bootdata,"aw",@progbits
.balign 16
gdt64:
    .quad 0
    .quad 0x00af9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00cff2000000ffff
    .quad 0x00affa000000ffff
gdt_tss:
    .word 103,0
    .byte 0,0x89,0,0
    .long 0,0
gdt64_end:
gdt_pointer32:
    .word gdt64_end-gdt64-1
    .long gdt64
gdt_pointer64:
    .word gdt64_end-gdt64-1
    .quad gdt64
.balign 16
tss64: .zero 104
.balign 16
idt64: .zero 4096
idt_pointer:
    .word 4095
    .quad idt64
.balign 16
user_saved: .zero 128
native_result: .quad 0
last_native_rsp: .quad 0
.balign 8
.globl record_header
record_header:
    .ascii "HKBKQ001"
record_index: .quad 0
record_kind: .quad 0
record_step: .quad 0
record_number: .quad 0
record_status: .quad 0
record_cr3: .quad 0
record_fault_address: .quad 0
record_fault_error: .quad 0
record_fault_rip: .quad 0
record_native_rsp: .quad 0
    .quad OWNER_BYTES+PAGING_BYTES+POOL_BYTES+KERNEL_STACK_BYTES+FAULT_STACK_BYTES
record_rip: .quad 0
record_rsp: .quad 0
    .quad 0,0
.balign 8
loader_ranges:
    .quad 0x40000000,0x40001000,0x40004000,0x40008000

.section .user,"a",@progbits
.code64
.globl user_code_start, user_code_end, user_after_syscall, user_probe_fault, user_probe_after, user_after_done
user_code_start:
    mov $USER_DATA,%r12
    xor %r13d,%r13d
    mov 8(%r12),%r14
user_loop:
    cmp %r14,%r13
    jae user_finished
    mov %r13,%rbx
    shl $5,%rbx
    add $(USER_DATA+64),%rbx
    mov (%rbx),%r15
    test %r15,%r15
    jz user_brk
    cmp $1,%r15
    je user_write
    cmp $2,%r15
    je user_read
    cmp $3,%r15
    je user_probe
    ud2
user_brk:
    mov 8(%rbx),%rdi
    mov $12,%eax
    syscall
user_after_syscall:
    mov %rax,24(%r12)
    jmp user_next
user_write:
    mov 8(%rbx),%rdi
    mov 16(%rbx),%rax
    mov 24(%rbx),%rcx
    rep stosb
    jmp user_next
user_read:
    mov 8(%rbx),%rsi
    mov $(USER_DATA+4096),%edi
    mov 16(%rbx),%rcx
    rep movsb
    jmp user_next
user_probe:
    mov 8(%rbx),%rdi
user_probe_fault:
    movzbq (%rdi),%rax
user_probe_after:
user_next:
    inc %r13
    jmp user_loop
user_finished:
    mov $PRIVATE_DONE,%eax
    xor %edi,%edi
    syscall
user_after_done:
    ud2
user_code_end:

.section .userplan,"a",@progbits
.balign 8
.globl user_plan_start, user_plan_end
user_plan_start: .incbin "plan.bin"
user_plan_end:
.section .owner,"aw",@progbits
.globl guest_owner
guest_owner: .incbin "owner.bin"
.section .paging,"aw",@nobits
.balign 4096
.globl paging_slab
paging_slab: .skip PAGING_BYTES
.section .kernel_stack,"aw",@nobits
.balign 4096
.globl kernel_stack, kernel_stack_top
kernel_stack: .skip KERNEL_STACK_BYTES
kernel_stack_top:
.section .fault_stack,"aw",@nobits
.balign 4096
.globl fault_stack, fault_stack_top
fault_stack: .skip FAULT_STACK_BYTES
fault_stack_top:
.section .note.GNU-stack,"",@progbits

