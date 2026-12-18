/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated physical shared-v2 usercopy fixture. Test transport initializes
 * resident roots; the original HIA brk graph owns every heap transaction.
 */
.include "layout.inc"
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .boot,"ax",@progbits
.code32
.globl _start, bootstrap32_end, long_mode
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fatal32
    lgdt gdt_pointer
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov $PAGING_BASE,%edi
    xor %eax,%eax
    mov $(PAGING_BYTES/4),%ecx
    rep stosl
    movl $(PAGING_BASE+4096+7),PAGING_BASE
    movl $(PAGING_BASE+4096+3),PAGING_BASE+2048
    movl $(PAGING_BASE+8192+7),PAGING_BASE+4096
    movl $(PAGING_BASE+16384+7),PAGING_BASE+4104
    movl $(PAGING_BASE+20480+7),PAGING_BASE+16384
    mov OWNER_BASE+280,%eax
    shl $12,%eax
    add $(OWNER_BASE+32768+7),%eax
    mov %eax,PAGING_BASE+16392
    mov $(PAGING_BASE+8192),%edi
    xor %ebx,%ebx
    mov $512,%ecx
1:  mov %ebx,%eax
    or $0x83,%eax
    mov %eax,(%edi)
    movl $0,4(%edi)
    add $0x200000,%ebx
    add $8,%edi
    loop 1b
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
2:  mov (%esi),%eax
    or $7,%eax
    mov %eax,(%edi)
    movl $0x80000000,4(%edi)
    add $8,%esi
    add $8,%edi
    loop 2b
    mov $0x20,%eax
    mov %eax,%cr4
    mov $0xc0000080,%ecx
    rdmsr
    or $0x900,%eax
    wrmsr
    mov $PAGING_BASE,%eax
    mov %eax,%cr3
    mov %cr0,%eax
    or $0x80010001,%eax
    mov %eax,%cr0
    ljmp $0x08,$long_mode
fatal32:
    mov $0x12,%eax
    out %al,$0xf4
3:  hlt
    jmp 3b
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
    mov $KERNEL_STACK_BASE,%edi
    mov $KERNEL_STACK_BYTES,%ecx
    mov $0xcc,%eax
    rep stosb
    mov $KERNEL_STACK_TOP,%rsp
    mov $(POOL_BASE-32),%edi
    mov $(POOL_BYTES+64),%ecx
    mov $0xa5,%eax
    rep stosb
    mov $(OWNER_BASE+CLAIM_OFFSET+128),%r8
    mov $6,%r9d
4:  mov (%r8),%rdi
    xor %eax,%eax
    mov $4096,%ecx
    rep stosb
    add $8,%r8
    dec %r9d
    jnz 4b
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movq $0,record_step(%rip)
.globl command_loop, command_loop_end
command_loop:
    mov record_step(%rip),%rax
    cmp $COMMAND_COUNT,%rax
    je guest_done
    shl $6,%rax
    lea commands(%rip),%rdx
    add %rdx,%rax
    mov %rax,current_command(%rip)
    mov (%rax),%rax
    mov %rax,record_opcode(%rip)
    movq $0,record_phase(%rip)
    movq $-1,record_planner(%rip)
    movq $-1,record_terminal(%rip)
    movq $-1,record_brk(%rip)
    movabsq $0x1032547698badcfe,%rbx
    movabsq $0x0123456789abcdef,%rbp
    movabsq $0xfedcba9876543210,%r12
    movabsq $0x8877665544332211,%r13
    movabsq $0x55aa55aa55aa55aa,%r14
    movabsq $0xaa55aa55aa55aa55,%r15
    call capture_and_emit
    mov record_opcode(%rip),%rax
    cmp $0,%rax
    je op_attach
    cmp $1,%rax
    je op_brk
    cmp $2,%rax
    je op_copy
    cmp $3,%rax
    je op_plan
    cmp $4,%rax
    je op_transfer
    cmp $5,%rax
    je op_fill
    cmp $6,%rax
    je op_corrupt
    jmp fatal64
op_attach:
    call invoke_attach
    jmp operation_done
op_brk:
    call invoke_brk
    jmp operation_done
op_copy:
    call invoke_copy
    jmp operation_done
op_plan:
    call invoke_plan
    jmp operation_done
op_transfer:
    call invoke_transfer
    jmp operation_done
op_fill:
    call fill_stage
    jmp operation_done
op_corrupt:
    call corrupt_word
operation_done:
    movq $1,record_phase(%rip)
    call capture_and_emit
    incq record_step(%rip)
    jmp command_loop
command_loop_end:
guest_done:
    lea footer(%rip),%rdi
    mov $8,%ecx
    call out_buffer
    mov $0x10,%eax
    out %eax,$0xf4
    jmp halt64
fatal64:
    mov $0x12,%eax
    out %eax,$0xf4
halt64:
    cli
    hlt
    jmp halt64

.globl measured_start, measured_end
measured_start:
.globl invoke_attach, attach_native_call, attach_native_return
invoke_attach:
    push %rbp
    mov %rsp,%rbp
    lea loader_ranges(%rip),%rdi
    mov $32,%esi
    mov $OWNER_BASE,%edx
    mov $OWNER_BYTES,%ecx
    mov $HEAP_END,%r8d
attach_native_call:
    call native_disk_init_brk_attach
attach_native_return:
    mov %rax,record_brk(%rip)
    incq attach_entries(%rip)
    leave
    ret
.globl invoke_brk, brk_native_call, brk_native_return
invoke_brk:
    push %rbp
    mov %rsp,%rbp
    movq $0,OWNER_BASE+384
    movq $12,OWNER_BASE+392
    mov current_command(%rip),%rax
    mov 8(%rax),%rax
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
brk_native_call:
    call native_disk_init_brk_syscall
brk_native_return:
    mov %rax,record_brk(%rip)
    incq brk_entries(%rip)
    leave
    ret
.globl invoke_plan, planner_native_call, planner_native_return
invoke_plan:
    push %rbp
    mov %rsp,%rbp
    movabsq $0x3130305143554b48,%rax
    mov %rax,REQUEST_BASE
    movq $1,REQUEST_BASE+8
    mov current_command(%rip),%rax
    mov 8(%rax),%rdx
    mov %rdx,REQUEST_BASE+16
    mov 16(%rax),%rdx
    mov %rdx,REQUEST_BASE+24
    mov 24(%rax),%rdx
    mov %rdx,REQUEST_BASE+32
    movq $0,REQUEST_BASE+40
    movq $0,REQUEST_BASE+48
    movq $0,REQUEST_BASE+56
    mov $REQUEST_BASE,%edi
    mov $64,%esi
    mov $OWNER_BASE,%edx
    mov $OWNER_BYTES,%ecx
    mov $PLAN_BASE,%r8d
    mov $192,%r9d
planner_native_call:
    call native_disk_init_shared_usercopy_plan
planner_native_return:
    mov %rax,record_planner(%rip)
    incq planner_entries(%rip)
    leave
    ret
.globl invoke_transfer, transfer_native_call, transfer_native_return
invoke_transfer:
    push %rbp
    mov %rsp,%rbp
    mov $PLAN_BASE,%edi
    mov $192,%esi
    mov $OWNER_BASE,%edx
    mov $OWNER_BYTES,%ecx
    mov $STAGE_BASE,%r8d
    mov $4096,%r9d
transfer_native_call:
    call native_disk_init_usercopy
transfer_native_return:
    mov %rax,record_terminal(%rip)
    incq terminal_entries(%rip)
    leave
    ret
.globl invoke_copy
invoke_copy:
    push %rbp
    mov %rsp,%rbp
    call invoke_plan
    test %rax,%rax
    jnz 5f
    call invoke_transfer
5:  leave
    ret
.globl fill_stage
fill_stage:
    mov current_command(%rip),%rax
    mov 8(%rax),%eax
    mov $STAGE_BASE,%edi
    mov $4096,%ecx
6:  mov %al,(%rdi)
    inc %rdi
    add $37,%al
    sub $1,%ecx
    jne 6b
    ret
.globl corrupt_word
corrupt_word:
    mov current_command(%rip),%rax
    mov 8(%rax),%rdx
    lea mutation_roots(%rip),%rcx
    mov (%rcx,%rdx,8),%rcx
    add 16(%rax),%rcx
    mov 24(%rax),%rax
    xor %rax,(%rcx)
    ret
.globl capture_and_emit
capture_and_emit:
    push %rbp
    mov %rsp,%rbp
    mov %rsp,%rax
    add $16,%rax
    mov %rax,record_rsp(%rip)
    mov %cr3,%rax
    mov %rax,record_cr3(%rip)
    pushfq
    pop %rax
    mov %rax,record_flags(%rip)
    mov %rbx,record_saved(%rip)
    mov 0(%rbp),%rax
    mov %rax,record_saved+8(%rip)
    mov %r12,record_saved+16(%rip)
    mov %r13,record_saved+24(%rip)
    mov %r14,record_saved+32(%rip)
    mov %r15,record_saved+40(%rip)
    lea record(%rip),%rdi
    mov $160,%ecx
    call out_buffer
    lea observed_roots(%rip),%r8
    mov $ROOT_COUNT,%r9d
7:  mov (%r8),%rdi
    mov 8(%r8),%rcx
    call out_buffer
    add $16,%r8
    sub $1,%r9d
    jnz 7b
    leave
    ret
.globl out_buffer
out_buffer:
    mov $0xe9,%edx
8:  test %rcx,%rcx
    jz 9f
    mov (%rdi),%al
    out %al,%dx
    inc %rdi
    sub $1,%rcx
    jmp 8b
9:  ret
measured_end:
.section .bootdata,"aw",@progbits
.balign 8
gdt:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff
gdt_pointer:
    .word 23
    .long gdt
loader_ranges:
    .quad 0x40000000,0x40001000,0x40004000,0x40008000
footer: .ascii "HKUCV2OK"
mutation_roots: .quad OWNER_BASE,PAGING_BASE,PLAN_BASE,REQUEST_BASE
observed_roots:
    .quad OWNER_BASE-32,OWNER_BYTES+64
    .quad PAGING_BASE,PAGING_BYTES
    .quad POOL_BASE-32,POOL_BYTES+64
    .quad REQUEST_BASE-32,128
    .quad PLAN_BASE-32,256
    .quad STAGE_BASE-32,4160
    .quad KERNEL_STACK_BASE,KERNEL_STACK_BYTES
current_command: .quad 0
record:
    .ascii "HKUCV2G1"
record_step: .quad 0
record_phase: .quad 0
record_opcode: .quad 0
record_planner: .quad -1
record_terminal: .quad -1
record_brk: .quad -1
record_rsp: .quad 0
record_cr3: .quad 0
record_flags: .quad 0
record_saved: .zero 48
planner_entries: .quad 0
terminal_entries: .quad 0
attach_entries: .quad 0
brk_entries: .quad 0
commands: .incbin "commands.bin"
.section .owner,"aw",@progbits
.fill 32,1,0xa1
.incbin "owner.bin"
.fill 32,1,0xa1
.section .request,"aw",@progbits
.fill 32,1,0x93
.fill 64,1,0
.fill 32,1,0x93
.section .plan,"aw",@progbits
.fill 32,1,0xb7
.fill 192,1,0x35
.fill 32,1,0xb7
.section .stage,"aw",@progbits
.fill 32,1,0x69
.incbin "stage.bin"
.fill 32,1,0x69
.section .paging,"aw",@nobits
.skip PAGING_BYTES
.section .kernel_stack,"aw",@nobits
.skip KERNEL_STACK_BYTES
.section .note.GNU-stack,"",@progbits
