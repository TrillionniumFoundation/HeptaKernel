/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot, bounded request stimulus, ABI checks and byte observation.
 * HIA owns PCI/virtio sector reads, directory FD state and the full provider chain.
 * case.inc contains image size, input requests and initial canonical bytes; no expected result.
 */
.include "case.inc"
.set DEVICE_CONTEXT, 0x500000
.set IMAGE_BASE, 0x800000
.set CONTEXT_BASE, 0x1100000
.set CONTEXT_BYTES, 1336192
.set OUTPUT_BASE, 0x1400000
.set OUTPUT_BYTES, 4096
.set GUARD_BYTES, 64
.set RECORD_BYTES, 192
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
    movl $(IMAGE_BASE-GUARD_BYTES),%edi
    movl $((IMAGE_BYTES+2*GUARD_BYTES)/8),%ecx
    movabsq $0xc5c5c5c5c5c5c5c5,%rax
    rep stosq
    leaq stack(%rip),%rdi
    movl $(GUARD_BYTES/8),%ecx
    movabsq $0xc7c7c7c7c7c7c7c7,%rax
    rep stosq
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
    cmpq $(IMAGE_BYTES/512),DEVICE_CONTEXT+120
    jne fail64
    cmpq $(IMAGE_BYTES/512),DEVICE_CONTEXT+128
    jne fail64
    movb $'O',stage(%rip)
    /* Initialize caller-owned state once. Every later call retains all state. */
    movl $(CONTEXT_BASE-GUARD_BYTES),%edi
    movl $((CONTEXT_BYTES+2*GUARD_BYTES)/8),%ecx
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    rep stosq
    movl $(CONTEXT_BASE+128),%edi
    movl $((704-128)/8),%ecx
    xorl %eax,%eax
    rep stosq
    movl $(CONTEXT_BASE+9696),%edi
    movl $(8992/8),%ecx
    rep stosq
    leaq initial_canonical(%rip),%rsi
    movl $(CONTEXT_BASE+704),%edi
    movl $(8992/8),%ecx
    rep movsq
next_group:
    movq group_index(%rip),%rax
    imulq $48,%rax,%rax
    leaq request_plan(%rip),%rdx
    addq %rax,%rdx
    movq %rdx,current_plan(%rip)
    movq $0,iteration(%rip)
next_call:
    movl $(OUTPUT_BASE-GUARD_BYTES),%edi
    movl $((OUTPUT_BYTES+2*GUARD_BYTES)/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movq current_plan(%rip),%rdx
    movq 0(%rdx),%rax
    movq %rax,current_entry(%rip)
    movq 8(%rdx),%rax
    movq %rax,CONTEXT_BASE
    movq 16(%rdx),%rax
    movq %rax,CONTEXT_BASE+24
    movq 24(%rdx),%rax
    movq %rax,CONTEXT_BASE+32
    movq 32(%rdx),%rax
    movq %rax,CONTEXT_BASE+40
    cmpq $0,40(%rdx)
    je 1f
    call read_directory_cursor
    movq %rax,current_cursor(%rip)
1:
    call invoke_owner
    movq %rax,current_result(%rip)
    call emit_result
    movq current_plan(%rip),%rdx
    cmpq $0,40(%rdx)
    je group_done
    movq current_result(%rip),%rax
    testq %rax,%rax
    js fail64
    jz group_done
    cmpq $OUTPUT_BYTES,%rax
    ja fail64
    call read_directory_cursor
    cmpq current_cursor(%rip),%rax
    jbe fail64
    incq iteration(%rip)
    cmpq $128,iteration(%rip)
    jae fail64
    jmp next_call
group_done:
    incq group_index(%rip)
    cmpq $GROUP_COUNT,group_index(%rip)
    jne next_group
    call emit_final
    leaq pass_text(%rip),%rsi
    movl $15,%ecx
    call emit_debug
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

invoke_snapshot:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    movq %rsp,snapshot_saved_rsp(%rip)
    leaq stack_top-16(%rip),%rax
    cmpq %rax,%rsp
    jne fail64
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
/* Read only the selected FD/OFD cursor to bound the stimulus walk.
 * This observer never updates the canonical FD table or its mirror. */
read_directory_cursor:
    movl CONTEXT_BASE+24,%eax
    cmpl $8,%eax
    jae fail64
    shlq $5,%rax
    movq CONTEXT_BASE+704+8(%rax),%rax
    testq %rax,%rax
    jz fail64
    cmpq $8,%rax
    ja fail64
    decq %rax
    imulq $48,%rax,%rax
    movq CONTEXT_BASE+704+384+16(%rax),%rax
    ret
invoke_owner:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    leaq stack_top-16(%rip),%rax
    cmpq %rax,%rsp
    jne fail64
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $CONTEXT_BASE,%edx
    movl $CONTEXT_BYTES,%ecx
    movl $OUTPUT_BASE,%r8d
    movl $OUTPUT_BYTES,%r9d
    incq owner_attempts(%rip)
    cmpq $0,current_entry(%rip)
    je call_owner_init
    cmpq $1,current_entry(%rip)
    je call_owner_open
    cmpq $2,current_entry(%rip)
    jne fail64
    leaq owner_dispatch_call_site(%rip),%rax
    movq %rax,current_call_site(%rip)
    leaq owner_dispatch_return_site(%rip),%rax
    movq %rax,current_return_site(%rip)
.global owner_dispatch_call_site,owner_dispatch_return_site
owner_dispatch_call_site:
    call native_ext2_dir_fd_dispatch
owner_dispatch_return_site:
    jmp owner_returned
call_owner_init:
    leaq owner_init_call_site(%rip),%rax
    movq %rax,current_call_site(%rip)
    leaq owner_init_return_site(%rip),%rax
    movq %rax,current_return_site(%rip)
.global owner_init_call_site,owner_init_return_site
owner_init_call_site:
    call native_ext2_dir_fd_init
owner_init_return_site:
    jmp owner_returned
call_owner_open:
    leaq owner_open_call_site(%rip),%rax
    movq %rax,current_call_site(%rip)
    leaq owner_open_return_site(%rip),%rax
    movq %rax,current_return_site(%rip)
.global owner_open_call_site,owner_open_return_site
owner_open_call_site:
    call native_ext2_dir_fd_open
owner_open_return_site:
owner_returned:
    incq owner_returns(%rip)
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
    leaq stack(%rip),%rdi
    movl $(GUARD_BYTES/8),%ecx
    movabsq $0xc7c7c7c7c7c7c7c7,%rax
    repe scasq
    jne fail64
    movq saved_result(%rip),%rax
    addq $8,%rsp
    ret

emit_result:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $(RECORD_BYTES/8),%ecx
    rep stosq
    movabsq $0x3152444632584548,%rax /* HEX2FDR1 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $(RECORD_BYTES+48+CONTEXT_BYTES+OUTPUT_BYTES+4*GUARD_BYTES),record+16(%rip)
    movq group_index(%rip),%rax
    movq %rax,record+24(%rip)
    movq iteration(%rip),%rax
    movq %rax,record+32(%rip)
    movq current_entry(%rip),%rax
    movq %rax,record+40(%rip)
    movq current_result(%rip),%rax
    movq %rax,record+48(%rip)
    movq owner_attempts(%rip),%rax
    movq %rax,record+56(%rip)
    movq owner_returns(%rip),%rax
    movq %rax,record+64(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+72(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+80(%rip)
    movq DEVICE_CONTEXT+128,%rax
    movq %rax,record+88(%rip)
    movq current_call_site(%rip),%rax
    movq %rax,record+96(%rip)
    movq current_return_site(%rip),%rax
    movq %rax,record+104(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+112(%rip)
    movq $CONTEXT_BASE,record+120(%rip)
    movq $OUTPUT_BASE,record+128(%rip)
    movq $IMAGE_BASE,record+136(%rip)
    movq $CONTEXT_BYTES,record+144(%rip)
    movq $OUTPUT_BYTES,record+152(%rip)
    movq $IMAGE_BYTES,record+160(%rip)
    movq saved_rsp(%rip),%rax
    movq %rax,record+168(%rip)
    leaq stack(%rip),%rax
    movq %rax,record+176(%rip)
    leaq stack_top(%rip),%rax
    movq %rax,record+184(%rip)
    leaq record(%rip),%rsi
    movl $RECORD_BYTES,%ecx
    call emit_trace
    movq current_plan(%rip),%rsi
    movl $48,%ecx
    call emit_trace
    movl $(CONTEXT_BASE-GUARD_BYTES),%esi
    movl $(CONTEXT_BYTES+2*GUARD_BYTES),%ecx
    call emit_trace
    movl $(OUTPUT_BASE-GUARD_BYTES),%esi
    movl $(OUTPUT_BYTES+2*GUARD_BYTES),%ecx
    call emit_trace
    addq $8,%rsp
    ret
emit_final:
    subq $8,%rsp
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $(RECORD_BYTES/8),%ecx
    rep stosq
    movabsq $0x3146444632584548,%rax /* HEX2FDF1 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $IMAGE_BYTES,record+16(%rip)
    movq $(IMAGE_BYTES/512),record+24(%rip)
    movq owner_attempts(%rip),%rax
    movq %rax,record+32(%rip)
    movq owner_returns(%rip),%rax
    movq %rax,record+40(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+48(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+56(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+64(%rip)
    movq $GROUP_COUNT,record+72(%rip)
    leaq __native_text_start(%rip),%rax
    movq %rax,record+80(%rip)
    leaq __native_text_end(%rip),%rdx
    subq %rax,%rdx
    movq %rdx,record+88(%rip)
    leaq request_plan(%rip),%rax
    movq %rax,record+96(%rip)
    movq $(GROUP_COUNT*48),record+104(%rip)
    leaq snapshot_call_site(%rip),%rax
    movq %rax,record+112(%rip)
    leaq snapshot_return_site(%rip),%rax
    movq %rax,record+120(%rip)
    movq snapshot_saved_rsp(%rip),%rax
    movq %rax,record+128(%rip)
    leaq record(%rip),%rsi
    movl $RECORD_BYTES,%ecx
    call emit_trace
    movl $DEVICE_CONTEXT,%esi
    movl $256,%ecx
    call emit_trace
    movl $(IMAGE_BASE-GUARD_BYTES),%esi
    movl $(IMAGE_BYTES+2*GUARD_BYTES),%ecx
    call emit_trace
    leaq __native_text_start(%rip),%rsi
    leaq __native_text_end(%rip),%rcx
    subq %rsi,%rcx
    call emit_trace
    leaq request_plan(%rip),%rsi
    movl $(GROUP_COUNT*48),%ecx
    call emit_trace
    leaq stack(%rip),%rsi
    movl $GUARD_BYTES,%ecx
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
pass_text: .ascii "EXT2FDOWN_PASS\n"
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
snapshot_saved_rsp: .skip 8
owner_attempts: .skip 8
owner_returns: .skip 8
current_result: .skip 8
group_index: .skip 8
iteration: .skip 8
current_plan: .skip 8
current_cursor: .skip 8
current_entry: .skip 8
current_call_site: .skip 8
current_return_site: .skip 8
saved_rsp: .skip 8
saved_result: .skip 8
fault_count: .skip 8
record: .skip RECORD_BYTES
.balign 16
.global stack,stack_top
stack: .skip 262144
stack_top:
.section .note.GNU-stack,"",@progbits
