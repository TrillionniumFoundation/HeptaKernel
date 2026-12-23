/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA supervisor fixture: mode entry, independently admitted physical roots,
 * native-entry stimulus and complete byte observation. HIA owns directory state,
 * field ordering, checked physical copies, replay and raw-frame publication.
 * No CPL3 entry, assembly usercopy, or hardware-page-fault recovery is supplied.
 */
.include "case.inc"
.set IMAGE_BASE,0x800000
.set OWNER_BASE,0x1100000
.set OWNER_BYTES,1336192
.set SYSTEM_BASE,0x280000
.set SYSTEM_BYTES,122880
.set RAW_BASE,0x2f0000
.set STAGE_BASE,SYSTEM_BASE+66016
.set DEVICE_CONTEXT,0x500000
.set GUARD_BYTES,32
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start,protected32,long_entry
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
    movl %cr4,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $0x200000,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long_entry
fail32:
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail32
.code64
long_entry:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movq $stack_top,%rsp
    leaq idt(%rip),%rdi
    leaq fault64(%rip),%rsi
    movl $256,%ecx
1:  movw %si,0(%rdi)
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
    leaq stack(%rip),%rdi
    movl $8,%ecx
    movabsq $0xc7c7c7c7c7c7c7c7,%rax
    rep stosq
    movl $(IMAGE_BASE-GUARD_BYTES),%edi
    movl $((IMAGE_BYTES+2*GUARD_BYTES)/8),%ecx
    movabsq $0xc5c5c5c5c5c5c5c5,%rax
    rep stosq
    movl $(OWNER_BASE-GUARD_BYTES),%edi
    movl $((OWNER_BYTES+2*GUARD_BYTES)/8),%ecx
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    rep stosq
    movl $(OWNER_BASE+128),%edi
    movl $((704-128)/8),%ecx
    xorl %eax,%eax
    rep stosq
    movl $(OWNER_BASE+9696),%edi
    movl $(8992/8),%ecx
    rep stosq
    movl $(OWNER_BASE+18784),%edi
    movl $(416/8),%ecx
    rep stosq
    leaq initial_canonical(%rip),%rsi
    movl $(OWNER_BASE+704),%edi
    movl $(8992/8),%ecx
    rep movsq
    leaq physical_initializers(%rip),%r12
    movq $PAGE_COUNT,%r13
2:  testq %r13,%r13
    jz 3f
    movq 0(%r12),%rdi
    movq 8(%r12),%rcx
    movq 16(%r12),%rsi
    rep movsb
    addq $24,%r12
    decq %r13
    jmp 2b
3:  movq $-1,transaction_index(%rip)
    movq $0,current_entry(%rip)
    call invoke
    call emit_record
    testq %rax,%rax
    jne fail64
next_setup:
    movq setup_index(%rip),%rax
    cmpq $SETUP_COUNT,%rax
    jae start_transactions
    imulq $40,%rax,%rax
    leaq setup_plan(%rip),%rdx
    addq %rax,%rdx
    movq 0(%rdx),%rax
    incq %rax
    movq %rax,current_entry(%rip)
    movq 8(%rdx),%rax
    movq %rax,OWNER_BASE
    movq 16(%rdx),%rax
    movq %rax,OWNER_BASE+24
    movq 24(%rdx),%rax
    movq %rax,OWNER_BASE+32
    movq 32(%rdx),%rax
    movq %rax,OWNER_BASE+40
    call invoke
    call emit_record
    testq %rax,%rax
    js fail64
    incq setup_index(%rip)
    jmp next_setup
start_transactions:
    movq $0,transaction_index(%rip)
next_transaction:
    movq transaction_index(%rip),%rax
    cmpq $FRAME_COUNT,%rax
    jae finish
    imulq $160,%rax,%rax
    leaq frame_plan(%rip),%rsi
    addq %rax,%rsi
    movl $RAW_BASE,%edi
    movl $20,%ecx
    rep movsq
    movq $4,current_entry(%rip)
    call invoke
    call emit_record
    testq %rax,%rax
    js transaction_done
    cmpq $1,%rax
    jne fail64
    movq $0,batch_index(%rip)
next_batch:
    incq batch_index(%rip)
    cmpq $1024,batch_index(%rip)
    ja fail64
    movq $5,current_entry(%rip)
    call invoke
    call emit_record
    cmpq $1,%rax
    ja fail64
    movq $6,current_entry(%rip)
    call invoke
    call emit_record
    testq %rax,%rax
    jz transaction_done
    cmpq $3,%rax
    je stopped
    cmpq $2,%rax
    jne fail64
    movq $7,current_entry(%rip)
    call invoke
    call emit_record
    testq %rax,%rax
    jne fail64
    movq $8,current_entry(%rip)
    call invoke
    call emit_record
    cmpq $3,%rax
    je stopped
    cmpq $1,%rax
    je next_batch
    testq %rax,%rax
    jne fail64
transaction_done:
    incq transaction_index(%rip)
    jmp next_transaction
stopped:
    movq $1,stopped_action(%rip)
finish:
    call emit_final
    leaq pass_text(%rip),%rsi
    movl $15,%ecx
    call emit_debug
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

.macro native_site label,target
    leaq \label\()_call_site(%rip),%rax
    movq %rax,current_call_site(%rip)
    leaq \label\()_return_site(%rip),%rax
    movq %rax,current_return_site(%rip)
.global \label\()_call_site,\label\()_return_site
\label\()_call_site:
    call \target
\label\()_return_site:
    jmp native_return
.endm
invoke:
    subq $8,%rsp
    movq %rsp,saved_rsp(%rip)
    movq %cr3,%rax
    movq %rax,saved_cr3(%rip)
    movabsq $0x1032547698badcfe,%rbx
    movabsq $0x0123456789abcdef,%rbp
    movabsq $0xfedcba9876543210,%r12
    movabsq $0x8877665544332211,%r13
    movabsq $0x55aa55aa55aa55aa,%r14
    movabsq $0xaa55aa55aa55aa55,%r15
    incq attempts(%rip)
    movq current_entry(%rip),%rax
    testq %rax,%rax
    jz call_snapshot
    cmpq $3,%rax
    jbe call_owner
    cmpq $5,%rax
    je call_enumeration
    cmpq $7,%rax
    je call_enumeration
    movl $RAW_BASE,%edi
    movl $160,%esi
    movl $SYSTEM_BASE,%edx
    movl $SYSTEM_BYTES,%ecx
    movl $OWNER_BASE,%r8d
    movl $OWNER_BYTES,%r9d
    cmpq $4,%rax
    je call_begin
    cmpq $6,%rax
    je call_copy
    cmpq $8,%rax
    jne fail64
    native_site finalize,native_ext2_dir_whole_call_copy
call_begin:
    native_site begin,native_ext2_dir_whole_call_begin
call_copy:
    native_site copy,native_ext2_dir_whole_call_copy
call_enumeration:
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $OWNER_BASE,%edx
    movl $OWNER_BYTES,%ecx
    movl $SYSTEM_BASE,%r8d
    movl $SYSTEM_BYTES,%r9d
    cmpq $5,%rax
    je call_probe
    native_site replay,native_ext2_dir_owned_replay
call_probe:
    native_site probe,native_ext2_dir_owned_probe
call_owner:
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $OWNER_BASE,%edx
    movl $OWNER_BYTES,%ecx
    movl $STAGE_BASE,%r8d
    movl $4096,%r9d
    cmpq $1,%rax
    je call_init
    cmpq $2,%rax
    je call_open
    native_site fd_dispatch,native_ext2_dir_fd_dispatch
call_init:
    native_site fd_init,native_ext2_dir_fd_init
call_open:
    native_site fd_open,native_ext2_dir_fd_open
call_snapshot:
    incq snapshot_attempts(%rip)
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    xorl %edx,%edx
    movl $(IMAGE_BYTES/512),%ecx
    movl $1000000,%r8d
    native_site snapshot,native_ext2_snapshot
native_return:
    movq %rax,saved_result(%rip)
    pushfq
    popq %rax
    movq %rax,saved_flags(%rip)
    movq %cr3,%rax
    movq %rax,returned_cr3(%rip)
    cmpq saved_cr3(%rip),%rax
    jne fail64
    cmpq saved_rsp(%rip),%rsp
    jne fail64
    testq $0x600,saved_flags(%rip)
    jne fail64
    movabsq $0x1032547698badcfe,%rax
    cmpq %rax,%rbx
    jne fail64
    movabsq $0x0123456789abcdef,%rax
    cmpq %rax,%rbp
    jne fail64
    movabsq $0xfedcba9876543210,%rax
    cmpq %rax,%r12
    jne fail64
    movabsq $0x8877665544332211,%rax
    cmpq %rax,%r13
    jne fail64
    movabsq $0x55aa55aa55aa55aa,%rax
    cmpq %rax,%r14
    jne fail64
    movabsq $0xaa55aa55aa55aa55,%rax
    cmpq %rax,%r15
    jne fail64
    leaq stack(%rip),%rdi
    movl $8,%ecx
    movabsq $0xc7c7c7c7c7c7c7c7,%rax
    repe scasq
    jne fail64
    incq returns(%rip)
    cmpq $0,current_entry(%rip)
    jne 1f
    incq snapshot_returns(%rip)
1:  movq saved_result(%rip),%rax
    addq $8,%rsp
    ret

emit_record:
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movabsq $0x313054554f4f4344,%rax /* DCOOUT01 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq $(256+ROOT_DUMP_BYTES),record+16(%rip)
    movq transaction_index(%rip),%rax
    movq %rax,record+24(%rip)
    movq current_entry(%rip),%rax
    movq %rax,record+32(%rip)
    movq saved_result(%rip),%rax
    movq %rax,record+40(%rip)
    movq attempts(%rip),%rax
    movq %rax,record+48(%rip)
    movq returns(%rip),%rax
    movq %rax,record+56(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+64(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+72(%rip)
    movq saved_cr3(%rip),%rax
    movq %rax,record+80(%rip)
    movq returned_cr3(%rip),%rax
    movq %rax,record+88(%rip)
    movq saved_rsp(%rip),%rax
    movq %rax,record+96(%rip)
    movq $stack_top,record+104(%rip)
    movq current_call_site(%rip),%rax
    movq %rax,record+112(%rip)
    movq current_return_site(%rip),%rax
    movq %rax,record+120(%rip)
    movq saved_flags(%rip),%rax
    movq %rax,record+128(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+136(%rip)
    movq $IMAGE_BASE,record+144(%rip)
    movq $IMAGE_BYTES,record+152(%rip)
    movq $RAW_BASE,record+160(%rip)
    movq $SYSTEM_BASE,record+168(%rip)
    movq $OWNER_BASE,record+176(%rip)
    movq $PAGE_COUNT,record+184(%rip)
    movq %rbx,record+192(%rip)
    movq %rbp,record+200(%rip)
    movq %r12,record+208(%rip)
    movq %r13,record+216(%rip)
    movq %r14,record+224(%rip)
    movq %r15,record+232(%rip)
    movq DEVICE_CONTEXT+128,%rax
    movq %rax,record+240(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
    call emit_trace
    leaq observed_roots(%rip),%r12
    movq $ROOT_COUNT,%r13
1:  movq 0(%r12),%rsi
    movq 8(%r12),%rcx
    call emit_trace
    addq $16,%r12
    decq %r13
    jnz 1b
    movq saved_result(%rip),%rax
    ret
emit_final:
    leaq record(%rip),%rdi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movabsq $0x3130444e454f4344,%rax /* DCOEND01 */
    movq %rax,record(%rip)
    movq $1,record+8(%rip)
    movq returns(%rip),%rax
    movq %rax,record+16(%rip)
    movq transaction_index(%rip),%rax
    movq %rax,record+24(%rip)
    movq $FRAME_COUNT,record+32(%rip)
    movq $SETUP_COUNT,record+40(%rip)
    movq $IMAGE_BYTES,record+48(%rip)
    leaq __native_text_start(%rip),%rax
    movq %rax,record+56(%rip)
    leaq __native_text_end(%rip),%rcx
    subq %rax,%rcx
    movq %rcx,record+64(%rip)
    leaq __stimulus_start(%rip),%rax
    movq %rax,record+72(%rip)
    leaq __stimulus_end(%rip),%rcx
    subq %rax,%rcx
    movq %rcx,record+80(%rip)
    movq snapshot_attempts(%rip),%rax
    movq %rax,record+88(%rip)
    movq snapshot_returns(%rip),%rax
    movq %rax,record+96(%rip)
    movq fault_count(%rip),%rax
    movq %rax,record+104(%rip)
    movq $stack,record+112(%rip)
    movq $stack_top,record+120(%rip)
    movq stopped_action(%rip),%rax
    movq %rax,record+128(%rip)
    leaq record(%rip),%rsi
    movl $256,%ecx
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
    leaq __stimulus_start(%rip),%rsi
    leaq __stimulus_end(%rip),%rcx
    subq %rsi,%rcx
    call emit_trace
    leaq stack(%rip),%rsi
    movl $64,%ecx
    call emit_trace
    ret
emit_trace:
    testq %rcx,%rcx
    jz 2f
1:  lodsb
    outb %al,$0xea
    loop 1b
2:  ret
emit_debug:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
fault64:
    cli
    incq fault_count(%rip)
fail64:
    cli
    cld
    movb $'F',%al
    outb %al,$0xe9
    movq current_entry(%rip),%rax
    addb $'0',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail64
.section .rodata,"a",@progbits
.balign 8
gdt:
    /* Seed accessed bits so complete immutable stimulus bytes stay invariant. */
    .quad 0,0x00cf9b000000ffff,0x00cf93000000ffff,0x00af9b000000ffff
gdt_ptr:
    .word 31
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
pass_text:
    .ascii "DIROWNCPY_PASS\n"
.include "payloads.inc"
.section .bss,"aw",@nobits
.balign 4096
.global stack,stack_top
stack:
    .skip 262144
stack_top:
.balign 16
transaction_index: .skip 8
batch_index: .skip 8
setup_index: .skip 8
current_entry: .skip 8
current_call_site: .skip 8
current_return_site: .skip 8
saved_rsp: .skip 8
saved_cr3: .skip 8
returned_cr3: .skip 8
saved_result: .skip 8
saved_flags: .skip 8
attempts: .skip 8
returns: .skip 8
snapshot_attempts: .skip 8
snapshot_returns: .skip 8
fault_count: .skip 8
stopped_action: .skip 8
record: .skip 256
.balign 16
idt: .skip 4096
.section .note.GNU-stack,"",@progbits

