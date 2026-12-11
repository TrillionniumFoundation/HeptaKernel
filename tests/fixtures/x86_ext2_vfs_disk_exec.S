/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, bounded ELF placement, resident-view transport and observation.
 * All executable user instructions are loaded from the independent ext2 /bin/init.
 * Native HIA owns device snapshot, ext2 import, capture/return, the resident native bridge,
 * syscall normalization and all descriptor/file decisions. One synchronous BSP.
 */
#ifndef SCENARIO
#define SCENARIO 0
#endif
#define REFUSAL (SCENARIO == 1)
.set USER_CODE,0x40000000
.set USER_RESULTS,0x40001000
.set USER_STACK_TOP,0x40003000
.set USER_STACK,0x40002000
.set USER_DATA,0x40004000
.set ELF_MAX,65536
.set USER_SCRATCH,USER_RESULTS+3584
.set USER_COUNTER,USER_RESULTS+4000
.set COPY_BASE,0x600000
.set HIGH_ALIAS,0xffff800000000000
.set GUARD,0xa5a5a5a5a5a5a5a5
.set DISK,0x800000
.set DISK_BYTES,4194304
.set CTX,0x500000
.set DMA,0x400000
.set CALL_COUNT,22
.macro EMIT address,count
    leaq \address(%rip),%rsi
    movl $\count,%ecx
    call emit_bytes
.endm
.macro COPY source,destination,bytes
    leaq \source(%rip),%rsi
    leaq \destination(%rip),%rdi
    movl $(\bytes/8),%ecx
    rep movsq
.endm
.macro CALLEE_SEEDS
    movabsq $0x1011121314151617,%rbx
    movabsq $0x2021222324252627,%rbp
    movabsq $0x3031323334353637,%r12
    movabsq $0x4041424344454647,%r13
    movabsq $0x5051525354555657,%r14
    movabsq $0x6061626364656667,%r15
.endm
.macro SAVE_CALLEE target
    movq %rbx,\target+0(%rip)
    movq %rbp,\target+8(%rip)
    movq %r12,\target+16(%rip)
    movq %r13,\target+24(%rip)
    movq %r14,\target+32(%rip)
    movq %r15,\target+40(%rip)
.endm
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
    jne failure32
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $boot_top,%esp
    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    andl $~4,%eax
    movl %eax,pml4+256*8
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
    movl $copy_pt,%eax
    orl $7,%eax
    movl %eax,kernel_pd+3*8
    movl $user_first,%eax
    orl $7,%eax
    movl %eax,copy_pt
    movl $0x80000000,copy_pt+4
    movl $user_second,%eax
    orl $7,%eax
    movl %eax,copy_pt+8
    movl $0x80000000,copy_pt+12
    /* The snapshot's left guard lies at the end of this otherwise sparse
     * 6..8MiB page table. Give its page a supervisor-only identity leaf. */
    movl $0x7ff003,copy_pt+511*8
    movl $0x80000000,copy_pt+511*8+4
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt
    movl $user_results,%eax
    orl $7,%eax
    movl %eax,user_pt+8
    movl $0x80000000,user_pt+12
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+16
    movl $0x80000000,user_pt+20
    movl $user_data,%eax
    orl $7,%eax
    movl %eax,user_pt+32
    movl $0x80000000,user_pt+36
    movl %cr4,%eax
    andl $~0x211000,%eax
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
failure32:
    movl $0x12,%eax
    outl %eax,$0xf4
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq boot_top(%rip),%rsp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
    leaq failed(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  call write_gate
    addq $16,%rdi
    loop 1b
    leaq completion(%rip),%rax
    leaq idt+128*16(%rip),%rdi
    call write_gate
    movb $0xee,idt+128*16+5(%rip)
    lidt idt_ptr(%rip)
    leaq tss(%rip),%rax
    movw $103,gdt+32(%rip)
    movw %ax,gdt+34(%rip)
    shrq $16,%rax
    movb %al,gdt+36(%rip)
    movb $0x89,gdt+37(%rip)
    movb $0,gdt+38(%rip)
    movb %ah,gdt+39(%rip)
    shrq $16,%rax
    movl %eax,gdt+40(%rip)
    movl $0,gdt+44(%rip)
    leaq fault_top(%rip),%rax
    movq %rax,tss+4(%rip)
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
.macro FILL_FIXED address,count,value
    movl $\address,%edi
    movl $\count,%ecx
    movb $\value,%al
    rep stosb
.endm
    FILL_FIXED DMA-32,32,0xf1
    FILL_FIXED DMA+0x9000,32,0xf2
    FILL_FIXED CTX-32,32,0xa1
    FILL_FIXED CTX+256,32,0xa2
    FILL_FIXED DISK-32,32,0x91
    FILL_FIXED DISK+DISK_BYTES,32,0x92
    movabsq $GUARD,%rax
.macro FILL_STACK name
    leaq \name\()_guard_before(%rip),%rdi
    movl $4,%ecx
    rep stosq
    leaq \name\()_guard_after(%rip),%rdi
    movl $4,%ecx
    rep stosq
.endm
    FILL_STACK boot_stack
    FILL_STACK fault_stack
    FILL_STACK syscall_stack
    COPY bridge_context,initial_context,13536
    COPY user_page,prepared_code,4096
    COPY user_data,prepared_data,4096
    COPY user_stack,prepared_stack,4096
    CALLEE_SEEDS
    movq %rsp,boot_metadata+7*8(%rip)
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    xorl %edx,%edx
    movl $8192,%ecx
    movl $1000000,%r8d
snapshot_call_site:
    call native_vfs_snapshot
snapshot_call_return:
    movq %rax,boot_metadata+5*8(%rip)
    movq %rsp,boot_metadata+8*8(%rip)
    pushfq
    popq boot_metadata+9*8(%rip)
    SAVE_CALLEE boot_metadata+20*8
    testq %rax,%rax
    jne failed
    movq %rsp,boot_metadata+10*8(%rip)
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq import_request(%rip),%rdx
    movl $(import_packet_end-import_packet_start),%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_call_site:
    call ext2_vfs_import
import_call_return:
    movq %rax,boot_metadata+6*8(%rip)
    movq %rsp,boot_metadata+11*8(%rip)
    pushfq
    popq boot_metadata+12*8(%rip)
    SAVE_CALLEE boot_metadata+26*8
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,boot_metadata+13*8(%rip)
    leaq snapshot_call_site(%rip),%rax
    movq %rax,boot_metadata+32*8(%rip)
    leaq snapshot_call_return(%rip),%rax
    movq %rax,boot_metadata+33*8(%rip)
    leaq import_call_site(%rip),%rax
    movq %rax,boot_metadata+34*8(%rip)
    leaq import_call_return(%rip),%rax
    movq %rax,boot_metadata+35*8(%rip)
    EMIT boot_metadata,512
    EMIT import_request_guard_before,192
    EMIT initial_context,13536
    EMIT bridge_context_guard_before,13600
    EMIT user_page_guard_before,4160
    EMIT user_data_guard_before,4160
    EMIT user_stack_guard_before,4160
#if REFUSAL
    cmpq $-2,boot_metadata+6*8(%rip)
    jne failed
    jmp finish
#else
    cmpq $0,boot_metadata+6*8(%rip)
    jne failed
#endif
    /* Native ext2 stat/pread are the only source of executable bytes. */
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_stat_request(%rip),%rdx
    movl $41,%ecx
    leaq file_stat(%rip),%r8
    movl $48,%r9d
    call invoke_parser
    cmpq $48,%rax
    jne failed
    movq file_stat+16(%rip),%rax
    cmpq $64,%rax
    jb failed
    cmpq $ELF_MAX,%rax
    ja failed
    movq %rax,exec_metadata+3*8(%rip)
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_read_request(%rip),%rdx
    movl $41,%ecx
    leaq elf_file(%rip),%r8
    movl $ELF_MAX,%r9d
    call invoke_parser
    cmpq exec_metadata+3*8(%rip),%rax
    jne failed
    leaq elf_file(%rip),%rdi
    movq exec_metadata+3*8(%rip),%rsi
    leaq load_reply(%rip),%rdx
    movl $32,%ecx
    leaq load_scratch(%rip),%r8
    movl $64,%r9d
    call invoke_load
    movq %rax,exec_metadata+12*8(%rip)
#if SCENARIO == 2
    cmpq $2,%rax
    jne failed
    jmp finish
#else
    testl %eax,%eax
    jne failed
#endif
    /* Native metadata follows complete original ELF admission. This fixed
     * placement policy owns two exclusive target pages and the AT_PHDR map. */
    cmpq $64,load_reply+8(%rip)
    jne failed
    cmpq $56,load_reply+16(%rip)
    jne failed
    cmpq $2,load_reply+24(%rip)
    jne failed
    cmpw $2,elf_file+16(%rip)
    jne failed
    cmpl $1,elf_file+64(%rip)
    jne failed
    cmpl $5,elf_file+68(%rip)
    jne failed
    cmpq $0,elf_file+72(%rip)
    jne failed
    cmpq $USER_CODE,elf_file+80(%rip)
    jne failed
    cmpq $4096,elf_file+104(%rip)
    jne failed
    /* The entire program-header table must lie in the first file range. */
    cmpq $176,elf_file+96(%rip)
    jb failed
    cmpl $1,elf_file+120(%rip)
    jne failed
    cmpl $6,elf_file+124(%rip)
    jne failed
    cmpq $4096,elf_file+128(%rip)
    jne failed
    cmpq $USER_DATA,elf_file+136(%rip)
    jne failed
    cmpq $4096,elf_file+160(%rip)
    jne failed
    movq load_reply(%rip),%rax
    movq %rax,exec_metadata+4*8(%rip)
    movq %rax,stack_request+8(%rip)
    movq load_reply+8(%rip),%rax
    addq $USER_CODE,%rax
    movq %rax,stack_request+16(%rip)
    movq load_reply+16(%rip),%rax
    movq %rax,stack_request+24(%rip)
    movq load_reply+24(%rip),%rax
    movq %rax,stack_request+32(%rip)
segment_loop:
    movq exec_metadata+13*8(%rip),%rax
    movq %rax,selector(%rip)
    shlq $4,%rax
    leaq selector_snapshots(%rip),%rdi
    addq %rax,%rdi
    leaq selector(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq elf_file(%rip),%rdi
    movq exec_metadata+3*8(%rip),%rsi
    leaq selector(%rip),%rdx
    movl $16,%ecx
    leaq elf_envelope(%rip),%r8
    movl $40,%r9d
    call invoke_plan
    testl %eax,%eax
    jne failed
    movq exec_metadata+13*8(%rip),%rax
    imulq $40,%rax,%rax
    leaq plan_snapshots(%rip),%rdi
    addq %rax,%rdi
    leaq elf_envelope(%rip),%rsi
    movl $5,%ecx
    rep movsq
    leaq elf_envelope(%rip),%rdi
    movq exec_metadata+3*8(%rip),%rsi
    addq $40,%rsi
    leaq fill_receipt(%rip),%rdx
    movl $16,%ecx
    leaq user_page(%rip),%r8
    cmpq $0,exec_metadata+13*8(%rip)
    je 1f
    leaq user_data(%rip),%r8
1:  movl $4096,%r9d
    call invoke_fill
    testl %eax,%eax
    jne failed
    movq exec_metadata+13*8(%rip),%rax
    shlq $4,%rax
    leaq fill_snapshots(%rip),%rdi
    addq %rax,%rdi
    leaq fill_receipt(%rip),%rsi
    movl $2,%ecx
    rep movsq
    incq exec_metadata+13*8(%rip)
    cmpq $2,exec_metadata+13*8(%rip)
    jne segment_loop
    leaq stack_request(%rip),%rdi
    movl $40,%esi
    leaq user_stack(%rip),%rdx
    movl $4096,%ecx
    leaq stack_receipt(%rip),%r8
    movl $16,%r9d
    call invoke_stack
    testl %eax,%eax
    jne failed
    cmpq $(USER_STACK+3968),stack_receipt(%rip)
    jne failed
    cmpq $128,stack_receipt+8(%rip)
    jne failed
    movq stack_receipt(%rip),%rax
    movq %rax,exec_metadata+5*8(%rip)
    COPY user_page,prepared_code,4096
    COPY user_data,prepared_data,4096
    COPY user_stack,prepared_stack,4096
    leaq syscall_callback(%rip),%rax
    movq %rax,gs_descriptor(%rip)
    leaq syscall_top(%rip),%rax
    movq %rax,gs_descriptor+8(%rip)
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
gs_call_site:
    call native_vfs_syscall_gs
gs_call_return:
    movq %rax,metadata+23*8(%rip)
    testq %rax,%rax
    jne failed
    leaq gdt(%rip),%rdi
    leaq native_syscall_capture(%rip),%rsi
    movabsq $HIGH_ALIAS,%rax
    addq %rax,%rsi
    xorl %edx,%edx
    xorl %ecx,%ecx
    xorl %r8d,%r8d
    movq $0xd00,%r9
setup_call_site:
    call native_syscall_setup
setup_call_return:
    movq %rax,metadata+24*8(%rip)
    testq %rax,%rax
    jne failed
    movq load_reply(%rip),%rax
    movq %rax,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq stack_receipt(%rip),%rax
    movq %rax,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
    leaq initial_frame(%rip),%rdi
    incq exec_metadata+11*8(%rip)
    leaq native_enter_user(%rip),%rax
    movq %rax,exec_metadata+16*8(%rip)
    leaq enter_call_site(%rip),%rax
    movq %rax,exec_metadata+17*8(%rip)
    leaq enter_call_return(%rip),%rax
    movq %rax,exec_metadata+18*8(%rip)
    movq %rdi,exec_metadata+19*8(%rip)
    movq %rsp,exec_metadata+20*8(%rip)
    pushfq
    popq exec_metadata+21*8(%rip)
enter_call_site:
    call native_enter_user
enter_call_return:
    jmp failed
/* Five actual object call sites record their six arguments and return.
 * Eight calls occur on the successful loading path. */
.macro EXEC_CALL name,target,kind,counter
invoke_\name:
    subq $8,%rsp
    movq exec_metadata+14*8(%rip),%r10
    cmpq $8,%r10
    jae failed
    imulq $192,%r10,%r10
    leaq exec_records(%rip),%r11
    addq %r11,%r10
    movq %r10,exec_record_pointer(%rip)
    movq $\kind,0(%r10)
    movq exec_metadata+14*8(%rip),%rax
    movq %rax,8(%r10)
    leaq \target(%rip),%rax
    movq %rax,16(%r10)
    leaq \name\()_call_return(%rip),%rax
    movq %rax,24(%r10)
    movq %rsp,32(%r10)
    movq %rdi,64(%r10)
    movq %rsi,72(%r10)
    movq %rdx,80(%r10)
    movq %rcx,88(%r10)
    movq %r8,96(%r10)
    movq %r9,104(%r10)
    incq exec_metadata+\counter*8(%rip)
    movq exec_metadata+\counter*8(%rip),%rax
    movq %rax,160(%r10)
\name\()_call_site:
    call \target
\name\()_call_return:
    movq exec_record_pointer(%rip),%r10
    movq %rsp,40(%r10)
    movq %rax,48(%r10)
    pushfq
    popq 56(%r10)
    movq %rbx,112(%r10)
    movq %rbp,120(%r10)
    movq %r12,128(%r10)
    movq %r13,136(%r10)
    movq %r14,144(%r10)
    movq %r15,152(%r10)
    incq exec_metadata+14*8(%rip)
    addq $8,%rsp
    ret
.endm
EXEC_CALL parser,native_disk_exec_parser,1,6
EXEC_CALL load,native_disk_exec_load,2,7
EXEC_CALL plan,native_disk_exec_plan,3,8
EXEC_CALL fill,native_disk_exec_fill,4,9
EXEC_CALL stack,native_disk_exec_stack,5,10
write_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $1,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret
/* One native bridge owns packet construction, page staging and VFS dispatch.
 * This bridge only adapts the raw frame and records whole externally owned
 * roots. It does not observe or count the internal four native call stages. */
syscall_callback:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,captured_frame(%rip)
    movq %rdi,context+8(%rip)
    leaq 56(%rsp),%rax
    movq %rax,context+16(%rip)
    movq %rsp,context+24(%rip)
    pushfq
    popq context+4*8(%rip)
    movq capture_count(%rip),%rax
    cmpq $CALL_COUNT,%rax
    jae failed
    movq %rax,context(%rip)
    incq capture_count(%rip)
.macro MSR_CONTEXT number,slot
    movl $\number,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,context+\slot*8(%rip)
.endm
    MSR_CONTEXT 0xc0000101,5
    MSR_CONTEXT 0xc0000102,6
    movq gs_descriptor+8(%rip),%rax
    movq %rax,context+7*8(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,context+8*8(%rip)
    movw %ss,%ax
    movq %rax,context+9*8(%rip)
    movq captured_frame(%rip),%rsi
    leaq raw_before(%rip),%rdi
    movl $20,%ecx
    rep movsq
    COPY bridge_context,bridge_before,13536
    COPY user_first,user_before,4096
    CALLEE_SEEDS
    movq $0,adapter_request(%rip)
    movq $0,adapter_request+8(%rip)
    call adapt_frame
    movq %rax,context+10*8(%rip)
    testl %eax,%eax
    jne failed
    leaq saved(%rip),%rdi
    movl $128,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq bridge_context(%rip),%r8
    movl $13536,%r9d
    movq %rdi,context+39*8(%rip)
    movq %rsi,context+40*8(%rip)
    movq %rdx,context+41*8(%rip)
    movq %rcx,context+42*8(%rip)
    movq %r8,context+43*8(%rip)
    movq %r9,context+44*8(%rip)
    leaq native_vfs_resident_bridge(%rip),%rax
    movq %rax,context+35*8(%rip)
    leaq bridge_call_return(%rip),%rax
    movq %rax,context+36*8(%rip)
    movq %rsp,context+37*8(%rip)
    incq bridge_count(%rip)
bridge_call_site:
    call native_vfs_resident_bridge
bridge_call_return:
    incq bridge_return_count(%rip)
    movq %rsp,context+38*8(%rip)
    movq %rax,context+13*8(%rip)
    movq %rax,adapter_request+8(%rip)
    movq $1,adapter_request(%rip)
    call adapt_frame
    movq %rax,context+15*8(%rip)
    testl %eax,%eax
    jne failed
    pushfq
    popq context+16*8(%rip)
    MSR_CONTEXT 0xc0000101,17
    MSR_CONTEXT 0xc0000102,18
    movq gs_descriptor+8(%rip),%rax
    movq %rax,context+19*8(%rip)
    SAVE_CALLEE context+20*8
    movq %rsp,context+26*8(%rip)
    movq capture_count(%rip),%rax
    movq %rax,context+27*8(%rip)
    movq bridge_count(%rip),%rax
    movq %rax,context+28*8(%rip)
    movq bridge_return_count(%rip),%rax
    movq %rax,context+29*8(%rip)
    EMIT call_magic,8
    EMIT context,512
    EMIT raw_before,160
    movq captured_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    EMIT saved_guard_before,192
    EMIT bridge_before,13536
    EMIT bridge_context_guard_before,13600
    EMIT user_before,4096
    EMIT user_guard_before,8256
    movq captured_frame(%rip),%rax
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
adapt_frame:
    subq $8,%rsp
    leaq adapter_request(%rip),%rdi
    movl $16,%esi
    leaq saved(%rip),%rdx
    movl $128,%ecx
    movq captured_frame(%rip),%r8
    movl $160,%r9d
adapter_call_site:
    call native_vfs_syscall_frame
adapter_call_return:
    addq $8,%rsp
    ret

/* DPL3 INT80 is solely a non-returning completion observer. */
completion:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp,%rsi
    leaq observed_frame(%rip),%rdi
    movl $20,%ecx
    rep movsq
    movq $128,metadata(%rip)
    movq %cr2,%rax
    movq %rax,metadata+16(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,metadata+24(%rip)
    movw %ss,%ax
    movq %rax,metadata+32(%rip)
    movw %gs,%ax
    movq %rax,metadata+56(%rip)
.macro READ_MSR number,offset
    movl $\number,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+\offset(%rip)
.endm
    READ_MSR 0xc0000101,40
    READ_MSR 0xc0000102,48
    READ_MSR 0xc0000081,64
    READ_MSR 0xc0000084,72
    READ_MSR 0xc0000082,80
    READ_MSR 0xc0000080,88
finish:
    movq %cr0,%rax
    movq %rax,metadata+12*8(%rip)
    movq %cr3,%rax
    movq %rax,metadata+13*8(%rip)
    movq %cr4,%rax
    movq %rax,metadata+14*8(%rip)
    movq copy_pt(%rip),%rax
    movq %rax,metadata+15*8(%rip)
    movq copy_pt+8(%rip),%rax
    movq %rax,metadata+16*8(%rip)
    movq user_pt(%rip),%rax
    movq %rax,metadata+17*8(%rip)
    movq user_pt+8(%rip),%rax
    movq %rax,metadata+18*8(%rip)
    movq user_pt+16(%rip),%rax
    movq %rax,metadata+19*8(%rip)
    movq capture_count(%rip),%rax
    movq %rax,metadata+20*8(%rip)
    movq bridge_count(%rip),%rax
    movq %rax,metadata+21*8(%rip)
    movq bridge_return_count(%rip),%rax
    movq %rax,metadata+22*8(%rip)
    movq gs_descriptor+8(%rip),%rax
    movq %rax,metadata+26*8(%rip)
    movq gs_descriptor(%rip),%rax
    movq %rax,metadata+27*8(%rip)
    leaq syscall_top(%rip),%rax
    movq %rax,metadata+28*8(%rip)
    movq observed_frame+120(%rip),%rax
    movq %rax,metadata+29*8(%rip)
    leaq syscall_stack(%rip),%rax
    movq %rax,metadata+30*8(%rip)
    movq user_pt+32(%rip),%rax
    movq %rax,metadata+31*8(%rip)
    EMIT final_magic,8
    EMIT metadata,256
    EMIT user_results,4096
    EMIT observed_frame,160
    EMIT bridge_context_guard_before,13600
    EMIT import_request_guard_before,192
    EMIT saved_guard_before,192
    EMIT descriptor_guard_before,80
    EMIT user_guard_before,8256
    EMIT boot_stack_guard_before,32
    EMIT boot_stack_guard_after,32
    EMIT fault_stack_guard_before,32
    EMIT fault_stack_guard_after,32
    EMIT syscall_stack_guard_before,32
    EMIT syscall_stack_guard_after,32
    movl $CTX-32,%esi
    movl $320,%ecx
    call emit_bytes
    movl $DMA-32,%esi
    movl $0x9040,%ecx
    call emit_bytes
    movl $DISK-32,%esi
    movl $DISK_BYTES+64,%ecx
    call emit_bytes
    EMIT pml4,24576
    EMIT exec_metadata,512
    EMIT exec_records,1536
    EMIT exec_stat_request_guard_before,128
    EMIT exec_read_request_guard_before,128
    EMIT file_stat_guard_before,128
    EMIT elf_envelope_guard_before,65640
    EMIT load_reply_guard_before,96
    EMIT load_scratch_guard_before,128
    EMIT selector_guard_before,80
    EMIT selector_snapshots,32
    EMIT plan_snapshots,80
    EMIT fill_receipt_guard_before,80
    EMIT fill_snapshots,32
    EMIT stack_request_guard_before,104
    EMIT stack_receipt_guard_before,80
    EMIT initial_frame_guard_before,224
    EMIT prepared_code,12288
    EMIT user_page_guard_before,4160
    EMIT user_data_guard_before,4160
    EMIT user_stack_guard_before,4160
#if REFUSAL
    leaq debug_refusal(%rip),%rsi
    movl $14,%ecx
#elif SCENARIO == 2
    leaq debug_elf_refusal(%rip),%rsi
    movl $14,%ecx
#else
    leaq debug_positive(%rip),%rsi
    movl $14,%ecx
#endif
    call emit_debug
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
emit_bytes:
1:  lodsb
    outb %al,$0xea
    loop 1b
    ret
emit_debug:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
failed:
    movb $'X',%al
    outb %al,$0xe9
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt

.section .rodata,"a",@progbits
call_magic: .ascii "HXDECAL1"
final_magic: .ascii "HXDEEND1"
debug_positive: .ascii "DISKEXEC_PASS\n"
debug_refusal: .ascii "IMPORT_REJECT\n"
debug_elf_refusal: .ascii "ELF_BADMAGIC!\n"
.balign 8
gdt_ptr: .word 71
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.macro GUARD32
    .rept 4
    .quad GUARD
    .endr
.endm
.macro GUARDED_BEGIN name
    .balign 16
\name\()_guard_before: GUARD32
\name:
.endm
.macro GUARDED_END name
\name\()_guard_after: GUARD32
.endm
.balign 16
descriptor_guard_before: GUARD32
gs_descriptor: .quad 0,0
descriptor_guard_after: GUARD32
GUARDED_BEGIN import_request
import_packet_start: .incbin "import-request.bin"
import_packet_end:
    .fill 128-(.-import_packet_start),1,0xcc
GUARDED_END import_request
GUARDED_BEGIN saved
    .fill 128,1,0xcc
GUARDED_END saved
GUARDED_BEGIN bridge_context
namespace: .incbin "namespace.bin"
packet: .fill 224,1,0xdd
arena: .fill 4192,1,0xa5
state: .fill 9024,1,0
GUARDED_END bridge_context
.if state-bridge_context != 4512
.error "canonical state must start at context offset4512"
.endif
.if bridge_context_guard_after-bridge_context != 13536
.error "native bridge context must contain13536 bytes"
.endif
.balign 4096
    .fill 4064,1,0
user_guard_before: GUARD32
user_first: .fill 4096,1,0x7c
user_second:
user_guard_after: GUARD32
    .fill 4064,1,0x6d
user_window_end_guard: GUARD32
.balign 4096
user_results: .fill 4096,1,0
.balign 16
boot_metadata:
    .ascii "HXDEBT01"
    .quad 1,SCENARIO,DISK_BYTES,8192,0,0,0,0,0,0,0,0,0
    .quad import_packet_end-import_packet_start,9024,0,0,0,0
    .fill 44,8,0
/* Poisoned pages contain no executable user fixture. Native fills materialize
 * the independently authored disk ELF only after this image freezes. */
.macro OWNED_PAGE name
    .balign 4096
    .fill 4064,1,0
\name\()_guard_before: GUARD32
\name: .fill 4096,1,0xa5
\name\()_guard_after: GUARD32
.endm
OWNED_PAGE user_page
OWNED_PAGE user_data
OWNED_PAGE user_stack
GUARDED_BEGIN exec_stat_request
    .quad 0,0,0,9
    .ascii "/bin/init"
    .fill 23,1,0xcc
GUARDED_END exec_stat_request
GUARDED_BEGIN exec_read_request
    .quad 1,0,ELF_MAX,9
    .ascii "/bin/init"
    .fill 23,1,0xcc
GUARDED_END exec_read_request
GUARDED_BEGIN file_stat
    .fill 64,1,0xa5
GUARDED_END file_stat
GUARDED_BEGIN elf_envelope
    .fill 40,1,0xa5
elf_file: .fill ELF_MAX,1,0xa5
GUARDED_END elf_envelope
GUARDED_BEGIN load_reply
    .fill 32,1,0xa5
GUARDED_END load_reply
GUARDED_BEGIN load_scratch
    .fill 64,1,0xa5
GUARDED_END load_scratch
GUARDED_BEGIN selector
    .quad 0,0
GUARDED_END selector
GUARDED_BEGIN fill_receipt
    .fill 16,1,0xa5
GUARDED_END fill_receipt
GUARDED_BEGIN stack_request
    .quad USER_STACK,0,USER_CODE+64,56,2
GUARDED_END stack_request
GUARDED_BEGIN stack_receipt
    .fill 16,1,0xa5
GUARDED_END stack_receipt
GUARDED_BEGIN initial_frame
    .fill 160,1,0
GUARDED_END initial_frame
.balign 16
exec_metadata:
    .ascii "HXDEEX01"
    .quad 1,SCENARIO
    .fill 61,8,0
selector_snapshots: .fill 32,1,0xa5
plan_snapshots: .fill 80,1,0xa5
fill_snapshots: .fill 32,1,0xa5
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
copy_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
.balign 16
tss: .skip 104
.macro STACK name,top,bytes
    .balign 16
\name\()_guard_before: .skip 32
\name: .skip \bytes
\top:
\name\()_guard_after: .skip 32
.endm
STACK boot_stack,boot_top,262144
STACK fault_stack,fault_top,16384
STACK syscall_stack,syscall_top,262144
.balign 16
observed_frame: .skip 160
raw_before: .skip 160
captured_frame: .skip 8
adapter_request: .skip 16
capture_count: .skip 8
bridge_count: .skip 8
bridge_return_count: .skip 8
context: .skip 512
metadata: .skip 256
initial_context: .skip 13536
bridge_before: .skip 13536
user_before: .skip 4096

.balign 16
exec_records: .skip 1536
exec_record_pointer: .skip 8
prepared_code: .skip 4096
prepared_data: .skip 4096
prepared_stack: .skip 4096
