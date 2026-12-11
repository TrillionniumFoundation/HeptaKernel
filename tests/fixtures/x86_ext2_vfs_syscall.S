/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, resident-view transport, CPL3 stimulus and byte observation.
 * Native HIA owns device snapshot, ext2 import, capture/return, packet/staging,
 * syscall normalization and all descriptor/file decisions. One synchronous BSP.
 */
#ifndef REFUSAL
#define REFUSAL 0
#endif
.set USER_CODE,0x40000000
.set USER_RESULTS,0x40001000
.set USER_STACK_TOP,0x40003000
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
    COPY state,initial_state,9024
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
    EMIT initial_state,9024
    EMIT state_guard_before,9088
    EMIT namespace_guard_before,160
#if REFUSAL
    cmpq $-2,boot_metadata+6*8(%rip)
    jne failed
    jmp finish
#else
    cmpq $0,boot_metadata+6*8(%rip)
    jne failed
#endif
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
    movq $USER_CODE,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq $USER_STACK_TOP,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
    leaq initial_frame(%rip),%rdi
enter_call_site:
    call native_enter_user
enter_call_return:
    jmp failed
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
/* This bridge has no syscall-number branch or filesystem decision.
 * The plain copies below retain observations, and do not stage file bytes. */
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
    COPY state,state_before,9024
    COPY arena,arena_before,4192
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
    leaq namespace(%rip),%rdx
    movl $96,%ecx
    leaq packet(%rip),%r8
    movl $224,%r9d
    movq %rdi,context+39*8(%rip)
    movq %rsi,context+40*8(%rip)
    movq %rdx,context+41*8(%rip)
    movq %rcx,context+42*8(%rip)
    movq %r8,context+43*8(%rip)
    movq %r9,context+44*8(%rip)
    incq packet_count(%rip)
packet_call_site:
    call native_vfs_open_packet
packet_call_return:
    movq %rax,context+11*8(%rip)
    testl %eax,%eax
    jne failed
    COPY packet,packet_before,224
    movl $COPY_BASE,%edi
    movl $4096,%esi
    leaq arena(%rip),%rdx
    movl $4192,%ecx
    movq %rdi,context+45*8(%rip)
    movq %rsi,context+46*8(%rip)
    movq %rdx,context+47*8(%rip)
    movq %rcx,context+48*8(%rip)
    incq stage_in_count(%rip)
stage_in_call_site:
    call native_vfs_user_stage_in
stage_in_call_return:
    movq %rax,context+12*8(%rip)
    testl %eax,%eax
    jne failed
    COPY arena,arena_staged,4192
    leaq packet(%rip),%rdi
    movl $224,%esi
    leaq arena(%rip),%rdx
    movl $4192,%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
    movq %rdi,context+49*8(%rip)
    movq %rsi,context+50*8(%rip)
    movq %rdx,context+51*8(%rip)
    movq %rcx,context+52*8(%rip)
    movq %r8,context+53*8(%rip)
    movq %r9,context+54*8(%rip)
    leaq native_linux_vfs_dispatch(%rip),%rax
    movq %rax,context+35*8(%rip)
    leaq dispatch_call_return(%rip),%rax
    movq %rax,context+36*8(%rip)
    movq %rsp,context+37*8(%rip)
    incq dispatch_count(%rip)
dispatch_call_site:
    call native_linux_vfs_dispatch
dispatch_call_return:
    incq dispatch_return_count(%rip)
    movq %rsp,context+38*8(%rip)
    movq %rax,context+13*8(%rip)
    movq %rax,adapter_request+8(%rip)
    leaq arena(%rip),%rdi
    movl $4192,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    movq %rdi,context+55*8(%rip)
    movq %rsi,context+56*8(%rip)
    movq %rdx,context+57*8(%rip)
    movq %rcx,context+58*8(%rip)
    incq stage_out_count(%rip)
stage_out_call_site:
    call native_vfs_user_stage_out
stage_out_call_return:
    movq %rax,context+14*8(%rip)
    testl %eax,%eax
    jne failed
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
    movq dispatch_count(%rip),%rax
    movq %rax,context+28*8(%rip)
    movq dispatch_return_count(%rip),%rax
    movq %rax,context+29*8(%rip)
    movq packet_count(%rip),%rax
    movq %rax,context+30*8(%rip)
    movq stage_in_count(%rip),%rax
    movq %rax,context+31*8(%rip)
    movq stage_out_count(%rip),%rax
    movq %rax,context+32*8(%rip)
    EMIT call_magic,8
    EMIT context,512
    EMIT raw_before,160
    movq captured_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    EMIT saved_guard_before,192
    EMIT namespace_guard_before,160
    EMIT packet_before,224
    EMIT packet_guard_before,288
    EMIT arena_before,4192
    EMIT arena_staged,4192
    EMIT arena_guard_before,4256
    EMIT state_before,9024
    EMIT state_guard_before,9088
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
    movq dispatch_count(%rip),%rax
    movq %rax,metadata+21*8(%rip)
    movq dispatch_return_count(%rip),%rax
    movq %rax,metadata+22*8(%rip)
    movq gs_descriptor+8(%rip),%rax
    movq %rax,metadata+26*8(%rip)
    movq gs_descriptor(%rip),%rax
    movq %rax,metadata+27*8(%rip)
    leaq syscall_top(%rip),%rax
    movq %rax,metadata+28*8(%rip)
    movq $USER_CODE+(user_complete_after-user_page),metadata+29*8(%rip)
    leaq syscall_stack(%rip),%rax
    movq %rax,metadata+30*8(%rip)
    EMIT final_magic,8
    EMIT metadata,256
    EMIT user_results,4096
    EMIT observed_frame,160
    EMIT state_guard_before,9088
    EMIT import_request_guard_before,192
    EMIT namespace_guard_before,160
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
#if REFUSAL
    leaq debug_refusal(%rip),%rsi
    movl $15,%ecx
#else
    leaq debug_positive(%rip),%rsi
    movl $13,%ecx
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
call_magic: .ascii "HXVSCAL1"
final_magic: .ascii "HXVSEND1"
debug_positive: .ascii "SYSCALL_PASS\n"
debug_refusal: .ascii "SYSCALL_REJECT\n"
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
GUARDED_BEGIN namespace
    .incbin "namespace.bin"
GUARDED_END namespace
GUARDED_BEGIN saved
    .fill 128,1,0xcc
GUARDED_END saved
GUARDED_BEGIN packet
    .fill 224,1,0xdd
GUARDED_END packet
GUARDED_BEGIN arena
    .fill 4192,1,0xa5
GUARDED_END arena
GUARDED_BEGIN state
    .fill 9024,1,0
GUARDED_END state
.balign 4096
    .fill 4064,1,0
user_guard_before: GUARD32
user_first: .fill 4096,1,0x7c
user_second: .fill 4096,1,0x6d
user_guard_after: GUARD32
.balign 4096
user_results: .fill 4096,1,0
.balign 16
boot_metadata:
    .ascii "HXVSBT01"
    .quad 1,REFUSAL,DISK_BYTES,8192,0,0,0,0,0,0,0,0,0
    .quad import_packet_end-import_packet_start,9024,0,0,0,0
    .fill 44,8,0
.section .user,"ax",@progbits
.balign 4096
user_page:
    movw $0x3b,%ax
    movw %ax,%gs
user_loop:
    movq USER_COUNTER,%rax
    imulq $48,%rax,%rax
    leaq user_plan(%rip),%rdx
    addq %rax,%rdx
    movq 40(%rdx),%rax
    movl $COPY_BASE,%edi
    movl $512,%ecx
    rep stosq
    movabsq $0x0000006168706c61,%rax
    movq %rax,COPY_BASE+32
    movabsq $0x0000000061746562,%rax
    movq %rax,COPY_BASE+64
    movq USER_COUNTER,%rax
    imulq $48,%rax,%rax
    leaq user_plan(%rip),%rcx
    addq %rax,%rcx
    movq 8(%rcx),%rdi
    movq 16(%rcx),%rsi
    movq 24(%rcx),%rdx
    movq 32(%rcx),%r10
    movq 0(%rcx),%rax
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movabsq $0x5555000050505050,%r11
    movabsq $0x7777000070707070,%r9
    movabsq $0x8888000080808080,%r8
    movabsq $0x9999000090909090,%rbp
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    pushq $0x202
    popfq
user_syscall:
    syscall
user_return:
    movq %r15,USER_SCRATCH+0
    movq %r14,USER_SCRATCH+8
    movq %r13,USER_SCRATCH+16
    movq %r12,USER_SCRATCH+24
    movq %r11,USER_SCRATCH+32
    movq %r10,USER_SCRATCH+40
    movq %r9,USER_SCRATCH+48
    movq %r8,USER_SCRATCH+56
    movq %rbp,USER_SCRATCH+64
    movq %rdi,USER_SCRATCH+72
    movq %rsi,USER_SCRATCH+80
    movq %rdx,USER_SCRATCH+88
    movq %rcx,USER_SCRATCH+96
    movq %rbx,USER_SCRATCH+104
    movq %rax,USER_SCRATCH+112
    movq %rsp,USER_SCRATCH+120
    pushfq
    popq USER_SCRATCH+128
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,USER_SCRATCH+136
    movw %ss,%ax
    movq %rax,USER_SCRATCH+144
    movw %gs,%ax
    movq %rax,USER_SCRATCH+152
    movq USER_COUNTER,%rdi
    imulq $160,%rdi,%rdi
    addq $USER_RESULTS,%rdi
    movl $USER_SCRATCH,%esi
    movl $20,%ecx
    cld
    rep movsq
    incq USER_COUNTER
    cmpq $CALL_COUNT,USER_COUNTER
    jb user_loop
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movq $0x202,%r11
    movabsq $0x6666000060606060,%r10
    movabsq $0x7777000070707070,%r9
    movabsq $0x8888000080808080,%r8
    movabsq $0x9999000090909090,%rbp
    movq $CALL_COUNT,%rdi
    movq $USER_RESULTS,%rsi
    movq $CALL_COUNT,%rdx
    xorq %rcx,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    movabsq $0xc0dec0dec0dec0de,%rax
    pushq $0x202
    popfq
user_complete:
    int $0x80
user_complete_after:
    ud2
.balign 8
user_plan: .incbin "syscall-plan.bin"
user_plan_end:
.if user_plan_end-user_plan != CALL_COUNT*48
.error "fixed22 syscall plan must contain6u64 each"
.endif
    .fill 4096-(.-user_page),1,0xcc

.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
copy_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
user_stack: .skip 4096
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
initial_frame: .skip 160
observed_frame: .skip 160
raw_before: .skip 160
captured_frame: .skip 8
adapter_request: .skip 16
capture_count: .skip 8
dispatch_count: .skip 8
dispatch_return_count: .skip 8
packet_count: .skip 8
stage_in_count: .skip 8
stage_out_count: .skip 8
context: .skip 512
metadata: .skip 256
initial_state: .skip 9024
state_before: .skip 9024
packet_before: .skip 224
arena_before: .skip 4192
arena_staged: .skip 4192
user_before: .skip 4096
