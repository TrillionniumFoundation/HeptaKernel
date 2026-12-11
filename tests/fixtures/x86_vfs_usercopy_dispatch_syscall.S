/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, frame/view marshaling, CPL3 stimulus and observation.
 * Native HIA owns LSTAR capture/return, frame adaptation, full-u64 number
 * selection, and the unchanged read/write admission -> copy -> commit bodies.
 * All copy-window pages are mapped RW/US/NX; no fault scenario is authored.
 */
#ifndef SC_SOURCE
#define SC_SOURCE 17
#endif
#ifndef SC_DESTINATION
#define SC_DESTINATION 5003
#endif
#ifndef SC_COUNT
#define SC_COUNT 1
#endif
#ifndef SC_UNSUPPORTED
#define SC_UNSUPPORTED 39
#endif
#if SC_UNSUPPORTED != 39 && SC_UNSUPPORTED != 0x100000000 && SC_UNSUPPORTED != 0x100000001
#error "unsupported selector is one of the fixed mapped fixture inputs"
#endif
#if SC_SOURCE < 0 || SC_DESTINATION < 0 || SC_COUNT < 0 || SC_COUNT > 4096
#error "bounded positive syscall fixture"
#endif
#if SC_SOURCE + SC_COUNT > 8192 || SC_DESTINATION + SC_COUNT > 8192
#error "copy interval outside the two mapped user pages"
#endif
.set USER_CODE,0x40000000
.set USER_RESULTS,0x40001000
.set USER_STACK_TOP,0x40003000
.set COPY_BASE,0x600000
.set HIGH_ALIAS,0xffff800000000000
.set GUARD,0xa5a5a5a5a5a5a5a5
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
    xorl %edi,%edi
    xorl %esi,%esi
    xorl %edx,%edx
    movl $2,%ecx
    call native_usercopy
    movq %rax,metadata+25*8(%rip)
    leaq idt+14*16(%rip),%rdi
    call write_gate
    movb $0,idt+14*16+4(%rip)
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
    movabsq $GUARD,%rax
    movq %rax,syscall_stack_guard_before(%rip)
    movq %rax,syscall_stack_guard_after(%rip)
    leaq syscall_callback(%rip),%rax
    movq %rax,gs_descriptor(%rip)
    leaq syscall_top(%rip),%rax
    movq %rax,gs_descriptor+8(%rip)
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
    call native_vfs_syscall_gs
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
    call native_syscall_setup
    movq %rax,metadata+24*8(%rip)
    testq %rax,%rax
    jne failed
    movq $USER_CODE,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq $USER_STACK_TOP,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
    leaq record_magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq initial_frame(%rip),%rdi
    call native_enter_user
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

/* Trusted, synchronous marshaling bridge, entered by the native raw terminal.
 * One unconditional native dispatch call owns every number/result decision.
 * This bridge never performs VFS admission, copy, prefix publication or commit.
 * The frame adapter receives the exact 128-byte prefix of request[136]. */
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
    popq context+32(%rip)
    movq capture_count(%rip),%rax
    cmpq $3,%rax
    jae failed
    movq %rax,context(%rip)
    incq capture_count(%rip)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,context+40(%rip)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,context+48(%rip)
    movq gs_descriptor+8(%rip),%rax
    movq %rax,context+56(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,context+64(%rip)
    movw %ss,%ax
    movq %rax,context+72(%rip)
    movq captured_frame(%rip),%rsi
    leaq raw_before(%rip),%rdi
    movl $20,%ecx
    rep movsq
    movabsq $0x1011121314151617,%rbx
    movabsq $0x2021222324252627,%rbp
    movabsq $0x3031323334353637,%r12
    movabsq $0x4041424344454647,%r13
    movabsq $0x5051525354555657,%r14
    movabsq $0x6061626364656667,%r15
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    movq %rax,request+128(%rip)
    movq $0,adapter_request(%rip)
    movq $0,adapter_request+8(%rip)
    call adapt_frame
    movq %rax,context+88(%rip)
    testl %eax,%eax
    jne failed
    leaq native_vfs_usercopy_dispatch(%rip),%rax
    movq %rax,context+224(%rip)
    leaq dispatch_call_return(%rip),%rax
    movq %rax,context+232(%rip)
    movq %rsp,context+240(%rip)
    incq dispatch_count(%rip)
    leaq request(%rip),%rdi
    movl $136,%esi
    leaq stage(%rip),%rdx
    movl $4096,%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
dispatch_call_site:
    call native_vfs_usercopy_dispatch
dispatch_call_return:
    incq dispatch_return_count(%rip)
    movq %rsp,context+248(%rip)
publish_result:
    movq %rax,context+96(%rip)
    movq %rax,adapter_request+8(%rip)
    movq $1,adapter_request(%rip)
    call adapt_frame
    movq %rax,context+104(%rip)
    testl %eax,%eax
    jne failed
    movq dispatch_count(%rip),%rax
    movq %rax,context+80(%rip)
    movq gs_descriptor+8(%rip),%rax
    movq %rax,context+112(%rip)
    pushfq
    popq context+120(%rip)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,context+128(%rip)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,context+136(%rip)
    movq %rbx,context+144(%rip)
    movq %rbp,context+152(%rip)
    movq %r12,context+160(%rip)
    movq %r13,context+168(%rip)
    movq %r14,context+176(%rip)
    movq %r15,context+184(%rip)
    movq %rsp,context+192(%rip)
    movq capture_count(%rip),%rax
    movq %rax,context+208(%rip)
    movq dispatch_return_count(%rip),%rax
    movq %rax,context+216(%rip)
    movb $'C',%al
    outb %al,$0xe9
    leaq context(%rip),%rsi
    movl $256,%ecx
    call emit_bytes
    leaq raw_before(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    movq captured_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq request(%rip),%rsi
    movl $136,%ecx
    call emit_bytes
    leaq stage(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq state(%rip),%rsi
    movl $9024,%ecx
    call emit_bytes
    leaq user_first(%rip),%rsi
    movl $8192,%ecx
    call emit_bytes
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
    leaq request(%rip),%rdx
    movl $128,%ecx
    movq captured_frame(%rip),%r8
    movl $160,%r9d
    call native_vfs_syscall_frame
    addq $8,%rsp
    ret

/* This DPL3 INT gate is only the test's completion observer. It does not
 * implement the Linux IA32 syscall ABI, and never returns or swaps GS. */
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
    movq %cr0,%rax
    movq %rax,metadata+96(%rip)
    movq %cr3,%rax
    movq %rax,metadata+104(%rip)
    movq %cr4,%rax
    movq %rax,metadata+112(%rip)
    movq copy_pt(%rip),%rax
    movq %rax,metadata+120(%rip)
    movq copy_pt+8(%rip),%rax
    movq %rax,metadata+128(%rip)
    movq user_pt(%rip),%rax
    movq %rax,metadata+136(%rip)
    movq user_pt+8(%rip),%rax
    movq %rax,metadata+144(%rip)
    movq user_pt+16(%rip),%rax
    movq %rax,metadata+152(%rip)
    movq capture_count(%rip),%rax
    movq %rax,metadata+160(%rip)
    movq dispatch_count(%rip),%rax
    movq %rax,metadata+168(%rip)
    movq dispatch_return_count(%rip),%rax
    movq %rax,metadata+176(%rip)
    movq gs_descriptor+8(%rip),%rax
    movq %rax,metadata+208(%rip)
    movq gs_descriptor(%rip),%rax
    movq %rax,metadata+216(%rip)
    leaq syscall_top(%rip),%rax
    movq %rax,metadata+224(%rip)
    movq $USER_CODE+(user_complete_after-user_page),metadata+232(%rip)
    leaq syscall_stack(%rip),%rax
    movq %rax,metadata+240(%rip)
    movb $'F',%al
    outb %al,$0xe9
    leaq metadata(%rip),%rsi
    movl $256,%ecx
    call emit_bytes
    leaq user_results(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq observed_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
.macro EMIT_GUARD name
    leaq \name(%rip),%rsi
    movl $8,%ecx
    call emit_bytes
.endm
    EMIT_GUARD descriptor_guard_before
    EMIT_GUARD descriptor_guard_after
    EMIT_GUARD syscall_stack_guard_before
    EMIT_GUARD syscall_stack_guard_after
    EMIT_GUARD request_guard
    EMIT_GUARD request_end_guard
    EMIT_GUARD stage_guard
    EMIT_GUARD stage_end_guard
    EMIT_GUARD state_guard
    EMIT_GUARD state_end_guard
    EMIT_GUARD user_guard
    EMIT_GUARD user_end_guard
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
emit_bytes:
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
record_magic: .ascii "UDS01"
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
.balign 16
    .quad 0
descriptor_guard_before: .quad GUARD
gs_descriptor: .quad 0,0
descriptor_guard_after: .quad GUARD
.balign 16
request_guard: .quad GUARD
request: .incbin "request.bin"
request_end_guard: .quad GUARD
.if request_end_guard-request != 136
.error "request must be 136 bytes"
.endif
.balign 16
stage_guard: .quad GUARD
stage: .incbin "stage.bin"
stage_end_guard: .quad GUARD
.if stage_end_guard-stage != 4096
.error "stage must be 4096 bytes"
.endif
.balign 16
state_guard: .quad GUARD
state: .incbin "state.bin"
state_end_guard: .quad GUARD
.if state_end_guard-state != 9024
.error "state must be 9024 bytes"
.endif
.balign 4096
    .fill 4088,1,0
user_guard: .quad GUARD
user_first: .incbin "user.bin",0,4096
user_second: .incbin "user.bin",4096,4096
user_end_guard: .quad GUARD
.if user_end_guard-user_first != 8192
.error "user window must contain two full pages"
.endif
.balign 4096
user_results: .fill 4096,1,0

.section .user,"ax",@progbits
.balign 4096
user_page:
    movw $0x3b,%ax
    movw %ax,%gs
.macro USER_CALL index,nr,fd,offset
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movabsq $0x5555000050505050,%r11
    movabsq $0x6666000060606060,%r10
    movabsq $0x7777000070707070,%r9
    movabsq $0x8888000080808080,%r8
    movabsq $0x9999000090909090,%rbp
    movq $\fd,%rdi
    movq $COPY_BASE+\offset,%rsi
    movq $SC_COUNT,%rdx
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    movabsq $\nr,%rax
    pushq $0x202
    popfq
user_syscall_\index:
    syscall
user_return_\index:
    movq %r15,USER_RESULTS+\index*160+0
    movq %r14,USER_RESULTS+\index*160+8
    movq %r13,USER_RESULTS+\index*160+16
    movq %r12,USER_RESULTS+\index*160+24
    movq %r11,USER_RESULTS+\index*160+32
    movq %r10,USER_RESULTS+\index*160+40
    movq %r9,USER_RESULTS+\index*160+48
    movq %r8,USER_RESULTS+\index*160+56
    movq %rbp,USER_RESULTS+\index*160+64
    movq %rdi,USER_RESULTS+\index*160+72
    movq %rsi,USER_RESULTS+\index*160+80
    movq %rdx,USER_RESULTS+\index*160+88
    movq %rcx,USER_RESULTS+\index*160+96
    movq %rbx,USER_RESULTS+\index*160+104
    movq %rax,USER_RESULTS+\index*160+112
    movq %rsp,USER_RESULTS+\index*160+120
    pushfq
    popq USER_RESULTS+\index*160+128
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,USER_RESULTS+\index*160+136
    movw %ss,%ax
    movq %rax,USER_RESULTS+\index*160+144
    movw %gs,%ax
    movq %rax,USER_RESULTS+\index*160+152
    incq USER_RESULTS+512
.endm
    USER_CALL 0,1,0,SC_SOURCE
    USER_CALL 1,0,1,SC_DESTINATION
    USER_CALL 2,SC_UNSUPPORTED,0,SC_SOURCE
    pushq $0x202
    popfq
user_complete:
    int $0x80
user_complete_after:
    ud2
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
.balign 16
boot_stack: .skip 16384
boot_top:
fault_stack: .skip 16384
fault_top:
    .skip 8
syscall_stack_guard_before: .skip 8
syscall_stack: .skip 262144
syscall_top:
syscall_stack_guard_after: .skip 8
.balign 16
initial_frame: .skip 160
observed_frame: .skip 160
raw_before: .skip 160
captured_frame: .skip 8
adapter_request: .skip 16
capture_count: .skip 8
dispatch_count: .skip 8
dispatch_return_count: .skip 8
context: .skip 256
metadata: .skip 256
