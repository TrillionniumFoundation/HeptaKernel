/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA bootstrap, real CPL3 stimulus and final exception observations.
 * IDT[14] points directly to native_pf_user. No assembly page-fault entry,
 * capture wrapper, SWAPGS, IRET or SYSRET supplies the qualified path.
 */
#ifndef PF_FLAGS
#define PF_FLAGS 0x602
#endif
#ifndef PF_USER_RSP
#define PF_USER_RSP 0x60004087
#endif
#ifndef PF_GATE_TYPE
#define PF_GATE_TYPE 0x8e
#endif
.set USER_BASE,0x60000000
.set USER_DATA,0x60001000
.set USER_STACK,0x60003000
.set USER_GS,0x60003ff8
.set DEMAND_BASE,0x40000000
.set POOL_BASE,0x400000
.set OBS_BYTES,40960
.set HIGH_ALIAS,0xffff800000000000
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
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $anon_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $pt_a,%eax
    orl $7,%eax
    movl %eax,anon_pd
    movl $app_pt,%eax
    orl $7,%eax
    movl %eax,anon_pd+256*8
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,app_pt
    movl $user_data,%eax
    orl $7,%eax
    movl %eax,app_pt+8
    movl $0x80000000,app_pt+12
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,app_pt+16
    movl $0x80000000,app_pt+20
    movl $user_gs_page,%eax
    orl $7,%eax
    movl %eax,app_pt+24
    movl $0x80000000,app_pt+28
#ifdef PF_PROTECTION
    movl $(POOL_BASE|5),pt_a
    movl $0x80000000,pt_a+4
#endif
#ifdef PF_RESERVED_PTE
    movl $(POOL_BASE|7),pt_a
    movl $0x80080000,pt_a+4
#endif
#ifdef PF_UNOWNED_LEAF
    movl $((POOL_BASE+4096)|7),pt_a+8
    movl $0x80000000,pt_a+12
#endif
    movl %cr4,%eax
    andl $~0x10000,%eax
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
#ifdef PF_PAGING_NO_WP
    /* The callback must refuse the unsupported protection mode before
     * touching descriptor records, staging pages or the reserved pool. */
    movq %cr0,%rax
    andq $-65537,%rax
    movq %rax,%cr0
#endif
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    leaq handler_bad(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  call write_gate
    addq $16,%rdi
    loop 1b
    leaq handler_ud(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    call write_gate
    leaq handler_gp(%rip),%rax
    leaq idt+13*16(%rip),%rdi
    call write_gate
    leaq handler_df(%rip),%rax
    leaq idt+8*16(%rip),%rdi
    call write_gate
    leaq native_pf_user(%rip),%rax
    movabsq $HIGH_ALIAS,%rdx
    addq %rdx,%rax
    movq %rax,metadata+120(%rip)
    leaq idt+14*16(%rip),%rdi
    call write_gate
    movb $0,idt+14*16+4(%rip)
    movb $PF_GATE_TYPE,idt+14*16+5(%rip)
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
    leaq capture_top(%rip),%rax
    movq %rax,tss+4(%rip)
    leaq fault_top(%rip),%rax
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    leaq observations(%rip),%rdi
    movl $(OBS_BYTES/8),%ecx
    rep stosq
    leaq selected_frame(%rip),%rdi
    movl $20,%ecx
    rep stosq
    movq %rax,descriptor_guard_before(%rip)
    movq %rax,descriptor_guard_before+8(%rip)
    movq %rax,descriptor_guard_after(%rip)
    movq %rax,descriptor_guard_after+8(%rip)
    movq %rax,selected_guard_before(%rip)
    movq %rax,selected_guard_before+8(%rip)
    movq %rax,selected_guard_after(%rip)
    movq %rax,selected_guard_after+8(%rip)
    movq %rax,stack_guard_after(%rip)
    movq %rax,stack_guard_after+8(%rip)
    movq $POOL_BASE,%rdi
    movl $1024,%ecx
    rep stosq
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    leaq pt_b(%rip),%rdi
    movl $512,%ecx
    rep stosq
    movq $0x6eadbeef,user_gs_page+4088(%rip)
    leaq native_pf_callback(%rip),%rax
#ifdef PF_CALLBACK_VALUE
    movabsq $PF_CALLBACK_VALUE,%rax
#endif
    movq %rax,gs_descriptor(%rip)
    leaq capture_top(%rip),%rax
    movq %rax,gs_descriptor+8(%rip)
    movq %rax,metadata+112(%rip)
    leaq selected_frame(%rip),%rax
#ifdef PF_SELECTED_ALIAS_RAW
    leaq capture_top-176(%rip),%rax
#endif
    movq %rax,gs_descriptor+32(%rip)
    leaq pml4(%rip),%rax
    movq %rax,gs_descriptor+56(%rip)
    leaq pdpt(%rip),%rax
    movq %rax,gs_descriptor+64(%rip)
    leaq pd(%rip),%rax
    movq %rax,gs_descriptor+72(%rip)
    leaq anon_pd(%rip),%rax
    movq %rax,gs_descriptor+80(%rip)
    leaq pt_a(%rip),%rax
    movq %rax,gs_descriptor+88(%rip)
    leaq pt_b(%rip),%rax
    movq %rax,gs_descriptor+96(%rip)
    movq $POOL_BASE,gs_descriptor+104(%rip)
    movq $(USER_BASE+user_read-user_page),gs_descriptor+112(%rip)
    movq $(USER_BASE+user_write-user_page),gs_descriptor+120(%rip)
    movq $(USER_BASE+user_exhaust-user_page),gs_descriptor+128(%rip)
    movq $4,gs_descriptor+136(%rip)
    movq $PF_USER_RSP,gs_descriptor+208(%rip)
    movq $2,gs_descriptor+224(%rip)
    leaq capture_stack(%rip),%rax
    movq %rax,gs_descriptor+232(%rip)
    leaq observations(%rip),%rax
    movq %rax,gs_descriptor+240(%rip)
    movq $0x50464430,gs_descriptor+248(%rip)
    leaq gs_descriptor(%rip),%rax
    movq %rax,metadata+104(%rip)
#ifdef PF_DESCRIPTOR_POINTER
    movabsq $PF_DESCRIPTOR_POINTER,%rax
#endif
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000102,%ecx
    wrmsr
    movl $0x123000,%eax
    xorl %edx,%edx
    movl $0xc0000101,%ecx
    wrmsr
    movq $USER_BASE,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq $USER_STACK,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
    movq $(USER_BASE+user_done-user_page),metadata+128(%rip)
    movq $USER_GS,metadata+136(%rip)
    movq $PF_FLAGS,metadata+144(%rip)
    movq $1,metadata+152(%rip)
    leaq initial_frame(%rip),%rdi
    call native_enter_user
    jmp handler_bad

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

handler_ud:
    pushq $0
    pushq $6
    jmp observe_terminal
handler_gp:
    pushq $13
    jmp observe_terminal
handler_df:
    pushq $8
observe_terminal:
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
    movq %rsp,%rbp
    movq %rsp,%rsi
    leaq observed_frame(%rip),%rdi
    movl $15,%ecx
    rep movsq
    addq $16,%rsi
    movl $5,%ecx
    rep movsq
    movq 120(%rbp),%rax
    movq %rax,metadata(%rip)
    movq 128(%rbp),%rax
    movq %rax,metadata+8(%rip)
    movq %cr2,%rax
    movq %rax,metadata+16(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,metadata+24(%rip)
    movw %ss,%ax
    movq %rax,metadata+32(%rip)
    movw %gs,%ax
    movq %rax,metadata+56(%rip)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+40(%rip)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+48(%rip)
    movq %cr3,%rax
    movq %rax,metadata+64(%rip)
    movq anon_pd(%rip),%rax
    movq %rax,metadata+72(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+80(%rip)
    movq %cr0,%rax
    movq %rax,metadata+88(%rip)
    movq %cr4,%rax
    movq %rax,metadata+96(%rip)
    /* Independent actual four-level walk for the observed fault address.
     * Stop at the PTE; never dereference a reserved physical-address value. */
    movq %cr2,%r8
    movq %r8,page_walk(%rip)
    movq %cr3,%rbx
    movq %rbx,page_walk+8(%rip)
    movabsq $0x000ffffffffff000,%r10
    andq %r10,%rbx
    movq %r8,%rax
    shrq $39,%rax
    andq $511,%rax
    movq (%rbx,%rax,8),%rbx
    movq %rbx,page_walk+16(%rip)
    andq %r10,%rbx
    movq %r8,%rax
    shrq $30,%rax
    andq $511,%rax
    movq (%rbx,%rax,8),%rbx
    movq %rbx,page_walk+24(%rip)
    andq %r10,%rbx
    movq %r8,%rax
    shrq $21,%rax
    andq $511,%rax
    movq (%rbx,%rax,8),%rbx
    movq %rbx,page_walk+32(%rip)
    andq %r10,%rbx
    movq %r8,%rax
    shrq $12,%rax
    andq $511,%rax
    leaq (%rbx,%rax,8),%rbx
    movq %rbx,page_walk+48(%rip)
    movq (%rbx),%rax
    movq %rax,page_walk+40(%rip)
    movq capture_top-40(%rip),%rax
    movq (%rax),%rax
    movq %rax,page_walk+56(%rip)
    movl $0x80000008,%eax
    cpuid
    andl $255,%eax
    movq %rax,page_walk+64(%rip)
    leaq record_magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq capture_top-176(%rip),%rsi
    movl $176,%ecx
    call emit_bytes
    leaq gs_descriptor(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq observations(%rip),%rsi
    movl $OBS_BYTES,%ecx
    call emit_bytes
    leaq pt_a(%rip),%rsi
    movl $8192,%ecx
    call emit_bytes
    movq $POOL_BASE,%rsi
    movl $8192,%ecx
    call emit_bytes
    leaq user_data(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq selected_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq observed_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq descriptor_guard_before(%rip),%rsi
    movl $16,%ecx
    call emit_bytes
    leaq descriptor_guard_after(%rip),%rsi
    movl $16,%ecx
    call emit_bytes
    leaq selected_guard_before(%rip),%rsi
    movl $16,%ecx
    call emit_bytes
    leaq selected_guard_after(%rip),%rsi
    movl $16,%ecx
    call emit_bytes
    leaq stack_guard_after(%rip),%rsi
    movl $16,%ecx
    call emit_bytes
    leaq page_walk(%rip),%rsi
    movl $72,%ecx
    call emit_bytes
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt
emit_bytes:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
handler_bad:
    movb $'F',%al
    outb %al,$0xe9
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt

.section .rodata,"a",@progbits
record_magic: .ascii "PFE02"
.balign 8
gdt_ptr: .word 87
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
    .quad 0x60cff2003ff8ffff,0x00cf92000000ffff
.section .user,"ax",@progbits
.balign 4096
.macro LOAD_CANARIES
    movq $USER_STACK,%rsp
    pushq $PF_FLAGS
    popfq
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movabsq $0x5555000050505050,%r11
    movabsq $0x6666000060606060,%r10
    movabsq $0x7777000070707070,%r9
    movabsq $0x8888000080808080,%r8
    movabsq $0x9999000090909090,%rbp
    movabsq $0xaaaa0000a0a0a0a0,%rdi
    movabsq $0xbbbb0000b0b0b0b0,%rsi
    movabsq $0xcccc0000c0c0c0c0,%rdx
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    movabsq $0x8877665544332211,%rax
    movabsq $PF_USER_RSP,%rsp
.endm
.macro SAVE_USER offset
    movq %r15,USER_DATA+\offset
    movq %r14,USER_DATA+\offset+8
    movq %r13,USER_DATA+\offset+16
    movq %r12,USER_DATA+\offset+24
    movq %r11,USER_DATA+\offset+32
    movq %r10,USER_DATA+\offset+40
    movq %r9,USER_DATA+\offset+48
    movq %r8,USER_DATA+\offset+56
    movq %rbp,USER_DATA+\offset+64
    movq %rdi,USER_DATA+\offset+72
    movq %rsi,USER_DATA+\offset+80
    movq %rdx,USER_DATA+\offset+88
    movq %rcx,USER_DATA+\offset+96
    movq %rbx,USER_DATA+\offset+104
    movq %rax,USER_DATA+\offset+112
    movq %rsp,USER_DATA+\offset+120
    movq $USER_STACK,%rsp
    pushfq
    popq USER_DATA+\offset+128
.endm
user_page:
    movw $0x4b,%ax
    movw %ax,%gs
    movq %gs:0,%rax
    movq %rax,USER_DATA+8
    LOAD_CANARIES
user_read:
#ifdef PF_PROTECTION
    movq %rax,DEMAND_BASE+128
#else
    movq DEMAND_BASE+128,%rax
#endif
user_after_read:
    SAVE_USER 128
user_gs_after_read:
#ifndef PF_SKIP_GS_READ
    movq %gs:0,%rax
    movq %rax,USER_DATA+16
#endif
    movq $1,USER_DATA
#ifdef PF_ONE_FAULT
    jmp user_done
#endif
    LOAD_CANARIES
user_write:
    movq %rax,DEMAND_BASE+4096+128
user_after_write:
    SAVE_USER 512
user_gs_after_write:
    movq %gs:0,%rax
    movq %rax,USER_DATA+24
    movq $2,USER_DATA
#ifdef PF_EXHAUST
    LOAD_CANARIES
user_exhaust:
    movq DEMAND_BASE+8192+128,%rax
    movq $3,USER_DATA
#else
user_exhaust:
#endif
user_done:
    ud2
    .fill 4096-(.-user_page),1,0xcc
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
anon_pd: .skip 4096
pt_a: .skip 4096
pt_b: .skip 4096
app_pt: .skip 4096
idt: .skip 4096
user_data: .skip 4096
user_stack: .skip 4096
user_gs_page: .skip 4096
.balign 16
tss: .skip 104
.balign 4096
boot_stack: .skip 16384
boot_top:
fault_stack: .skip 16384
fault_top:
capture_stack: .skip 16384
capture_top:
stack_guard_after: .skip 16
.balign 4096
    .skip 4080
descriptor_guard_before: .skip 16
gs_descriptor: .skip 4096
descriptor_guard_after: .skip 16
.balign 4096
selected_guard_before: .skip 16
selected_frame: .skip 160
selected_guard_after: .skip 16
.balign 4096
observations: .skip OBS_BYTES
observations_end:
.balign 16
initial_frame: .skip 160
observed_frame: .skip 160
metadata: .skip 160
page_walk: .skip 72
