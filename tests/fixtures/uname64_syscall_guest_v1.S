/* SPDX-License-Identifier: GPL-2.0-only
 * Uname64 CPL3 stimulus and independent fault observer.
 * Derived from the repository raw-syscall fixture; the callback transports
 * three already-owned roots to the typed HIA frame/UTS/publication graph.
 * NON-HIA boot transport, CPL3 stimulus and independent fault observer.
 * LSTAR points directly at the compiler-produced HIA raw export.
 * No assembly SYSCALL entry, capture wrapper, SWAPGS, IRET or SYSRET.
 */
#ifndef SC_NR
#define SC_NR 63
#endif
#ifndef SC_POINTER
#define SC_POINTER 0x600000
#endif
#ifndef SC_EXPECTED
#define SC_EXPECTED 0
#endif
#ifndef SC_MUTATE_RESULT
#define SC_MUTATE_RESULT 0
#endif
#ifndef SC_MUTATE_BYTE
#define SC_MUTATE_BYTE 0
#endif
#ifndef SC_FLAGS
#define SC_FLAGS 0x202
#endif
#ifndef SC_USER_RSP
#define SC_USER_RSP 0x40004087
#endif
#ifndef SC_CALLS
#define SC_CALLS 1
#endif
#ifndef SC_MODE
#define SC_MODE 0
#endif
#ifndef SC_PATCH_OFFSET
#define SC_PATCH_OFFSET 0
#endif
#ifndef SC_PATCH_VALUE
#define SC_PATCH_VALUE 0
#endif
#ifndef SC_RETURN_POINTER
#define SC_RETURN_POINTER 0
#endif
#ifndef SC_STACK_DELTA
#define SC_STACK_DELTA 0
#endif
#ifndef SC_DESCRIPTOR_DELTA
#define SC_DESCRIPTOR_DELTA 0
#endif
#ifndef SC_FMASK
#define SC_FMASK 0x200
#endif
#ifndef SC_STAR_CS
#define SC_STAR_CS 8
#endif
.set USER_BASE,0x40000000
.set USER_DATA,0x40001000
.set USER_STACK,0x40003000
.set USER_GS,0x40003ff8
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
    orl $7,%eax
    movl %eax,pdpt
    movl $user_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,user_pd
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* A distinct 4 KiB user page at the ABI window; all other leaves of
     * this new PT stay absent. Supervisor identity pages retain U/S=0. */
    movl $uname_pt,%eax
    orl $7,%eax
    movl %eax,pd+3*8
    movl $uname_user,%eax
    orl $7,%eax
    movl %eax,uname_pt
    movl $0x80000000,uname_pt+4
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt
    movl $user_data,%eax
    orl $7,%eax
    movl %eax,user_pt+8
    movl $0x80000000,user_pt+12
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+16
    movl $0x80000000,user_pt+20
    movl $user_gs_page,%eax
    orl $7,%eax
    movl %eax,user_pt+24
    movl $0x80000000,user_pt+28
    /* USER_GS+8 and the default incoming user RSP are both unmapped. */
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
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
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
    leaq handler_pf(%rip),%rax
    leaq idt+14*16(%rip),%rdi
    call write_gate
    leaq handler_df(%rip),%rax
    leaq idt+8*16(%rip),%rdi
    call write_gate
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
    leaq uname_user(%rip),%rdi
    movl $4096,%ecx
    movb $0xa5,%al
    rep stosb
    leaq uname_workspace(%rip),%rdi
    movl $544,%ecx
    movb $0xc7,%al
    rep stosb
    leaq uname_guard_before(%rip),%rdi
    movl $4096,%ecx
    movb $0x5a,%al
    rep stosb
    leaq uname_guard_after(%rip),%rdi
    movl $4096,%ecx
    movb $0xc3,%al
    rep stosb
    movq $1,metadata+152(%rip)
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,descriptor_guard_before(%rip)
    movq %rax,descriptor_guard_after(%rip)
    movq %rax,stack_guard_after(%rip)
    movq %rax,user_gs_page+4088(%rip)
    movq $0x6eadbeef,user_gs_page+4088(%rip)
    leaq gs_descriptor+SC_DESCRIPTOR_DELTA(%rip),%rdi
#ifdef SC_DESCRIPTOR_POINTER
    movabsq $SC_DESCRIPTOR_POINTER,%rdi
#endif
    leaq native_syscall_callback(%rip),%rax
#ifdef SC_CALLBACK_VALUE
    movabsq $SC_CALLBACK_VALUE,%rax
#endif
    movq %rax,(%rdi)
    leaq syscall_top+SC_STACK_DELTA(%rip),%rax
    movq %rax,8(%rdi)
    movq %rax,56(%rdi)
    movq $0,16(%rdi)
    movq $0,112(%rdi)
    movq %rax,metadata+112(%rip)
    movq %rdi,metadata+104(%rip)
    movq $SC_MODE,24(%rdi)
    movq $SC_PATCH_OFFSET,32(%rdi)
    movabsq $SC_PATCH_VALUE,%rax
    movq %rax,40(%rdi)
    movabsq $SC_RETURN_POINTER,%rax
    movq %rax,48(%rdi)
    /* Independent fixture setup of the two GS bases. The active one will
     * actually be replaced by the CPL3 MOV GS before SYSCALL. */
    movq %rdi,%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000102,%ecx
    wrmsr
    movl $0x123000,%eax
    xorl %edx,%edx
    movl $0xc0000101,%ecx
    wrmsr
    /* Existing native MSR setup independently binds actual LSTAR to the
     * high alias of the new compiler-produced raw export. */
    leaq gdt(%rip),%rdi
    leaq native_syscall_capture(%rip),%rsi
    movabsq $HIGH_ALIAS,%rax
    addq %rax,%rsi
    movq %rsi,metadata+120(%rip)
    xorl %edx,%edx
    xorl %ecx,%ecx
    xorl %r8d,%r8d
    movq $0xd00,%r9
    call native_syscall_setup
    testq %rax,%rax
    jne handler_bad
    /* Deliberately mask IF alone for these tests. User DF must survive in
     * R11, while the new raw capture itself must clear live DF for HIA. */
    movl $SC_FMASK,%eax
    xorl %edx,%edx
    movl $0xc0000084,%ecx
    wrmsr
    movl $0,%eax
    movl $(0x00300000+SC_STAR_CS),%edx
    movl $0xc0000081,%ecx
    wrmsr
    movq $USER_BASE,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq $USER_STACK,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
    movq $USER_BASE+(user_after-user_page),metadata+128(%rip)
    movq $USER_BASE+(user_done-user_page),metadata+136(%rip)
    movq $USER_GS,metadata+144(%rip)
    movq $2,metadata+152(%rip)
    leaq initial_frame(%rip),%rdi
    call native_enter_user
    jmp handler_bad

/* The sole assembly callback is ABI transport and observation. It does
 * not select a syscall, calculate its result, build UTS bytes or copy user
 * output. All those semantics are in native_uname64_frame_v1 and its HIA
 * providers. The static fixture owns all three disjoint physical roots. */
.global native_syscall_callback
.type native_syscall_callback,@function
native_syscall_callback:
    pushq %rbp
    movq %rdi,%rbp
    movq gs_descriptor+16(%rip),%rax
    cmpq $16,%rax
    jae handler_bad
    imulq $160,%rax,%rax
    leaq gs_descriptor+256(%rip),%rdi
    addq %rax,%rdi
    movq %rbp,%rsi
    movl $20,%ecx
    rep movsq
    movq %rbp,%rdi
    movl $160,%esi
    leaq uname_user(%rip),%rdx
    movl $4096,%ecx
    leaq uname_workspace(%rip),%r8
    movl $544,%r9d
    call native_uname64_frame_v1
    movq %rax,gs_descriptor+72(%rip)
    testq %rax,%rax
    jne handler_bad
#if SC_MUTATE_RESULT
    xorq $1,112(%rbp)
#endif
#if SC_MUTATE_BYTE
    xorb $1,uname_user(%rip)
#endif
    movq gs_descriptor+16(%rip),%rax
    imulq $160,%rax,%rax
    leaq gs_descriptor+4096(%rip),%rdi
    addq %rax,%rdi
    movq %rbp,%rsi
    movl $20,%ecx
    rep movsq
    incq gs_descriptor+16(%rip)
    movq %rbp,%rax
    popq %rbp
    ret
.size native_syscall_callback,.-native_syscall_callback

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
    jmp capture
handler_gp:
    pushq $13
    jmp capture
handler_pf:
    pushq $14
    jmp capture
handler_df:
    pushq $8
capture:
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
    movl $0xc0000081,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+64(%rip)
    movl $0xc0000084,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+72(%rip)
    movl $0xc0000082,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+80(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+88(%rip)
    movq %cr4,%rax
    movq %rax,metadata+96(%rip)
    leaq record_magic(%rip),%rsi
    movl $5,%ecx
    call emit_bytes
    leaq metadata(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    movq metadata+112(%rip),%rsi
    subq $160,%rsi
    movl $160,%ecx
    call emit_bytes
    movq metadata+104(%rip),%rsi
    movl $8192,%ecx
    call emit_bytes
    leaq user_data(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq observed_frame(%rip),%rsi
    movl $160,%ecx
    call emit_bytes
    leaq descriptor_guard_before(%rip),%rsi
    movl $8,%ecx
    call emit_bytes
    leaq descriptor_guard_after(%rip),%rsi
    movl $8,%ecx
    call emit_bytes
    leaq stack_guard_after(%rip),%rsi
    movl $8,%ecx
    call emit_bytes
    leaq uname_user(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq uname_workspace(%rip),%rsi
    movl $544,%ecx
    call emit_bytes
    leaq uname_guard_before(%rip),%rsi
    movl $4096,%ecx
    call emit_bytes
    leaq uname_guard_after(%rip),%rsi
    movl $4096,%ecx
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
record_magic: .ascii "UNM01"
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
    .quad 0x40cff2003ff8ffff,0x00cf92000000ffff
.section .user,"ax",@progbits
.balign 4096
user_page:
    movw $0x4b,%ax
    movw %ax,%gs
    movq %gs:0,%rax
    movq %rax,USER_DATA+8
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,USER_DATA+24
user_again:
    movq $USER_STACK,%rsp
    pushq $SC_FLAGS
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
    movabsq $SC_POINTER,%rdi
    movabsq $0xbbbb0000b0b0b0b0,%rsi
    movabsq $0xcccc0000c0c0c0c0,%rdx
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    movabsq $SC_NR,%rax
    movabsq $SC_USER_RSP,%rsp
user_syscall:
    syscall
user_after:
    /* Store every returned GPR before using a scratch register or stack.
     * These writes are actual CPL3 observations of the restored state. */
    movq %r15,USER_DATA+128
    movq %r14,USER_DATA+136
    movq %r13,USER_DATA+144
    movq %r12,USER_DATA+152
    movq %r11,USER_DATA+160
    movq %r10,USER_DATA+168
    movq %r9,USER_DATA+176
    movq %r8,USER_DATA+184
    movq %rbp,USER_DATA+192
    movq %rdi,USER_DATA+200
    movq %rsi,USER_DATA+208
    movq %rdx,USER_DATA+216
    movq %rcx,USER_DATA+224
    movq %rbx,USER_DATA+232
    movq %rax,USER_DATA+240
    movq %rsp,USER_DATA+72
    movq $USER_STACK,%rsp
    pushfq
    popq USER_DATA+64
    movabsq $SC_EXPECTED,%rax
    cmpq %rax,USER_DATA+240
    jne user_bad
#if SC_EXPECTED == 0
    /* Observe the actual publication from CPL3, not merely its physical alias. */
    cld
    movabsq $SC_POINTER,%rsi
    movq $USER_DATA+512,%rdi
    movl $390,%ecx
    rep movsb
#endif
user_gs_after:
    movq %gs:0,%rax
    movq %rax,USER_DATA+16
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,USER_DATA+32
    cld
    incq USER_DATA
    cmpq $SC_CALLS,USER_DATA
    jb user_again
user_done:
    ud2
user_bad:
    ud2
    .fill 4096-(.-user_page),1,0xcc
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
uname_pt: .skip 4096
idt: .skip 4096
user_data: .skip 4096
user_stack: .skip 4096
user_gs_page: .skip 4096
uname_guard_before: .skip 4096
uname_user: .skip 4096
uname_guard_after: .skip 4096
.balign 16
uname_workspace: .skip 544
.balign 16
tss: .skip 104
.balign 16
boot_stack: .skip 16384
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 16384
syscall_top:
stack_guard_after: .skip 16
.balign 16
    .skip 8
descriptor_guard_before: .skip 8
gs_descriptor: .skip 8192
descriptor_guard_after: .skip 8
    .skip 16
.balign 16
initial_frame: .skip 160
observed_frame: .skip 160
metadata: .skip 160

