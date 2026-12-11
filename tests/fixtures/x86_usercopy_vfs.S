/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA bootstrap and final observation only. IDT[14] points directly at
 * the queried native HIA recovery entry. No assembly PF/copy/IRET fallback.
 * All call sites have RSP mod 16 == 0. No caller state lives in the red zone.
 * The two user pages are serialized before their mappings are installed;
 * final observations use their separate resident supervisor physical aliases.
 */
#ifndef UV_FIRST_PTE
#define UV_FIRST_PTE 7
#endif
#ifndef UV_DIRECTION
#define UV_DIRECTION 0
#endif
#ifndef UV_SECOND_PTE
#define UV_SECOND_PTE 0
#endif
#if UV_DIRECTION != 0 && UV_DIRECTION != 1
#error UV_DIRECTION must select write/from-user 0 or read/to-user 1
#endif
#if UV_FIRST_PTE != 0 && UV_FIRST_PTE != 5 && UV_FIRST_PTE != 7
#error UV_FIRST_PTE must select absent 0, readonly 5, or writable 7
#endif
#if UV_SECOND_PTE != 0 && UV_SECOND_PTE != 5 && UV_SECOND_PTE != 7
#error UV_SECOND_PTE must select absent 0, readonly 5, or writable 7
#endif
.set USER_BASE,0x600000
.macro DUMP name,size
    leaq \name(%rip),%rsi
    movl $\size,%ecx
    call emit_bytes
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
    movl $kernel_pd,%eax
    orl $7,%eax
    movl %eax,pdpt
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,kernel_pd+3*8
#if UV_FIRST_PTE
    movl $user_first,%eax
    orl $UV_FIRST_PTE,%eax
    movl %eax,user_pt
    movl $0x80000000,user_pt+4
#endif
#if UV_SECOND_PTE
    movl $user_second,%eax
    orl $UV_SECOND_PTE,%eax
    movl %eax,user_pt+8
    movl $0x80000000,user_pt+12
#endif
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
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    lidt idt_ptr(%rip)
    xorl %edi,%edi
    xorl %esi,%esi
    xorl %edx,%edx
    movl $2,%ecx
    call native_usercopy
    movq %rax,pf_entry(%rip)
    movq %rax,metadata+184(%rip)
    leaq idt+14*16(%rip),%rdi
    call write_gate
    movb $0,idt+14*16+4(%rip)
    leaq gs_marker(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr
    leaq kgs_marker(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000102,%ecx
    wrmsr
    movq %rsp,metadata+112(%rip)
    movabsq $0x1515151515151515,%r15
    movabsq $0x1414141414141414,%r14
    movabsq $0x1313131313131313,%r13
    movabsq $0x1212121212121212,%r12
    movabsq $0xbebebebebebebebe,%rbp
    movabsq $0xbcbcbcbcbcbcbcbc,%rbx
    movq $1,metadata(%rip)
#if UV_DIRECTION == 0
    leaq request(%rip),%rdi
    movq $136,%rsi
    leaq state(%rip),%rdx
    movq $9024,%rcx
    call vfs_write_preflight
#else
    leaq request(%rip),%rdi
    movq $136,%rsi
    leaq stage(%rip),%rdx
    movq $4096,%rcx
    leaq state(%rip),%r8
    movq $9024,%r9
    call vfs_read_stage
#endif
    movq %rax,metadata+24(%rip)
    testq %rax,%rax
    jle finished
    movq %rax,%rdx
    movq request+32(%rip),%rdi
    leaq stage(%rip),%rsi
    movq $UV_DIRECTION,%rcx
    movq $1,metadata+32(%rip)
    call native_usercopy
    movq %rax,metadata+40(%rip)
    movq %rax,request+128(%rip)
    movq $1,metadata+8(%rip)
#if UV_DIRECTION == 0
    leaq request(%rip),%rdi
    movq $136,%rsi
    leaq stage(%rip),%rdx
    movq $4096,%rcx
    leaq state(%rip),%r8
    movq $9024,%r9
    call native_vfs_write_commit
#else
    leaq request(%rip),%rdi
    movq $136,%rsi
    leaq stage(%rip),%rdx
    movq $4096,%rcx
    leaq state(%rip),%r8
    movq $9024,%r9
    call vfs_read_commit
#endif
finished:
    movq %rax,metadata+48(%rip)
    movq %rsp,metadata+120(%rip)
    movq %r15,metadata+128(%rip)
    movq %r14,metadata+136(%rip)
    movq %r13,metadata+144(%rip)
    movq %r12,metadata+152(%rip)
    movq %rbp,metadata+160(%rip)
    movq %rbx,metadata+168(%rip)
    pushfq
    popq %rax
    movq %rax,metadata+176(%rip)
    movq %cr2,%rax
    movq %rax,metadata+16(%rip)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+56(%rip)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,metadata+64(%rip)
    movq %cr0,%rax
    movq %rax,metadata+72(%rip)
    movq %cr3,%rax
    movq %rax,metadata+80(%rip)
    movq %cr4,%rax
    movq %rax,metadata+88(%rip)
    movq user_pt(%rip),%rax
    movq %rax,metadata+96(%rip)
    movq user_pt+8(%rip),%rax
    movq %rax,metadata+104(%rip)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,metadata+192(%rip)
    movw %ss,%ax
    movq %rax,metadata+200(%rip)
    DUMP record_magic,5
    DUMP metadata,256
    DUMP request,136
    DUMP stage,4096
    DUMP state,9024
    DUMP user_first,8192
    DUMP request_guard,8
    DUMP request_end_guard,8
    DUMP stage_guard,8
    DUMP stage_end_guard,8
    DUMP state_guard,8
    DUMP state_end_guard,8
    DUMP user_guard,8
    DUMP user_end_guard,8
    DUMP boot_guard,8
    DUMP boot_end_guard,8
    DUMP fault_guard,8
    DUMP fault_end_guard,8
    movl $0x10,%eax
    outl %eax,$0xf4
    jmp halt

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
emit_bytes:
1:  lodsb
    outb %al,$0xe9
    loop 1b
    ret
handler_ud:
handler_gp:
handler_df:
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
record_magic: .ascii "UCV01"
.balign 8
gdt_ptr: .word 47
    .quad gdt
idt_ptr: .word 4095
    .quad idt
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,0,0
gs_marker: .quad 0xfeedface12345678
kgs_marker: .quad 0x1122334455667788
.section .data,"aw",@progbits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
.balign 16
tss: .skip 104
.balign 16
boot_guard: .quad 0x1111222233334444
.balign 16
boot_stack: .skip 262144
boot_top:
boot_end_guard: .quad 0x1111222233334444
.balign 16
fault_guard: .quad 0x1111222233334444
.balign 16
fault_stack: .skip 16384
fault_top:
fault_end_guard: .quad 0x1111222233334444
.balign 4096
user_guard: .quad 0x1111222233334444
.balign 4096
user_first: .incbin "user.bin",0,4096
user_second: .incbin "user.bin",4096,4096
user_end_guard: .quad 0x1111222233334444
.if (user_second-user_first) != 4096 || (user_end_guard-user_first) != 8192
.error "usercopy VFS fixture requires two complete physical user pages"
.endif
.balign 4096
kernel_guard: .quad 0x1111222233334444
.balign 4096
kernel_first: .skip 4096
kernel_second: .skip 4096
kernel_end_guard: .quad 0x1111222233334444
.balign 16
pf_entry: .skip 8
metadata: .skip 256
observed_regs: .skip 128
terminal_frame: .skip 160
.section .note.GNU-stack,"",@progbits

.section .data,"aw",@progbits
.balign 16
request_guard: .quad 0x1111222233334444
request: .incbin "request.bin"
request_end_guard: .quad 0x1111222233334444
.if (request_end_guard-request) != 136
.error "usercopy VFS request root must contain exactly 136 bytes"
.endif

.section .data,"aw",@progbits
.balign 16
stage_guard: .quad 0x1111222233334444
stage: .incbin "stage.bin"
stage_end_guard: .quad 0x1111222233334444
.if (stage_end_guard-stage) != 4096
.error "usercopy VFS stage root must contain exactly 4096 bytes"
.endif

.section .data,"aw",@progbits
.balign 16
state_guard: .quad 0x1111222233334444
state: .incbin "state.bin"
state_end_guard: .quad 0x1111222233334444
.if (state_end_guard-state) != 9024
.error "usercopy VFS state root must contain exactly 9024 bytes"
.endif
