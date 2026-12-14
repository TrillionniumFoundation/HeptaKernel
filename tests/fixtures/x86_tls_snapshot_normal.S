/* SPDX-License-Identifier: GPL-2.0-only
 * Normal single-BSP CPL0 transport. The original HIA object is linked intact.
 * All roots and nonzero FS/GS bases belong to allocated, identity-mapped memory.
 * No fault, invalid-memory, interrupt-delivery or instruction mutation campaign.
 */
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start,protected32,long64,fixture_main_call,fixture_main_return
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne failed32
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $fixture_stack_top,%esp
    movl $pml4,%edi
    xorl %eax,%eax
    movl $(4096*3/4),%ecx
    rep stosl
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:
    movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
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
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
failed32:
    movl $0x12,%eax
    outl %eax,$0xf4
1:
    cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
.global fixture_stack_reset
fixture_stack_reset:
    leaq fixture_stack_top(%rip),%rsp
    xorl %ebp,%ebp
    movabsq $0x12579bdf2468ace0,%r12
fixture_main_call:
    call run_cases
fixture_main_return:
    movl $0x10,%eax
    outl %eax,$0xf4
halt_forever:
    cli
    hlt
    jmp halt_forever

/* Canonical ordinary frames let the unchanged stack Analyzer cover this
 * complete synchronous fixture call graph, including the original HIA body. */
.global fixture_functions_start,run_cases
fixture_functions_start:
run_cases:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    pushq %r14
    pushq %r15
    leaq subject_text_begin(%rip),%rsi
    leaq subject_before(%rip),%rdi
    movl $1836,%ecx
    rep movsb
    xorl %r13d,%r13d
    leaq records(%rip),%r14
    leaq configurations(%rip),%r15
configuration_loop:
    /* Visible selectors are installed before the three base MSRs. */
    movw 24(%r15),%ax
    movw %ax,%fs
    movw 32(%r15),%ax
    movw %ax,%gs
    movl $0xc0000100,%ecx
    movq 0(%r15),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    wrmsr
    movl $0xc0000102,%ecx
    movq 8(%r15),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    wrmsr
    movl $0xc0000101,%ecx
    movq 16(%r15),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    wrmsr

    /* One real 128-byte allocation: 32 guard, 64 root, 32 guard. */
    leaq guarded_allocation(%rip),%rdi
    movl $128,%ecx
    movl $0x31,%eax
    addl %r13d,%eax
fill_allocation:
    movb %al,(%rdi)
    incq %rdi
    addl $37,%eax
    subl $1,%ecx
    jne fill_allocation
    xorl %ebx,%ebx
case_loop:
    movq %r13,%rax
    shlq $3,%rax
    addq %rbx,%rax
    movq %rax,0(%r14)
    movq %r13,8(%r14)
    movq %rbx,16(%r14)
    leaq lengths(%rip),%r11
    movq (%r11,%rbx,8),%rax
    movq %rax,24(%r14)
    movq %r15,%rsi
    leaq 32(%r14),%rdi
    movl $5,%ecx
    rep movsq
    leaq guarded_allocation(%rip),%rsi
    leaq 304(%r14),%rdi
    movl $16,%ecx
    rep movsq
    movq %rbx,208(%r14)
    movq %rbp,216(%r14)
    movq %r12,224(%r14)
    movq %r13,232(%r14)
    movq %r14,240(%r14)
    movq %r15,248(%r14)
    leaq 80(%r14),%rdi
    call read_hardware
    movq %rsp,136(%r14)
.global tls_snapshot_arguments,tls_snapshot_call_site,tls_snapshot_call_return
tls_snapshot_arguments:
    leaq snapshot_buffer(%rip),%rdi
    movq 24(%r14),%rsi
tls_snapshot_call_site:
    call native_x86_tls_snapshot
tls_snapshot_call_return:
    movq %rax,72(%r14)
    movq %rbx,256(%r14)
    movq %rbp,264(%r14)
    movq %r12,272(%r14)
    movq %r13,280(%r14)
    movq %r14,288(%r14)
    movq %r15,296(%r14)
    movq %rsp,200(%r14)
    leaq 144(%r14),%rdi
    call read_hardware
    leaq guarded_allocation(%rip),%rsi
    leaq 432(%r14),%rdi
    movl $16,%ecx
    rep movsq
    addq $560,%r14
    incq %rbx
    cmpq $8,%rbx
    jb case_loop
    addq $40,%r15
    incq %r13
    cmpq $8,%r13
    jb configuration_loop
    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $1836,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $80,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(64*560),%ecx
    call emit
    leaq subject_before(%rip),%rsi
    movl $1836,%ecx
    call emit
    leaq subject_after(%rip),%rsi
    movl $1836,%ecx
    call emit
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret

/* Independent observation: the fixture reads five hardware fields plus
 * RFLAGS/CS. RSP is sampled by the caller outside this helper's own frame. */
.global read_hardware
read_hardware:
    pushq %rbp
    movq %rsp,%rbp
    movl $0xc0000100,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,0(%rdi)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,8(%rdi)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,16(%rdi)
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,24(%rdi)
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,32(%rdi)
    pushfq
    popq %rax
    movq %rax,40(%rdi)
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,48(%rdi)
    leave
    ret

.global emit
emit:
    pushq %rbp
    movq %rsp,%rbp
emit_loop:
    movb (%rsi),%al
    outb %al,$0xe9
    incq %rsi
    subl $1,%ecx
    jne emit_loop
    leave
    ret
.global fixture_functions_end
fixture_functions_end:

.section .rodata,"a",@progbits
.balign 8
.global gdt,gdt_ptr,configurations,lengths
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr:
    .word 31
    .quad gdt
.balign 8
/* FS base, inactive-user GS base, active-kernel GS base, FS, GS. */
configurations:
    .quad 0,0,kernel_gs_arena,0,0
    .quad fs_arena,user_gs_arena,kernel_gs_arena+64,16,0
    .quad fs_arena+1,user_gs_arena+31,kernel_gs_arena+128,0,16
    .quad fs_arena+63,user_gs_arena+127,kernel_gs_arena+192,16,16
    .quad fs_arena+4095,user_gs_arena+4095,kernel_gs_arena+256,0,0
    .quad fs_arena+1024,0,kernel_gs_arena+320,16,0
    .quad 0,user_gs_arena+2048,kernel_gs_arena+384,0,16
    .quad fs_arena+3072,user_gs_arena+3073,kernel_gs_arena+448,16,16
lengths:
    .quad 0,32,1,32,16,31,33,64
header:
    .ascii "HTLSSNP1"
    .quad 1,64,560,8,8,128,64,32,1836

.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.global fs_arena,user_gs_arena,kernel_gs_arena
fs_arena: .skip 4096
user_gs_arena: .skip 4096
kernel_gs_arena: .skip 4096
.balign 16
.global guarded_allocation,snapshot_buffer,guarded_end,records,records_end
guarded_allocation: .skip 32
snapshot_buffer: .skip 64
    .skip 32
guarded_end:
records: .skip 64*560
records_end:
.global subject_before,subject_after,subject_observations_end
subject_before: .skip 1836
subject_after: .skip 1836
subject_observations_end:
.balign 16
.global fixture_stack,fixture_stack_top
fixture_stack: .skip 65536
fixture_stack_top:
.section .note.GNU-stack,"",@progbits
