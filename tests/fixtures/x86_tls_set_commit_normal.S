/* SPDX-License-Identifier: GPL-2.0-only
 * Normal single-BSP CPL0 transport. The original HIA selector-clear SET object is linked intact.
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

/* Ordinary canonical frames cover every synchronous helper and the intact
 * HIA body. TLS_SUBJECT_BYTES is supplied by the compile report through as. */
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
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    xorl %r13d,%r13d
    leaq records(%rip),%r14
    leaq configurations(%rip),%r15
configuration_loop:
    xorl %ebx,%ebx
    call configure_hardware
    leaq expected_allocation(%rip),%rdi
    movl $128,%ecx
    movl $0x21,%eax
    addl %r13d,%eax
fill_expected:
    movb %al,(%rdi)
    incq %rdi
    addl $29,%eax
    subl $1,%ecx
    jne fill_expected
    leaq receipt_allocation(%rip),%rdi
    movl $224,%ecx
    movl $0x91,%eax
    addl %r13d,%eax
fill_receipt:
    movb %al,(%rdi)
    incq %rdi
    addl $37,%eax
    subl $1,%ecx
    jne fill_receipt
case_loop:
    cmpq $12,%rbx
    je reconfigure_case
    cmpq $13,%rbx
    jne case_configured
reconfigure_case:
    call configure_hardware
case_configured:
    movq %r13,%rax
    shlq $4,%rax
    addq %rbx,%rax
    movq %rax,0(%r14)
    movq %r13,8(%r14)
    movq %rbx,16(%r14)
    movq $32,24(%r14)
    movq $128,32(%r14)
    movq 40(%r15),%rax
    movq %rax,40(%r14)
    movq 48(%r15),%rax
    cmpq $13,%rbx
    jb desired_ready
    movq 56(%r15),%rax
desired_ready:
    movq %rax,48(%r14)
    movq %r15,%rsi
    leaq 64(%r14),%rdi
    movl $5,%ecx
    rep movsq
    movq $-1,104(%r14)
    cmpq $2,%rbx
    jne base_case
    movq $4099,40(%r14)
base_case:
    cmpq $7,%rbx
    jne expected_short_case
    movabsq $0x7ffffffff000,%rax
    movq %rax,48(%r14)
expected_short_case:
    cmpq $8,%rbx
    jne expected_long_case
    movq $31,24(%r14)
expected_long_case:
    cmpq $9,%rbx
    jne receipt_short_case
    movq $33,24(%r14)
receipt_short_case:
    cmpq $10,%rbx
    jne receipt_long_case
    movq $127,32(%r14)
receipt_long_case:
    cmpq $11,%rbx
    jne empty_roots_case
    movq $129,32(%r14)
empty_roots_case:
    cmpq $15,%rbx
    jne observe_before
    movq $0,24(%r14)
    movq $0,32(%r14)
observe_before:
    leaq 112(%r14),%rdi
    call read_hardware
    movq %rsp,168(%r14)
    /* Construct expected with independent ASM reads, not the HIA snapshot. */
    movq 112(%r14),%rax
    movq %rax,expected_buffer(%rip)
    movq 120(%r14),%rax
    movq %rax,expected_buffer+8(%rip)
    movq 136(%r14),%rax
    movq %rax,expected_buffer+16(%rip)
    movq 144(%r14),%rax
    movq %rax,expected_buffer+24(%rip)
    cmpq $3,%rbx
    jb expected_ready
    cmpq $6,%rbx
    ja expected_ready
    movq %rbx,%rax
    subq $3,%rax
    shlq $3,%rax
    movq %rax,104(%r14)
    leaq expected_buffer(%rip),%rdi
    xorq $1,(%rdi,%rax,1)
expected_ready:
    leaq expected_allocation(%rip),%rsi
    leaq 336(%r14),%rdi
    movl $16,%ecx
    rep movsq
    leaq receipt_allocation(%rip),%rsi
    leaq 464(%r14),%rdi
    movl $28,%ecx
    rep movsq
    movq %rbx,240(%r14)
    movq %rbp,248(%r14)
    movq %r12,256(%r14)
    movq %r13,264(%r14)
    movq %r14,272(%r14)
    movq %r15,280(%r14)
.global tls_set_commit_arguments,tls_set_commit_call_site,tls_set_commit_call_return
tls_set_commit_arguments:
    leaq expected_buffer(%rip),%rdi
    movq 24(%r14),%rsi
    leaq receipt_buffer(%rip),%rdx
    movq 32(%r14),%rcx
    movl 40(%r14),%r8d
    movq 48(%r14),%r9
tls_set_commit_call_site:
    call native_x86_tls_set_commit
tls_set_commit_call_return:
    movq %rax,56(%r14)
    movq %rbx,288(%r14)
    movq %rbp,296(%r14)
    movq %r12,304(%r14)
    movq %r13,312(%r14)
    movq %r14,320(%r14)
    movq %r15,328(%r14)
    movq %rsp,232(%r14)
    leaq 176(%r14),%rdi
    call read_hardware
    leaq expected_allocation(%rip),%rsi
    leaq 688(%r14),%rdi
    movl $16,%ecx
    rep movsq
    leaq receipt_allocation(%rip),%rsi
    leaq 816(%r14),%rdi
    movl $28,%ecx
    rep movsq
    addq $1040,%r14
    incq %rbx
    cmpq $16,%rbx
    jb case_loop
    addq $64,%r15
    incq %r13
    cmpq $8,%r13
    jb configuration_loop
    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $104,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(128*1040),%ecx
    call emit
    leaq subject_before(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    leaq subject_after(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret

/* Fixture setup only. Valid selectors are installed before base MSRs.
 * Case 12 uses the valid data selector for the selected domain; case 13
 * restores the zero-selector baseline. Neither operation changes HIA text. */
.global configure_hardware
configure_hardware:
    pushq %rbp
    movq %rsp,%rbp
    movw 24(%r15),%ax
    movw %ax,%fs
    movw 32(%r15),%ax
    movw %ax,%gs
    cmpq $12,%rbx
    jne configure_bases
    movw $16,%ax
    cmpq $4098,40(%r15)
    jne configure_selected_gs
    movw %ax,%fs
    jmp configure_bases
configure_selected_gs:
    movw %ax,%gs
configure_bases:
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
.global gdt,gdt_ptr,configurations,header
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr:
    .word 31
    .quad gdt
.balign 8
/* FS, inactive GS, active GS, FS selector, GS selector, option, desired A/B. */
configurations:
    .quad 0,user_gs_arena,kernel_gs_arena,0,0,4098,fs_arena+64,0
    .quad fs_arena+1,user_gs_arena+31,kernel_gs_arena+64,0,16,4098,fs_arena+4095,fs_arena+1024
    .quad fs_arena+4095,0,kernel_gs_arena+128,0,0,4098,0,fs_arena+3072
    .quad 0,user_gs_arena+2048,kernel_gs_arena+192,0,16,4098,fs_arena+17,fs_arena+19
    .quad fs_arena,0,kernel_gs_arena+256,0,0,4097,user_gs_arena+64,0
    .quad fs_arena+127,user_gs_arena+1,kernel_gs_arena+320,16,0,4097,user_gs_arena+4095,user_gs_arena+1024
    .quad 0,user_gs_arena+4095,kernel_gs_arena+384,0,0,4097,0,user_gs_arena+3072
    .quad fs_arena+2048,0,kernel_gs_arena+448,16,0,4097,user_gs_arena+17,user_gs_arena+19
header:
    .ascii "HTLSSCM1"
    .quad 1,128,1040,8,16,128,64,224,160,32,TLS_SUBJECT_BYTES,64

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
.global expected_allocation,expected_buffer,expected_allocation_end
expected_allocation: .skip 32
expected_buffer: .skip 64
    .skip 32
expected_allocation_end:
.global receipt_allocation,receipt_buffer,receipt_allocation_end
receipt_allocation: .skip 32
receipt_buffer: .skip 160
    .skip 32
receipt_allocation_end:
.global records,records_end
records: .skip 128*1040
records_end:
.global subject_before,subject_after,subject_observations_end
subject_before: .skip TLS_SUBJECT_BYTES
subject_after: .skip TLS_SUBJECT_BYTES
subject_observations_end:
.balign 16
.global fixture_stack,fixture_stack_top
fixture_stack: .skip 65536
fixture_stack_top:
.section .note.GNU-stack,"",@progbits
