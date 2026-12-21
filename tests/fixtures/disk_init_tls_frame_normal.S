/* SPDX-License-Identifier: GPL-2.0-only
 * Single-BSP CPL0 observer of the six-object syscall-frame / owned TLS graph.
 * All bases and roots are allocated. No deliberate hardware faults.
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
    leaq roots_allocation(%rip),%rdi
    movl $1792,%ecx
    movl $0x29,%eax
    addl %r13d,%eax
fill_roots:
    movb %al,(%rdi)
    incq %rdi
    addl $29,%eax
    subl $1,%ecx
    jne fill_roots
    leaq root_buffer+272(%rip),%rdi
    xorl %eax,%eax
    movl $40,%ecx
    rep stosq
    leaq root_buffer+1024(%rip),%rdi
    movl $32,%ecx
    rep stosq
    movq $1,root_buffer(%rip)
    movabsq $0x100000001,%rax
    addq %r13,%rax
    movq %rax,root_buffer+8(%rip)
    movabsq $0x200000003,%rax
    addq %r13,%rax
    movq %rax,root_buffer+16(%rip)
    movq $0,root_buffer+24(%rip)
    movabsq $0x300000005,%rax
    addq %r13,%rax
    movq %rax,root_buffer+32(%rip)
    movq $0,root_buffer+40(%rip)
    movq 16(%r15),%rax
    movq %rax,root_buffer+48(%rip)
    movq $0,root_buffer+56(%rip)
case_loop:
    leaq roots_allocation(%rip),%rsi
    leaq roots_checkpoint(%rip),%rdi
    movl $224,%ecx
    rep movsq
    movq %r13,%rax
    imulq $24,%rax,%rax
    addq %rbx,%rax
    movq %rax,0(%r14)
    movq %r13,8(%r14)
    movq %rbx,16(%r14)
    call prepare_case
    leaq 64(%r14),%rdi
    call read_hardware
    movq %rsp,120(%r14)
    leaq roots_allocation(%rip),%rsi
    leaq 320(%r14),%rdi
    movl $224,%ecx
    rep movsq
    movq %rbx,192(%r14)
    movq %rbp,200(%r14)
    movq %r12,208(%r14)
    movq %r13,216(%r14)
    movq %r14,224(%r14)
    movq %r15,232(%r14)
    cmpq $0,24(%r14)
    jne invoke_frame
.global tls_initialize_arguments,tls_initialize_call_site,tls_initialize_call_return
tls_initialize_arguments:
    leaq root_buffer(%rip),%rdi
    movq 32(%r14),%rsi
tls_initialize_call_site:
    call native_disk_init_tls_set_initialize
tls_initialize_call_return:
    movq %rax,56(%r14)
    jmp call_observed
invoke_frame:
.global tls_frame_arguments,tls_frame_call_site,tls_frame_call_return
tls_frame_arguments:
    leaq frame_buffer(%rip),%rdi
    movq 288(%r14),%rsi
    leaq binding_buffer(%rip),%rdx
    movq 296(%r14),%rcx
    leaq root_buffer(%rip),%r8
    movq 32(%r14),%r9
tls_frame_call_site:
    call native_disk_init_tls_frame
tls_frame_call_return:
    movq %rax,56(%r14)
call_observed:
    movq %rbx,240(%r14)
    movq %rbp,248(%r14)
    movq %r12,256(%r14)
    movq %r13,264(%r14)
    movq %r14,272(%r14)
    movq %r15,280(%r14)
    movq %rsp,184(%r14)
    leaq 128(%r14),%rdi
    call read_hardware
    leaq roots_allocation(%rip),%rsi
    leaq 2112(%r14),%rdi
    movl $224,%ecx
    rep movsq
    /* Negative controls use private variants of the coherent state.
     * Record every byte first; restoring them here is not runtime recovery. */
    cmpq $5,%rbx
    jb next_case
    cmpq $18,%rbx
    ja next_case
    leaq roots_checkpoint(%rip),%rsi
    leaq roots_allocation(%rip),%rdi
    movl $224,%ecx
    rep movsq
next_case:
    addq $3904,%r14
    incq %rbx
    cmpq $24,%rbx
    jb case_loop
    addq $64,%r15
    incq %r13
    cmpq $4,%r13
    jb configuration_loop
    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $104,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(96*3904),%ecx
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

.global prepare_case
prepare_case:
    pushq %rbp
    movq %rsp,%rbp
    movq $1,24(%r14)
    movq $1280,32(%r14)
    movq $4098,40(%r14)
    movq 40(%r15),%rax
    movq %rax,48(%r14)
    movq $160,288(%r14)
    movq $64,296(%r14)
    movq $158,304(%r14)
    movq $0,312(%r14)
    leaq root_buffer(%rip),%rsi
    leaq binding_buffer(%rip),%rdi
    movl $8,%ecx
    rep movsq
    movq $514,frame_buffer+32(%rip)
    movq $0x40000100,frame_buffer+96(%rip)
    movq $0x40000100,frame_buffer+120(%rip)
    movq $67,frame_buffer+128(%rip)
    movq $514,frame_buffer+136(%rip)
    movq $0x40002ff0,frame_buffer+144(%rip)
    movq $59,frame_buffer+152(%rip)
    cmpq $2,%rbx
    je choose_gs
    cmpq $4,%rbx
    je choose_gs
    cmpq $9,%rbx
    je choose_gs
    cmpq $13,%rbx
    je choose_gs
    cmpq $20,%rbx
    je choose_gs
    cmpq $23,%rbx
    je choose_gs
    jmp operation_ready
choose_gs:
    movq $4097,40(%r14)
    movq 48(%r15),%rax
    movq %rax,48(%r14)
operation_ready:
    cmpq $0,%rbx
    jne after_case_0
    movq $0,24(%r14)
    movq $1024,32(%r14)
after_case_0:
    cmpq $4,%rbx
    jne after_case_4
    movabsq $0x1234567800001001,%rax
    movq %rax,40(%r14)
after_case_4:
    cmpq $5,%rbx
    jne after_case_5
    movq $4099,40(%r14)
after_case_5:
    cmpq $6,%rbx
    jne after_case_6
    movq $157,304(%r14)
after_case_6:
    cmpq $7,%rbx
    jne after_case_7
    movabsq $0x7ffffffff000,%rax
    movq %rax,48(%r14)
after_case_7:
    cmpq $8,%rbx
    jne after_case_8
    xorq $1,binding_buffer+8(%rip)
after_case_8:
    cmpq $9,%rbx
    jne after_case_9
    xorq $1,binding_buffer+40(%rip)
after_case_9:
    cmpq $10,%rbx
    jne after_case_10
    xorq $1,binding_buffer+48(%rip)
after_case_10:
    cmpq $11,%rbx
    jne after_case_11
    xorq $1,root_buffer+336(%rip)
after_case_11:
    cmpq $12,%rbx
    jne after_case_12
    movq $1,root_buffer+280(%rip)
    movq $-115,root_buffer+576(%rip)
after_case_12:
    cmpq $13,%rbx
    jne after_case_13
    movq $3,root_buffer+280(%rip)
    movq $-5,root_buffer+576(%rip)
after_case_13:
    cmpq $14,%rbx
    jne after_case_14
    movq $-1,root_buffer+40(%rip)
    movq $-1,root_buffer+320(%rip)
    movq $-1,binding_buffer+40(%rip)
after_case_14:
    cmpq $15,%rbx
    jne after_case_15
    movq $0,frame_buffer+128(%rip)
after_case_15:
    cmpq $16,%rbx
    jne after_case_16
    movq $159,288(%r14)
after_case_16:
    cmpq $17,%rbx
    jne after_case_17
    movq $63,296(%r14)
after_case_17:
    cmpq $18,%rbx
    jne after_case_18
    movq $1279,32(%r14)
after_case_18:
    cmpq $19,%rbx
    jne after_case_19
    movq $0,48(%r14)
after_case_19:
    cmpq $20,%rbx
    jne after_case_20
    movq $0,48(%r14)
after_case_20:
    cmpq $21,%rbx
    jne after_case_21
    movabsq $0x8000000000001002,%rax
    movq %rax,40(%r14)
    movabsq $0xffffffff0000009e,%rax
    movq %rax,304(%r14)
after_case_21:
    movq 40(%r14),%rax
    movq %rax,frame_buffer+72(%rip)
    movq 48(%r14),%rax
    movq %rax,frame_buffer+80(%rip)
    movq 304(%r14),%rax
    movq %rax,frame_buffer+112(%rip)
    leave
    ret

.global configure_hardware
configure_hardware:
    pushq %rbp
    movq %rsp,%rbp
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
    leave
    ret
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
configurations:
    .quad 0,user_gs_arena+16,kernel_gs_arena,0,0,fs_arena+64,user_gs_arena+96,0
    .quad fs_arena+32,user_gs_arena+48,kernel_gs_arena+64,16,0,fs_arena+128,user_gs_arena+256,0
    .quad fs_arena+256,user_gs_arena+384,kernel_gs_arena+128,0,16,0,user_gs_arena+512,0
    .quad fs_arena+1024,user_gs_arena+1536,kernel_gs_arena+192,16,16,fs_arena+2048,0,0
header:
    .ascii "HDTLFRM1"
    .quad 1,96,3904,4,24,1792,1600,32,1504,TLS_SUBJECT_BYTES,64,1
.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd,fs_arena,user_gs_arena,kernel_gs_arena
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
fs_arena: .skip 4096
user_gs_arena: .skip 4096
kernel_gs_arena: .skip 4096
.balign 16
.global roots_allocation,frame_buffer,binding_buffer,root_buffer,roots_allocation_end,roots_checkpoint
roots_allocation: .skip 32
frame_buffer: .skip 192
    .skip 32
    .skip 32
binding_buffer: .skip 96
    .skip 32
    .skip 32
root_buffer: .skip 1312
    .skip 32
roots_allocation_end:
roots_checkpoint: .skip 1792
.global records,records_end
records: .skip 96*3904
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
