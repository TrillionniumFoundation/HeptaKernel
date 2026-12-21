/* SPDX-License-Identifier: GPL-2.0-only
 * One retained task. Actual CPL3 SYSCALL enters the unchanged HIA capture.
 * This assembly is boot transport, fixed-root witness capture and observation.
 * No assembly SWAPGS, IRET/SYSRET, TLS SET fallback or frame-RAX publication.
 */
.set USER_CODE,0x40000000
.set USER_DATA,0x40001000
.set USER_STACK_LOW,0x40002000
.set USER_STACK_TOP,0x40003000
.set USER_FS,0x40003000
.set USER_GS,0x40004000
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start,protected32,long64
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
    movl $page_tables,%edi
    xorl %eax,%eax
    movl $(24576/4),%ecx
    rep stosl
    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    andl $~4,%eax
    movl %eax,pml4+256*8
    movl $pd,%eax
    orl $3,%eax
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
1:
    movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* Both low and high kernel aliases use this one read-only NX PTE.
     * No user PTE names this physical configuration page. */
    movl $config_pt,%eax
    orl $3,%eax
    movl %eax,pd+8
    movl $protected_config,%eax
    orl $1,%eax
    movl %eax,config_pt
    movl $0x80000000,config_pt+4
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
    movl $user_fs,%eax
    orl $7,%eax
    movl %eax,user_pt+24
    movl $0x80000000,user_pt+28
    movl $user_gs,%eax
    orl $7,%eax
    movl %eax,user_pt+32
    movl $0x80000000,user_pt+36
    movl %cr4,%eax
    andl $~0x31000,%eax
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
    xorl %eax,%eax
    movw %ax,%fs
    movw %ax,%gs
    leaq boot_top(%rip),%rsp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
    leaq failure64(%rip),%rax
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:
    call write_gate
    addq $16,%rdi
    loop 1b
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
.global boot_main_call,boot_main_return
boot_main_call:
    call prepare_task
boot_main_return:
    testq %rax,%rax
    jne failure64
    leaq initial_frame(%rip),%rdi
.global enter_user_call,enter_user_return
enter_user_call:
    call native_enter_user
enter_user_return:
    jmp failure64

.global fixture_functions_start,prepare_task
fixture_functions_start:
prepare_task:
    pushq %rbp
    movq %rsp,%rbp
    leaq subject_text_begin(%rip),%rsi
    leaq subject_before(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq roots_allocation(%rip),%rdi
    movl $1920,%ecx
    movl $0x29,%eax
1:
    movb %al,(%rdi)
    incq %rdi
    addl $29,%eax
    subl $1,%ecx
    jne 1b
    leaq root_buffer+272(%rip),%rdi
    xorl %eax,%eax
    movl $40,%ecx
    rep stosq
    leaq root_buffer+1024(%rip),%rdi
    movl $32,%ecx
    rep stosq
    /* Bootstrap seed names the protected future kernel descriptor. It does
     * not assert that this descriptor is already active before user entry. */
    movq $1,root_buffer(%rip)
    movq protected_config+16(%rip),%rax
    movq %rax,root_buffer+8(%rip)
    movq protected_config+24(%rip),%rax
    movq %rax,root_buffer+16(%rip)
    movq $0,root_buffer+24(%rip)
    movq protected_config+40(%rip),%rax
    movq %rax,root_buffer+32(%rip)
    movq $0,root_buffer+40(%rip)
    movq protected_config+56(%rip),%rax
    movq %rax,root_buffer+48(%rip)
    movq $0,root_buffer+56(%rip)
    leaq roots_allocation(%rip),%rsi
    leaq boot_record+256(%rip),%rdi
    movl $240,%ecx
    rep movsq
    leaq boot_record+32(%rip),%rdi
    call read_hardware
.global tls_initialize_arguments,tls_initialize_call_site,tls_initialize_call_return
tls_initialize_arguments:
    leaq root_buffer(%rip),%rdi
    movl $1024,%esi
tls_initialize_call_site:
    call native_disk_init_tls_set_initialize
tls_initialize_call_return:
    movq %rax,boot_record(%rip)
    testq %rax,%rax
    jne task_failed
    leaq boot_record+96(%rip),%rdi
    call read_hardware
    leaq roots_allocation(%rip),%rsi
    leaq boot_record+2176(%rip),%rdi
    movl $240,%ecx
    rep movsq
.global gs_setup_arguments,gs_setup_call,gs_setup_return
gs_setup_arguments:
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
gs_setup_call:
    call native_syscall_gs
gs_setup_return:
    movq %rax,boot_record+8(%rip)
    testq %rax,%rax
    jne task_failed
.global msr_setup_arguments,msr_setup_call,msr_setup_return
msr_setup_arguments:
    leaq gdt(%rip),%rdi
    leaq native_syscall_capture(%rip),%rsi
    movabsq $0xffff800000000000,%rax
    addq %rax,%rsi
    xorl %edx,%edx
    xorl %ecx,%ecx
    xorl %r8d,%r8d
    movq $0xd00,%r9
msr_setup_call:
    call native_syscall_setup
msr_setup_return:
    movq %rax,boot_record+16(%rip)
    testq %rax,%rax
    jne task_failed
    movl $0xc0000081,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+160(%rip)
    movl $0xc0000084,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+168(%rip)
    movl $0xc0000082,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+176(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+184(%rip)
    movq %cr0,%rax
    movq %rax,boot_record+192(%rip)
    movq %cr4,%rax
    movq %rax,boot_record+200(%rip)
    movq %cr3,%rax
    movq %rax,boot_record+208(%rip)
    leaq gs_descriptor(%rip),%rax
    movq %rax,boot_record+216(%rip)
    leaq protected_config(%rip),%rax
    movq %rax,boot_record+224(%rip)
    leaq initial_frame(%rip),%rax
    movq %rax,boot_record+232(%rip)
    movq $USER_CODE,initial_frame+120(%rip)
    movq $67,initial_frame+128(%rip)
    movq $514,initial_frame+136(%rip)
    movq $USER_STACK_TOP,initial_frame+144(%rip)
    movq $59,initial_frame+152(%rip)
    movabsq $0xf5f5000000000040,%rax
    movq %rax,user_fs+64(%rip)
    movabsq $0xf5f5000000000080,%rax
    movq %rax,user_fs+128(%rip)
    movabsq $0xf5f5000000000200,%rax
    movq %rax,user_fs+512(%rip)
    movabsq $0x9595000000000060,%rax
    movq %rax,user_gs+96(%rip)
    movabsq $0x9595000000000100,%rax
    movq %rax,user_gs+256(%rip)
    xorl %eax,%eax
task_failed:
    leave
    ret

.global syscall_callback
syscall_callback:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    pushq %r14
    pushq %r15
    subq $16,%rsp
    movq %rdi,%r14
    movq callback_count(%rip),%rbx
    cmpq $11,%rbx
    jae callback_refused
    movq %rbx,%r15
    imulq $4320,%r15,%r15
    leaq records(%rip),%rax
    addq %rax,%r15
    movq %rbx,0(%r15)
    movq %r14,8(%r15)
    movq %rsp,16(%r15)
    movq 112(%r14),%rax
    movq %rax,40(%r15)
    movq 72(%r14),%rax
    movq %rax,48(%r15)
    movq 80(%r14),%rax
    movq %rax,56(%r15)
    leaq 64(%r15),%rdi
    call read_hardware
    /* Actual protected entry witness: no user-supplied root pointer. */
.global capture_witness_start,capture_witness_end
capture_witness_start:
    movq $1,witness_buffer(%rip)
    movq %cr3,%rax
    movq %rax,witness_buffer+8(%rip)
    movq 80(%r15),%rax
    movq %rax,witness_buffer+16(%rip)
    movq 72(%r15),%rax
    movq %rax,witness_buffer+24(%rip)
    movq 64(%r15),%rax
    movq %rax,witness_buffer+32(%rip)
    movq 88(%r15),%rax
    movq %rax,witness_buffer+40(%rip)
    movq 96(%r15),%rax
    movq %rax,witness_buffer+48(%rip)
    movq %r14,witness_buffer+56(%rip)
    movq %rsp,witness_buffer+64(%rip)
    pushfq
    popq %rax
    movq %rax,witness_buffer+72(%rip)
    movq root_buffer+40(%rip),%rax
    movq %rax,witness_buffer+80(%rip)
    movq %rax,288(%r15)
    movq $0,witness_buffer+88(%rip)
    movq %cr0,%rax
    movq %rax,witness_buffer+96(%rip)
    movq %cr4,%rax
    movq %rax,witness_buffer+104(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,witness_buffer+112(%rip)
    movq $0,witness_buffer+120(%rip)
    movq %r14,%rsi
    leaq witness_buffer+128(%rip),%rdi
    movl $20,%ecx
    rep movsq
capture_witness_end:
    leaq protected_config(%rip),%rax
    movq %rax,304(%r15)
    leaq witness_buffer(%rip),%rax
    movq %rax,312(%r15)
    leaq roots_allocation(%rip),%rsi
    leaq 320(%r15),%rdi
    movl $240,%ecx
    rep movsq
    movq %rbx,192(%r15)
    movq %rbp,200(%r15)
    movq %r12,208(%r15)
    movq %r13,216(%r15)
    movq %r14,224(%r15)
    movq %r15,232(%r15)
.global capture_binding_arguments,capture_binding_call,capture_binding_return
capture_binding_arguments:
    leaq protected_config(%rip),%rdi
    movl $112,%esi
    leaq witness_buffer(%rip),%rdx
    movl $288,%ecx
    leaq binding_buffer(%rip),%r8
    movl $64,%r9d
capture_binding_call:
    call native_disk_init_tls_capture_binding
capture_binding_return:
    movq %rax,24(%r15)
    testq %rax,%rax
    jne callback_refused
.global tls_frame_arguments,tls_frame_call_site,tls_frame_call_return
tls_frame_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq binding_buffer(%rip),%rdx
    movl $64,%ecx
    leaq root_buffer(%rip),%r8
    movl $1280,%r9d
tls_frame_call_site:
    call native_disk_init_tls_frame
tls_frame_call_return:
    movq %rax,32(%r15)
    movq %rbx,240(%r15)
    movq %rbp,248(%r15)
    movq %r12,256(%r15)
    movq %r13,264(%r15)
    movq %r14,272(%r15)
    movq %r15,280(%r15)
    leaq 128(%r15),%rdi
    call read_hardware
    movq root_buffer+40(%rip),%rax
    movq %rax,296(%r15)
    leaq roots_allocation(%rip),%rsi
    leaq 2240(%r15),%rdi
    movl $240,%ecx
    rep movsq
    movq %r14,%rsi
    leaq 4160(%r15),%rdi
    movl $20,%ecx
    rep movsq
    incq callback_count(%rip)
    cmpq $10,%rbx
    je finished
    cmpq $0,32(%r15)
    jne callback_refused
    movq %r14,%rax
    addq $16,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret
finished:
    cmpq $1,32(%r15)
    jne callback_refused
    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $136,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(11*4320),%ecx
    call emit
    leaq boot_record(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq protected_config(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq page_tables(%rip),%rsi
    movl $24576,%ecx
    call emit
    leaq user_data(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq subject_before(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    leaq subject_after(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    movl $0x10,%eax
    outl %eax,$0xf4
capture_exit_spin:
    jmp capture_exit_spin
callback_refused:
    ud2

.global read_hardware
read_hardware:
    pushq %rbp
    movq %rsp,%rbp
    movq %rbp,%rax
    addq $16,%rax
    movq %rax,56(%rdi)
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
.global emit
emit:
    pushq %rbp
    movq %rsp,%rbp
1:
    movb (%rsi),%al
    outb %al,$0xe9
    incq %rsi
    subl $1,%ecx
    jne 1b
    leave
    ret
failure64:
    movb $'F',%al
    outb %al,$0xe9
    movq %cr2,%rax
    movq %rax,failure_record(%rip)
    movq %rsp,failure_record+8(%rip)
    leaq failure_record(%rip),%rsi
    movl $16,%ecx
    call emit
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt
.global fixture_functions_end
fixture_functions_end:

.section .rodata,"a",@progbits
.balign 8
.global gdt_ptr,idt_ptr,header
gdt_ptr: .word 71
    .quad gdt
idt_ptr: .word 4095
    .quad idt
header:
    .ascii "HDTLCAP1"
    .quad 1,11,4320,1920,288,64,1280,TLS_SUBJECT_BYTES,4096,24576,4096,4096,USER_CODE,11,10,1
.section .data,"aw",@progbits
.balign 16
.global gdt,gs_descriptor
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
gs_descriptor: .quad syscall_callback,syscall_top

.section .protected_config,"a",@progbits
.balign 4096
.global protected_config,protected_config_end
protected_config:
    .ascii "TLSCAP01"
    .quad 1,0x100000001,0x200000003,0,0x300000005,pml4,gs_descriptor,syscall_stack,syscall_top
    .quad USER_CODE,USER_CODE+4096,USER_STACK_LOW,USER_STACK_TOP
    .fill 4096-(.-protected_config),1,0
protected_config_end:

.section .user,"ax",@progbits
.balign 4096
.global user_page,user_again,user_syscall,user_after,user_cases,user_page_end
user_page:
user_again:
    movq USER_DATA,%rax
    imulq $48,%rax,%rax
    leaq user_cases(%rip),%rbx
    addq %rax,%rbx
    movq 0(%rbx),%rax
    movq 8(%rbx),%rdi
    movq 16(%rbx),%rsi
    movq $USER_STACK_TOP,%rsp
    pushq $514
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
    movabsq $0xcccc0000c0c0c0c0,%rdx
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
user_syscall:
    syscall
user_after:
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
    movq %rsp,USER_DATA+248
    pushfq
    popq USER_DATA+256
    movq USER_DATA,%rax
    imulq $48,%rax,%rax
    leaq user_cases(%rip),%rbx
    addq %rax,%rbx
    movq $0,USER_DATA+264
    movq $0,USER_DATA+272
    cmpq $0,24(%rbx)
    je 1f
    movq %fs:0,%rax
    movq %rax,USER_DATA+264
1:
    cmpq $0,32(%rbx)
    je 2f
    movq %gs:0,%rax
    movq %rax,USER_DATA+272
2:
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,USER_DATA+280
    movw %gs,%ax
    movq %rax,USER_DATA+288
    movq $USER_DATA+128,%rsi
    movq USER_DATA,%rdi
    imulq $192,%rdi,%rdi
    addq $USER_DATA+1024,%rdi
    movl $24,%ecx
    rep movsq
    incq USER_DATA
    jmp user_again
.balign 8
user_cases:
    /* nr, option, desired, expected FS, expected GS, spare.
     * GS is installed first and retained across the next actual SYSCALL. */
    .quad 158,4097,USER_GS+96,0,USER_GS+96,0
    .quad 158,4098,USER_FS+64,USER_FS+64,USER_GS+96,0
    .quad 0xffffffff0000009e,0x8000000000001002,USER_FS+128,USER_FS+128,USER_GS+96,0
    .quad 158,4097,USER_GS+96,USER_FS+128,USER_GS+96,0
    .quad 158,4098,0x7ffffffff000,USER_FS+128,USER_GS+96,0
    .quad 158,4097,0,USER_FS+128,0,0
    .quad 158,4098,0,0,0,0
    .quad 158,4097,USER_GS+256,0,USER_GS+256,0
    .quad 158,4098,USER_FS+512,USER_FS+512,USER_GS+256,0
    .quad 158,4097,-1,USER_FS+512,USER_GS+256,0
    .quad 60,0,0,USER_FS+512,USER_GS+256,0
    .fill 4096-(.-user_page),1,0xcc
user_page_end:

.section .bss,"aw",@nobits
.balign 4096
.global page_tables,pml4,pdpt,pd,config_pt,user_pd,user_pt,page_tables_end
page_tables:
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
config_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
page_tables_end:
.global idt,user_data,user_stack,user_fs,user_gs
idt: .skip 4096
user_data: .skip 4096
user_stack: .skip 4096
user_fs: .skip 4096
user_gs: .skip 4096
.balign 16
.global tss,initial_frame,callback_count,failure_record,boot_record
tss: .skip 104
.balign 16
initial_frame: .skip 160
callback_count: .skip 8
failure_record: .skip 16
.balign 16
boot_record: .skip 4096
.global roots_allocation,witness_buffer,binding_buffer,root_buffer,roots_allocation_end
roots_allocation: .skip 32
witness_buffer: .skip 320
    .skip 32
    .skip 32
binding_buffer: .skip 96
    .skip 32
    .skip 32
root_buffer: .skip 1312
    .skip 32
roots_allocation_end:
.global records,records_end
records: .skip 11*4320
records_end:
.global subject_before,subject_after,subject_observations_end
subject_before: .skip TLS_SUBJECT_BYTES
subject_after: .skip TLS_SUBJECT_BYTES
subject_observations_end:
.balign 16
.global boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top
boot_stack: .skip 65536
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 262144
syscall_top:
.section .note.GNU-stack,"",@progbits
