/* SPDX-License-Identifier: GPL-2.0-only
 * One retained task, TLS callback v3. Original HIA capture/return retained.
 * This assembly is boot transport, fixed-root witness capture and observation.
 * No assembly SWAPGS, IRET/SYSRET, TLS SET fallback or frame-RAX publication.
 */
.set USER_CODE,0x40000000
.set USER_DATA,0x40001000
.set USER_STACK_LOW,0x40002000
.set USER_STACK_TOP,0x40003000
.set USER_FS,0x40003000
.set USER_GS,0x40004000
.set USER_ENTRY_RSP,0x40002f40
.set CALLBACK_ROW,23936
.set CALLBACK_COUNT,15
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
    movl %eax,pd+24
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
    /* A nonzero complete runtime makes preservation observable. */
    leaq callback_runtime(%rip),%rdi
    movl $512,%ecx
    movl $0x29,%eax
1:
    movb %al,(%rdi)
    incq %rdi
    addl $29,%eax
    subl $1,%ecx
    jne 1b
    movq $11,callback_runtime+16(%rip)
    movq $0,callback_runtime+32(%rip)
    movq $0,callback_runtime+40(%rip)
    movq $0,callback_runtime+184(%rip)
    movq $0,callback_runtime+192(%rip)
    movq $0,callback_runtime+200(%rip)
    leaq sidecar(%rip),%rsi
    leaq boot_record+256(%rip),%rdi
    movl $512,%ecx
    rep movsq

    leaq boot_record+32(%rip),%rdi
    call read_hardware
.global tls_initialize_arguments,tls_initialize_call_site,tls_initialize_call_return
tls_initialize_arguments:
    leaq protected_config(%rip),%rdi
    movl $112,%esi
    leaq sidecar(%rip),%rdx
    movl $4096,%ecx
tls_initialize_call_site:
    call native_disk_init_tls_callback_initialize_v3
tls_initialize_call_return:
    movq %rax,boot_record(%rip)
    testq %rax,%rax
    jne task_failed
    leaq boot_record+96(%rip),%rdi
    call read_hardware
    leaq sidecar(%rip),%rsi
    leaq boot_record+4352(%rip),%rdi
    movl $512,%ecx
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
    leaq callback_runtime(%rip),%rax
    movq %rax,boot_record+240(%rip)
    leaq sidecar(%rip),%rax
    movq %rax,boot_record+248(%rip)
    movq $USER_CODE,initial_frame+120(%rip)
    movq $67,initial_frame+128(%rip)
    movq $514,initial_frame+136(%rip)
    movq $USER_ENTRY_RSP,initial_frame+144(%rip)
    movq $59,initial_frame+152(%rip)
    leaq callback_runtime(%rip),%rsi
    leaq boot_record+8448(%rip),%rdi
    movl $64,%ecx
    rep movsq

    leaq initial_frame(%rip),%rsi
    leaq boot_record+8960(%rip),%rdi
    movl $20,%ecx
    rep movsq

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
    cmpq $CALLBACK_COUNT,%rbx
    jae callback_refused
    movq %rbx,%r15
    imulq $CALLBACK_ROW,%r15,%r15
    leaq records(%rip),%rax
    addq %rax,%r15
    movq %rbx,0(%r15)
    movq %r14,8(%r15)
    movq %rsp,16(%r15)
    movq $-115,24(%r15)
    movq $-115,32(%r15)
    movq $-115,40(%r15)
    movq $-115,48(%r15)
    movq $-115,56(%r15)
    movq 112(%r14),%rax
    movq %rax,64(%r15)
    movq 72(%r14),%rax
    movq %rax,72(%r15)
    movq 80(%r14),%rax
    movq %rax,80(%r15)
    movq captured_slot(%rip),%rax
    movq %rax,88(%r15)
    movq root_buffer+40(%rip),%rax
    movq %rax,104(%r15)
    movq %rbx,128(%r15)
    movq %rbp,136(%r15)
    movq %r12,144(%r15)
    movq %r13,152(%r15)
    movq %r14,160(%r15)
    movq %r15,168(%r15)

    leaq 384(%r15),%rdi
    call read_hardware
    leaq callback_runtime(%rip),%rsi
    leaq 576(%r15),%rdi
    movl $64,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23104(%r15),%rdi
    movl $20,%ecx
    rep movsq

.global callback_observe_arguments,callback_observe_call,callback_observe_return
callback_observe_arguments:
    leaq callback_runtime(%rip),%rdi
    movl $512,%esi
    leaq captured_slot(%rip),%rdx
    movl $8,%ecx
    movq %r14,%r8
    movq %rsp,%r9
callback_observe_call:
    call native_disk_init_callback_observe
callback_observe_return:
    movq %rax,24(%r15)
    testq %rax,%rax
    jne callback_refused
    movq captured_slot(%rip),%rax
    movq %rax,96(%r15)
    leaq callback_runtime(%rip),%rsi
    leaq 1088(%r15),%rdi
    movl $64,%ecx
    rep movsq

.global entry_witness_arguments,entry_witness_call,entry_witness_return
entry_witness_arguments:
    leaq witness_buffer(%rip),%rdi
    movq %rsp,%rsi
entry_witness_call:
    call capture_witness
entry_witness_return:
    leaq sidecar(%rip),%rsi
    leaq 2624(%r15),%rdi
    movl $512,%ecx
    rep movsq

.global tls_route_arguments,tls_route_call,tls_route_return
tls_route_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq protected_config(%rip),%rdx
    movl $112,%ecx
    leaq sidecar(%rip),%r8
    movl $4096,%r9d
tls_route_call:
    call native_disk_init_tls_callback_route_v3
tls_route_return:
    movq %rax,32(%r15)
    movq %rbx,176(%r15)
    movq %rbp,184(%r15)
    movq %r12,192(%r15)
    movq %r13,200(%r15)
    movq %r14,208(%r15)
    movq %r15,216(%r15)

    movq root_buffer+40(%rip),%rax
    movq %rax,112(%r15)
    movq sidecar+16(%rip),%rax
    movq %rax,120(%r15)
    leaq 448(%r15),%rdi
    call read_hardware
    leaq sidecar(%rip),%rsi
    leaq 6720(%r15),%rdi
    movl $512,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23264(%r15),%rdi
    movl $20,%ecx
    rep movsq

    cmpq $0,32(%r15)
    je after_delegate
    cmpq $1,32(%r15)
    jne callback_refused
.global test_delegate_arguments,test_delegate_call,test_delegate_return
test_delegate_arguments:
    movq %r14,%rdi
    movl $160,%esi
test_delegate_call:
    call native_tls_callback_test_delegate_v3
test_delegate_return:
    movq %rax,40(%r15)
    movq %rax,sidecar+48(%rip)
after_delegate:
.global post_witness_arguments,post_witness_call,post_witness_return
post_witness_arguments:
    leaq return_witness(%rip),%rdi
    movq %rsp,%rsi
post_witness_call:
    call capture_witness
post_witness_return:
    leaq sidecar(%rip),%rsi
    leaq 10816(%r15),%rdi
    movl $512,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23424(%r15),%rdi
    movl $20,%ecx
    rep movsq

.global tls_finish_arguments,tls_finish_call,tls_finish_return
tls_finish_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq callback_runtime(%rip),%rdx
    movl $512,%ecx
    leaq sidecar(%rip),%r8
    movl $4096,%r9d
tls_finish_call:
    call native_disk_init_tls_callback_finish_v3
tls_finish_return:
    movq %rax,48(%r15)
    movq %rbx,224(%r15)
    movq %rbp,232(%r15)
    movq %r12,240(%r15)
    movq %r13,248(%r15)
    movq %r14,256(%r15)
    movq %r15,264(%r15)

    leaq 512(%r15),%rdi
    call read_hardware
    leaq callback_runtime(%rip),%rsi
    leaq 1600(%r15),%rdi
    movl $64,%ecx
    rep movsq

    leaq sidecar(%rip),%rsi
    leaq 14912(%r15),%rdi
    movl $512,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23584(%r15),%rdi
    movl $20,%ecx
    rep movsq

    incq callback_count(%rip)
    cmpq $14,%rbx
    je terminal
    cmpq $0,48(%r15)
    jne callback_refused
    leaq callback_runtime(%rip),%rsi
    leaq 2112(%r15),%rdi
    movl $64,%ecx
    rep movsq

    leaq sidecar(%rip),%rsi
    leaq 19008(%r15),%rdi
    movl $512,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23744(%r15),%rdi
    movl $20,%ecx
    rep movsq
    leaq 272(%r15),%rdi
    call read_hardware

    movq %r14,%rax
    addq $16,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret
terminal:
    /* Test delegate 16 is not a complete default process-exit claim. */
    cmpq $16,48(%r15)
    jne callback_refused
.global terminal_reentry_arguments,terminal_reentry_call,terminal_reentry_return
terminal_reentry_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq protected_config(%rip),%rdx
    movl $112,%ecx
    leaq sidecar(%rip),%r8
    movl $4096,%r9d
terminal_reentry_call:
    call native_disk_init_tls_callback_route_v3
terminal_reentry_return:
    movq %rax,56(%r15)
    cmpq $-108,%rax
    jne callback_refused
    leaq callback_runtime(%rip),%rsi
    leaq 2112(%r15),%rdi
    movl $64,%ecx
    rep movsq

    leaq sidecar(%rip),%rsi
    leaq 19008(%r15),%rdi
    movl $512,%ecx
    rep movsq

    movq %r14,%rsi
    leaq 23744(%r15),%rdi
    movl $20,%ecx
    rep movsq
    leaq 272(%r15),%rdi
    call read_hardware

    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $136,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(CALLBACK_COUNT*CALLBACK_ROW),%ecx
    call emit
    leaq boot_record(%rip),%rsi
    movl $9216,%ecx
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

.global capture_witness
capture_witness:
    pushq %rbp
    movq %rsp,%rbp
    movq $1,0(%rdi)
    movq %cr3,%rax
    movq %rax,8(%rdi)
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,16(%rdi)
    movl $0xc0000102,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,24(%rdi)
    movl $0xc0000100,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,32(%rdi)
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,40(%rdi)
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,48(%rdi)
    movq %r14,56(%rdi)
    /* The caller supplies its actual RSP before CALL as the second scalar. */
    movq %rsi,64(%rdi)
    pushfq
    popq %rax
    movq %rax,72(%rdi)
    movq root_buffer+40(%rip),%rax
    movq %rax,80(%rdi)
    movq $0,88(%rdi)
    movq %cr0,%rax
    movq %rax,96(%rdi)
    movq %cr4,%rax
    movq %rax,104(%rdi)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,112(%rdi)
    movq $0,120(%rdi)
    addq $128,%rdi
    movq %r14,%rsi
    movl $20,%ecx
    rep movsq
    leave
    ret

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
    .ascii "HTLCBV03"
    .quad 3,15,CALLBACK_ROW,4096,512,160,112,TLS_SUBJECT_BYTES,4096,24576,4096,9216,USER_CODE,15,14,1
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
    .ascii "TLSCFG03"
    .quad 3,0x100000001,0x200000003,0,0x300000005,pml4,gs_descriptor,syscall_stack,syscall_top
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
    movq $USER_ENTRY_RSP,%rsp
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
    /* Test-only non-TLS delegate; GS is installed before the next SYSCALL. */
    .quad 158,4097,USER_GS+96,0,USER_GS+96,0
    .quad 39,0,0,0,USER_GS+96,0
    .quad 158,4098,USER_FS+64,USER_FS+64,USER_GS+96,0
    .quad 0xffffffff0000009e,0x8000000000001002,USER_FS+128,USER_FS+128,USER_GS+96,0
    .quad 158,4097,USER_GS+96,USER_FS+128,USER_GS+96,0
    .quad 158,4098,0x7ffffffff000,USER_FS+128,USER_GS+96,0
    .quad 39,0,0,USER_FS+128,USER_GS+96,0
    .quad 158,4097,0,USER_FS+128,0,0
    .quad 158,4098,0,0,0,0
    .quad 158,4097,USER_GS+256,0,USER_GS+256,0
    .quad 158,4098,USER_FS+512,USER_FS+512,USER_GS+256,0
    .quad 158,4097,-1,USER_FS+512,USER_GS+256,0
    .quad 158,4099,0,USER_FS+512,USER_GS+256,0
    .quad 39,0,0,USER_FS+512,USER_GS+256,0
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
.balign 4096
.global sidecar,sidecar_end,witness_buffer,return_witness,root_buffer
sidecar: .skip 4096
sidecar_end:
.set witness_buffer,sidecar+320
.set return_witness,sidecar+3200
.set root_buffer,sidecar+640
.global callback_runtime,captured_slot
callback_runtime: .skip 512
captured_slot: .skip 8
.balign 16
.global tss,initial_frame,callback_count,failure_record,boot_record
tss: .skip 104
.balign 16
initial_frame: .skip 160
callback_count: .skip 8
failure_record: .skip 16
.balign 16
boot_record: .skip 9216
.global records,records_end
records: .skip CALLBACK_COUNT*CALLBACK_ROW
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
