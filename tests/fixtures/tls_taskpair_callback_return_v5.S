#ifndef CB_DUPLICATE_CONTROL
#define CB_DUPLICATE_CONTROL 0
#endif
#ifndef CB_INITIAL_CONTROL
#define CB_INITIAL_CONTROL 0
#endif
#ifndef CB_IRQ_RETURN_CONTROL
#define CB_IRQ_RETURN_CONTROL 0
#endif
#ifndef CB_WRAP_COUNTER
#define CB_WRAP_COUNTER 0
#endif
.set CB_ALLOCATION,1280
.set CB_ROW,4096
.set CB_BEFORE,128
.set CB_OBSERVED,1408
.set CB_AFTER,2688
.set CB_IRQ_ROW,2688
/* Derived fixed transport from tls_taskpair_v2.S SHA256 bda76233e837a9ea765ba69f59c8e1a39dbaf1a9f8e2c3a757fe2f05778435c8. */
#ifndef PIT_ROUNDS
#define PIT_ROUNDS 8
#endif
#ifndef PIT_FLAGS
#define PIT_FLAGS 0x202
#endif
#ifndef PIT_BYPASS_CR3
#define PIT_BYPASS_CR3 0
#endif
#ifndef PIT_SKIP_ACTIVATION
#define PIT_SKIP_ACTIVATION 0
#endif
#ifndef PIT_STAY_SKIP_SCHEDULE
#define PIT_STAY_SKIP_SCHEDULE 0
#endif
#ifndef PIT_STAY_OBSERVE_CONTROL
#define PIT_STAY_OBSERVE_CONTROL 0
#endif
.set TLS_SUBJECT_BYTES,TLS_SUBJECT_BYTES_VALUE
/* SPDX-License-Identifier: GPL-2.0-only
 * Two fixed protected task roots. SYSCALL, TLS writes, CR3 write and return
 * execute original HIA terminals. This file supplies boot/witness/observation.
 */
.set USER_CODE,0x40000000
.set USER_STACK_LOW,0x40002000
.set USER_STACK_TOP,0x40003000
.set USER_DATA,0x40004000
.set USER_FS,0x40005000
.set USER_GS,0x40006000
.set ROOT_BYTES,9936
.set RECORD_BYTES,32768
.set BEFORE,512
.set AFTER,10448
.set RAW_BEFORE,20384
.set RAW_AFTER,20544
.set RESTORED,20704
.set OBSERVED,24288
.set AFTER_WITNESS,27872
.set RETURN_FRAME,28000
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
    movl $(40960/4),%ecx
    rep stosl
    movl $pdpt0,%eax
    orl $7,%eax
    movl %eax,pml40
    andl $~4,%eax
    movl %eax,pml40+256*8
    movl $pdpt1,%eax
    orl $7,%eax
    movl %eax,pml41
    andl $~4,%eax
    movl %eax,pml41+256*8
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt0
    movl %eax,pdpt1
    movl $user_pd0,%eax
    orl $7,%eax
    movl %eax,pdpt0+8
    movl $user_pd1,%eax
    orl $7,%eax
    movl %eax,pdpt1+8
    movl $user_pt0,%eax
    orl $7,%eax
    movl %eax,user_pd0
    movl $user_pt1,%eax
    orl $7,%eax
    movl %eax,user_pd1
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:
    movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* All aliases of the 6 MiB config physical page share this RO+NX PTE. */
    movl $config_pt,%eax
    orl $3,%eax
    movl %eax,pd+3*8
    movl $protected_config,%eax
    orl $1,%eax
    movl %eax,config_pt
    movl $0x80000000,config_pt+4
.macro USER_MAP table,slot,physical,flags
    movl $\physical,%eax
    orl $\flags,%eax
    movl %eax,\table+8*\slot
.if \flags == 7
    movl $0x80000000,\table+8*\slot+4
.endif
.endm
    USER_MAP user_pt0,0,user_page,5
    USER_MAP user_pt0,2,user_stack0,7
    USER_MAP user_pt0,4,user_data0,7
    USER_MAP user_pt0,5,user_fs0,7
    USER_MAP user_pt0,6,user_gs0,7
    USER_MAP user_pt1,0,user_page,5
    USER_MAP user_pt1,2,user_stack1,7
    USER_MAP user_pt1,4,user_data1,7
    USER_MAP user_pt1,5,user_fs1,7
    USER_MAP user_pt1,6,user_gs1,7
    movl %cr4,%eax
    andl $~0x31000,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml40,%eax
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
    leaq native_irq_switch(%rip),%rax
    leaq idt+32*16(%rip),%rdi
    call write_gate
    movb $0,idt+32*16+4(%rip)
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
    leaq irq_top(%rip),%rax
    movq %rax,tss+4(%rip)
    leaq fault_top(%rip),%rax
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax
    movl $0x80000008,%eax
    cpuid
    movzbl %al,%eax
    movq %rax,physical_bits(%rip)
    movq %rax,boot_record+48(%rip)
.global boot_main_call,boot_main_return
boot_main_call:
    call prepare_pair
boot_main_return:
    testq %rax,%rax
    jne failure64
    leaq initial_frames(%rip),%rdi
.global enter_user_call,enter_user_return
enter_user_call:
    call native_enter_user
enter_user_return:
    jmp failure64

.global fixture_functions_start,prepare_pair
fixture_functions_start:
prepare_pair:
    pushq %rbp
    movq %rsp,%rbp
    call callback_runtime_initialize
    leaq subject_text_begin(%rip),%rsi
    leaq subject_before(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq roots_allocation(%rip),%rdi
    movl $ROOT_BYTES,%ecx
    movl $0x29,%eax
1:
    movb %al,(%rdi)
    incq %rdi
    addl $29,%eax
    subl $1,%ecx
    jne 1b
.macro ZERO address,words
    leaq \address(%rip),%rdi
    xorl %eax,%eax
    movl $\words,%ecx
    rep stosq
.endm
    ZERO authority,176
    ZERO transfer_state,448
    ZERO owner0+272,40
    ZERO owner1+272,40
    ZERO owner0+1024,32
    ZERO owner1+1024,32
    movq $1,owner0(%rip)
    movq $11,owner0+8(%rip)
    movq $101,owner0+16(%rip)
    movq $0,owner0+24(%rip)
    movq $301,owner0+32(%rip)
    movq $0,owner0+40(%rip)
    leaq gs_descriptor(%rip),%rax
    movq %rax,owner0+48(%rip)
    movq $0,owner0+56(%rip)
    movq $1,owner1(%rip)
    movq $22,owner1+8(%rip)
    movq $202,owner1+16(%rip)
    movq $0,owner1+24(%rip)
    movq $402,owner1+32(%rip)
    movq $0,owner1+40(%rip)
    movq %rax,owner1+48(%rip)
    movq $0,owner1+56(%rip)
    leaq roots_allocation(%rip),%rsi
    leaq boot_record+512(%rip),%rdi
    movl $ROOT_BYTES,%ecx
    rep movsb
    leaq boot_record+128(%rip),%rdi
    call read_hardware
.global owner0_initialize_call,owner0_initialize_return
    leaq owner0(%rip),%rdi
    movl $1024,%esi
owner0_initialize_call:
    call native_disk_init_tls_set_initialize
owner0_initialize_return:
    movq %rax,boot_record(%rip)
    testq %rax,%rax
    jne pair_failed
.global owner1_initialize_call,owner1_initialize_return
    leaq owner1(%rip),%rdi
    movl $1024,%esi
owner1_initialize_call:
    call native_disk_init_tls_set_initialize
owner1_initialize_return:
    movq %rax,boot_record+8(%rip)
    testq %rax,%rax
    jne pair_failed
    movq $USER_CODE,initial_frames+120(%rip)
    movq $67,initial_frames+128(%rip)
    movq $514,initial_frames+136(%rip)
    movq $USER_STACK_TOP,initial_frames+144(%rip)
    movq $59,initial_frames+152(%rip)
    movq $USER_CODE,initial_frames+280(%rip)
    movq $67,initial_frames+288(%rip)
    movq $514,initial_frames+296(%rip)
    movq $USER_STACK_TOP,initial_frames+304(%rip)
    movq $59,initial_frames+312(%rip)
.global authority_initialize_arguments,authority_initialize_call,authority_initialize_return
authority_initialize_arguments:
    leaq protected_config(%rip),%rdi
    movl $256,%esi
    leaq initial_frames(%rip),%rdx
    movl $320,%ecx
    leaq authority(%rip),%r8
    movl $1408,%r9d
authority_initialize_call:
    call native_default_task_init_tls_v2
authority_initialize_return:
    movq %rax,boot_record+16(%rip)
    testq %rax,%rax
    jne pair_failed
.global transfer_initialize_arguments,transfer_initialize_call,transfer_initialize_return
transfer_initialize_arguments:
    leaq transfer_config(%rip),%rdi
    movl $128,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
transfer_initialize_call:
    call native_tls_taskpair_initialize_v2
transfer_initialize_return:
    movq %rax,boot_record+24(%rip)
    testq %rax,%rax
    jne pair_failed
.global gs_setup_call,gs_setup_return
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
gs_setup_call:
    call native_syscall_gs
gs_setup_return:
    movq %rax,boot_record+32(%rip)
    testq %rax,%rax
    jne pair_failed
.global msr_setup_call,msr_setup_return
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
    movq %rax,boot_record+40(%rip)
    testq %rax,%rax
    jne pair_failed
    leaq boot_record+256(%rip),%rdi
    call read_hardware
    movl $0xc0000081,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+384(%rip)
    movl $0xc0000084,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+392(%rip)
    movl $0xc0000082,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,boot_record+400(%rip)
    leaq roots_allocation(%rip),%rsi
    leaq boot_record+10448(%rip),%rdi
    movl $ROOT_BYTES,%ecx
    rep movsb
    leaq cases0(%rip),%rsi
    leaq user_data0+512(%rip),%rdi
    movl $48,%ecx
    rep movsq
    leaq cases1(%rip),%rsi
    leaq user_data1+512(%rip),%rdi
    movl $48,%ecx
    rep movsq
    movq $1,user_data1+8(%rip)
.macro MARK address,value
    movabsq $\value,%rax
    movq %rax,\address(%rip)
.endm
    MARK user_fs0+64,0xf500000000000040
    MARK user_fs0+512,0xf500000000000200
    MARK user_gs0+96,0x9500000000000060
    MARK user_gs0+512,0x9500000000000200
    MARK user_fs1+128,0xf501000000000080
    MARK user_fs1+768,0xf501000000000300
    MARK user_gs1+256,0x9501000000000100
    MARK user_gs1+768,0x9501000000000300
    xorl %eax,%eax
pair_failed:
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
    cmpq $16,%rbx
    jae callback_refused
    movq %rbx,%r15
    imulq $RECORD_BYTES,%r15,%r15
    leaq records(%rip),%rax
    addq %rax,%r15
    movq %rbx,0(%r15)
    movq authority+24(%rip),%rax
    movq %rax,8(%r15)
    movq %r14,24(%r15)
    movq %rsp,32(%r15)
    movq 112(%r14),%rax
    movq %rax,40(%r15)
    movq 72(%r14),%rax
    movq %rax,48(%r15)
    movq 80(%r14),%rax
    movq %rax,56(%r15)
    movq %r14,%rsi
    leaq RAW_BEFORE(%r15),%rdi
    movl $20,%ecx
    rep movsq
    leaq roots_allocation(%rip),%rsi
    leaq BEFORE(%r15),%rdi
    movl $ROOT_BYTES,%ecx
    rep movsb
    leaq 128(%r15),%rdi
    call read_hardware
    call callback_runtime_enter
    leaq owner0(%rip),%r13
    cmpq $0,8(%r15)
    je 1f
    cmpq $1,8(%r15)
    jne callback_refused
    leaq owner1(%rip),%r13
1:
    /* Fixed supervisor roots, immutable config and actual hardware. */
.global authority_witness_start,authority_witness_end
authority_witness_start:
    movq $1,authority_witness(%rip)
    movq $1,authority_witness+8(%rip)
    movq 192(%r15),%rax
    movq %rax,authority_witness+16(%rip)
    movq 200(%r15),%rax
    movq %rax,authority_witness+24(%rip)
    movq 208(%r15),%rax
    movq %rax,authority_witness+32(%rip)
    movq 216(%r15),%rax
    movq %rax,authority_witness+40(%rip)
    movq 144(%r15),%rax
    movq %rax,authority_witness+48(%rip)
    movq 136(%r15),%rax
    movq %rax,authority_witness+56(%rip)
    movq 128(%r15),%rax
    movq %rax,authority_witness+64(%rip)
    movq %r14,authority_witness+72(%rip)
    movq %rsp,authority_witness+80(%rip)
    movq 168(%r15),%rax
    movq %rax,authority_witness+88(%rip)
    movq 152(%r15),%rax
    movq %rax,authority_witness+96(%rip)
    movq 160(%r15),%rax
    movq %rax,authority_witness+104(%rip)
    movq %r13,%rsi
    leaq authority_witness+112(%rip),%rdi
    movl $160,%ecx
    rep movsq
    leaq transfer_config(%rip),%rsi
    leaq authority_witness+1392(%rip),%rdi
    movl $16,%ecx
    rep movsq
authority_witness_end:
.global authority_capture_arguments,authority_capture_call,authority_capture_return
authority_capture_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq authority_witness(%rip),%rdx
    movl $1520,%ecx
    leaq authority(%rip),%r8
    movl $1408,%r9d
authority_capture_call:
    call native_default_task_capture_tls_v2
authority_capture_return:
    movq %rax,64(%r15)
    testq %rax,%rax
    jne callback_refused
    cmpq $24,40(%r15)
    je transfer_before_dispatch
    cmpq $61,40(%r15)
    jne ordinary_dispatch
transfer_before_dispatch:
    leaq 128(%r15),%rdi
    call transfer_witness_from_hardware
.global transfer_observe_arguments,transfer_observe_call,transfer_observe_return
transfer_observe_arguments:
    leaq transfer_witness(%rip),%rdi
    movl $128,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
transfer_observe_call:
    call native_tls_taskpair_observe_v2
transfer_observe_return:
    movq %rax,80(%r15)
    testq %rax,%rax
    jne callback_refused
    leaq transfer_state(%rip),%rsi
    leaq OBSERVED(%r15),%rdi
    movl $448,%ecx
    rep movsq
ordinary_dispatch:
.global authority_dispatch_arguments,authority_dispatch_call,authority_dispatch_return
authority_dispatch_arguments:
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq user_data0(%rip),%rdx
    movl $4096,%ecx
authority_dispatch_call:
    call native_default_task_dispatch_tls_v2
authority_dispatch_return:
    movq %rax,72(%r15)
    testq %rax,%rax
    jne callback_refused
    movq authority+24(%rip),%rax
    movq %rax,16(%r15)
    cmpq $24,40(%r15)
    je switching
    cmpq $61,40(%r15)
    je switching
    cmpq $39,40(%r15)
    je identity_complete
    cmpq $8,authority+56(%rip)
    jne callback_refused
    cmpq $0x7fffffff,40(%r15)
    je finishing
    cmpq $158,40(%r15)
    jne callback_refused
    movq %r13,%rsi
    leaq binding_buffer(%rip),%rdi
    movl $8,%ecx
    rep movsq
.global tls_frame_arguments,tls_frame_call,tls_frame_return
tls_frame_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq binding_buffer(%rip),%rdx
    movl $64,%ecx
    movq %r13,%r8
    movl $1280,%r9d
tls_frame_call:
    call native_disk_init_tls_frame
tls_frame_return:
    movq %rax,88(%r15)
    testq %rax,%rax
    jne callback_refused
.global authority_legacy_arguments,authority_legacy_call,authority_legacy_return
authority_legacy_arguments:
    movq %r14,%rdi
    movl $160,%esi
    leaq authority(%rip),%rdx
    movl $1408,%ecx
    xorl %r8d,%r8d
authority_legacy_call:
    call native_default_task_legacy_finish_tls_v2
authority_legacy_return:
    movq %rax,112(%r15)
    testq %rax,%rax
    jne callback_refused
    leaq 256(%r15),%rdi
    call read_hardware
    jmp settled
switching:
    leaq owner0(%rip),%rdx
    cmpq $0,16(%r15)
    je 1f
    cmpq $1,16(%r15)
    jne callback_refused
    leaq owner1(%rip),%rdx
1:
.global tls_restore_arguments,tls_restore_call,tls_restore_return
tls_restore_arguments:
    movq %r13,%rdi
    movl $1280,%esi
    movl $1280,%ecx
    leaq transfer_state(%rip),%r8
    movl $3584,%r9d
tls_restore_call:
    call native_tls_taskpair_restore_v2
tls_restore_return:
    movq %rax,88(%r15)
    testq %rax,%rax
    jne callback_refused
    cmpq $6,transfer_state+16(%rip)
    jne callback_refused
    leaq transfer_state(%rip),%rsi
    leaq RESTORED(%r15),%rdi
    movl $448,%ecx
    rep movsq
    leaq 256(%r15),%rdi
    call read_hardware
.global cr3_switch_arguments,cr3_switch_call,cr3_switch_return
cr3_switch_arguments:
    movq 192(%r15),%rdi
    movq 16(%r15),%rax
    leaq transfer_config+64(%rip),%rcx
    movq (%rcx,%rax,8),%rsi
    movq physical_bits(%rip),%rdx
cr3_switch_call:
    call native_tls_pair_cr3_switch
cr3_switch_return:
    movq %rax,96(%r15)
    testq %rax,%rax
    jne callback_refused
    leaq 384(%r15),%rdi
    call read_hardware
    leaq 384(%r15),%rdi
    call transfer_witness_from_hardware
    leaq transfer_witness(%rip),%rsi
    leaq AFTER_WITNESS(%r15),%rdi
    movl $16,%ecx
    rep movsq
    leaq owner0(%rip),%rdi
    cmpq $0,16(%r15)
    je 1f
    leaq owner1(%rip),%rdi
1:
.global transfer_activate_arguments,transfer_activate_call,transfer_activate_return
transfer_activate_arguments:
    movl $1280,%esi
    leaq transfer_witness(%rip),%rdx
    movl $128,%ecx
    leaq transfer_state(%rip),%r8
    movl $3584,%r9d
transfer_activate_call:
    call native_tls_taskpair_activate_v2
transfer_activate_return:
    movq %rax,104(%r15)
    testq %rax,%rax
    jne callback_refused
    jmp selected
identity_complete:
    leaq 256(%r15),%rdi
    call read_hardware
settled:
    leaq 384(%r15),%rdi
    call read_hardware
selected:
.global authority_selected_arguments,authority_selected_call,authority_selected_return
authority_selected_arguments:
authority_selected_call:
    call callback_runtime_return
authority_selected_return:
    movq %rax,120(%r15)
    movq 16(%r15),%rcx
    imulq $160,%rcx,%rcx
    leaq authority+320(%rip),%rsi
    addq %rcx,%rsi
    cmpq %rsi,%rax
    jne callback_refused
    movq %rax,%rsi
    leaq RETURN_FRAME(%r15),%rdi
    movl $20,%ecx
    rep movsq
    call save_after
    incq callback_count(%rip)
    cmpq $16,callback_count(%rip)
    jne 3f
    call native_pic_init
    testq %rax,%rax
    jne callback_refused
    movl $10000,%edi
    call native_pit_arm
    testq %rax,%rax
    jne callback_refused
3:  movq 120(%r15),%rax
    addq $16,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret
finishing:
    jmp callback_refused
.global publish_result
publish_result:
    leaq subject_text_begin(%rip),%rsi
    leaq subject_after(%rip),%rdi
    movl $TLS_SUBJECT_BYTES,%ecx
    rep movsb
    leaq header(%rip),%rsi
    movl $136,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(16*RECORD_BYTES),%ecx
    call emit
    leaq boot_record(%rip),%rsi
    movl $24576,%ecx
    call emit
    leaq protected_config(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq page_tables(%rip),%rsi
    movl $40960,%ecx
    call emit
    leaq user_data0(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq user_data1(%rip),%rsi
    movl $4096,%ecx
    call emit
    leaq subject_before(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    leaq subject_after(%rip),%rsi
    movl $TLS_SUBJECT_BYTES,%ecx
    call emit
    leaq pit_header(%rip),%rsi
    movl $64,%ecx
    call emit
    leaq pit_rows(%rip),%rsi
    movl $((PIT_ROUNDS+1)*RECORD_BYTES),%ecx
    call emit
    leaq user_stack0(%rip),%rsi
    movl $8192,%ecx
    call emit
    leaq user_fs0(%rip),%rsi
    movl $16384,%ecx
    call emit
    leaq callback_header(%rip),%rsi
    movl $64,%ecx
    call emit
    leaq callback_rows(%rip),%rsi
    movl $(16*CB_ROW),%ecx
    call emit
    leaq callback_irq_rows(%rip),%rsi
    movl $((PIT_ROUNDS+1)*CB_IRQ_ROW),%ecx
    call emit
    leaq callback_allocation(%rip),%rsi
    movl $CB_ALLOCATION,%ecx
    call emit
    movl $0x10,%eax
    outl %eax,$0xf4
capture_exit_spin:
    jmp capture_exit_spin
callback_refused:
    ud2
.global save_after
save_after:
    pushq %rbp
    movq %rsp,%rbp
    leaq roots_allocation(%rip),%rsi
    leaq AFTER(%r15),%rdi
    movl $ROOT_BYTES,%ecx
    rep movsb
    movq %r14,%rsi
    leaq RAW_AFTER(%r15),%rdi
    movl $20,%ecx
    rep movsq
    leave
    ret
.global transfer_witness_from_hardware
transfer_witness_from_hardware:
    pushq %rbp
    movq %rsp,%rbp
    movq $1,transfer_witness(%rip)
    movq $0,transfer_witness+8(%rip)
    movq 64(%rdi),%rax
    movq %rax,transfer_witness+16(%rip)
    movq 16(%rdi),%rax
    movq %rax,transfer_witness+24(%rip)
    movq 0(%rdi),%rax
    movq %rax,transfer_witness+32(%rip)
    movq 8(%rdi),%rax
    movq %rax,transfer_witness+40(%rip)
    movq 24(%rdi),%rax
    movq %rax,transfer_witness+48(%rip)
    movq 32(%rdi),%rax
    movq %rax,transfer_witness+56(%rip)
    movq 40(%rdi),%rax
    movq %rax,transfer_witness+64(%rip)
    movq 72(%rdi),%rax
    movq %rax,transfer_witness+72(%rip)
    movq 80(%rdi),%rax
    movq %rax,transfer_witness+80(%rip)
    movq 88(%rdi),%rax
    movq %rax,transfer_witness+88(%rip)
    movq %r14,transfer_witness+96(%rip)
    movq 32(%r15),%rax
    movq %rax,transfer_witness+104(%rip)
    movq authority+16(%rip),%rax
    movq %rax,transfer_witness+112(%rip)
    movq authority+24(%rip),%rax
    movq %rax,transfer_witness+120(%rip)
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
    movq %cr3,%rax
    movq %rax,64(%rdi)
    movq tss+4(%rip),%rax
    movq %rax,72(%rdi)
    movq tss+36(%rip),%rax
    movq %rax,80(%rdi)
    xorl %eax,%eax
    str %ax
    movq %rax,88(%rdi)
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
    movq callback_count(%rip),%rax
    movq %rax,failure_record+16(%rip)
    movq %rsp,%rsi
    leaq failure_record+24(%rip),%rdi
    movl $13,%ecx
    rep movsq
    leaq failure_record(%rip),%rsi
    movl $128,%ecx
    call emit
    leaq boot_record(%rip),%rsi
    movl $512,%ecx
    call emit
    leaq records(%rip),%rsi
    movl $(16*RECORD_BYTES),%ecx
    call emit
    movl $0x12,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt

/* Fixed fixture transport binds each runtime and capture slot by task index.
 * All completion decisions and runtime stores execute the original HIA owners.
 */
.global callback_runtime_initialize,callback_runtime_enter,callback_runtime_return
.global callback_runtime_irq_before,callback_runtime_irq_after
callback_runtime_initialize:
    pushq %rbp
    movq %rsp,%rbp
    leaq callback_allocation(%rip),%rdi
    movl $CB_ALLOCATION,%ecx
    movl $0xa5,%eax
    rep stosb
    leaq callback_runtime0(%rip),%rdi
    movl $512,%ecx
    movl $0x61,%eax
    rep stosb
    leaq callback_runtime1(%rip),%rdi
    movl $512,%ecx
    movl $0x92,%eax
    rep stosb
    movq $0,callback_runtime0+16(%rip)
    movq $0,callback_runtime1+16(%rip)
#if CB_WRAP_COUNTER
    movq $-1,%rax
#else
    xorl %eax,%eax
#endif
    movq %rax,callback_runtime0+32(%rip)
    movq %rax,callback_runtime0+40(%rip)
    movq %rax,callback_runtime1+32(%rip)
    movq %rax,callback_runtime1+40(%rip)
    movq $0,callback_capture0(%rip)
    movq $0,callback_capture1(%rip)
    leave
    ret
callback_runtime_enter:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    movq %rbx,%rbx
    shlq $12,%rbx
    leaq callback_rows(%rip),%rax
    addq %rax,%rbx
    movq 0(%r15),%rax
    movq %rax,0(%rbx)
    movq 8(%r15),%rax
    movq %rax,8(%rbx)
    movq %r14,24(%rbx)
    movq 32(%r15),%rax
    movq %rax,32(%rbx)
    leaq callback_allocation(%rip),%rsi
    leaq CB_BEFORE(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    leaq callback_runtime0(%rip),%rdi
    leaq callback_capture0(%rip),%rdx
    cmpq $0,8(%rbx)
    je 1f
    cmpq $1,8(%rbx)
    jne callback_refused
    leaq callback_runtime1(%rip),%rdi
    leaq callback_capture1(%rip),%rdx
1:  movl $512,%esi
    movl $8,%ecx
    movq %r14,%r8
    movq 32(%r15),%r9
    call native_disk_init_callback_observe
    movq %rax,40(%rbx)
    testq %rax,%rax
    jne callback_refused
    leaq callback_allocation(%rip),%rsi
    leaq CB_OBSERVED(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_return:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    movq %rbx,%rbx
    shlq $12,%rbx
    leaq callback_rows(%rip),%rax
    addq %rax,%rbx
    movq 16(%r15),%rax
    movq %rax,16(%rbx)
    leaq callback_runtime0(%rip),%r13
    cmpq $0,%rax
    je 1f
    cmpq $1,%rax
    jne callback_refused
    leaq callback_runtime1(%rip),%r13
1:  movq %r13,72(%rbx)
    cmpq $0,16(%r13)
    je callback_runtime_initial
    movq $1,64(%rbx)
    call callback_runtime_complete
    movq %rax,56(%rbx)
#if CB_DUPLICATE_CONTROL
    cmpq $0,0(%rbx)
    jne 2f
    call callback_runtime_complete
    movq %rax,80(%rbx)
    movq $1,88(%rbx)
    cmpq $-5,%rax
    jne callback_refused
2:
#endif
    jmp callback_runtime_snapshot
callback_runtime_initial:
    cmpq $2,0(%rbx)
    jne callback_refused
    cmpq $1,16(%rbx)
    jne callback_refused
#if CB_INITIAL_CONTROL
    call callback_runtime_complete
    movq %rax,80(%rbx)
    movq $2,88(%rbx)
    cmpq $-5,%rax
    jne callback_refused
#endif
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    call native_default_task_selected_frame_tls_v2
    movq %rax,56(%rbx)
callback_runtime_snapshot:
    leaq callback_allocation(%rip),%rsi
    leaq CB_AFTER(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    movq 56(%rbx),%rax
    movq %rax,48(%rbx)
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_complete:
    pushq %rbp
    movq %rsp,%rbp
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    movq %r13,%r8
    movl $512,%r9d
    call native_default_task_callback_return_tls_v4
    leave
    ret
callback_runtime_irq_before:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    imulq $CB_IRQ_ROW,%rbx,%rbx
    leaq callback_irq_rows(%rip),%rax
    addq %rax,%rbx
    movq 0(%r15),%rax
    movq %rax,0(%rbx)
    movq 8(%r15),%rax
    movq %rax,8(%rbx)
    movq %r14,24(%rbx)
    movq 32(%r15),%rax
    movq %rax,32(%rbx)
    leaq callback_allocation(%rip),%rsi
    leaq 128(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
#if CB_IRQ_RETURN_CONTROL
    cmpq $0,0(%rbx)
    jne 1f
    leaq callback_runtime1(%rip),%r13
    call callback_runtime_complete
    movq %rax,40(%rbx)
    movq $3,48(%rbx)
    cmpq $-5,%rax
    jne callback_refused
1:
#endif
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_irq_after:
    pushq %rbp
    movq %rsp,%rbp
    imulq $CB_IRQ_ROW,%rbx,%rdi
    leaq callback_irq_rows+1408(%rip),%rax
    addq %rax,%rdi
    leaq callback_allocation(%rip),%rsi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    leave
    ret

.global fixture_functions_end
fixture_functions_end:
.section .rodata,"a",@progbits
.balign 8
.global gdt_ptr,idt_ptr,header,cases0,cases1
gdt_ptr: .word 71
    .quad gdt
idt_ptr: .word 4095
    .quad idt
callback_header:
    .ascii "HTLCBR05"
    .quad 5,16,CB_ROW,CB_ALLOCATION,PIT_ROUNDS+1,CB_IRQ_ROW,CB_WRAP_COUNTER
header:
    .ascii "HTLWARM4"
    .quad 4,16,RECORD_BYTES,ROOT_BYTES,1408,3584,1280,TLS_SUBJECT_BYTES,24576,40960,4096,8192,USER_CODE,7,16,8
cases0:
    .quad 158,4097,USER_GS+96,0,USER_GS+96,0
    .quad 158,4098,USER_FS+64,USER_FS+64,USER_GS+96,0
    .quad 24,0,0,USER_FS+64,USER_GS+96,0
    .quad 158,4098,USER_FS+512,USER_FS+512,USER_GS+96,0
    .quad 24,0,0,USER_FS+512,USER_GS+96,0
    .quad 158,4097,USER_GS+512,USER_FS+512,USER_GS+512,0
    .quad 24,0,0,USER_FS+512,USER_GS+512,0
    .quad 61,-1,USER_DATA+256,USER_FS+512,USER_GS+512,0
cases1:
    .quad 158,4097,USER_GS+256,0,USER_GS+256,0
    .quad 158,4098,USER_FS+128,USER_FS+128,USER_GS+256,0
    .quad 24,0,0,USER_FS+128,USER_GS+256,0
    .quad 158,4098,USER_FS+768,USER_FS+768,USER_GS+256,0
    .quad 24,0,0,USER_FS+768,USER_GS+256,0
    .quad 158,4097,USER_GS+768,USER_FS+768,USER_GS+768,0
    .quad 24,0,0,USER_FS+768,USER_GS+768,0
    .quad 39,0,0,USER_FS+768,USER_GS+768,22
.section .data,"aw",@progbits
.balign 16
.global gdt,gs_descriptor
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
gs_descriptor: .quad syscall_callback,syscall_top,irq_callback,pit_header
.section .protected_config,"a",@progbits
.balign 4096
.global protected_config,transfer_config,protected_config_end
protected_config:
    .quad 3544410161413375048,1,11,101,22,202,pml40,pml41
    .quad USER_STACK_TOP,USER_STACK_TOP,USER_CODE,USER_CODE,USER_DATA,USER_DATA+256,USER_CODE,USER_CODE+4096
    .quad authority,parent_context,child_context,gs_descriptor,syscall_stack,syscall_top
    .quad irq_stack,irq_top,fault_stack,fault_top,tss,32,user_data0,user_data0,1,0
transfer_config:
    .ascii "TLSXCFG2"
    .quad 2,11,101,301,22,202,402,pml40,pml41,gs_descriptor,syscall_top,irq_top,fault_top,32,0
    .fill 4096-(.-protected_config),1,0
protected_config_end:
.section .user,"ax",@progbits
.balign 4096
.global user_page,user_again,user_syscall,user_after,user_page_end
user_page:
user_again:
    movq USER_DATA,%rax
    imulq $48,%rax,%rax
    addq $USER_DATA+512,%rax
    movq %rax,%rbx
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
    /* Real wait4 options=0 and rusage=NULL; every syscall restores flags. */
    cmpq $61,%rax
    jne 7f
    movq $0,%rdx
    movq $0,%r10
7:  pushq $514
    popfq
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
    addq $USER_DATA+512,%rax
    movq %rax,%rbx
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
    cmpq $8,USER_DATA
    je user_irq_begin
    jmp user_again
.global user_irq_begin,user_irq_probe,user_irq_spin
user_irq_begin:
    movq $USER_CODE+(user_irq_spin-user_page),USER_DATA+2992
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
    movq $USER_STACK_TOP-13,%rsp
    cmpq $0,USER_DATA+8
    je 4f
    incq %r15
    incq %r14
    incq %r13
    incq %r12
    incq %r11
    incq %r10
    incq %r9
    incq %r8
    incq %rbp
    incq %rdi
    incq %rsi
    incq %rdx
    incq %rcx
    incq %rbx
4:  pushq $PIT_FLAGS
    popfq
user_irq_probe:
    movq %r15,USER_DATA+3000
    movq %r14,USER_DATA+3008
    movq %r13,USER_DATA+3016
    movq %r12,USER_DATA+3024
    movq %r11,USER_DATA+3032
    movq %r10,USER_DATA+3040
    movq %r9,USER_DATA+3048
    movq %r8,USER_DATA+3056
    movq %rbp,USER_DATA+3064
    movq %rdi,USER_DATA+3072
    movq %rsi,USER_DATA+3080
    movq %rdx,USER_DATA+3088
    movq %rcx,USER_DATA+3096
    movq %rbx,USER_DATA+3104
    movq %fs:0,%rax
    movq %rax,USER_DATA+3112
    movq %gs:0,%rax
    movq %rax,USER_DATA+3120
    movq %rsp,USER_DATA+3128
    pushfq
    popq USER_DATA+3136
    movq $1,USER_DATA+3144
    movq $USER_CODE+(user_irq_spin-user_page),USER_DATA+2992
user_irq_spin:
    jmp *USER_DATA+2992
    .fill 4096-(.-user_page),1,0xcc
user_page_end:
.section .bss,"aw",@nobits
.balign 4096
.global page_tables,pml40,pdpt0,pd,config_pt,user_pd0,user_pt0,pml41,pdpt1,user_pd1,user_pt1,page_tables_end
page_tables:
pml40: .skip 4096
pdpt0: .skip 4096
pd: .skip 4096
config_pt: .skip 4096
user_pd0: .skip 4096
user_pt0: .skip 4096
pml41: .skip 4096
pdpt1: .skip 4096
user_pd1: .skip 4096
user_pt1: .skip 4096
page_tables_end:
.global idt,user_data0,user_data1,user_stack0,user_stack1,user_fs0,user_fs1,user_gs0,user_gs1,parent_context,child_context
idt: .skip 4096
user_data0: .skip 4096
user_data1: .skip 4096
user_stack0: .skip 4096
user_stack1: .skip 4096
user_fs0: .skip 4096
user_fs1: .skip 4096
user_gs0: .skip 4096
user_gs1: .skip 4096
parent_context: .skip 122880
child_context: .skip 122880
.balign 16
.global tss,initial_frames,callback_count,physical_bits,failure_record,boot_record
tss: .skip 104
.balign 16
initial_frames: .skip 320
callback_count: .skip 8
physical_bits: .skip 8
failure_record: .skip 128
.balign 16
boot_record: .skip 24576
.global roots_allocation,authority,owner0,owner1,transfer_state,authority_witness,transfer_witness,binding_buffer,roots_allocation_end
roots_allocation:
.macro ROOT name,size
    .skip 32
\name: .skip \size+32
    .skip 32
.endm
    ROOT authority,1408
    ROOT owner0,1280
    ROOT owner1,1280
    ROOT transfer_state,3584
    ROOT authority_witness,1520
    ROOT transfer_witness,128
    ROOT binding_buffer,64
roots_allocation_end:
.global records,records_end
records: .skip 16*RECORD_BYTES
records_end:
.global subject_before,subject_after,subject_observations_end
subject_before: .skip TLS_SUBJECT_BYTES
subject_after: .skip TLS_SUBJECT_BYTES
subject_observations_end:
.balign 16
.global boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top,irq_stack,irq_top
boot_stack: .skip 65536
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 262144
syscall_top:
irq_stack: .skip 262144
irq_top:

.balign 16
.global callback_allocation,callback_runtime0,callback_runtime1,callback_capture0,callback_capture1,callback_allocation_end
callback_allocation:
    .skip 32
callback_runtime0: .skip 512
    .skip 64
callback_runtime1: .skip 512
    .skip 64
callback_capture0: .skip 8
callback_capture1: .skip 8
    .skip 80
callback_allocation_end:
.global callback_rows,callback_rows_end,callback_irq_rows,callback_irq_rows_end
callback_rows: .skip 16*CB_ROW
callback_rows_end:
callback_irq_rows: .skip (PIT_ROUNDS+1)*CB_IRQ_ROW
callback_irq_rows_end:

.section .note.GNU-stack,"",@progbits

#include "tls_taskpair_callback_return_v5_irq.inc.S"
