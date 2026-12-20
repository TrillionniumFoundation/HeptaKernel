/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolated normal CPL3 candidate. This is not an executed guest receipt. */
#ifndef TP_RUSAGE_PRESENT
#define TP_RUSAGE_PRESENT 1
#endif
#if (TP_RUSAGE_PRESENT != 0) && (TP_RUSAGE_PRESENT != 1)
#error "Only NULL or the reviewed mapped rusage view is admitted"
#endif
#ifndef TP_WAIT_BEFORE_EXIT
#define TP_WAIT_BEFORE_EXIT 1
#endif
#ifndef TP_WAIT_EXACT_PID
#define TP_WAIT_EXACT_PID 0
#endif
#ifndef TP_EXIT_KIND
#define TP_EXIT_KIND 60
#endif
#ifndef TP_EXIT_CODE
#define TP_EXIT_CODE 0x10000002a
#endif
#ifndef TP_OPTIONS_HIGH
#define TP_OPTIONS_HIGH 0x100000000
#endif
#if (TP_WAIT_BEFORE_EXIT != 0) && (TP_WAIT_BEFORE_EXIT != 1)
#error "Only the two reviewed normal timelines are allowed"
#endif
#if (TP_EXIT_KIND != 60) && (TP_EXIT_KIND != 231)
#error "Only normal single-thread exit/exit_group is allowed"
#endif
.set PC3_A_STACK,0x602000
.set PC3_B_STACK,0x603000
.set PC3_A_TAG,0x41414141
.set PC3_B_TAG,0x42424242
.set TP_PARENT_ALIAS,0xa00000
.set TP_CHILD_ALIAS,0x800000
.set TP_STATUS,0x600100
.set TP_RUSAGE,0x600200
.set TP_RESUMED,0x600000
.set TP_CHILD_STARTED,0x600080
.set TP_CHILD_AFTER_EXIT,0x600120
.set TP_PARENT_DONE,0x600130
.set TP_PARENT_AFTER_EXIT,0x600138
.set TP_USER_FAILURE,0x600140
.set TP_TRACE_BYTES,25840
.set TP_TRACE_LIMIT,16
.set pit_cpl3_a,task_pair_authority+320
.set pit_cpl3_b,task_pair_authority+480
.macro TP_SAVE_GPRS
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
.endm
.section .text.boot,"ax",@progbits
guest_pit_cpl3_start64:
task_pair_start64:
    cli
    cld
    leaq task_pair_boot_top(%rip),%rsp
    call pit_cpl3_build_root64
    call task_pair_parent_alias64
    call task_pair_install_stacks64
    call task_pair_install_fault_gates64
    call task_pair_syscall_setup64
    call task_pair_pic_setup64
    movl $0x600000,%edi
    xorl %eax,%eax
    movl $1536,%ecx
    rep stosq
    movl $TP_CHILD_ALIAS,%edi
    movl $1536,%ecx
    rep stosq
    movl $TP_RUSAGE,%edi
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    movl $18,%ecx
    rep stosq
    movl $0xdeadbeef,TP_STATUS
    movq $PC3_A_TAG,PC3_A_STACK-8
    movq $PC3_B_TAG,TP_CHILD_ALIAS+0x2ff8
    leaq task_pair_config(%rip),%rdi
    movl $304,%esi
    leaq task_pair_initial_frames(%rip),%rdx
    movl $320,%ecx
    leaq task_pair_authority(%rip),%r8
    movl $8632,%r9d
task_pair_init_call:
    call native_task_pair_rusage_init
task_pair_init_return:
    testq %rax,%rax
    jne task_pair_failed64
    incq task_pair_init_calls(%rip)
    jmp task_pair_restore64

task_pair_parent_alias64:
    subq $8,%rsp
    movq $5,pde_2m_request(%rip)
    movq page_directory+40(%rip),%rax
    movq %rax,pde_2m_request+8(%rip)
    movabsq $0x8000000000600083,%rax
    movq %rax,pde_2m_request+16(%rip)
    leaq pde_2m_request(%rip),%rdi
    movl $32,%esi
    leaq pde_2m_reply(%rip),%rdx
    movl $16,%ecx
    leaq page_directory(%rip),%r8
    movl $4096,%r9d
    call pde_2m_f0
    testl %eax,%eax
    jne task_pair_failed64
    movabsq $0x8000000000600083,%rax
    cmpq %rax,page_directory+40(%rip)
    jne task_pair_failed64
    movq pit_cpl3_b_pd+40(%rip),%rax
    movq %rax,pde_2m_request+8(%rip)
    leaq pde_2m_request(%rip),%rdi
    movl $32,%esi
    leaq pde_2m_reply(%rip),%rdx
    movl $16,%ecx
    leaq pit_cpl3_b_pd(%rip),%r8
    movl $4096,%r9d
    call pde_2m_f0
    testl %eax,%eax
    jne task_pair_failed64
    movabsq $0x8000000000600083,%rax
    cmpq %rax,pit_cpl3_b_pd+40(%rip)
    jne task_pair_failed64
    leaq pml4(%rip),%rax
    movq %rax,%cr3
    addq $8,%rsp
    ret

task_pair_install_stacks64:
    subq $8,%rsp
    leaq task_pair_irq_top(%rip),%rax
    movq %rax,tss_state_request(%rip)
    leaq task_pair_fault_top(%rip),%rax
    movq %rax,tss_state_request+8(%rip)
    movq tss64+4(%rip),%rax
    movq %rax,tss_state_request+16(%rip)
    movq tss64+36(%rip),%rax
    movq %rax,tss_state_request+24(%rip)
    movzwq tss64+102(%rip),%rax
    movq %rax,tss_state_request+32(%rip)
    leaq tss_state_request(%rip),%rdi
    movl $40,%esi
    leaq tss_state_reply(%rip),%rdx
    movl $16,%ecx
    leaq tss64(%rip),%r8
    movl $104,%r9d
    call tss_state_f0
    testl %eax,%eax
    jne task_pair_failed64
    leaq task_pair_irq_top(%rip),%rax
    cmpq %rax,tss64+4(%rip)
    jne task_pair_failed64
    leaq task_pair_fault_top(%rip),%rax
    cmpq %rax,tss64+36(%rip)
    jne task_pair_failed64
    addq $8,%rsp
    ret

task_pair_install_fault_gates64:
    pushq %r12
    xorq %r12,%r12
1:
    cmpq $32,%r12
    je 2f
    movq %r12,idt_gate_request(%rip)
    leaq task_pair_unexpected64(%rip),%rax
    movq %rax,idt_gate_request+8(%rip)
    movq %r12,%rax
    shlq $4,%rax
    leaq idt64(%rip),%rdx
    movq (%rdx,%rax),%rcx
    movq %rcx,idt_gate_request+16(%rip)
    movq 8(%rdx,%rax),%rcx
    movq %rcx,idt_gate_request+24(%rip)
    movq $1,idt_gate_request+32(%rip)
    leaq idt_gate_request(%rip),%rdi
    movl $40,%esi
    leaq idt_gate_reply(%rip),%rdx
    movl $16,%ecx
    leaq idt64(%rip),%r8
    movl $4096,%r9d
    call idt_gate_f0
    testl %eax,%eax
    jne task_pair_failed64
2:
    incq %r12
    cmpq $256,%r12
    jb 1b
    popq %r12
    ret

task_pair_syscall_setup64:
    movl $0xc0000081,%ecx
    xorl %eax,%eax
    movl $0x00300008,%edx
    wrmsr
    movl $0xc0000084,%ecx
    movl $0x47700,%eax
    xorl %edx,%edx
    wrmsr
    leaq task_pair_syscall_entry64(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000082,%ecx
    wrmsr
    movl $0xc0000080,%ecx
    rdmsr
    orl $1,%eax
    wrmsr
    ret

task_pair_pic_setup64:
    movb $0x11,%al
    outb %al,$0x20
    outb %al,$0xa0
    movb $0x20,%al
    outb %al,$0x21
    movb $0x28,%al
    outb %al,$0xa1
    movb $4,%al
    outb %al,$0x21
    movb $2,%al
    outb %al,$0xa1
    movb $1,%al
    outb %al,$0x21
    outb %al,$0xa1
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    ret
task_pair_arm64:
    movb $0x30,%al
    outb %al,$0x43
    movw $32768,%ax
    outb %al,$0x40
    movb %ah,%al
    outb %al,$0x40
    movb $0xfe,%al
    outb %al,$0x21
    movq $1,task_pair_timer_armed(%rip)
    ret

/* No push/call or user-RSP dereference precedes this stack switch. */
task_pair_syscall_entry64:
    movq %rsp,task_pair_user_rsp(%rip)
    leaq task_pair_syscall_top(%rip),%rsp
    pushq $0x3b
    pushq task_pair_user_rsp(%rip)
    pushq %r11
    pushq $0x33
    pushq %rcx
    TP_SAVE_GPRS
task_pair_syscall_captured:
    cld
    movq %rsp,%r12
    movq %rsp,%rdi
    xorl %esi,%esi
    call task_pair_entry_check64
    movq %r12,%rdi
    xorl %esi,%esi
    call task_pair_trace_begin64
    movq %r12,%rdi
    movl $160,%esi
    leaq task_pair_authority(%rip),%rdx
    movl $8632,%ecx
    movl $TP_PARENT_ALIAS,%r8d
    movl $4096,%r9d
task_pair_syscall_call:
    call native_task_pair_rusage_syscall
task_pair_syscall_return:
    movq %rax,%r13
    incq task_pair_syscall_calls(%rip)
    call task_pair_trace_end64
    cmpq $2,%r13
    ja task_pair_failed64
    je task_pair_normal_done64
    /* Arm only after the first actual parent WNOHANG returned normally. */
    cmpq $0,task_pair_timer_armed(%rip)
    jne 1f
    testq %r13,%r13
    jne task_pair_failed64
    cmpq $61,112(%r12)
    jne 1f
    cmpq $0,task_pair_authority+432(%rip)
    jne task_pair_failed64
    call task_pair_arm64
1:
    movq %r13,%rax
    jmp task_pair_restore64

guest_pit_cpl3_irq64:
task_pair_irq_entry64:
    TP_SAVE_GPRS
task_pair_irq_captured:
    cld
    movq %rsp,%r12
    movq %rsp,%rdi
    movl $1,%esi
    call task_pair_entry_check64
    movb $0x0b,%al
    outb %al,$0x20
    inb $0x20,%al
    testb $1,%al
    jz task_pair_failed64
    movb $0x60,%al
    outb %al,$0x20
    movb $0x0b,%al
    outb %al,$0x20
    inb $0x20,%al
    testb $1,%al
    jnz task_pair_failed64
    movb $0xff,%al
    outb %al,$0x21
    cmpq $0,task_pair_pit_calls(%rip)
    jne task_pair_failed64
    incq task_pair_pit_calls(%rip)
    movq %r12,%rdi
    movl $1,%esi
    call task_pair_trace_begin64
    movq %r12,%rdi
    movl $160,%esi
    leaq task_pair_authority(%rip),%rdx
    movl $8632,%ecx
task_pair_pit_call:
    call native_task_pair_rusage_pit_capture
task_pair_pit_return:
    movq %rax,%r13
    call task_pair_trace_end64
    cmpq $1,%r13
    jne task_pair_failed64
    movq %r13,%rax
    jmp task_pair_restore64

task_pair_entry_check64:
    leaq 8(%rsp),%rax
    cmpq %rax,%rdi
    jne task_pair_failed64
    leaq task_pair_syscall_top-160(%rip),%rax
    testl %esi,%esi
    jz 1f
    leaq task_pair_irq_top-160(%rip),%rax
1:
    cmpq %rax,%rdi
    jne task_pair_failed64
    leaq task_pair_irq_top(%rip),%rax
    cmpq %rax,tss64+4(%rip)
    jne task_pair_failed64
    leaq task_pair_fault_top(%rip),%rax
    cmpq %rax,tss64+36(%rip)
    jne task_pair_failed64
    xorw %ax,%ax
    str %ax
    cmpw $0x20,%ax
    jne task_pair_failed64
    sgdt task_pair_live_gdtr(%rip)
    cmpw $(gdt_end-gdt-1),task_pair_live_gdtr(%rip)
    jne task_pair_failed64
    leaq gdt(%rip),%rax
    cmpq %rax,task_pair_live_gdtr+2(%rip)
    jne task_pair_failed64
    /* Bind the live busy 64-bit TSS descriptor to the actual TSS bytes.
     * LTR has already made type 9 busy (type 11); no later GDT writer exists. */
    leaq tss64(%rip),%r8
    movq %r8,%rax
    andq $0xffff,%rax
    shlq $16,%rax
    movabsq $0x00008b0000000067,%rdx
    orq %rax,%rdx
    movq %r8,%rax
    shrq $16,%rax
    andq $0xff,%rax
    shlq $32,%rax
    orq %rax,%rdx
    movq %r8,%rax
    shrq $24,%rax
    andq $0xff,%rax
    shlq $56,%rax
    orq %rax,%rdx
    cmpq %rdx,gdt+32(%rip)
    jne task_pair_failed64
    movq %r8,%rax
    shrq $32,%rax
    cmpq %rax,gdt+40(%rip)
    jne task_pair_failed64
    cmpw $104,tss64+102(%rip)
    jne task_pair_failed64
    pushfq
    popq %rax
    testq $0x47700,%rax
    jnz task_pair_failed64
    movq task_pair_authority+24(%rip),%rax
    cmpq $1,%rax
    ja task_pair_failed64
    leaq task_pair_config+48(%rip),%rdx
    movq (%rdx,%rax,8),%rdx
    movq %cr3,%rcx
    cmpq %rdx,%rcx
    jne task_pair_failed64
    /* No FSGSBASE or per-task TLS is admitted by this fixed guest. */
    movq %cr4,%rax
    testq $0x10000,%rax
    jnz task_pair_failed64
    movl $0xc0000100,%ecx
    rdmsr
    orl %edx,%eax
    jnz task_pair_failed64
    movl $0xc0000101,%ecx
    rdmsr
    orl %edx,%eax
    jnz task_pair_failed64
    movl $0xc0000102,%ecx
    rdmsr
    orl %edx,%eax
    jnz task_pair_failed64
    ret

/* Read-only observations never supply current identity or terminal input.
 * Each row holds full raw/authority/parent-page before and after roots. */
task_pair_trace_begin64:
    movq %rdi,%r8
    movq task_pair_trace_count(%rip),%rax
    cmpq $TP_TRACE_LIMIT,%rax
    jae task_pair_failed64
    imulq $TP_TRACE_BYTES,%rax,%rax
    leaq task_pair_trace(%rip),%r9
    addq %rax,%r9
    movq %r9,task_pair_current_trace(%rip)
    movq %rsi,(%r9)
    movq %cr3,%rax
    movq %rax,8(%r9)
    movq %r8,16(%r9)
    movq task_pair_authority+24(%rip),%rax
    movq %rax,24(%r9)
    leaq 64(%r9),%rdi
    movq %r8,%rsi
    movl $20,%ecx
    rep movsq
    leaq 224(%r9),%rdi
    leaq task_pair_authority(%rip),%rsi
    movl $1079,%ecx
    rep movsq
    leaq 8856(%r9),%rdi
    movl $TP_PARENT_ALIAS,%esi
    movl $512,%ecx
    rep movsq
    incq task_pair_trace_count(%rip)
    ret
task_pair_trace_end64:
    movq task_pair_current_trace(%rip),%r9
    movq %r13,32(%r9)
    movq task_pair_authority+24(%rip),%rax
    movq %rax,40(%r9)
    movq task_pair_authority+32(%rip),%rax
    movq %rax,48(%r9)
    movq %cr3,%rax
    movq %rax,56(%r9)
    leaq 12952(%r9),%rdi
    movq %r12,%rsi
    movl $20,%ecx
    rep movsq
    leaq 13112(%r9),%rdi
    leaq task_pair_authority(%rip),%rsi
    movl $1079,%ecx
    rep movsq
    leaq 21744(%r9),%rdi
    movl $TP_PARENT_ALIAS,%esi
    movl $512,%ecx
    rep movsq
    ret

task_pair_restore64:
    cmpq $1,%rax
    ja task_pair_failed64
    cmpq %rax,task_pair_authority+24(%rip)
    jne task_pair_failed64
    imulq $160,%rax,%rax
    leaq task_pair_authority+320(%rip),%r12
    addq %rax,%r12
    movq 120(%r12),%rdi
    movq 144(%r12),%rsi
    movq 136(%r12),%rdx
    /* Hide only hardware RF from the old initial-return predicate.
     * The exact stored flags are still copied into the real IRET frame. */
    btrq $16,%rdx
    movq 128(%r12),%rcx
    movq 152(%r12),%r8
task_pair_iret_admit_call:
    call iret_user_admit
task_pair_iret_admit_return:
    testl %eax,%eax
    jne task_pair_failed64
    call pit_cpl3_switch_root64
    /* Test-only resumption barrier; never read as an authority field. */
    cmpq $1,task_pair_pit_calls(%rip)
    jne 1f
    leaq pit_cpl3_a(%rip),%rax
    cmpq %rax,%r12
    jne 1f
    movq $1,TP_PARENT_ALIAS
1:
    incq task_pair_iret_count(%rip)
    leaq task_pair_irq_top-160(%rip),%rsp
    movq %rsp,%rdi
    movq %r12,%rsi
    movl $20,%ecx
    rep movsq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
task_pair_iret:
    iretq

task_pair_normal_done64:
    cmpq $1,task_pair_pit_calls(%rip)
    jne task_pair_failed64
    cmpq $6,task_pair_authority+232(%rip)
    jne task_pair_failed64
    cmpq $5,task_pair_authority+296(%rip)
    jne task_pair_failed64
    cmpq $3,task_pair_authority+720(%rip)
    jne task_pair_failed64
    cmpq $2,task_pair_authority+24(%rip)
    jne task_pair_failed64
    cmpq $0,task_pair_authority+32(%rip)
    jne task_pair_failed64
    cmpq $0,task_pair_authority+384(%rip)
    jne task_pair_failed64
    cmpq $1,TP_PARENT_ALIAS+0x130
    jne task_pair_failed64
    cmpq $0,TP_PARENT_ALIAS+0x138
    jne task_pair_failed64
    cmpq $0,TP_PARENT_ALIAS+0x140
    jne task_pair_failed64
    cmpq $1,TP_CHILD_ALIAS+0x80
    jne task_pair_failed64
    cmpq $0,TP_CHILD_ALIAS+0x120
    jne task_pair_failed64
    cmpq $0,TP_CHILD_ALIAS+0x140
    jne task_pair_failed64
    cmpl $((TP_EXIT_CODE&255)<<8),TP_PARENT_ALIAS+0x100
    jne task_pair_failed64
    movq $1,task_pair_completed(%rip)
    leaq task_pair_pass(%rip),%rsi
    call puts64
    jmp task_pair_halt64
/* No exception is a successful completion in this fixture. */
guest_pit_cpl3_done64:
task_pair_unexpected64:
    cli
    cld
    andq $-16,%rsp
    incq task_pair_unexpected_count(%rip)
    leaq task_pair_unexpected(%rip),%rsi
    call puts64
    jmp task_pair_halt64
pit_cpl3_refuse64:
task_pair_failed64:
    cli
    cld
    andq $-16,%rsp
    incq task_pair_failed_count(%rip)
    leaq task_pair_fail(%rip),%rsi
    call puts64
task_pair_halt64:
    cli
    hlt
    jmp task_pair_halt64

/* The strict builder inserts the exact frozen root helpers here. */
/* TASK_PAIR_FROZEN_ROOT_HELPERS */

/* Normal position-independent user code copied into the existing RX area. */
pit_cpl3_user_a:
    movq $PC3_A_TAG,%r12
    movq $0x51515151,%r13
    movq $0x61616161,%r15
    movq $PC3_A_STACK,%rbp
#if TP_WAIT_EXACT_PID
    movq $2,%rdi
#else
    movq $-1,%rdi
#endif
    movl $TP_STATUS,%esi
    movabsq $(TP_OPTIONS_HIGH|1),%rdx
#if TP_RUSAGE_PRESENT
    movl $TP_RUSAGE,%r10d
#else
    xorq %r10,%r10
#endif
    movl $61,%eax
task_pair_user_nohang:
    syscall
task_pair_user_nohang_return:
    testq %rax,%rax
    jne task_pair_user_fail
    cmpl $0xdeadbeef,TP_STATUS
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+0
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+8
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+16
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+24
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+32
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+40
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+48
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+56
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+64
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+72
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+80
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+88
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+96
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+104
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+112
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+120
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+128
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+136
    jne task_pair_user_fail
    cmpq $PC3_A_TAG,%r12
    jne task_pair_user_fail
1:
    cmpq $1,TP_RESUMED
    je 2f
    pause
    jmp 1b
2:
#if TP_WAIT_EXACT_PID
    movq $2,%rdi
#else
    movq $-1,%rdi
#endif
    movl $TP_STATUS,%esi
    movabsq $TP_OPTIONS_HIGH,%rdx
#if TP_RUSAGE_PRESENT
    movl $TP_RUSAGE,%r10d
#else
    xorq %r10,%r10
#endif
    movl $61,%eax
task_pair_user_wait:
    syscall
task_pair_user_wait_return:
    cmpq $2,%rax
    jne task_pair_user_fail
    cmpl $((TP_EXIT_CODE&255)<<8),TP_STATUS
    jne task_pair_user_fail
    cmpq $PC3_A_TAG,%r12
    jne task_pair_user_fail
    cmpq $0x51515151,%r13
    jne task_pair_user_fail
    cmpq $0x61616161,%r15
    jne task_pair_user_fail
    cmpq $PC3_A_STACK,%rsp
    jne task_pair_user_fail
#if TP_RUSAGE_PRESENT
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+0
    jne task_pair_user_fail
    movabsq $0x5464e,%rax
    cmpq %rax,TP_RUSAGE+8
    jne task_pair_user_fail
    movabsq $0x1,%rax
    cmpq %rax,TP_RUSAGE+16
    jne task_pair_user_fail
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+24
    jne task_pair_user_fail
    movabsq $0x94,%rax
    cmpq %rax,TP_RUSAGE+32
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+40
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+48
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+56
    jne task_pair_user_fail
    movabsq $0xd,%rax
    cmpq %rax,TP_RUSAGE+64
    jne task_pair_user_fail
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+72
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+80
    jne task_pair_user_fail
    movabsq $0x5,%rax
    cmpq %rax,TP_RUSAGE+88
    jne task_pair_user_fail
    movabsq $0x7,%rax
    cmpq %rax,TP_RUSAGE+96
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+104
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+112
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+120
    jne task_pair_user_fail
    movabsq $0xb,%rax
    cmpq %rax,TP_RUSAGE+128
    jne task_pair_user_fail
    movabsq $0x11,%rax
    cmpq %rax,TP_RUSAGE+136
    jne task_pair_user_fail
#else
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+0
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+8
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+16
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+24
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+32
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+40
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+48
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+56
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+64
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+72
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+80
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+88
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+96
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+104
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+112
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+120
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+128
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+136
    jne task_pair_user_fail
#endif
    movl TP_STATUS,%r14d
#if TP_WAIT_EXACT_PID
    movq $2,%rdi
#else
    movq $-1,%rdi
#endif
    movl $TP_STATUS,%esi
    movabsq $(TP_OPTIONS_HIGH|1),%rdx
#if TP_RUSAGE_PRESENT
    movl $TP_RUSAGE,%r10d
#else
    xorq %r10,%r10
#endif
    movl $61,%eax
task_pair_user_repeat:
    syscall
task_pair_user_repeat_return:
    cmpq $-10,%rax
    jne task_pair_user_fail
    cmpl %r14d,TP_STATUS
    jne task_pair_user_fail
#if TP_RUSAGE_PRESENT
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+0
    jne task_pair_user_fail
    movabsq $0x5464e,%rax
    cmpq %rax,TP_RUSAGE+8
    jne task_pair_user_fail
    movabsq $0x1,%rax
    cmpq %rax,TP_RUSAGE+16
    jne task_pair_user_fail
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+24
    jne task_pair_user_fail
    movabsq $0x94,%rax
    cmpq %rax,TP_RUSAGE+32
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+40
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+48
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+56
    jne task_pair_user_fail
    movabsq $0xd,%rax
    cmpq %rax,TP_RUSAGE+64
    jne task_pair_user_fail
    movabsq $0x2,%rax
    cmpq %rax,TP_RUSAGE+72
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+80
    jne task_pair_user_fail
    movabsq $0x5,%rax
    cmpq %rax,TP_RUSAGE+88
    jne task_pair_user_fail
    movabsq $0x7,%rax
    cmpq %rax,TP_RUSAGE+96
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+104
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+112
    jne task_pair_user_fail
    movabsq $0x0,%rax
    cmpq %rax,TP_RUSAGE+120
    jne task_pair_user_fail
    movabsq $0xb,%rax
    cmpq %rax,TP_RUSAGE+128
    jne task_pair_user_fail
    movabsq $0x11,%rax
    cmpq %rax,TP_RUSAGE+136
    jne task_pair_user_fail
#else
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+0
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+8
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+16
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+24
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+32
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+40
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+48
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+56
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+64
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+72
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+80
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+88
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+96
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+104
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+112
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+120
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+128
    jne task_pair_user_fail
    movabsq $0x5a5a5a5a5a5a5a5a,%rax
    cmpq %rax,TP_RUSAGE+136
    jne task_pair_user_fail
#endif
    movq $1,TP_PARENT_DONE
    xorq %rdi,%rdi
    movl $60,%eax
task_pair_user_parent_exit:
    syscall
task_pair_user_parent_exit_return:
    movq $1,TP_PARENT_AFTER_EXIT
    jmp task_pair_user_fail

pit_cpl3_user_b:
    movq $PC3_B_TAG,%r12
    movq $0x71717171,%r13
    movq $1,TP_CHILD_STARTED
#if TP_WAIT_BEFORE_EXIT
    movl $24,%eax
task_pair_user_yield:
    syscall
task_pair_user_yield_return:
    testq %rax,%rax
    jne task_pair_user_fail
    cmpq $PC3_B_TAG,%r12
    jne task_pair_user_fail
    cmpq $0x71717171,%r13
    jne task_pair_user_fail
#endif
    movabsq $TP_EXIT_CODE,%rdi
    movl $TP_EXIT_KIND,%eax
task_pair_user_child_exit:
    syscall
task_pair_user_child_exit_return:
    movq $1,TP_CHILD_AFTER_EXIT
task_pair_user_fail:
    movq $1,TP_USER_FAILURE
1:
    pause
    jmp 1b
pit_cpl3_user_end:

.section .rodata.boot,"a",@progbits
.balign 8
task_pair_config:
    .quad 0x3130435054414948,1,1,1,2,1
    .quad pml4,pit_cpl3_b_root,PC3_A_STACK,PC3_B_STACK
    .quad 0x400000,0x400000+(pit_cpl3_user_b-pit_cpl3_user_a)
    .quad 0x600000,TP_STATUS,0x400000,0x600000
    /* Supplied coherent aggregates; these are not measured scheduler samples. */
    .quad 1,12,7000000001,8000000002,41,17,3,19,23,29,31
    .quad 1,12,2345678901,1000002999,37,13,2,5,7,11,17
task_pair_config_end:
.balign 16
task_pair_initial_frames:
    .zero 120
    .quad 0x400000,0x33,0x202,PC3_A_STACK,0x3b
    .zero 120
    .quad 0x400000+(pit_cpl3_user_b-pit_cpl3_user_a),0x33,0x202,PC3_B_STACK,0x3b
task_pair_initial_frames_end:
task_pair_pass: .asciz "HIA TASK PAIR RUSAGE NORMAL EXIT WAIT PASS\r\n"
task_pair_fail: .asciz "HIA TASK PAIR RUSAGE NORMAL EXIT WAIT FAIL\r\n"
task_pair_unexpected: .asciz "HIA TASK PAIR UNEXPECTED ENTRY FAIL\r\n"
pit_cpl3_bad_root_policy: .asciz "HIA TASK PAIR ROOT POLICY FAIL\r\n"
pit_cpl3_bad_root: .asciz "HIA TASK PAIR ROOT FAIL\r\n"
pit_cpl3_bad_backing: .asciz "HIA TASK PAIR BACKING FAIL\r\n"
pit_cpl3_bad_private: .asciz "HIA TASK PAIR PRIVATE MAPPING FAIL\r\n"
.section .bss.boot,"aw",@nobits
.balign 16
task_pair_authority: .skip 8632
task_pair_authority_end:
.balign 16
task_pair_boot_guard: .skip 16
task_pair_boot_bottom: .skip 65536
task_pair_boot_top:
.balign 16
task_pair_fault_bottom: .skip 16384
task_pair_fault_top:
.balign 16
task_pair_syscall_bottom: .skip 262144
task_pair_syscall_top:
.balign 16
task_pair_irq_bottom: .skip 262144
task_pair_irq_top:
.balign 16
task_pair_user_rsp: .skip 8
task_pair_live_gdtr: .skip 16
task_pair_timer_armed: .skip 8
task_pair_init_calls: .skip 8
task_pair_syscall_calls: .skip 8
task_pair_pit_calls: .skip 8
task_pair_iret_count: .skip 8
task_pair_trace_count: .skip 8
task_pair_current_trace: .skip 8
task_pair_completed: .skip 8
task_pair_failed_count: .skip 8
task_pair_unexpected_count: .skip 8
.balign 16
task_pair_trace: .skip TP_TRACE_BYTES*TP_TRACE_LIMIT
task_pair_trace_end:
.balign 4096
pit_cpl3_b_root: .skip 4096
pit_cpl3_b_pdpt: .skip 4096
pit_cpl3_b_pd: .skip 4096
