/* Terminal v5: native restore-frame control-flow handoff only.
 * All old task storage and both CALL-return records remain allocated. */
/* Terminal v4: native SIDT admission guards original native detach.
 * Older annotations describe retained parent scopes. */
/* Terminal v3: source quiesce and route detachment now execute HIA.
 * Retained parent annotations describe earlier scopes. Stack pivot
 * and observations remain fixture transport; no default changes. */
/* Integrated HIA terminal release v2: whole native quiet -> f21. */
/* ADDITIVE TERMINAL FIXTURE, version 1.
 * The retained parent below remains independently qualified only
 * for its own scope. This candidate adds a nonreturning task-to-
 * control-stack terminal path after eight real IRQ handoffs.
 * All owner and return code is supplied by whole HIA objects.
 * Timer masking, stack transport and observation are explicit
 * assembly fixture code; no production default is changed. */
/* ISOLATED SOURCE CANDIDATE: HIA current-frame check and owner handoff.
 * Complete caller parent: d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5.
 * HIA f27 checks numeric geometry before its CAS-based frame observations.
 * HIA f26 alone owns actual slot selection/read and owner mutation.
 * The two HIA entries are called separately; f26 retains its four-frame bound.
 * This current-frame predicate is not physical ownership or IRQ provenance.
 * Exact held3 remains owned through callback RET/IRET and later real IRQs.
 * No release, default path, execution hook or subject execution is added. */
#if defined(HIA_TEST_ACTIVE_CAS_NOP) || defined(HIA_TEST_ACTIVE_DST_BUSY) || defined(HIA_TEST_ACTIVE_NO_PARK) || defined(HIA_TEST_BAD_BASE) || defined(HIA_TEST_COMPOSE_PIT_START_NOP) || defined(HIA_TEST_COUNT_NOP) || defined(HIA_TEST_DISPATCH_CAS_NOP) || defined(HIA_TEST_DIV_NOP) || defined(HIA_TEST_FRAME_GPR_MUTANT) || defined(HIA_TEST_FRAME_IRET_NOP) || defined(HIA_TEST_FRAME_TRAP_DELTA) || defined(HIA_TEST_INVALID_ONLY) || defined(HIA_TEST_IRQ_IRET_NOP) || defined(HIA_TEST_IRQ_SAVE_MUTANT) || defined(HIA_TEST_IRQ_TRAP_DELTA) || defined(HIA_TEST_LONG_PERIOD) || defined(HIA_TEST_OWNER_GENERATION_REPLAY) || defined(HIA_TEST_PARK_CAS_NOP) || defined(HIA_TEST_PERIODIC_COUNT_NOP) || defined(HIA_TEST_STALE) || defined(HIA_TEST_STOP_COUNT_NOP) || defined(HIA_TEST_SWITCH_CAS_NOP) || defined(HIA_TEST_TX_CONSUME_NOP) || defined(HIA_TEST_TX_MISSING) || defined(HIA_TEST_TX_PARK_NOP) || defined(HIA_TEST_UNPARK_CAS_NOP)
#error "This independent candidate has no legacy mutation/test profiles."
#endif
.set MB_MAGIC,0x1badb002
.set MB_FLAGS,3
.set APIC,0xfee00000
.set VEC,0x51
.set VBIT,0x20000
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC,MB_FLAGS,-(MB_MAGIC+MB_FLAGS)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack32_top,%esp
    xorl %eax,%eax
    movl $pml4,%edi
    movl $4096,%ecx
    rep stosl
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd0,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd3,%eax
    orl $3,%eax
    movl %eax,pdpt+3*8
    movl $pd0,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* PCD/PWT UC, 2 MiB identity-mapped APIC aperture, supervisor only. */
    movl $0xfee0009b,pd3+503*8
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
fail32:
    movl $0x12,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack64_top(%rip),%rsp
    movl $27,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,saved_apic_msr(%rip)
    movq %rax,%rcx
    andq $0xc00,%rcx
    cmpq $0x800,%rcx
    jne abort
    andq $-4096,%rax
    movabsq $APIC,%r12
    cmpq %r12,%rax
    jne abort
    inb $0x21,%al
    movb %al,old_pic1(%rip)
    inb $0xa1,%al
    movb %al,old_pic2(%rip)
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    leaq owner_v7_slab(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000100,%ecx
    wrmsr
    movl $0xc0000101,%ecx
    wrmsr
    leaq owner_v7_boot_stack_top(%rip),%rsp
    xorq %rbp,%rbp
    movabsq $0x123456780badcafe,%rax
    movq %rax,owner_v7_boot_stack(%rip)
    movq %rax,owner_v7_control_stack(%rip)
    movabsq $0x87654321c001d00d,%rax
    movq %rax,owner_v7_boot_stack_top(%rip)
    movq %rax,owner_v7_control_stack_top(%rip)
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_initial_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    jmp owner_v7_bootstrap_call
.global owner_v7_bootstrap_call,owner_v7_bootstrap_return
owner_v7_bootstrap_call:
    call hia_owner_pool_bootstrap_v7
owner_v7_bootstrap_return:
    movq %rax,owner_v7_bootstrap_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_bootstrap_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    jmp owner_v7_bootstrap_again_call
.global owner_v7_bootstrap_again_call,owner_v7_bootstrap_again_return
owner_v7_bootstrap_again_call:
    call hia_owner_pool_bootstrap_v7
owner_v7_bootstrap_again_return:
    movq %rax,owner_v7_bootstrap_again_result(%rip)
    cmpq $1,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_bootstrap_again_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+0(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_0_call
.global owner_v7_claim_0_call,owner_v7_claim_0_return
owner_v7_claim_0_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_0_return:
    movq %rax,owner_v7_claim_0_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_0_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+4096(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_1_call
.global owner_v7_claim_1_call,owner_v7_claim_1_return
owner_v7_claim_1_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_1_return:
    movq %rax,owner_v7_claim_1_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_1_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+8192(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_2_call
.global owner_v7_claim_2_call,owner_v7_claim_2_return
owner_v7_claim_2_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_2_return:
    movq %rax,owner_v7_claim_2_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_2_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+12288(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_3_call
.global owner_v7_claim_3_call,owner_v7_claim_3_return
owner_v7_claim_3_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_3_return:
    movq %rax,owner_v7_claim_3_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_3_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+16384(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_4_call
.global owner_v7_claim_4_call,owner_v7_claim_4_return
owner_v7_claim_4_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_4_return:
    movq %rax,owner_v7_claim_4_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_4_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+20480(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_5_call
.global owner_v7_claim_5_call,owner_v7_claim_5_return
owner_v7_claim_5_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_5_return:
    movq %rax,owner_v7_claim_5_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_5_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+24576(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_6_call
.global owner_v7_claim_6_call,owner_v7_claim_6_return
owner_v7_claim_6_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_6_return:
    movq %rax,owner_v7_claim_6_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_6_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+28672(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_7_call
.global owner_v7_claim_7_call,owner_v7_claim_7_return
owner_v7_claim_7_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_7_return:
    movq %rax,owner_v7_claim_7_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_7_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+32768(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_8_call
.global owner_v7_claim_8_call,owner_v7_claim_8_return
owner_v7_claim_8_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_8_return:
    movq %rax,owner_v7_claim_8_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_8_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+36864(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_9_call
.global owner_v7_claim_9_call,owner_v7_claim_9_return
owner_v7_claim_9_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_9_return:
    movq %rax,owner_v7_claim_9_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_9_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_claim_again_call
.global owner_v7_claim_again_call,owner_v7_claim_again_return
owner_v7_claim_again_call:
    call hia_owner_page_recycle_v7
owner_v7_claim_again_return:
    movq %rax,owner_v7_claim_again_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_claim_again_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    jmp owner_v7_boot_done
.global owner_v7_boot_done
owner_v7_boot_done:
    leaq stack64_top(%rip),%rsp
    movl 0xf0(%r12),%eax
    movl %eax,old_svr(%rip)
    movl 0x80(%r12),%eax
    movl %eax,old_tpr(%rip)
    movl $0x1ff,0xf0(%r12)
    movl $0,0x80(%r12)
    leaq hia_irq_entry(%rip),%rax
    leaq idt+VEC*16(%rip),%rdi
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    shrq $16,%rax
    movw %ax,6(%rdi)
    shrq $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    leaq frame_ud_handler(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    shrq $16,%rax
    movw %ax,6(%rdi)
    shrq $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    lidt idt_ptr(%rip)
    /* Caller-owned BSP descriptor; only the raw native gate reads it. */
    movl $0xc0000101,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,saved_gs_base(%rip)
    leaq irq_dispatch(%rip),%rax
    movq %rax,irq_dispatch_slot(%rip)
    leaq irq_dispatch_slot(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr

    /* Preserve a genuinely stopped, masked original timer. */
    movl 0x320(%r12),%eax
    movl %eax,old_timer_lvt(%rip)
    testl $0x10000,%eax
    jz abort
    movl 0x3e0(%r12),%eax
    movl %eax,old_timer_div(%rip)
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    movl $0x10051,0x320(%r12)
    movl $0,0x3e0(%r12)
    cmpl $0x10051,0x320(%r12)
    jne abort
    cmpl $0,0x3e0(%r12)
    jne abort
    testl $VBIT,0x220(%r12)
    jnz abort
    testl $VBIT,0x120(%r12)
    jnz abort

    inb $0x61,%al
    movb %al,saved_port61(%rip)
    andb $0xfc,%al
    outb %al,$0x61
    /* Invalid combined window budget must reject before changing gate. */
    movl $60000,%edi
    xorl %esi,%esi
    call f11
    cmpq $6,%rax
    jne abort
    inb $0x61,%al
    testb $3,%al
    jnz abort
#ifndef HIA_TEST_COMPOSE_PIT_START_NOP
    /* Exhaustion after starting must actually stop, not leave a running gate. */
    movl $60000,%edi
    movl $1,%esi
    call f11
    cmpq $12,%rax
    jne abort
    inb $0x61,%al
    testb $3,%al
    jnz abort
#endif
    movl $12000,%r15d
    call sample
#if defined(HIA_TEST_DIV_NOP) || defined(HIA_TEST_COUNT_NOP) || defined(HIA_TEST_BAD_BASE) || defined(HIA_TEST_STALE) || defined(HIA_TEST_STOP_COUNT_NOP) || defined(HIA_TEST_COMPOSE_PIT_START_NOP)
    jmp done
#endif
    movl %eax,short_native(%rip)
    movl %edx,short_reference(%rip)
    movl $24000,%r15d
    call sample
    movl %eax,long_native(%rip)
    movl %edx,long_reference(%rip)
    /* For two independent PIT windows, doubled time implies comparable rate.
     * Accept a wide bounded ratio [1.5,2.5], with integer arithmetic. */
    movl short_reference(%rip),%eax
    movl long_reference(%rip),%edx
    leaq (%rax,%rax,2),%rcx
    addq %rdx,%rdx
    cmpq %rcx,%rdx
    jb abort
    leaq (%rax,%rax,4),%rcx
    cmpq %rcx,%rdx
    ja abort
    /* Independent integer oracle, widened before arithmetic. HIA f3
     * computes the same period internally from the actual native samples. */
#ifdef HIA_TEST_LONG_PERIOD
    movl $24000,requested_ticks(%rip)
#else
    movl $12000,requested_ticks(%rip)
#endif
    movl short_native(%rip),%eax
    movl long_native(%rip),%edx
    leaq (%rdx,%rax,2),%rax
#ifdef HIA_TEST_LONG_PERIOD
    incq %rax
    shrq $1,%rax
#else
    addq $2,%rax
    shrq $2,%rax
#endif
    cmpq $1024,%rax
    jb abort
    cmpq $0x7fffffff,%rax
    ja abort
    movl %eax,expected_count(%rip)
    movl short_native(%rip),%edi
    movl long_native(%rip),%esi
    movl requested_ticks(%rip),%edx
    call f2
    cmpl expected_count(%rip),%eax
    jne abort
    /* Invalid calibration and unsupported period must have no writes. */
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    xorl %edx,%edx
    movl long_native(%rip),%ecx
    movl requested_ticks(%rip),%r8d
    call f3
    testq %rax,%rax
    jnz abort
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    movl short_native(%rip),%edx
    movl long_native(%rip),%ecx
    movl $11999,%r8d
    call f3
    testq %rax,%rax
    jnz abort
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    cmpl $0x10051,0x320(%r12)
    jne abort
    cmpl $0,0x3e0(%r12)
    jne abort
#ifdef HIA_TEST_INVALID_ONLY
    movb $'B',%bl
    jmp done
#endif
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    movl short_native(%rip),%edx
    movl long_native(%rip),%ecx
    movl requested_ticks(%rip),%r8d
    call f3
#ifdef HIA_TEST_PERIODIC_COUNT_NOP
    cmpq $15,%rax
    jne abort
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    cmpl $0x20051,0x320(%r12)
    jne abort
    cmpl $3,0x3e0(%r12)
    jne abort
    cmpq $0,interrupt_count(%rip)
    jne abort
    movb $'N',%bl
    jmp done
#else
    movl expected_count(%rip),%ecx
    cmpq %rcx,%rax
    jne abort
    cmpl %ecx,0x380(%r12)
    jne abort
    cmpl $3,0x3e0(%r12)
    jne abort
    cmpl $0x20051,0x320(%r12)
    jne abort
    /* Outside ISR the native tick must reject without writing. */
    leaq native_ticks(%rip),%rdi
    xorq %rsi,%rsi
    movq saved_apic_msr(%rip),%rdx
    call f12
    cmpq $11,%rax
    jne abort
    cmpq $0,native_ticks(%rip)
    jne abort
    movq $0x11223344,tick_guard_lo(%rip)
    movq $0x55667788,tick_guard_hi(%rip)

#endif
    /* Independent observer bridge: actual two kernel stack contexts. */
    leaq schedule_word(%rip),%rdi
    movl $2,%esi
    movq saved_apic_msr(%rip),%rdx
    call f13
    cmpq $11,%rax
    jne abort
    cmpq $0,schedule_word(%rip)
    jne abort
    movq $0x76543210,schedule_guard_lo(%rip)
    movq $0x11223344,schedule_guard_hi(%rip)
    /* Preserve the supervisor's continuation in a separate synthetic frame. */
    movq %rsp,resume_rsp(%rip)
    leaq resume_frame(%rip),%rdi
    leaq task_done(%rip),%rax
    movq %rax,120(%rdi)
    movq $0x18,128(%rdi)
    movq $2,136(%rdi)
    movq %rsp,144(%rdi)
    movq $0x10,152(%rdi)
    leaq task0_stack_top-160(%rip),%rdi
    movq $1048577,112(%rdi)
    movq $1048850,104(%rdi)
    movq $1049123,96(%rdi)
    movq $1049396,88(%rdi)
    movq $1049669,80(%rdi)
    movq $1049942,72(%rdi)
    movq $1050215,64(%rdi)
    movq $1050488,56(%rdi)
    movq $1050761,48(%rdi)
    movq $1051034,40(%rdi)
    movq $1051307,32(%rdi)
    movq $1051580,24(%rdi)
    movq $1051853,16(%rdi)
    movq $1052126,8(%rdi)
    movq $1052399,0(%rdi)
    leaq task0_loop(%rip),%rax
    movq %rax,120(%rdi)
    movq $0x18,128(%rdi)
    movq $0x202,136(%rdi)
    leaq task0_stack_top(%rip),%rax
    movq %rax,144(%rdi)
    movq $0x10,152(%rdi)
    movq %rdi,task0_frame(%rip)
    movq $0x12345678,task0_stack(%rip)
    movq $0x23456789,task0_stack_top(%rip)
    leaq task1_stack_top-160(%rip),%rdi
    movq $2097153,112(%rdi)
    movq $2097426,104(%rdi)
    movq $2097699,96(%rdi)
    movq $2097972,88(%rdi)
    movq $2098245,80(%rdi)
    movq $2098518,72(%rdi)
    movq $2098791,64(%rdi)
    movq $2099064,56(%rdi)
    movq $2099337,48(%rdi)
    movq $2099610,40(%rdi)
    movq $2099883,32(%rdi)
    movq $2100156,24(%rdi)
    movq $2100429,16(%rdi)
    movq $2100702,8(%rdi)
    movq $2100975,0(%rdi)
    leaq task1_loop(%rip),%rax
    movq %rax,120(%rdi)
    movq $0x18,128(%rdi)
    movq $0x202,136(%rdi)
    leaq task1_stack_top(%rip),%rax
    movq %rax,144(%rdi)
    movq $0x10,152(%rdi)
    movq %rdi,task1_frame(%rip)
    movq $0x12345678,task1_stack(%rip)
    movq $0x23456789,task1_stack_top(%rip)

    /* Boot-owned initialization, before initial IRET. Never reset R or E.
     * .bss zero fill is a loader precondition; f19 checks every R/E word.
     * task0 is the running context; task1 has its fully initialized frame. */
    cmpq $0,owner_lease_phase(%rip)
    jne owner_lease_quarantine
    cmpq $0,owner_lease_free_expected(%rip)
    jne owner_lease_quarantine
    cmpq $0,owner_lease_held(%rip)
    jne owner_lease_quarantine
    movq $0,task0_frame(%rip)
    movq $0x31415926,owner_registration_guard_lo(%rip)
    movq $0x27182818,owner_registration_guard_hi(%rip)
    movq $0x16180339,owner_epoch_guard_lo(%rip)
    movq $0x14142135,owner_epoch_guard_hi(%rip)
    leaq owner_registration(%rip),%rdi
    leaq owner_epoch(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    leaq task1_stack_top(%rip),%r8
    call hia_owner_lease_initialize
    movq %rax,owner_lease_last_result(%rip)
    cmpq $2,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_free_expected(%rip)
    movq $1,owner_lease_phase(%rip)
    /* f19 may clobber caller-saved registers. Recompute the real frame. */
    leaq task0_stack_top-160(%rip),%rdi
    movq $0x5555,%r15
    call hia_restore_frame
    jmp owner_lease_quarantine
task0_loop:
    cmpq $1048577,%rax
    jne abort
    cmpq $1048850,%rbx
    jne abort
    cmpq $1049123,%rcx
    jne abort
    cmpq $1049396,%rdx
    jne abort
    cmpq $1049669,%rsi
    jne abort
    cmpq $1049942,%rdi
    jne abort
    cmpq $1050215,%rbp
    jne abort
    cmpq $1050488,%r8
    jne abort
    cmpq $1050761,%r9
    jne abort
    cmpq $1051034,%r10
    jne abort
    cmpq $1051307,%r11
    jne abort
    cmpq $1051580,%r12
    jne abort
    cmpq $1051853,%r13
    jne abort
    cmpq $1052126,%r14
    jne abort
    cmpq $1052399,%r15
    jne frame_r15_mismatch
    cmpq $task0_stack_top,%rsp
    jne abort
    incq task0_progress(%rip)
    cmpq $0,owner_terminal_requested(%rip)
    jne owner_terminal_task0
    jmp task0_loop
task0_end:
task1_loop:
    cmpq $2097153,%rax
    jne abort
    cmpq $2097426,%rbx
    jne abort
    cmpq $2097699,%rcx
    jne abort
    cmpq $2097972,%rdx
    jne abort
    cmpq $2098245,%rsi
    jne abort
    cmpq $2098518,%rdi
    jne abort
    cmpq $2098791,%rbp
    jne abort
    cmpq $2099064,%r8
    jne abort
    cmpq $2099337,%r9
    jne abort
    cmpq $2099610,%r10
    jne abort
    cmpq $2099883,%r11
    jne abort
    cmpq $2100156,%r12
    jne abort
    cmpq $2100429,%r13
    jne abort
    cmpq $2100702,%r14
    jne abort
    cmpq $2100975,%r15
    jne abort
    cmpq $task1_stack_top,%rsp
    jne abort
    incq task1_progress(%rip)
    cmpq $0,owner_terminal_requested(%rip)
    jne owner_terminal_task1
    jmp task1_loop
task1_end:

task_done:
    /* A supervisor continuation is not a terminal-completion witness. */
    jmp owner_lease_quarantine
done:
    movb saved_port61(%rip),%al
    outb %al,$0x61
    jmp verify_local
pit_window:
    subq $8,%rsp
    movl $60000,%edi
    movl $0x40000000,%esi
    sti
    call f11
    cli
    testq %rax,%rax
    jnz abort
    inb $0x61,%al
    testb $3,%al
    jnz abort
    addq $8,%rsp
    ret
sample:
    /* Native PIT prepare before APIC arm; raw APIC reads remain independent. */
    subq $8,%rsp
    movl %r15d,%edi
    call f7
    addq $8,%rsp
    testq %rax,%rax
    jnz abort
    inb $0x61,%al
    testb $0x23,%al
    jnz abort
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    movl $0x10051,%edx
    xorl %ecx,%ecx
#ifdef HIA_TEST_BAD_BASE
    incq %rdi
#elif defined(HIA_TEST_STALE)
    xorq $0x100,%rsi
#endif
    subq $8,%rsp
    call f0
    addq $8,%rsp
#if defined(HIA_TEST_BAD_BASE) || defined(HIA_TEST_STALE) || defined(HIA_TEST_DIV_NOP) || defined(HIA_TEST_COUNT_NOP)
#ifdef HIA_TEST_BAD_BASE
    cmpq $6,%rax
    movb $'B',%bl
#elif defined(HIA_TEST_STALE)
    cmpq $9,%rax
    movb $'S',%bl
#elif defined(HIA_TEST_DIV_NOP)
    cmpq $13,%rax
    movb $'V',%bl
#else
    cmpq $15,%rax
    movb $'N',%bl
#endif
    jne abort
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
#if defined(HIA_TEST_COUNT_NOP)
    cmpl $3,0x3e0(%r12)
#else
    cmpl $0,0x3e0(%r12)
#endif
    jne abort
    ret
#else
    testq %rax,%rax
    jnz abort
    cmpl $3,0x3e0(%r12)
    jne abort
    cmpl $0x10051,0x320(%r12)
    jne abort
    cmpl $-1,0x380(%r12)
    jne abort
    movl 0x390(%r12),%r13d
    testl %r13d,%r13d
    jz abort
    subq $8,%rsp
    call f8
    addq $8,%rsp
#ifdef HIA_TEST_COMPOSE_PIT_START_NOP
    cmpq $10,%rax
    jne abort
    inb $0x61,%al
    testb $3,%al
    jnz abort
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    subq $8,%rsp
    call f1
    addq $8,%rsp
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    movb $'G',%bl
    ret
#endif
    testq %rax,%rax
    jnz abort
    movl $0x40000000,%edi
    subq $8,%rsp
    call f9
    addq $8,%rsp
    testq %rax,%rax
    jnz abort
    movl 0x390(%r12),%r14d
    inb $0x61,%al
    andb $0x23,%al
    cmpb $0x21,%al
    jne abort
    subq $8,%rsp
    call f10
    addq $8,%rsp
    testq %rax,%rax
    jnz abort
    inb $0x61,%al
    testb $3,%al
    jnz abort
    testl %r14d,%r14d
    jz abort
    cmpl %r13d,%r14d
    jae abort
    /* Stop/sample rejects a stale MSR without changing initial count. */
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    xorq $0x100,%rsi
    subq $8,%rsp
    call f1
    addq $8,%rsp
    testl %eax,%eax
    jnz abort
    cmpl $-1,0x380(%r12)
    jne abort
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    subq $8,%rsp
    call f1
    addq $8,%rsp
#ifdef HIA_TEST_STOP_COUNT_NOP
    testl %eax,%eax
    jnz abort
    cmpl $-1,0x380(%r12)
    jne abort
    movl $0,0x380(%r12)
    movb $'Y',%bl
    ret
#else
    testl %eax,%eax
    jz abort
    cmpl $0,0x380(%r12)
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    /* Native elapsed >= independently sampled total, and overhead <= 25%.
     * The second comparison uses only the actual PIT-window difference. */
    movl $-1,%edx
    subl %r14d,%edx
    cmpl %edx,%eax
    jb abort
    movl %r13d,%edx
    subl %r14d,%edx
    movl %edx,%ecx
    shrl $2,%ecx
    addl %edx,%ecx
    cmpl %ecx,%eax
    ja abort
    movl $0,0x3e0(%r12)
    ret
#endif
#endif
print_hex:
    movl %eax,%ecx
    movl $8,%r8d
    movw $0xe9,%dx
hex_loop:
    roll $4,%ecx
    movl %ecx,%eax
    andb $15,%al
    addb $'0',%al
    cmpb $'9',%al
    jbe hex_emit
    addb $7,%al
hex_emit:
    outb %al,%dx
    decl %r8d
    jnz hex_loop
    ret
verify_local:
    testl $VBIT,0x220(%r12)
    jnz abort
    testl $VBIT,0x120(%r12)
    jnz abort
    /* Independent teardown; no HIA teardown claimed. */
    movl $0x10051,0x320(%r12)
    movl $0,0x380(%r12)
    movl old_timer_div(%rip),%eax
    movl %eax,0x3e0(%r12)
    cmpl 0x3e0(%r12),%eax
    jne abort
    movl old_timer_lvt(%rip),%eax
    movl %eax,0x320(%r12)
    cmpl 0x320(%r12),%eax
    jne abort
    cmpl $0,0x390(%r12)
    jne abort
    cmpq $0,handler_bad(%rip)
    jne abort
#if defined(HIA_TEST_INVALID_ONLY) || defined(HIA_TEST_PERIODIC_COUNT_NOP) || defined(HIA_TEST_COMPOSE_PIT_START_NOP)
    cmpq $0,interrupt_count(%rip)
    jne abort
#else
    cmpq $0,window_irqs(%rip)
    je abort
#endif
    jmp restore
restore:
    movq saved_gs_base(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    movl $0xc0000101,%ecx
    wrmsr
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    cmpq saved_gs_base(%rip),%rax
    jne abort
    movl old_tpr(%rip),%eax
    movl %eax,0x80(%r12)
    cmpl 0x80(%r12),%eax
    jne abort
    movl old_svr(%rip),%eax
    movl %eax,0xf0(%r12)
    cmpl 0xf0(%r12),%eax
    jne abort
    movb old_pic1(%rip),%al
    outb %al,$0x21
    movb old_pic2(%rip),%al
    outb %al,$0xa1
    movl $27,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    cmpq saved_apic_msr(%rip),%rax
    jne abort
    movl $0x10,%eax
    cmpb $'P',%bl
    je finish
    movl $0x11,%eax
    jmp finish

/* Ordinary SysV frame-dispatch callback. The IDT points directly to
 * hia_irq_entry; all original GPR capture and IRETQ are native HIA.
 * These three pushes preserve the callback's own callee-saved ABI. */
.balign 16
irq_dispatch:
    pushq %rbp
    pushq %r12
    pushq %r13
    movq %rdi,%rbp
    movabsq $APIC,%r12
    /* Only this unchanged raw gate supplies RDI. The bootstrap free2
     * latch is retained as provenance, never used to acquire again. */
    cmpq $2,owner_lease_free_expected(%rip)
    jne owner_lease_quarantine
    testl $VBIT,0x120(%r12)
    jz owner_lease_quarantine
    testl $0x10000,0x320(%r12)
    jnz owner_lease_quarantine
    movl 0x20(%r12),%eax
    testl $0xff000000,%eax
    jnz owner_lease_quarantine
    cmpq $1,owner_lease_phase(%rip)
    je owner_lease_initial_acquire
    cmpq $3,owner_lease_phase(%rip)
    jne owner_lease_quarantine
    jmp owner_lease_observe_next_irq

owner_lease_initial_acquire:
    leaq owner_registration(%rip),%rdi
    movq owner_lease_free_expected(%rip),%rsi
    xorl %edx,%edx
    call hia_owner_lease_step
    movq %rax,owner_lease_last_result(%rip)
    cmpq $3,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_held(%rip)
    jmp owner_lease_enter_held

owner_lease_observe_next_irq:
    /* This branch never calls f21, releases, or exposes an even epoch.
     * Actual ordinary IRQ admission after IRET is the external CPU
     * semantics used here; matching arbitrary memory is not that event. */
    cmpq $3,owner_lease_held(%rip)
    jne owner_lease_quarantine
    cmpq $3,owner_epoch(%rip)
    jne owner_lease_quarantine
    cmpq $0x31415926,owner_registration_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x27182818,owner_registration_guard_hi(%rip)
    jne owner_lease_quarantine
    cmpq $0x16180339,owner_epoch_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x14142135,owner_epoch_guard_hi(%rip)
    jne owner_lease_quarantine
    /* Prior nonzero f26 return admitted prior <= U64_MAX-2. Adding one
     * cannot wrap. U64_MAX-1 is observed but the next f26 returns zero. */
    movq owner_lease_prior(%rip),%rax
    movabsq $18446744073709551613,%rdx
    cmpq %rdx,%rax
    ja owner_lease_quarantine
    addq $1,%rax
    cmpq %rax,active_task(%rip)
    jne owner_lease_quarantine
    movq owner_lease_selected_frame(%rip),%rax
    cmpq %rax,%rbp
    jne owner_lease_quarantine
    /* A real next capture can overwrite the consumed selected frame.
     * Check addresses/slots, never compare that frame to old saved bytes. */
    testq $1,owner_lease_prior(%rip)
    jnz owner_lease_observe_selected0
    leaq task1_frame(%rip),%rax
    cmpq %rax,owner_lease_selected_cell(%rip)
    jne owner_lease_quarantine
    cmpq $0,task1_frame(%rip)
    jne owner_lease_quarantine
    leaq task0_stack_top-160(%rip),%rax
    cmpq %rax,task0_frame(%rip)
    jne owner_lease_quarantine
    jmp owner_lease_enter_held

owner_lease_observe_selected0:
    leaq task0_frame(%rip),%rax
    cmpq %rax,owner_lease_selected_cell(%rip)
    jne owner_lease_quarantine
    cmpq $0,task0_frame(%rip)
    jne owner_lease_quarantine
    leaq task1_stack_top-160(%rip),%rax
    cmpq %rax,task1_frame(%rip)
    jne owner_lease_quarantine

owner_lease_enter_held:
    /* The separate f27 data predicate below still precedes the f26 call.
     * Phase2 is not a stored IRET-completion or physical-ownership proof. */
    movq $2,owner_lease_phase(%rip)
    incq interrupt_count(%rip)
    movq active_task(%rip),%rax
    movq %rax,owner_lease_prior(%rip)
    /* Pass actual boot-owned label addresses and the full current pointer.
     * f27 requires RW mapping for its same-value CAS observations. */
    testq $1,owner_lease_prior(%rip)
    jnz current_frame_task1
    leaq task0_stack_top(%rip),%rsi
    leaq task0_loop(%rip),%rdx
    leaq task0_end(%rip),%rcx
    xorq %r8,%r8
    jmp current_frame_check
current_frame_task1:
    leaq task1_stack_top(%rip),%rsi
    leaq task1_loop(%rip),%rdx
    leaq task1_end(%rip),%rcx
    movq $1,%r8
current_frame_check:
    movq %rbp,%rdi
    call hia_owner_current_frame
    cmpq $1,%rax
    jne owner_lease_quarantine
capture_checked:
    incq captured_frames(%rip)
    /* Diagnostic only: old parity determines the selected slot's address.
     * No slot is dereferenced here; f26 performs the real f4 selection/read. */
    leaq task1_frame(%rip),%rax
    testq $1,owner_lease_prior(%rip)
    jz owner_lease_diagnostic_cell
    leaq task0_frame(%rip),%rax
owner_lease_diagnostic_cell:
    movq %rax,owner_lease_selected_cell(%rip)
    leaq owner_registration(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    movq owner_lease_held(%rip),%rdx
    movq %rbp,%rcx
    call hia_owner_lease_select_mutate
    movq %rax,owner_lease_last_result(%rip)
    movq %rax,owner_lease_selected_frame(%rip)
    testq %rax,%rax
    jz owner_lease_quarantine
    movq %rax,%r13
    /* Zero may follow partial mutation or successful owner publication.
     * Never infer internal f25 status, untouched state, retry or release.
     * Only a nonzero saved physical frame reaches postchecks/EOI/PENDING. */
    cmpq $0x31415926,owner_registration_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x27182818,owner_registration_guard_hi(%rip)
    jne owner_lease_quarantine
    cmpq $0x16180339,owner_epoch_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x14142135,owner_epoch_guard_hi(%rip)
    jne owner_lease_quarantine
    movq owner_lease_held(%rip),%rax
    cmpq %rax,owner_epoch(%rip)
    jne owner_lease_quarantine
    incq actual_switches(%rip)
    incq native_owner_publications(%rip)
    /* PENDING is only a local handoff latch. A later real timer entry
     * must pass the deferred observer and all current-task checks.
     * A trap, stale tuple, partial mutation or bad phase quarantines. */
    movq $3,owner_lease_phase(%rip)
    cmpq $8,actual_switches(%rip)
    jb owner_terminal_continue_irq
    jne owner_lease_quarantine
    /* Guarded HIA source quiesce; this fixture observes hardware. */
    leaq owner_terminal_v3_context_before(%rip),%rdi
    call owner_terminal_observe_context
    movl 0x3e0(%r12),%eax
    movq %rax,owner_terminal_v3_divisor_before(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_irq_epoch_before(%rip)
    movl expected_count(%rip),%edi
    addq $1,%rdi
    movq %rdi,owner_terminal_v3_quiesce_refuse_argument(%rip)
.global owner_terminal_v3_quiesce_refuse_call,owner_terminal_v3_quiesce_refuse_return
owner_terminal_v3_quiesce_refuse_call:
    call hia_owner_terminal_quiesce_v3
owner_terminal_v3_quiesce_refuse_return:
    movq %rax,owner_terminal_v3_quiesce_refuse_result(%rip)
    cmpq $1,%rax
    jne owner_lease_quarantine
    leaq owner_terminal_v3_context_refused(%rip),%rdi
    call owner_terminal_observe_context
    movl 0x3e0(%r12),%eax
    movq %rax,owner_terminal_v3_divisor_refused(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_irq_epoch_refused(%rip)
    movl expected_count(%rip),%edi
    movq %rdi,owner_terminal_v3_quiesce_argument(%rip)
.global owner_terminal_v3_quiesce_call,owner_terminal_v3_quiesce_return
owner_terminal_v3_quiesce_call:
    call hia_owner_terminal_quiesce_v3
owner_terminal_v3_quiesce_return:
    movq %rax,owner_terminal_v3_quiesce_result(%rip)
    cmpq $0,%rax
    jne owner_lease_quarantine
    leaq owner_terminal_v3_context_stopped(%rip),%rdi
    call owner_terminal_observe_context
    movl 0x3e0(%r12),%eax
    movq %rax,owner_terminal_v3_divisor_stopped(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_irq_epoch_stopped(%rip)
    movq $1,owner_terminal_requested(%rip)
owner_terminal_continue_irq:
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    call f4
    movq %rax,eoi_status(%rip)
    testq %rax,%rax
    jnz owner_lease_quarantine
    testl $VBIT,0x120(%r12)
    jnz owner_lease_quarantine
    movq owner_lease_held(%rip),%rax
    cmpq %rax,owner_epoch(%rip)
    jne owner_lease_quarantine
    /* Kernel CS24/SS16 checks, fifteen POPs and IRET are still downstream.
     * Exact held3 remains owned by this BSP caller through that lifetime.
     * No release or reclamation is authorized by this return. */
    movq %r13,%rax
    popq %r13
    popq %r12
    popq %rbp
    ret
owner_lease_quarantine:
    movq owner_lease_phase(%rip),%rax
    movq %rax,owner_lease_failure_phase(%rip)
    movq $4,owner_lease_phase(%rip)
    cli
owner_lease_quarantine_halt:
    hlt
    jmp owner_lease_quarantine_halt
frame_ud_handler:
#ifdef HIA_TEST_IRQ_IRET_NOP
    leaq hia_irq_entry(%rip),%rax
    addq $HIA_TEST_IRQ_TRAP_DELTA,%rax
    cmpq %rax,(%rsp)
    jne abort
    cmpq $0x18,8(%rsp)
    jne abort
    cmpq $1,interrupt_count(%rip)
    jne abort
    cmpq $1,captured_frames(%rip)
    jne abort
    cmpq $1,native_ticks(%rip)
    jne abort
    cmpq $0,actual_switches(%rip)
    jne abort
    movb $'I',%bl
    movl $0x11,%eax
    jmp finish
#elif defined(HIA_TEST_FRAME_IRET_NOP)
    leaq hia_restore_frame(%rip),%rax
    addq $HIA_TEST_FRAME_TRAP_DELTA,%rax
    cmpq %rax,(%rsp)
    jne abort
    cmpq $0x18,8(%rsp)
    jne abort
    cmpq $0,interrupt_count(%rip)
    jne abort
    cmpq $0,task0_progress(%rip)
    jne abort
    movb $'R',%bl
    movl $0x11,%eax
    jmp finish
#else
    jmp abort
#endif
frame_r15_mismatch:
#ifdef HIA_TEST_FRAME_GPR_MUTANT
    cmpq $task0_stack_top,%rsp
    jne abort
    cmpq $0,interrupt_count(%rip)
    jne abort
    cmpq $0,task0_progress(%rip)
    jne abort
    cmpq $0,task1_progress(%rip)
    jne abort
    movb $'Y',%bl
    movl $0x11,%eax
    jmp finish
#else
    jmp abort
#endif
abort:
    movb $'A',%bl
    movl $0x12,%eax
finish:
    pushq %rax
    movw $0xe9,%dx
    movb %bl,%al
    outb %al,%dx
    popq %rax
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd0: .skip 4096
pd3: .skip 4096
idt: .skip 4096
.balign 16
stack32: .skip 4096
stack32_top:
stack64: .skip 8192
stack64_top:
.balign 8
saved_apic_msr: .skip 8
interrupt_count: .skip 8
handler_bad: .skip 8
eoi_status: .skip 8
old_svr: .skip 4
old_tpr: .skip 4
old_pic1: .skip 1
old_pic2: .skip 1

.balign 4
old_timer_lvt: .skip 4
old_timer_div: .skip 4

.balign 1
saved_port61: .skip 1

.balign 4
short_native: .skip 4
short_reference: .skip 4
long_native: .skip 4
long_reference: .skip 4

.balign 8
expected_count: .skip 4
requested_ticks: .skip 4
window_irqs: .skip 8

.balign 8
tick_guard_lo: .skip 8
native_ticks: .skip 8
tick_guard_hi: .skip 8
quantum_events: .skip 8
tick_missing: .skip 8
drained_irqs: .skip 8

.balign 16
owner_v7_legacy_task0_stack: .skip 16384
owner_v7_legacy_task0_stack_top: .skip 8
.balign 16
owner_v7_legacy_task1_stack: .skip 16384
owner_v7_legacy_task1_stack_top: .skip 8
.balign 16
resume_frame: .skip 160
resume_rsp: .skip 8
task0_frame: .skip 8
task1_frame: .skip 8
active_task: .skip 8
selected_task: .skip 8
task0_progress: .skip 8
task1_progress: .skip 8
task0_last_progress: .skip 8
task1_last_progress: .skip 8
task0_departures: .skip 8
task1_departures: .skip 8
actual_switches: .skip 8
missing_schedule: .skip 8
schedule_guard_lo: .skip 8
schedule_word: .skip 8
schedule_guard_hi: .skip 8

.balign 8
saved_gs_base: .skip 8
irq_dispatch_slot: .skip 8
captured_frames: .skip 8
.balign 8
txn_src_slot: .skip 8
txn_src_top: .skip 8
txn_dst_slot: .skip 8
txn_dst_top: .skip 8
txn_rollbacks: .skip 8
.balign 8
txn_prior_owner: .skip 8
native_owner_publications: .skip 8
generation_replays: .skip 8

/* Distinct physical .bss allocations. R/E are never zeroed or reused here. */
.balign 16
owner_registration_guard_lo: .skip 8
owner_registration: .skip 80
owner_registration_guard_hi: .skip 8
owner_epoch_guard_lo: .skip 8
owner_epoch: .skip 8
owner_epoch_guard_hi: .skip 8
owner_lease_free_expected: .skip 8
owner_lease_held: .skip 8
owner_lease_phase: .skip 8
owner_lease_failure_phase: .skip 8
owner_lease_prior: .skip 8
owner_lease_selected_cell: .skip 8
owner_lease_selected_frame: .skip 8
owner_lease_last_result: .skip 8

/* SPDX-License-Identifier: GPL-2.0-only
 * Additive fixed-BSP terminal fixture. No task stack is freed or reused.
 * These paths are reached from a task loop after the final actual IRET.
 */
.section .text.owner_terminal,"ax",@progbits
.code64
.balign 16
.global owner_terminal_task0,owner_terminal_task1
owner_terminal_task0:
    cli
    movq $0,owner_terminal_origin_task(%rip)
    movq %rsp,owner_terminal_origin_rsp(%rip)
    jmp owner_terminal_switch
owner_terminal_task1:
    cli
    movq $1,owner_terminal_origin_task(%rip)
    movq %rsp,owner_terminal_origin_rsp(%rip)
    jmp owner_terminal_switch

/* Native restore owns the cross-allocation RSP/IRET handoff. Both CALL
 * return records remain forever in this permanent task stack. */
.global owner_terminal_switch,owner_terminal_control_entry
.global owner_terminal_v5_restore_call,owner_terminal_v5_unexpected_return
owner_terminal_switch:
    cld
    leaq task0_stack(%rip),%rsi
    leaq owner_terminal_v5_pre_call_stack(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    subq $512,%rsp
    movq %rsp,owner_terminal_v5_reserved_rsp(%rip)
    leaq owner_terminal_v5_restore_frame(%rip),%rdi
    jmp owner_terminal_v5_restore_call
owner_terminal_v5_restore_call:
    call hia_restore_frame
owner_terminal_v5_unexpected_return:
    jmp owner_terminal_failure
owner_terminal_control_entry:
    cli
    cld
    movq %rsp,owner_terminal_entry_rsp(%rip)
    movq $2,owner_terminal_stage(%rip)
    movabsq $0x123456780badcafe,%rax
    movq %rax,owner_terminal_control_stack(%rip)
    movabsq $0x87654321c001d00d,%rax
    movq %rax,owner_terminal_control_stack_top(%rip)
    cmpq $1,owner_terminal_requested(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_lease_phase(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_lease_held(%rip)
    jne owner_terminal_failure
    cmpq $3,owner_epoch(%rip)
    jne owner_terminal_failure
    cmpq $8,active_task(%rip)
    jne owner_terminal_failure
    cmpq $8,actual_switches(%rip)
    jne owner_terminal_failure
    cmpq $8,interrupt_count(%rip)
    jne owner_terminal_failure
    cmpq $8,captured_frames(%rip)
    jne owner_terminal_failure
    cmpq $8,native_owner_publications(%rip)
    jne owner_terminal_failure
    cmpq $0,owner_terminal_origin_task(%rip)
    jne owner_terminal_failure
    leaq task0_stack_top(%rip),%rax
    cmpq %rax,owner_terminal_origin_rsp(%rip)
    jne owner_terminal_failure
    cmpq $0,task0_frame(%rip)
    jne owner_terminal_failure
    leaq task1_stack_top-160(%rip),%rax
    cmpq %rax,task1_frame(%rip)
    jne owner_terminal_failure
    cmpq $0,task0_progress(%rip)
    je owner_terminal_failure
    cmpq $0,task1_progress(%rip)
    je owner_terminal_failure
    movq active_task(%rip),%rax
    movq %rax,owner_terminal_generation(%rip)
    movq task0_progress(%rip),%rax
    movq %rax,owner_terminal_progress0(%rip)
    movq task1_progress(%rip),%rax
    movq %rax,owner_terminal_progress1(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_epoch_before(%rip)

    /* Capture both entire permanent task allocations after native handoff.
     * The old CALL records are retained; remaining calls use control storage. */
    leaq task0_stack(%rip),%rsi
    leaq owner_terminal_task0_before(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq task1_stack(%rip),%rsi
    leaq owner_terminal_task1_before(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq owner_registration(%rip),%rsi
    leaq owner_terminal_registration_before(%rip),%rdi
    movl $10,%ecx
    rep movsq
    leaq task0_frame(%rip),%rsi
    leaq owner_terminal_triad_before(%rip),%rdi
    movl $3,%ecx
    rep movsq

    /* Detach every continuation route in this closed one-BSP fixture.
     * Unexpected exceptions enter a nonreturning quarantine on the current
     * control stack. No old IRQ callback or saved task frame can be selected. */
    /* Native SIDT owns admission; these writes are explicit test stimuli. */
    movabsq $0x123456780badcafe,%rax
    movq %rax,owner_terminal_v4_scratch_guard_lo(%rip)
    movq $0,owner_terminal_v4_scratch_padding(%rip)
    movq $0,owner_terminal_v4_idtr_scratch(%rip)
    movq $0,owner_terminal_v4_idtr_scratch+8(%rip)
    movabsq $0x87654321c001d00d,%rax
    movq %rax,owner_terminal_v4_scratch_guard_hi(%rip)
    leaq idt(%rip),%rsi
    leaq owner_terminal_v4_routes_before(%rip),%rdi
    movl $512,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    leaq idt(%rip),%r9
.global owner_terminal_v4_alias_call,owner_terminal_v4_alias_return
owner_terminal_v4_alias_call:
    call hia_owner_terminal_detach_idtr_v4
owner_terminal_v4_alias_return:
    movq %rax,owner_terminal_v4_alias_result(%rip)
    cmpq $1,%rax
    jne owner_terminal_failure
    movq owner_terminal_v4_idtr_scratch(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_alias(%rip)
    movq owner_terminal_v4_idtr_scratch+8(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_alias+8(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v4_epoch_alias(%rip)
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v4_dispatch_alias(%rip)
    lidt owner_terminal_v4_bad_idtr(%rip)
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
.global owner_terminal_v4_idtr_bad_call,owner_terminal_v4_idtr_bad_return
owner_terminal_v4_idtr_bad_call:
    call hia_owner_terminal_detach_idtr_v4
owner_terminal_v4_idtr_bad_return:
    movq %rax,owner_terminal_v4_idtr_bad_result(%rip)
    cmpq $1,%rax
    jne owner_terminal_failure
    movq owner_terminal_v4_idtr_scratch(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_idtr_bad(%rip)
    movq owner_terminal_v4_idtr_scratch+8(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_idtr_bad+8(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v4_epoch_idtr_bad(%rip)
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v4_dispatch_idtr_bad(%rip)
    lidt idt_ptr(%rip)
    leaq idt(%rip),%rsi
    leaq owner_terminal_v4_routes_after(%rip),%rdi
    movl $512,%ecx
    rep movsq
    leaq owner_terminal_v4_routes_before(%rip),%rsi
    leaq owner_terminal_v4_routes_after(%rip),%rdi
    movl $512,%ecx
    repe cmpsq
    jne owner_terminal_failure
    leaq idt(%rip),%rsi
    leaq owner_terminal_v3_idt_before(%rip),%rdi
    movl $512,%ecx
    rep movsq
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v3_dispatch_before(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_route_epoch_before(%rip)
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch+1(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
.global owner_terminal_v3_detach_refuse_call,owner_terminal_v3_detach_refuse_return
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
owner_terminal_v3_detach_refuse_call:
    call hia_owner_terminal_detach_idtr_v4
owner_terminal_v3_detach_refuse_return:
    movq %rax,owner_terminal_v3_detach_refuse_result(%rip)
    cmpq $1,%rax
    jne owner_terminal_failure
    movq owner_terminal_v4_idtr_scratch(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_callback(%rip)
    movq owner_terminal_v4_idtr_scratch+8(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_callback+8(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v4_epoch_callback(%rip)
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v4_dispatch_callback(%rip)
    leaq idt(%rip),%rsi
    leaq owner_terminal_v3_idt_refused(%rip),%rdi
    movl $512,%ecx
    rep movsq
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v3_dispatch_refused(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_route_epoch_refused(%rip)
    leaq owner_terminal_v3_idt_before(%rip),%rsi
    leaq owner_terminal_v3_idt_refused(%rip),%rdi
    movl $512,%ecx
    repe cmpsq
    jne owner_terminal_failure
    movq owner_terminal_v3_dispatch_before(%rip),%rax
    cmpq %rax,owner_terminal_v3_dispatch_refused(%rip)
    jne owner_terminal_failure
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
.global owner_terminal_v3_detach_call,owner_terminal_v3_detach_return
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
owner_terminal_v3_detach_call:
    call hia_owner_terminal_detach_idtr_v4
owner_terminal_v3_detach_return:
    movq %rax,owner_terminal_v3_detach_result(%rip)
    cmpq $0,%rax
    jne owner_terminal_failure
    movq owner_terminal_v4_idtr_scratch(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_healthy(%rip)
    movq owner_terminal_v4_idtr_scratch+8(%rip),%rax
    movq %rax,owner_terminal_v4_snapshot_healthy+8(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v4_epoch_healthy(%rip)
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v4_dispatch_healthy(%rip)
    leaq idt(%rip),%rsi
    leaq owner_terminal_v3_idt_detached(%rip),%rdi
    movl $512,%ecx
    rep movsq
    movq irq_dispatch_slot(%rip),%rax
    movq %rax,owner_terminal_v3_dispatch_detached(%rip)
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_v3_route_epoch_detached(%rip)

    leaq owner_terminal_context_before(%rip),%rdi
    call owner_terminal_observe_context
    /* The HIA predicate performs the full live quiescence admission. */
.global owner_terminal_quiet_before_call,owner_terminal_quiet_before_return
owner_terminal_quiet_before_call:
    call hia_owner_terminal_quiet
owner_terminal_quiet_before_return:
    movq %rax,owner_terminal_quiet_before_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    movq $3,owner_terminal_stage(%rip)
    /* Valid held3, IF0 and zero timer counts, but LVT deliberately unmasked.
     * Bare f21 can accept this tuple; integrated HIA admission must refuse. */
    movabsq $0xfee00000,%r10
    movl $0x51,0x320(%r10)
    movl 0x320(%r10),%eax
    movq %rax,owner_terminal_dirty_lvt_before(%rip)
    cmpl $0x51,%eax
    jne owner_terminal_failure
    cmpl $0,0x380(%r10)
    jne owner_terminal_failure
    cmpl $0,0x390(%r10)
    jne owner_terminal_failure
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_dirty_epoch_before(%rip)
    cmpq $3,%rax
    jne owner_terminal_failure
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    xorl %edx,%edx
.global owner_terminal_dirty_call,owner_terminal_dirty_return
owner_terminal_dirty_call:
    call hia_owner_terminal_release
owner_terminal_dirty_return:
    movq %rax,owner_terminal_dirty_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_dirty_epoch_after(%rip)
    cmpq $3,%rax
    jne owner_terminal_failure
    movabsq $0xfee00000,%r10
    movl 0x320(%r10),%eax
    movq %rax,owner_terminal_dirty_lvt_after(%rip)
    cmpl $0x51,%eax
    jne owner_terminal_failure
    cmpl $0,0x380(%r10)
    jne owner_terminal_failure
    cmpl $0,0x390(%r10)
    jne owner_terminal_failure
    movl $0x10051,0x320(%r10)
    cmpl $0x10051,0x320(%r10)
    jne owner_terminal_failure
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    movl $1,%edx
.global owner_terminal_release_call,owner_terminal_release_return
owner_terminal_release_call:
    call hia_owner_terminal_release
owner_terminal_release_return:
    movq %rax,owner_terminal_release_result(%rip)
    cmpq $4,%rax
    jne owner_terminal_failure
    cmpq $4,owner_epoch(%rip)
    jne owner_terminal_failure
    movq $4,owner_terminal_stage(%rip)

    /* A real stale replay must refuse; never reset or repair the epoch. */
    leaq owner_registration(%rip),%rdi
    movl $3,%esi
    movl $1,%edx
.global owner_terminal_stale_call,owner_terminal_stale_return
owner_terminal_stale_call:
    call hia_owner_terminal_release
owner_terminal_stale_return:
    movq %rax,owner_terminal_stale_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    cmpq $4,owner_epoch(%rip)
    jne owner_terminal_failure
    movq $5,owner_terminal_stage(%rip)
.global owner_terminal_quiet_after_call,owner_terminal_quiet_after_return
owner_terminal_quiet_after_call:
    call hia_owner_terminal_quiet
owner_terminal_quiet_after_return:
    movq %rax,owner_terminal_quiet_after_result(%rip)
    testq %rax,%rax
    jnz owner_terminal_failure
    leaq owner_terminal_context_after(%rip),%rdi
    call owner_terminal_observe_context

    /* Snapshot exact post-call bytes; the independent reader compares them. */
    leaq task0_stack(%rip),%rsi
    leaq owner_terminal_task0_after(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq task1_stack(%rip),%rsi
    leaq owner_terminal_task1_after(%rip),%rdi
    movl $2049,%ecx
    rep movsq
    leaq owner_registration(%rip),%rsi
    leaq owner_terminal_registration_after(%rip),%rdi
    movl $10,%ecx
    rep movsq
    leaq task0_frame(%rip),%rsi
    leaq owner_terminal_triad_after(%rip),%rdi
    movl $3,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    movq %rax,owner_terminal_epoch_after(%rip)
    movl $4096,%ecx
owner_terminal_settle:
    pause
    loop owner_terminal_settle
    movq active_task(%rip),%rax
    movq %rax,owner_terminal_generation_after(%rip)
    cmpq $8,%rax
    jne owner_terminal_failure
    movq task0_progress(%rip),%rax
    cmpq %rax,owner_terminal_progress0(%rip)
    jne owner_terminal_failure
    movq task1_progress(%rip),%rax
    cmpq %rax,owner_terminal_progress1(%rip)
    jne owner_terminal_failure
    movq $6,owner_terminal_stage(%rip)
    /* An explicit branch makes this final boundary a distinct TCG TB. */
    jmp owner_terminal_done
.global owner_terminal_done,owner_terminal_halt
owner_terminal_done:
    cli
    movb $'T',%al
    outb %al,$0xe9
    jmp owner_v6_entry
owner_terminal_halt:
    hlt
    jmp owner_terminal_halt
.global owner_terminal_failure,owner_terminal_failure_halt
owner_terminal_failure:
    cli
    movq $1,owner_terminal_fault(%rip)
    movb $'F',%al
    outb %al,$0xe9
owner_terminal_failure_halt:
    hlt
    jmp owner_terminal_failure_halt

/* Independent assembly observer only; this does not implement admission. */
owner_terminal_observe_context:
    pushfq
    popq %rax
    movq %rax,0(%rdi)
    movl $27,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,8(%rdi)
    movabsq $0xfee00000,%rsi
    movl 0x20(%rsi),%eax
    movq %rax,16(%rdi)
    movl 0xf0(%rsi),%eax
    movq %rax,24(%rdi)
    movl 0x80(%rsi),%eax
    movq %rax,32(%rdi)
    movl 0x320(%rsi),%eax
    movq %rax,40(%rdi)
    movl 0x380(%rsi),%eax
    movq %rax,48(%rdi)
    movl 0x390(%rsi),%eax
    movq %rax,56(%rdi)
    xorl %ecx,%ecx
owner_terminal_context_loop:
    movq %rcx,%rdx
    shlq $4,%rdx
    movl 0x100(%rsi,%rdx),%eax
    movq %rax,64(%rdi,%rcx,8)
    movl 0x200(%rsi,%rdx),%eax
    movq %rax,128(%rdi,%rcx,8)
    incq %rcx
    cmpq $8,%rcx
    jb owner_terminal_context_loop
    xorl %eax,%eax
    inb $0x21,%al
    movq %rax,192(%rdi)
    inb $0xa1,%al
    movq %rax,200(%rdi)
    ret

.section .bss.owner_terminal,"aw",@nobits
.balign 16
owner_terminal_control_stack: .skip 65536
owner_terminal_control_stack_top: .skip 16
.balign 8
owner_terminal_requested: .skip 8
owner_terminal_stage: .skip 8
owner_terminal_origin_task: .skip 8
owner_terminal_origin_rsp: .skip 8
owner_terminal_entry_rsp: .skip 8
owner_terminal_generation: .skip 8
owner_terminal_generation_after: .skip 8
owner_terminal_progress0: .skip 8
owner_terminal_progress1: .skip 8
owner_terminal_epoch_before: .skip 8
owner_terminal_epoch_after: .skip 8
owner_terminal_quiet_before_result: .skip 8
owner_terminal_release_result: .skip 8
owner_terminal_stale_result: .skip 8
owner_terminal_quiet_after_result: .skip 8
owner_terminal_fault: .skip 8
owner_terminal_registration_before: .skip 80
owner_terminal_registration_after: .skip 80
owner_terminal_triad_before: .skip 24
owner_terminal_triad_after: .skip 24
owner_terminal_context_before: .skip 208
owner_terminal_context_after: .skip 208
.balign 16
owner_terminal_task0_before: .skip 16392
.balign 16
owner_terminal_task1_before: .skip 16392
.balign 16
owner_terminal_task0_after: .skip 16392
.balign 16
owner_terminal_task1_after: .skip 16392

/* Appended observation fields; every complete v1 allocation stays in place. */
.balign 8
owner_terminal_dirty_result: .skip 8
owner_terminal_dirty_epoch_before: .skip 8
owner_terminal_dirty_epoch_after: .skip 8
owner_terminal_dirty_lvt_before: .skip 8
owner_terminal_dirty_lvt_after: .skip 8

/* Additive v3 observations; no prior allocation changes. */
.balign 16
owner_terminal_v3_context_before: .skip 208
owner_terminal_v3_divisor_before: .skip 8
owner_terminal_v3_irq_epoch_before: .skip 8
owner_terminal_v3_context_refused: .skip 208
owner_terminal_v3_divisor_refused: .skip 8
owner_terminal_v3_irq_epoch_refused: .skip 8
owner_terminal_v3_context_stopped: .skip 208
owner_terminal_v3_divisor_stopped: .skip 8
owner_terminal_v3_irq_epoch_stopped: .skip 8
owner_terminal_v3_quiesce_refuse_argument: .skip 8
owner_terminal_v3_quiesce_refuse_result: .skip 8
owner_terminal_v3_quiesce_argument: .skip 8
owner_terminal_v3_quiesce_result: .skip 8
owner_terminal_v3_detach_refuse_result: .skip 8
owner_terminal_v3_detach_result: .skip 8
.balign 16
owner_terminal_v3_idt_before: .skip 4096
owner_terminal_v3_dispatch_before: .skip 8
owner_terminal_v3_route_epoch_before: .skip 8
.balign 16
owner_terminal_v3_idt_refused: .skip 4096
owner_terminal_v3_dispatch_refused: .skip 8
owner_terminal_v3_route_epoch_refused: .skip 8
.balign 16
owner_terminal_v3_idt_detached: .skip 4096
owner_terminal_v3_dispatch_detached: .skip 8
owner_terminal_v3_route_epoch_detached: .skip 8

/* V4 scratch is wholly outside all retained v3 allocations. */
.section .rodata
.balign 16
owner_terminal_v4_bad_idtr:
    .word 4094
    .quad idt
    .zero 6
.section .bss.owner_terminal,"aw",@nobits
.balign 16
owner_terminal_v4_scratch_guard_lo: .skip 8
owner_terminal_v4_scratch_padding: .skip 8
owner_terminal_v4_idtr_scratch: .skip 16
owner_terminal_v4_scratch_guard_hi: .skip 8
.balign 16
owner_terminal_v4_snapshot_alias: .skip 16
owner_terminal_v4_epoch_alias: .skip 8
owner_terminal_v4_dispatch_alias: .skip 8
owner_terminal_v4_snapshot_idtr_bad: .skip 16
owner_terminal_v4_epoch_idtr_bad: .skip 8
owner_terminal_v4_dispatch_idtr_bad: .skip 8
owner_terminal_v4_snapshot_callback: .skip 16
owner_terminal_v4_epoch_callback: .skip 8
owner_terminal_v4_dispatch_callback: .skip 8
owner_terminal_v4_snapshot_healthy: .skip 16
owner_terminal_v4_epoch_healthy: .skip 8
owner_terminal_v4_dispatch_healthy: .skip 8
owner_terminal_v4_alias_result: .skip 8
owner_terminal_v4_idtr_bad_result: .skip 8
.balign 16
owner_terminal_v4_routes_before: .skip 4096
.balign 16
owner_terminal_v4_routes_after: .skip 4096

/* V5 immutable input is independent of every retained task/IRQ frame. */
.section .rodata
.balign 16
owner_terminal_v5_frame_guard_lo:
    .quad 0x123456780badcafe,0
owner_terminal_v5_restore_frame:
    .quad 5308689 /* r15 */
    .quad 5308962 /* r14 */
    .quad 5309235 /* r13 */
    .quad 5309508 /* r12 */
    .quad 5309781 /* r11 */
    .quad 5310054 /* r10 */
    .quad 5310327 /* r9 */
    .quad 5310600 /* r8 */
    .quad 5310873 /* rbp */
    .quad 5311146 /* rdi */
    .quad 5311419 /* rsi */
    .quad 5311692 /* rdx */
    .quad 5311965 /* rcx */
    .quad 5312238 /* rbx */
    .quad 5312511 /* rax */
    .quad owner_terminal_control_entry,24,2,owner_terminal_control_stack_top,16
owner_terminal_v5_restore_frame_end:
owner_terminal_v5_frame_guard_hi:
    .quad 0x87654321c001d00d,0
.section .bss.owner_terminal,"aw",@nobits
.balign 16
owner_terminal_v5_pre_call_stack: .skip 16392
owner_terminal_v5_reserved_rsp: .skip 8

/* Additive v6: old task stacks remain permanently allocated. */
.global owner_v6_original_bss_end
owner_v6_original_bss_end:
.section .text.owner_terminal,"ax"
.code64
.global owner_v6_entry
owner_v6_entry:
    leaq owner_terminal_control_stack_top(%rip),%rax
    cmpq %rax,%rsp
    jne owner_v6_failure
    cld
    leaq pml4(%rip),%rsi
    leaq owner_v6_before(%rip),%rdi
    leaq owner_v6_original_bss_end(%rip),%rcx
    subq %rsi,%rcx
    shrq $3,%rcx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $6,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_stale_epoch_call
.global owner_v6_stale_epoch_call,owner_v6_stale_epoch_return
owner_v6_stale_epoch_call:
    call hia_owner_registration_retire_v6
owner_v6_stale_epoch_return:
    movq %rax,owner_v6_stale_epoch_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_stale_epoch_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $7,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_stale_generation_call
.global owner_v6_stale_generation_call,owner_v6_stale_generation_return
owner_v6_stale_generation_call:
    call hia_owner_registration_retire_v6
owner_v6_stale_generation_return:
    movq %rax,owner_v6_stale_generation_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_stale_generation_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure+1(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_wrong_sink_call
.global owner_v6_wrong_sink_call,owner_v6_wrong_sink_return
owner_v6_wrong_sink_call:
    call hia_owner_registration_retire_v6
owner_v6_wrong_sink_return:
    movq %rax,owner_v6_wrong_sink_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_wrong_sink_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq idt(%rip),%r8
    jmp owner_v6_scratch_alias_call
.global owner_v6_scratch_alias_call,owner_v6_scratch_alias_return
owner_v6_scratch_alias_call:
    call hia_owner_registration_retire_v6
owner_v6_scratch_alias_return:
    movq %rax,owner_v6_scratch_alias_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_scratch_alias_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $4,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_copied_registration_call
.global owner_v6_copied_registration_call,owner_v6_copied_registration_return
owner_v6_copied_registration_call:
    call hia_owner_registration_retire_v6
owner_v6_copied_registration_return:
    movq %rax,owner_v6_copied_registration_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_copied_registration_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_retire_call
.global owner_v6_retire_call,owner_v6_retire_return
owner_v6_retire_call:
    call hia_owner_registration_retire_v6
owner_v6_retire_return:
    movq %rax,owner_v6_retire_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_retire_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    leaq owner_epoch(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    leaq task1_stack_top(%rip),%r8
    jmp owner_v6_initialize_original_call
.global owner_v6_initialize_original_call,owner_v6_initialize_original_return
owner_v6_initialize_original_call:
    call hia_owner_lease_initialize
owner_v6_initialize_original_return:
    movq %rax,owner_v6_initialize_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_initialize_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $0,%rdx
    jmp owner_v6_acquire4_original_call
.global owner_v6_acquire4_original_call,owner_v6_acquire4_original_return
owner_v6_acquire4_original_call:
    call hia_owner_lease_step
owner_v6_acquire4_original_return:
    movq %rax,owner_v6_acquire4_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_acquire4_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $3,%rsi
    movabsq $1,%rdx
    jmp owner_v6_release3_original_call
.global owner_v6_release3_original_call,owner_v6_release3_original_return
owner_v6_release3_original_call:
    call hia_owner_lease_step
owner_v6_release3_original_return:
    movq %rax,owner_v6_release3_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_release3_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $18446744073709551614,%rsi
    movabsq $0,%rdx
    jmp owner_v6_exhausted_original_call
.global owner_v6_exhausted_original_call,owner_v6_exhausted_original_return
owner_v6_exhausted_original_call:
    call hia_owner_lease_step
owner_v6_exhausted_original_return:
    movq %rax,owner_v6_exhausted_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_exhausted_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $18446744073709551613,%rsi
    movabsq $1,%rdx
    jmp owner_v6_last_odd_original_call
.global owner_v6_last_odd_original_call,owner_v6_last_odd_original_return
owner_v6_last_odd_original_call:
    call hia_owner_lease_step
owner_v6_last_odd_original_return:
    movq %rax,owner_v6_last_odd_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_last_odd_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $0,%rsi
    movabsq $0,%rdx
    jmp owner_v6_zero_original_call
.global owner_v6_zero_original_call,owner_v6_zero_original_return
owner_v6_zero_original_call:
    call hia_owner_lease_step
owner_v6_zero_original_return:
    movq %rax,owner_v6_zero_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_zero_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $18446744073709551615,%rsi
    movabsq $1,%rdx
    jmp owner_v6_wrap_original_call
.global owner_v6_wrap_original_call,owner_v6_wrap_original_return
owner_v6_wrap_original_call:
    call hia_owner_lease_step
owner_v6_wrap_original_return:
    movq %rax,owner_v6_wrap_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_wrap_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq owner_v6_capture(%rip),%r8
    leaq owner_v6_decision(%rip),%r9
    jmp owner_v6_capture_original_call
.global owner_v6_capture_original_call,owner_v6_capture_original_return
owner_v6_capture_original_call:
    call hia_owner_lease_f17
owner_v6_capture_original_return:
    movq %rax,owner_v6_capture_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_capture_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq owner_v6_capture(%rip),%r8
    leaq owner_v6_decision(%rip),%r9
    jmp owner_v6_capture_leased_original_call
.global owner_v6_capture_leased_original_call,owner_v6_capture_leased_original_return
owner_v6_capture_leased_original_call:
    call hia_owner_lease_f22
owner_v6_capture_leased_original_return:
    movq %rax,owner_v6_capture_leased_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_capture_leased_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r8
    jmp owner_v6_mutate_original_call
.global owner_v6_mutate_original_call,owner_v6_mutate_original_return
owner_v6_mutate_original_call:
    call hia_owner_lease_mutate
owner_v6_mutate_original_return:
    movq %rax,owner_v6_mutate_original_result(%rip)
    cmpq $6,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_mutate_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    jmp owner_v6_select_original_call
.global owner_v6_select_original_call,owner_v6_select_original_return
owner_v6_select_original_call:
    call hia_owner_lease_select_mutate
owner_v6_select_original_return:
    movq %rax,owner_v6_select_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_select_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $3,%rsi
    jmp owner_v6_terminal_release_original_call
.global owner_v6_terminal_release_original_call,owner_v6_terminal_release_original_return
owner_v6_terminal_release_original_call:
    call hia_owner_terminal_release
owner_v6_terminal_release_original_return:
    movq %rax,owner_v6_terminal_release_original_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_terminal_release_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    jmp owner_v6_detach_original_call
.global owner_v6_detach_original_call,owner_v6_detach_original_return
owner_v6_detach_original_call:
    call hia_owner_terminal_detach_v3
owner_v6_detach_original_return:
    movq %rax,owner_v6_detach_original_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_detach_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
    jmp owner_v6_detach_idtr_original_call
.global owner_v6_detach_idtr_original_call,owner_v6_detach_idtr_original_return
owner_v6_detach_idtr_original_call:
    call hia_owner_terminal_detach_idtr_v4
owner_v6_detach_idtr_original_return:
    movq %rax,owner_v6_detach_idtr_original_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_detach_idtr_original_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    leaq owner_epoch(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    leaq task1_stack_top(%rip),%r8
    jmp owner_v6_initialize_copy_call
.global owner_v6_initialize_copy_call,owner_v6_initialize_copy_return
owner_v6_initialize_copy_call:
    call hia_owner_lease_initialize
owner_v6_initialize_copy_return:
    movq %rax,owner_v6_initialize_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_initialize_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $4,%rsi
    movabsq $0,%rdx
    jmp owner_v6_acquire4_copy_call
.global owner_v6_acquire4_copy_call,owner_v6_acquire4_copy_return
owner_v6_acquire4_copy_call:
    call hia_owner_lease_step
owner_v6_acquire4_copy_return:
    movq %rax,owner_v6_acquire4_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_acquire4_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $3,%rsi
    movabsq $1,%rdx
    jmp owner_v6_release3_copy_call
.global owner_v6_release3_copy_call,owner_v6_release3_copy_return
owner_v6_release3_copy_call:
    call hia_owner_lease_step
owner_v6_release3_copy_return:
    movq %rax,owner_v6_release3_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_release3_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $18446744073709551614,%rsi
    movabsq $0,%rdx
    jmp owner_v6_exhausted_copy_call
.global owner_v6_exhausted_copy_call,owner_v6_exhausted_copy_return
owner_v6_exhausted_copy_call:
    call hia_owner_lease_step
owner_v6_exhausted_copy_return:
    movq %rax,owner_v6_exhausted_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_exhausted_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $18446744073709551613,%rsi
    movabsq $1,%rdx
    jmp owner_v6_last_odd_copy_call
.global owner_v6_last_odd_copy_call,owner_v6_last_odd_copy_return
owner_v6_last_odd_copy_call:
    call hia_owner_lease_step
owner_v6_last_odd_copy_return:
    movq %rax,owner_v6_last_odd_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_last_odd_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $0,%rsi
    movabsq $0,%rdx
    jmp owner_v6_zero_copy_call
.global owner_v6_zero_copy_call,owner_v6_zero_copy_return
owner_v6_zero_copy_call:
    call hia_owner_lease_step
owner_v6_zero_copy_return:
    movq %rax,owner_v6_zero_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_zero_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $18446744073709551615,%rsi
    movabsq $1,%rdx
    jmp owner_v6_wrap_copy_call
.global owner_v6_wrap_copy_call,owner_v6_wrap_copy_return
owner_v6_wrap_copy_call:
    call hia_owner_lease_step
owner_v6_wrap_copy_return:
    movq %rax,owner_v6_wrap_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_wrap_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq owner_v6_capture(%rip),%r8
    leaq owner_v6_decision(%rip),%r9
    jmp owner_v6_capture_copy_call
.global owner_v6_capture_copy_call,owner_v6_capture_copy_return
owner_v6_capture_copy_call:
    call hia_owner_lease_f17
owner_v6_capture_copy_return:
    movq %rax,owner_v6_capture_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_capture_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq owner_v6_capture(%rip),%r8
    leaq owner_v6_decision(%rip),%r9
    jmp owner_v6_capture_leased_copy_call
.global owner_v6_capture_leased_copy_call,owner_v6_capture_leased_copy_return
owner_v6_capture_leased_copy_call:
    call hia_owner_lease_f22
owner_v6_capture_leased_copy_return:
    movq %rax,owner_v6_capture_leased_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_capture_leased_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r8
    jmp owner_v6_mutate_copy_call
.global owner_v6_mutate_copy_call,owner_v6_mutate_copy_return
owner_v6_mutate_copy_call:
    call hia_owner_lease_mutate
owner_v6_mutate_copy_return:
    movq %rax,owner_v6_mutate_copy_result(%rip)
    cmpq $9,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_mutate_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $8,%rsi
    movabsq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    jmp owner_v6_select_copy_call
.global owner_v6_select_copy_call,owner_v6_select_copy_return
owner_v6_select_copy_call:
    call hia_owner_lease_select_mutate
owner_v6_select_copy_return:
    movq %rax,owner_v6_select_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_select_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    movabsq $3,%rsi
    jmp owner_v6_terminal_release_copy_call
.global owner_v6_terminal_release_copy_call,owner_v6_terminal_release_copy_return
owner_v6_terminal_release_copy_call:
    call hia_owner_terminal_release
owner_v6_terminal_release_copy_return:
    movq %rax,owner_v6_terminal_release_copy_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_terminal_release_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    jmp owner_v6_detach_copy_call
.global owner_v6_detach_copy_call,owner_v6_detach_copy_return
owner_v6_detach_copy_call:
    call hia_owner_terminal_detach_v3
owner_v6_detach_copy_return:
    movq %rax,owner_v6_detach_copy_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_detach_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_terminal_registration_after(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
    jmp owner_v6_detach_idtr_copy_call
.global owner_v6_detach_idtr_copy_call,owner_v6_detach_idtr_copy_return
owner_v6_detach_idtr_copy_call:
    call hia_owner_terminal_detach_idtr_v4
owner_v6_detach_idtr_copy_return:
    movq %rax,owner_v6_detach_idtr_copy_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_detach_idtr_copy_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_v6_fresh_registration(%rip),%rdi
    leaq owner_epoch(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    leaq task1_stack_top(%rip),%r8
    jmp owner_v6_initialize_fresh_call
.global owner_v6_initialize_fresh_call,owner_v6_initialize_fresh_return
owner_v6_initialize_fresh_call:
    call hia_owner_lease_initialize
owner_v6_initialize_fresh_return:
    movq %rax,owner_v6_initialize_fresh_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_initialize_fresh_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq task0_frame(%rip),%rdi
    leaq task0_stack_top-160(%rip),%rsi
    leaq task0_stack+8(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    jmp owner_v6_raw_park_call
.global owner_v6_raw_park_call,owner_v6_raw_park_return
owner_v6_raw_park_call:
    call hia_owner_lease_f0
owner_v6_raw_park_return:
    movq %rax,owner_v6_raw_park_result(%rip)
    cmpq $11,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_raw_park_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq task1_frame(%rip),%rdi
    leaq task1_stack_top-160(%rip),%rsi
    leaq task1_stack+8(%rip),%rdx
    leaq task1_stack_top(%rip),%rcx
    jmp owner_v6_raw_take_call
.global owner_v6_raw_take_call,owner_v6_raw_take_return
owner_v6_raw_take_call:
    call hia_owner_lease_f1
owner_v6_raw_take_return:
    movq %rax,owner_v6_raw_take_result(%rip)
    cmpq $11,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_raw_take_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq task0_frame(%rip),%rdi
    leaq task0_stack_top-160(%rip),%rsi
    leaq task0_stack_top(%rip),%rdx
    leaq task1_frame(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r8
    leaq task1_stack_top(%rip),%r9
    jmp owner_v6_raw_transfer_call
.global owner_v6_raw_transfer_call,owner_v6_raw_transfer_return
owner_v6_raw_transfer_call:
    call hia_owner_lease_f2
owner_v6_raw_transfer_return:
    movq %rax,owner_v6_raw_transfer_result(%rip)
    cmpq $11,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_raw_transfer_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq active_task(%rip),%rdi
    movabsq $8,%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_frame(%rip),%r8
    jmp owner_v6_raw_publish_call
.global owner_v6_raw_publish_call,owner_v6_raw_publish_return
owner_v6_raw_publish_call:
    call hia_owner_lease_f3
owner_v6_raw_publish_return:
    movq %rax,owner_v6_raw_publish_result(%rip)
    cmpq $11,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_raw_publish_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq active_task(%rip),%rdi
    movabsq $8,%rsi
    leaq task0_frame(%rip),%rdx
    leaq task1_frame(%rip),%rcx
    jmp owner_v6_raw_select_call
.global owner_v6_raw_select_call,owner_v6_raw_select_return
owner_v6_raw_select_call:
    call hia_owner_lease_select
owner_v6_raw_select_return:
    movq %rax,owner_v6_raw_select_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_raw_select_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    movabsq $1,%rdi
    jmp owner_v6_quiesce_again_call
.global owner_v6_quiesce_again_call,owner_v6_quiesce_again_return
owner_v6_quiesce_again_call:
    call hia_owner_terminal_quiesce_v3
owner_v6_quiesce_again_return:
    movq %rax,owner_v6_quiesce_again_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_quiesce_again_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq owner_registration(%rip),%rdi
    movabsq $4,%rsi
    movabsq $8,%rdx
    leaq owner_terminal_failure(%rip),%rcx
    leaq owner_terminal_v4_idtr_scratch(%rip),%r8
    jmp owner_v6_retire_again_call
.global owner_v6_retire_again_call,owner_v6_retire_again_return
owner_v6_retire_again_call:
    call hia_owner_registration_retire_v6
owner_v6_retire_again_return:
    movq %rax,owner_v6_retire_again_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_retire_again_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq task0_stack_top-160(%rip),%rdi
    leaq task0_stack_top(%rip),%rsi
    leaq task0_loop(%rip),%rdx
    leaq task0_end(%rip),%rcx
    movabsq $0,%r8
    jmp owner_v6_retained_frame_predicate_0_call
.global owner_v6_retained_frame_predicate_0_call,owner_v6_retained_frame_predicate_0_return
owner_v6_retained_frame_predicate_0_call:
    call hia_owner_current_frame
owner_v6_retained_frame_predicate_0_return:
    movq %rax,owner_v6_retained_frame_predicate_0_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_retained_frame_predicate_0_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    leaq task1_stack_top-160(%rip),%rdi
    leaq task1_stack_top(%rip),%rsi
    leaq task1_loop(%rip),%rdx
    leaq task1_end(%rip),%rcx
    movabsq $1,%r8
    jmp owner_v6_retained_frame_predicate_1_call
.global owner_v6_retained_frame_predicate_1_call,owner_v6_retained_frame_predicate_1_return
owner_v6_retained_frame_predicate_1_call:
    call hia_owner_current_frame
owner_v6_retained_frame_predicate_1_return:
    movq %rax,owner_v6_retained_frame_predicate_1_result(%rip)
    cmpq $1,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_retained_frame_predicate_1_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    jmp owner_v6_quiet_predicate_call
.global owner_v6_quiet_predicate_call,owner_v6_quiet_predicate_return
owner_v6_quiet_predicate_call:
    call hia_owner_terminal_quiet
owner_v6_quiet_predicate_return:
    movq %rax,owner_v6_quiet_predicate_result(%rip)
    cmpq $0,%rax
    jne owner_v6_failure
    leaq owner_registration(%rip),%rsi
    leaq owner_v6_quiet_predicate_state(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    stosq
    leaq task0_frame(%rip),%rsi
    movl $3,%ecx
    rep movsq
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    movl $2,%ecx
    rep movsq
    jmp owner_v6_done
.global owner_v6_done,owner_v6_halt
owner_v6_done:
    movb $'R',%al
    outb %al,$0xe9
    jmp owner_v7_pre_pause_setup
owner_v6_halt:
    hlt
    jmp owner_v6_halt
.global owner_v6_failure,owner_v6_failure_halt
owner_v6_failure:
    cli
    movb $'F',%al
    outb %al,$0xe9
owner_v6_failure_halt:
    hlt
    jmp owner_v6_failure_halt
.section .bss.owner_terminal,"aw",@nobits
.balign 16
owner_v6_before: .skip 262144
owner_v6_fresh_registration: .skip 80
owner_v6_capture: .skip 304
owner_v6_decision: .skip 624
owner_v6_stale_epoch_result: .skip 8
owner_v6_stale_epoch_state: .skip 128
owner_v6_stale_generation_result: .skip 8
owner_v6_stale_generation_state: .skip 128
owner_v6_wrong_sink_result: .skip 8
owner_v6_wrong_sink_state: .skip 128
owner_v6_scratch_alias_result: .skip 8
owner_v6_scratch_alias_state: .skip 128
owner_v6_copied_registration_result: .skip 8
owner_v6_copied_registration_state: .skip 128
owner_v6_retire_result: .skip 8
owner_v6_retire_state: .skip 128
owner_v6_initialize_original_result: .skip 8
owner_v6_initialize_original_state: .skip 128
owner_v6_acquire4_original_result: .skip 8
owner_v6_acquire4_original_state: .skip 128
owner_v6_release3_original_result: .skip 8
owner_v6_release3_original_state: .skip 128
owner_v6_exhausted_original_result: .skip 8
owner_v6_exhausted_original_state: .skip 128
owner_v6_last_odd_original_result: .skip 8
owner_v6_last_odd_original_state: .skip 128
owner_v6_zero_original_result: .skip 8
owner_v6_zero_original_state: .skip 128
owner_v6_wrap_original_result: .skip 8
owner_v6_wrap_original_state: .skip 128
owner_v6_capture_original_result: .skip 8
owner_v6_capture_original_state: .skip 128
owner_v6_capture_leased_original_result: .skip 8
owner_v6_capture_leased_original_state: .skip 128
owner_v6_mutate_original_result: .skip 8
owner_v6_mutate_original_state: .skip 128
owner_v6_select_original_result: .skip 8
owner_v6_select_original_state: .skip 128
owner_v6_terminal_release_original_result: .skip 8
owner_v6_terminal_release_original_state: .skip 128
owner_v6_detach_original_result: .skip 8
owner_v6_detach_original_state: .skip 128
owner_v6_detach_idtr_original_result: .skip 8
owner_v6_detach_idtr_original_state: .skip 128
owner_v6_initialize_copy_result: .skip 8
owner_v6_initialize_copy_state: .skip 128
owner_v6_acquire4_copy_result: .skip 8
owner_v6_acquire4_copy_state: .skip 128
owner_v6_release3_copy_result: .skip 8
owner_v6_release3_copy_state: .skip 128
owner_v6_exhausted_copy_result: .skip 8
owner_v6_exhausted_copy_state: .skip 128
owner_v6_last_odd_copy_result: .skip 8
owner_v6_last_odd_copy_state: .skip 128
owner_v6_zero_copy_result: .skip 8
owner_v6_zero_copy_state: .skip 128
owner_v6_wrap_copy_result: .skip 8
owner_v6_wrap_copy_state: .skip 128
owner_v6_capture_copy_result: .skip 8
owner_v6_capture_copy_state: .skip 128
owner_v6_capture_leased_copy_result: .skip 8
owner_v6_capture_leased_copy_state: .skip 128
owner_v6_mutate_copy_result: .skip 8
owner_v6_mutate_copy_state: .skip 128
owner_v6_select_copy_result: .skip 8
owner_v6_select_copy_state: .skip 128
owner_v6_terminal_release_copy_result: .skip 8
owner_v6_terminal_release_copy_state: .skip 128
owner_v6_detach_copy_result: .skip 8
owner_v6_detach_copy_state: .skip 128
owner_v6_detach_idtr_copy_result: .skip 8
owner_v6_detach_idtr_copy_state: .skip 128
owner_v6_initialize_fresh_result: .skip 8
owner_v6_initialize_fresh_state: .skip 128
owner_v6_raw_park_result: .skip 8
owner_v6_raw_park_state: .skip 128
owner_v6_raw_take_result: .skip 8
owner_v6_raw_take_state: .skip 128
owner_v6_raw_transfer_result: .skip 8
owner_v6_raw_transfer_state: .skip 128
owner_v6_raw_publish_result: .skip 8
owner_v6_raw_publish_state: .skip 128
owner_v6_raw_select_result: .skip 8
owner_v6_raw_select_state: .skip 128
owner_v6_quiesce_again_result: .skip 8
owner_v6_quiesce_again_state: .skip 128
owner_v6_retire_again_result: .skip 8
owner_v6_retire_again_state: .skip 128
owner_v6_retained_frame_predicate_0_result: .skip 8
owner_v6_retained_frame_predicate_0_state: .skip 128
owner_v6_retained_frame_predicate_1_result: .skip 8
owner_v6_retained_frame_predicate_1_state: .skip 128
owner_v6_quiet_predicate_result: .skip 8
owner_v6_quiet_predicate_state: .skip 128

/* v7: owned task pages, independent permanent reclamation control stack. */
.global pml4
.section .text.owner_v7,"ax",@progbits
.code64
.global owner_v7_pre_pause_setup
owner_v7_pre_pause_setup:
    movl $20000000,%ecx
.global owner_v7_pre_pause,owner_v7_pre_pause_end
owner_v7_pre_pause:
    pause
    subq $1,%rcx
    jne owner_v7_pre_pause
owner_v7_pre_pause_end:
    leaq owner_v7_restore_frame(%rip),%rdi
    jmp owner_v7_restore_call
.global owner_v7_restore_call,owner_v7_unexpected_return
owner_v7_restore_call:
    call hia_restore_frame
owner_v7_unexpected_return:
    jmp owner_v7_failure
.global owner_v7_control_entry
owner_v7_control_entry:
    movq %r15,owner_v7_incoming_gprs+0(%rip)
    movq %r14,owner_v7_incoming_gprs+8(%rip)
    movq %r13,owner_v7_incoming_gprs+16(%rip)
    movq %r12,owner_v7_incoming_gprs+24(%rip)
    movq %r11,owner_v7_incoming_gprs+32(%rip)
    movq %r10,owner_v7_incoming_gprs+40(%rip)
    movq %r9,owner_v7_incoming_gprs+48(%rip)
    movq %r8,owner_v7_incoming_gprs+56(%rip)
    movq %rbp,owner_v7_incoming_gprs+64(%rip)
    movq %rdi,owner_v7_incoming_gprs+72(%rip)
    movq %rsi,owner_v7_incoming_gprs+80(%rip)
    movq %rdx,owner_v7_incoming_gprs+88(%rip)
    movq %rcx,owner_v7_incoming_gprs+96(%rip)
    movq %rbx,owner_v7_incoming_gprs+104(%rip)
    movq %rax,owner_v7_incoming_gprs+112(%rip)
    movq %rsp,owner_v7_incoming_rsp(%rip)
    leaq owner_v7_control_stack_top(%rip),%r11
    cmpq %r11,%rsp
    jne owner_v7_alias_refused
    movabsq $6357265,%r11
    cmpq %r11,owner_v7_incoming_gprs+0(%rip)
    jne owner_v7_failure
    movabsq $6357538,%r11
    cmpq %r11,owner_v7_incoming_gprs+8(%rip)
    jne owner_v7_failure
    movabsq $6357811,%r11
    cmpq %r11,owner_v7_incoming_gprs+16(%rip)
    jne owner_v7_failure
    movabsq $6358084,%r11
    cmpq %r11,owner_v7_incoming_gprs+24(%rip)
    jne owner_v7_failure
    movabsq $6358357,%r11
    cmpq %r11,owner_v7_incoming_gprs+32(%rip)
    jne owner_v7_failure
    movabsq $6358630,%r11
    cmpq %r11,owner_v7_incoming_gprs+40(%rip)
    jne owner_v7_failure
    movabsq $6358903,%r11
    cmpq %r11,owner_v7_incoming_gprs+48(%rip)
    jne owner_v7_failure
    movabsq $6359176,%r11
    cmpq %r11,owner_v7_incoming_gprs+56(%rip)
    jne owner_v7_failure
    movabsq $0,%r11
    cmpq %r11,owner_v7_incoming_gprs+64(%rip)
    jne owner_v7_failure
    movabsq $6359722,%r11
    cmpq %r11,owner_v7_incoming_gprs+72(%rip)
    jne owner_v7_failure
    movabsq $6359995,%r11
    cmpq %r11,owner_v7_incoming_gprs+80(%rip)
    jne owner_v7_failure
    movabsq $6360268,%r11
    cmpq %r11,owner_v7_incoming_gprs+88(%rip)
    jne owner_v7_failure
    movabsq $6360541,%r11
    cmpq %r11,owner_v7_incoming_gprs+96(%rip)
    jne owner_v7_failure
    movabsq $6360814,%r11
    cmpq %r11,owner_v7_incoming_gprs+104(%rip)
    jne owner_v7_failure
    movabsq $6361087,%r11
    cmpq %r11,owner_v7_incoming_gprs+112(%rip)
    jne owner_v7_failure
.global owner_v7_control_stack_admitted
owner_v7_control_stack_admitted:
    pushfq
    popq %rax
    movq %rax,owner_v7_incoming_flags(%rip)
    testq $0x600,%rax
    jne owner_v7_failure
    movb $'H',%al
    outb %al,$0xe9
    leaq owner_registration(%rip),%rsi
    leaq owner_v7_gate_registration(%rip),%rdi
    movl $10,%ecx
    rep movsq
    movq owner_epoch(%rip),%rax
    movq %rax,owner_v7_gate_epoch(%rip)
    leaq task0_frame(%rip),%rsi
    leaq owner_v7_gate_triad(%rip),%rdi
    movl $3,%ecx
    rep movsq
    movabsq $1,%rdi
    leaq owner_terminal_failure(%rip),%rsi
    leaq owner_terminal_v4_idtr_scratch(%rip),%rdx
    jmp owner_v7_reclaim_call
.global owner_v7_reclaim_call,owner_v7_reclaim_return
owner_v7_reclaim_call:
    call hia_owner_stack_reclaim_v7
owner_v7_reclaim_return:
    movq %rax,owner_v7_reclaim_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reclaim_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    movb $'S',%al
    outb %al,$0xe9
    movl $20000000,%ecx
.global owner_v7_scrub_pause,owner_v7_scrub_pause_end
owner_v7_scrub_pause:
    pause
    subq $1,%rcx
    jne owner_v7_scrub_pause
owner_v7_scrub_pause_end:
    jmp owner_v8_start
    leaq owner_v7_pool+0(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_0_call
.global owner_v7_stale_0_call,owner_v7_stale_0_return
owner_v7_stale_0_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_0_return:
    movq %rax,owner_v7_stale_0_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_0_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+0(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_0_call
.global owner_v7_reuse_0_call,owner_v7_reuse_0_return
owner_v7_reuse_0_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_0_return:
    movq %rax,owner_v7_reuse_0_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_0_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+0(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+4096(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_1_call
.global owner_v7_stale_1_call,owner_v7_stale_1_return
owner_v7_stale_1_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_1_return:
    movq %rax,owner_v7_stale_1_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_1_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+4096(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_1_call
.global owner_v7_reuse_1_call,owner_v7_reuse_1_return
owner_v7_reuse_1_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_1_return:
    movq %rax,owner_v7_reuse_1_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_1_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+4096(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+8192(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_2_call
.global owner_v7_stale_2_call,owner_v7_stale_2_return
owner_v7_stale_2_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_2_return:
    movq %rax,owner_v7_stale_2_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_2_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+8192(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_2_call
.global owner_v7_reuse_2_call,owner_v7_reuse_2_return
owner_v7_reuse_2_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_2_return:
    movq %rax,owner_v7_reuse_2_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_2_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+8192(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+12288(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_3_call
.global owner_v7_stale_3_call,owner_v7_stale_3_return
owner_v7_stale_3_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_3_return:
    movq %rax,owner_v7_stale_3_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_3_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+12288(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_3_call
.global owner_v7_reuse_3_call,owner_v7_reuse_3_return
owner_v7_reuse_3_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_3_return:
    movq %rax,owner_v7_reuse_3_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_3_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+12288(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+20480(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_5_call
.global owner_v7_stale_5_call,owner_v7_stale_5_return
owner_v7_stale_5_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_5_return:
    movq %rax,owner_v7_stale_5_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_5_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+20480(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_5_call
.global owner_v7_reuse_5_call,owner_v7_reuse_5_return
owner_v7_reuse_5_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_5_return:
    movq %rax,owner_v7_reuse_5_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_5_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+20480(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+24576(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_6_call
.global owner_v7_stale_6_call,owner_v7_stale_6_return
owner_v7_stale_6_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_6_return:
    movq %rax,owner_v7_stale_6_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_6_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+24576(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_6_call
.global owner_v7_reuse_6_call,owner_v7_reuse_6_return
owner_v7_reuse_6_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_6_return:
    movq %rax,owner_v7_reuse_6_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_6_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+24576(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+28672(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_7_call
.global owner_v7_stale_7_call,owner_v7_stale_7_return
owner_v7_stale_7_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_7_return:
    movq %rax,owner_v7_stale_7_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_7_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+28672(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_7_call
.global owner_v7_reuse_7_call,owner_v7_reuse_7_return
owner_v7_reuse_7_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_7_return:
    movq %rax,owner_v7_reuse_7_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_7_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+28672(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq owner_v7_pool+32768(%rip),%rdi
    movabsq $1,%rsi
    movabsq $0,%rdx
    jmp owner_v7_stale_8_call
.global owner_v7_stale_8_call,owner_v7_stale_8_return
owner_v7_stale_8_call:
    call hia_owner_page_recycle_v7
owner_v7_stale_8_return:
    movq %rax,owner_v7_stale_8_result(%rip)
    cmpq $9,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_stale_8_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+32768(%rip),%rdi
    movabsq $2,%rsi
    movabsq $0,%rdx
    jmp owner_v7_reuse_8_call
.global owner_v7_reuse_8_call,owner_v7_reuse_8_return
owner_v7_reuse_8_call:
    call hia_owner_page_recycle_v7
owner_v7_reuse_8_return:
    movq %rax,owner_v7_reuse_8_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_reuse_8_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq owner_v7_pool+32768(%rip),%rdi
    movl $512,%ecx
    movabsq $16045690984503098046,%rax
    rep stosq
    leaq task0_stack_top-160(%rip),%rdi
    leaq task0_stack_top(%rip),%rsi
    leaq task0_loop(%rip),%rdx
    leaq task0_end(%rip),%rcx
    movabsq $0,%r8
    jmp owner_v7_invalid_old_frame_0_call
.global owner_v7_invalid_old_frame_0_call,owner_v7_invalid_old_frame_0_return
owner_v7_invalid_old_frame_0_call:
    call hia_owner_current_frame
owner_v7_invalid_old_frame_0_return:
    movq %rax,owner_v7_invalid_old_frame_0_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_invalid_old_frame_0_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    leaq task1_stack_top-160(%rip),%rdi
    leaq task1_stack_top(%rip),%rsi
    leaq task1_loop(%rip),%rdx
    leaq task1_end(%rip),%rcx
    movabsq $1,%r8
    jmp owner_v7_invalid_old_frame_1_call
.global owner_v7_invalid_old_frame_1_call,owner_v7_invalid_old_frame_1_return
owner_v7_invalid_old_frame_1_call:
    call hia_owner_current_frame
owner_v7_invalid_old_frame_1_return:
    movq %rax,owner_v7_invalid_old_frame_1_result(%rip)
    cmpq $0,%rax
    jne owner_v7_failure
    leaq owner_v7_ledger(%rip),%rsi
    leaq owner_v7_invalid_old_frame_1_ledger(%rip),%rdi
    movl $64,%ecx
    rep movsq
    jmp owner_v7_done
.global owner_v7_done,owner_v7_halt
owner_v7_done:
    movb $'P',%al
    outb %al,$0xe9
owner_v7_halt:
    hlt
    jmp owner_v7_halt
.global owner_v7_alias_refused,owner_v7_alias_halt
owner_v7_alias_refused:
    cli
    movb $'X',%al
    outb %al,$0xe9
owner_v7_alias_halt:
    hlt
    jmp owner_v7_alias_halt
.global owner_v7_failure,owner_v7_failure_halt
owner_v7_failure:
    cli
    movb $'F',%al
    outb %al,$0xe9
owner_v7_failure_halt:
    hlt
    jmp owner_v7_failure_halt
.section .rodata.owner_v7,"a",@progbits
.balign 16
owner_v7_restore_guard_lo: .quad 0x123456780badcafe,0
.global owner_v7_restore_frame
owner_v7_restore_frame:
    .quad 6357265,6357538,6357811,6358084,6358357,6358630,6358903,6359176,0,6359722,6359995,6360268,6360541,6360814,6361087
    .quad owner_v7_control_entry,24,2,owner_v7_control_stack_top,16
owner_v7_restore_frame_end:
owner_v7_restore_guard_hi: .quad 0x87654321c001d00d,0
.section .bss.owner_v7_slab,"aw",@nobits
.balign 4096
.global owner_v7_slab
owner_v7_slab: .skip 3584
.global owner_v7_ledger
owner_v7_ledger: .skip 512
    .skip 40960
.section .bss.owner_v7_pool,"aw",@nobits
.balign 4096
.global owner_v7_pool,task0_stack,task0_stack_top,task1_stack,task1_stack_top
owner_v7_pool:
task0_stack: .skip 16384
task0_stack_top: .skip 4096
task1_stack: .skip 16384
task1_stack_top: .skip 4096
    .skip 221184
owner_v7_pool_end:
.section .bss.owner_v7_boot,"aw",@nobits
.balign 16
owner_v7_boot_stack: .skip 65536
owner_v7_boot_stack_top: .skip 16
.section .bss.owner_v7_control,"aw",@nobits
.balign 16
owner_v7_control_stack: .skip 65536
owner_v7_control_stack_top: .skip 16
.section .bss.owner_v7_observer,"aw",@nobits
.balign 16
owner_v7_observer:
owner_v7_initial_ledger: .skip 512
owner_v7_incoming_gprs: .skip 120
owner_v7_incoming_rsp: .skip 8
owner_v7_incoming_flags: .skip 8
owner_v7_gate_registration: .skip 80
owner_v7_gate_epoch: .skip 8
owner_v7_gate_triad: .skip 24
owner_v7_bootstrap_result: .skip 8
owner_v7_bootstrap_ledger: .skip 512
owner_v7_bootstrap_again_result: .skip 8
owner_v7_bootstrap_again_ledger: .skip 512
owner_v7_claim_0_result: .skip 8
owner_v7_claim_0_ledger: .skip 512
owner_v7_claim_1_result: .skip 8
owner_v7_claim_1_ledger: .skip 512
owner_v7_claim_2_result: .skip 8
owner_v7_claim_2_ledger: .skip 512
owner_v7_claim_3_result: .skip 8
owner_v7_claim_3_ledger: .skip 512
owner_v7_claim_4_result: .skip 8
owner_v7_claim_4_ledger: .skip 512
owner_v7_claim_5_result: .skip 8
owner_v7_claim_5_ledger: .skip 512
owner_v7_claim_6_result: .skip 8
owner_v7_claim_6_ledger: .skip 512
owner_v7_claim_7_result: .skip 8
owner_v7_claim_7_ledger: .skip 512
owner_v7_claim_8_result: .skip 8
owner_v7_claim_8_ledger: .skip 512
owner_v7_claim_9_result: .skip 8
owner_v7_claim_9_ledger: .skip 512
owner_v7_claim_again_result: .skip 8
owner_v7_claim_again_ledger: .skip 512
owner_v7_reclaim_result: .skip 8
owner_v7_reclaim_ledger: .skip 512
owner_v7_stale_0_result: .skip 8
owner_v7_stale_0_ledger: .skip 512
owner_v7_reuse_0_result: .skip 8
owner_v7_reuse_0_ledger: .skip 512
owner_v7_stale_1_result: .skip 8
owner_v7_stale_1_ledger: .skip 512
owner_v7_reuse_1_result: .skip 8
owner_v7_reuse_1_ledger: .skip 512
owner_v7_stale_2_result: .skip 8
owner_v7_stale_2_ledger: .skip 512
owner_v7_reuse_2_result: .skip 8
owner_v7_reuse_2_ledger: .skip 512
owner_v7_stale_3_result: .skip 8
owner_v7_stale_3_ledger: .skip 512
owner_v7_reuse_3_result: .skip 8
owner_v7_reuse_3_ledger: .skip 512
owner_v7_stale_5_result: .skip 8
owner_v7_stale_5_ledger: .skip 512
owner_v7_reuse_5_result: .skip 8
owner_v7_reuse_5_ledger: .skip 512
owner_v7_stale_6_result: .skip 8
owner_v7_stale_6_ledger: .skip 512
owner_v7_reuse_6_result: .skip 8
owner_v7_reuse_6_ledger: .skip 512
owner_v7_stale_7_result: .skip 8
owner_v7_stale_7_ledger: .skip 512
owner_v7_reuse_7_result: .skip 8
owner_v7_reuse_7_ledger: .skip 512
owner_v7_stale_8_result: .skip 8
owner_v7_stale_8_ledger: .skip 512
owner_v7_reuse_8_result: .skip 8
owner_v7_reuse_8_ledger: .skip 512
owner_v7_invalid_old_frame_0_result: .skip 8
owner_v7_invalid_old_frame_0_ledger: .skip 512
owner_v7_invalid_old_frame_1_result: .skip 8
owner_v7_invalid_old_frame_1_ledger: .skip 512
owner_v7_observer_end:

/* A fresh registration and epoch; the exhausted original remains sealed. */
.section .text.owner_v8,"ax",@progbits
.code64
.global owner_v8_start
owner_v8_start:
    leaq owner_v7_control_stack_top(%rip),%rax
    cmpq %rax,%rsp
    jne owner_v8_failure
    movq $2,%rdi
    leaq owner_v8_code_config(%rip),%rsi
    jmp owner_v8_initialize_call
.global owner_v8_initialize_call,owner_v8_initialize_return
owner_v8_initialize_call:
    call hia_owner_next_initialize_v8
owner_v8_initialize_return:
    movq %rax,owner_v8_initialize_result(%rip)
    cmpq $0,%rax
    jne owner_v8_failure
    leaq owner_registration(%rip),%rdi
    movq $2,%rsi
    xorq %rdx,%rdx
    jmp owner_v8_stale_lease_call
.global owner_v8_stale_lease_call,owner_v8_stale_lease_return
owner_v8_stale_lease_call:
    call hia_owner_lease_step
owner_v8_stale_lease_return:
    movq %rax,owner_v8_stale_lease_result(%rip)
    testq %rax,%rax
    jne owner_v8_failure
    leaq owner_registration(%rip),%rdi
    movq $8,%rsi
    movq $3,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    jmp owner_v8_stale_frame_call
.global owner_v8_stale_frame_call,owner_v8_stale_frame_return
owner_v8_stale_frame_call:
    call hia_owner_lease_select_mutate
owner_v8_stale_frame_return:
    movq %rax,owner_v8_stale_frame_result(%rip)
    testq %rax,%rax
    jne owner_v8_failure
    leaq owner_v8_registration(%rip),%rsi
    leaq owner_v8_initialized_record(%rip),%rdi
    movq $17,%rcx
    rep movsq
    leaq task0_stack_top-160(%rip),%rsi
    leaq owner_v8_initialized_frames(%rip),%rdi
    movq $20,%rcx
    rep movsq
    leaq task1_stack_top-160(%rip),%rsi
    movq $20,%rcx
    rep movsq
    movb $'I',%al
    outb %al,$0xe9
    movl $20000000,%ecx
.global owner_v8_ready_pause,owner_v8_ready_pause_end
owner_v8_ready_pause:
    pause
    subq $1,%rcx
    jne owner_v8_ready_pause
owner_v8_ready_pause_end:
    movabsq $APIC,%r12
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    movl short_native(%rip),%edx
    movl long_native(%rip),%ecx
    movl requested_ticks(%rip),%r8d
    jmp owner_v8_arm_call
.global owner_v8_arm_call,owner_v8_arm_return
owner_v8_arm_call:
    call f3
owner_v8_arm_return:
    movq %rax,owner_v8_arm_result(%rip)
    movl expected_count(%rip),%ecx
    cmpq %rcx,%rax
    jne owner_v8_failure
    leaq task0_stack_top-160(%rip),%rdi
    jmp owner_v8_first_restore_call
.global owner_v8_first_restore_call,owner_v8_first_restore_return
owner_v8_first_restore_call:
    call hia_restore_frame
owner_v8_first_restore_return:
    jmp owner_v8_failure
.global owner_v8_task0_loop,owner_v8_task0_end
owner_v8_task0_loop:
    cmpq $1048577,%rax
    jne owner_v8_failure
    cmpq $1048850,%rbx
    jne owner_v8_failure
    cmpq $1049123,%rcx
    jne owner_v8_failure
    cmpq $1049396,%rdx
    jne owner_v8_failure
    cmpq $1049669,%rsi
    jne owner_v8_failure
    cmpq $1049942,%rdi
    jne owner_v8_failure
    cmpq $1050215,%rbp
    jne owner_v8_failure
    cmpq $1050488,%r8
    jne owner_v8_failure
    cmpq $1050761,%r9
    jne owner_v8_failure
    cmpq $1051034,%r10
    jne owner_v8_failure
    cmpq $1051307,%r11
    jne owner_v8_failure
    cmpq $1051580,%r12
    jne owner_v8_failure
    cmpq $1051853,%r13
    jne owner_v8_failure
    cmpq $1052126,%r14
    jne owner_v8_failure
    cmpq $1052399,%r15
    jne owner_v8_failure
    cmpq $task0_stack_top,%rsp
    jne owner_v8_failure
    incq owner_v8_progress0(%rip)
    cmpq $0,owner_v8_requested(%rip)
    jne owner_v8_terminal
    jmp owner_v8_task0_loop
owner_v8_task0_end:
.global owner_v8_task1_loop,owner_v8_task1_end
owner_v8_task1_loop:
    cmpq $2097153,%rax
    jne owner_v8_failure
    cmpq $2097426,%rbx
    jne owner_v8_failure
    cmpq $2097699,%rcx
    jne owner_v8_failure
    cmpq $2097972,%rdx
    jne owner_v8_failure
    cmpq $2098245,%rsi
    jne owner_v8_failure
    cmpq $2098518,%rdi
    jne owner_v8_failure
    cmpq $2098791,%rbp
    jne owner_v8_failure
    cmpq $2099064,%r8
    jne owner_v8_failure
    cmpq $2099337,%r9
    jne owner_v8_failure
    cmpq $2099610,%r10
    jne owner_v8_failure
    cmpq $2099883,%r11
    jne owner_v8_failure
    cmpq $2100156,%r12
    jne owner_v8_failure
    cmpq $2100429,%r13
    jne owner_v8_failure
    cmpq $2100702,%r14
    jne owner_v8_failure
    cmpq $2100975,%r15
    jne owner_v8_failure
    cmpq $task1_stack_top,%rsp
    jne owner_v8_failure
    incq owner_v8_progress1(%rip)
    cmpq $0,owner_v8_requested(%rip)
    jne owner_v8_terminal
    jmp owner_v8_task1_loop
owner_v8_task1_end:
.balign 16
.global owner_v8_irq_dispatch
owner_v8_irq_dispatch:
    pushq %rbp
    pushq %r12
    pushq %r13
    movq %rdi,%rbp
    leaq owner_v8_task0_loop(%rip),%rsi
    leaq owner_v8_task0_end(%rip),%rdx
    leaq owner_v8_task1_loop(%rip),%rcx
    leaq owner_v8_task1_end(%rip),%r8
    movl expected_count(%rip),%r9d
    jmp owner_v8_irq_call
.global owner_v8_irq_call,owner_v8_irq_return
owner_v8_irq_call:
    call hia_owner_next_irq_v8
owner_v8_irq_return:
    testq %rax,%rax
    je owner_v8_failure
    movq %rax,%r13
    incq owner_v8_irq_count(%rip)
    movabsq $APIC,%rdi
    movq saved_apic_msr(%rip),%rsi
    jmp owner_v8_eoi_call
.global owner_v8_eoi_call,owner_v8_eoi_return
owner_v8_eoi_call:
    call f4
owner_v8_eoi_return:
    testq %rax,%rax
    jne owner_v8_failure
    movq %r13,%rax
    popq %r13
    popq %r12
    popq %rbp
    ret
.global owner_v8_terminal
owner_v8_terminal:
    cli
    cmpq $task0_stack_top,%rsp
    jne owner_v8_failure
    cmpq $8,owner_v8_irq_count(%rip)
    jne owner_v8_failure
    leaq owner_v8_registration(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq owner_v8_irq_dispatch(%rip),%rcx
    leaq owner_terminal_failure(%rip),%r8
    leaq owner_terminal_v4_idtr_scratch(%rip),%r9
    jmp owner_v8_detach_call
.global owner_v8_detach_call,owner_v8_detach_return
owner_v8_detach_call:
    call hia_owner_next_detach_v8
owner_v8_detach_return:
    movq %rax,owner_v8_detach_result(%rip)
    testq %rax,%rax
    jne owner_v8_failure
    leaq owner_v8_registration(%rip),%rdi
    movq $3,%rsi
    jmp owner_v8_release_call
.global owner_v8_release_call,owner_v8_release_return
owner_v8_release_call:
    call hia_owner_terminal_release
owner_v8_release_return:
    movq %rax,owner_v8_release_result(%rip)
    cmpq $4,%rax
    jne owner_v8_failure
    leaq owner_v8_return_frame(%rip),%rdi
    jmp owner_v8_final_restore_call
.global owner_v8_final_restore_call,owner_v8_final_restore_return
owner_v8_final_restore_call:
    call hia_restore_frame
owner_v8_final_restore_return:
    jmp owner_v8_failure
.global owner_v8_control_entry
owner_v8_control_entry:
    movq %rsp,owner_v8_final_rsp(%rip)
    movq %rbp,owner_v8_final_rbp(%rip)
    leaq owner_v7_control_stack_top(%rip),%rax
    cmpq %rax,%rsp
    jne owner_v8_failure
    testq %rbp,%rbp
    jne owner_v8_failure
    leaq owner_v8_registration(%rip),%rsi
    leaq owner_v8_pre_retire_record(%rip),%rdi
    movl $17,%ecx
    rep movsq
    movb $'L',%al
    outb %al,$0xe9
    movl $20000000,%ecx
.global owner_v8_completed_pause,owner_v8_completed_pause_end
owner_v8_completed_pause:
    pause
    subq $1,%rcx
    jne owner_v8_completed_pause
owner_v8_completed_pause_end:
    leaq owner_terminal_failure(%rip),%rdi
    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi
    jmp owner_v8_reclaim_call
.global owner_v8_reclaim_call,owner_v8_reclaim_return
owner_v8_reclaim_call:
    call hia_owner_next_reclaim_v8
owner_v8_reclaim_return:
    movq %rax,owner_v8_reclaim_result(%rip)
    testq %rax,%rax
    jne owner_v8_failure
    jmp owner_v8_done
.global owner_v8_done,owner_v8_halt
owner_v8_done:
    movb $'V',%al
    outb %al,$0xe9
owner_v8_halt:
    hlt
    jmp owner_v8_halt
.global owner_v8_refused,owner_v8_refused_halt
owner_v8_refused:
    movb $'N',%al
    outb %al,$0xe9
owner_v8_refused_halt:
    hlt
    jmp owner_v8_refused_halt
.global owner_v8_failure,owner_v8_failure_halt
owner_v8_failure:
    cli
    movb $'F',%al
    outb %al,$0xe9
owner_v8_failure_halt:
    hlt
    jmp owner_v8_failure_halt
.section .rodata.owner_v8,"a",@progbits
.balign 16
.global owner_v8_code_config
owner_v8_code_config:
    .quad owner_v8_task0_loop,owner_v8_task1_loop,hia_irq_entry,owner_v8_irq_dispatch,owner_terminal_failure,frame_ud_handler
.global owner_v8_return_frame
owner_v8_return_frame:
    .quad 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .quad owner_v8_control_entry,24,2,owner_v7_control_stack_top,16
.section .bss.owner_v8,"aw",@nobits
.balign 4096
.global owner_v8_registration,owner_v8_epoch,owner_v8_frame0,owner_v8_frame1,owner_v8_generation,owner_v8_dispatch
owner_v8_registration: .skip 80
owner_v8_epoch: .skip 8
owner_v8_frame0: .skip 8
owner_v8_frame1: .skip 8
owner_v8_generation: .skip 8
owner_v8_requested: .skip 8
    .skip 8
owner_v8_dispatch: .skip 8
owner_v8_initialize_result: .skip 8
owner_v8_stale_lease_result: .skip 8
owner_v8_stale_frame_result: .skip 8
owner_v8_arm_result: .skip 8
owner_v8_irq_count: .skip 8
owner_v8_progress0: .skip 8
owner_v8_progress1: .skip 8
owner_v8_detach_result: .skip 8
owner_v8_release_result: .skip 8
owner_v8_reclaim_result: .skip 8
owner_v8_final_rsp: .skip 8
owner_v8_final_rbp: .skip 8
owner_v8_initialized_record: .skip 136
owner_v8_initialized_frames: .skip 320
owner_v8_pre_retire_record: .skip 136
.global owner_v8_end
owner_v8_end:
