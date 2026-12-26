/* ISOLATED SOURCE CANDIDATE: deferred observation on the next real IRQ.
 * Complete parent: 78fabab52426d99c9718299436224f2d55c41bc1.
 * Fixed BSP, two unchanged stack-top task loops, unchanged raw kernel gate.
 * Keep the single exact held3 CPU lease across every callback RET/IRET.
 * A later ordinary timer IRQ must capture the previously selected task on
 * its real stack, with exact owner successor and parked/active slot tuple.
 * Current RIP/flags may advance; no historical frame-byte equality is used.
 * This is no final release, no reclamation, no NMI/SMP/default integration.
 * No build, executable harness, compiler or runtime qualification is added. */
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
    movq %rax,owner_lease_last_status(%rip)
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
    movq %rax,owner_lease_last_status(%rip)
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
    /* Prior f25 success admitted prior <= U64_MAX-2. Adding one cannot
     * wrap. A successor U64_MAX-1 is observed but its next f25 refuses. */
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
    /* Existing current-task checks below still precede f4/f25.
     * Phase2 is not a stored IRET-completion or physical-ownership proof. */
    movq $2,owner_lease_phase(%rip)
    incq interrupt_count(%rip)
    movq active_task(%rip),%rax
    movq %rax,owner_lease_prior(%rip)
    /* Verify the actual interrupted RIP and old RSP belong to active task. */
    testq $1,owner_lease_prior(%rip)
    jnz check_task1
    movq 120(%rbp),%rax
    cmpq $task0_loop,%rax
    jb owner_lease_quarantine
    cmpq $task0_end,%rax
    jae owner_lease_quarantine
    cmpq $task0_stack_top,144(%rbp)
    jne owner_lease_quarantine
    leaq task0_stack_top-160(%rip),%rdx
    cmpq %rdx,%rbp
    jne owner_lease_quarantine
    jmp checked_frame
check_task1:
    testq $1,owner_lease_prior(%rip)
    jz owner_lease_quarantine
    movq 120(%rbp),%rax
    cmpq $task1_loop,%rax
    jb owner_lease_quarantine
    cmpq $task1_end,%rax
    jae owner_lease_quarantine
    cmpq $task1_stack_top,144(%rbp)
    jne owner_lease_quarantine
    leaq task1_stack_top-160(%rip),%rdx
    cmpq %rdx,%rbp
    jne owner_lease_quarantine
checked_frame:
    cmpq $0x18,128(%rbp)
    jne owner_lease_quarantine
    cmpq $0x10,152(%rbp)
    jne owner_lease_quarantine
    testq $0x200,136(%rbp)
    jz owner_lease_quarantine
    testq $1,owner_lease_prior(%rip)
    jz capture_task0
    jmp capture_task1
capture_task0:
    cmpq $1048577,112(%rbp)
    jne owner_lease_quarantine
    cmpq $1048850,104(%rbp)
    jne owner_lease_quarantine
    cmpq $1049123,96(%rbp)
    jne owner_lease_quarantine
    cmpq $1049396,88(%rbp)
    jne owner_lease_quarantine
    cmpq $1049669,80(%rbp)
    jne owner_lease_quarantine
    cmpq $1049942,72(%rbp)
    jne owner_lease_quarantine
    cmpq $1050215,64(%rbp)
    jne owner_lease_quarantine
    cmpq $1050488,56(%rbp)
    jne owner_lease_quarantine
    cmpq $1050761,48(%rbp)
    jne owner_lease_quarantine
    cmpq $1051034,40(%rbp)
    jne owner_lease_quarantine
    cmpq $1051307,32(%rbp)
    jne owner_lease_quarantine
    cmpq $1051580,24(%rbp)
    jne owner_lease_quarantine
    cmpq $1051853,16(%rbp)
    jne owner_lease_quarantine
    cmpq $1052126,8(%rbp)
    jne owner_lease_quarantine
    cmpq $1052399,0(%rbp)
    jne owner_lease_quarantine
    jmp capture_checked
capture_task1:
    cmpq $2097153,112(%rbp)
    jne owner_lease_quarantine
    cmpq $2097426,104(%rbp)
    jne owner_lease_quarantine
    cmpq $2097699,96(%rbp)
    jne owner_lease_quarantine
    cmpq $2097972,88(%rbp)
    jne owner_lease_quarantine
    cmpq $2098245,80(%rbp)
    jne owner_lease_quarantine
    cmpq $2098518,72(%rbp)
    jne owner_lease_quarantine
    cmpq $2098791,64(%rbp)
    jne owner_lease_quarantine
    cmpq $2099064,56(%rbp)
    jne owner_lease_quarantine
    cmpq $2099337,48(%rbp)
    jne owner_lease_quarantine
    cmpq $2099610,40(%rbp)
    jne owner_lease_quarantine
    cmpq $2099883,32(%rbp)
    jne owner_lease_quarantine
    cmpq $2100156,24(%rbp)
    jne owner_lease_quarantine
    cmpq $2100429,16(%rbp)
    jne owner_lease_quarantine
    cmpq $2100702,8(%rbp)
    jne owner_lease_quarantine
    cmpq $2100975,0(%rbp)
    jne owner_lease_quarantine
    jmp capture_checked
capture_checked:
    incq captured_frames(%rip)
    leaq active_task(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task1_frame(%rip),%rcx
    call hia_owner_lease_select
    testq %rax,%rax
    jz owner_lease_quarantine
    leaq task1_frame(%rip),%rdx
    testq $1,owner_lease_prior(%rip)
    jz owner_lease_chosen_cell
    leaq task0_frame(%rip),%rdx
owner_lease_chosen_cell:
    cmpq %rdx,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_selected_cell(%rip)
    /* f4 returns the cell address. Dereference once to obtain the frame. */
    movq (%rax),%r13
    movq %r13,owner_lease_selected_frame(%rip)
    leaq owner_registration(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    movq owner_lease_held(%rip),%rdx
    movq %rbp,%rcx
    movq %r13,%r8
    call hia_owner_lease_mutate
    movq %rax,owner_lease_last_status(%rip)
    testq %rax,%rax
    jnz owner_lease_quarantine
    /* All statuses, including partial 13 and published 14, stop above.
     * No assembly rollback, reset, release, or direct owner write exists. */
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
task0_stack: .skip 16384
task0_stack_top: .skip 8
.balign 16
task1_stack: .skip 16384
task1_stack_top: .skip 8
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
owner_lease_last_status: .skip 8
