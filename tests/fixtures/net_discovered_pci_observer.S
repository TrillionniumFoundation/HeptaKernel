/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA hardware observer. Native HIA discovers BDF/BAR and configures PCI.
 * Snapshot all functions on buses 0..3; encode every present full config space.
 */
#ifndef NATIVE_DISCOVERY_EXPECT
#define NATIVE_DISCOVERY_EXPECT 0
#endif
.set DISCOVERY_WORK,0x500000
.set DISCOVERY_BYTES,784
.set CONFIG_BYTES,0x40000
.global discovered_context
.set discovered_context,DISCOVERY_WORK
.section .text,"ax",@progbits
.code64
.global native_pci_observe
.type native_pci_observe,@function
.macro DISCOVERY_TRIAL number,address,length,result,interrupts=0
    movl $\number,discovery_record(%rip)
    movl $\interrupts,discovery_record+4(%rip)
    movq $\result,discovery_record+8(%rip)
    movq $\address,discovery_record+48(%rip)
    movq $\length,discovery_record+56(%rip)
    call discovery_trial
    testq %rax,%rax
    jne discovery_return
.endm
.macro INIT_TRIAL number,result,interrupts=0,target_xor=0,base_xor=0
    movl $\number,discovery_record(%rip)
    movl $\interrupts,discovery_record+4(%rip)
    movq $\result,discovery_record+8(%rip)
    movl DISCOVERY_WORK,%eax
    movabsq $\target_xor,%rcx
    xorq %rcx,%rax
    movq %rax,discovery_record+48(%rip)
    movl DISCOVERY_WORK+4,%eax
    movabsq $\base_xor,%rcx
    xorq %rcx,%rax
    movq %rax,discovery_record+56(%rip)
    call discovery_trial
    testq %rax,%rax
    jne discovery_return
.endm
native_pci_observe:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
#ifdef NATIVE_DISCOVERY_FAULT
    call native_discovery_fault
    testq %rax,%rax
    jne discovery_return
#endif
    movw $0xcf8,%dx
    movl $0x8000187c,%eax
    outl %eax,%dx
    movl $0x31444350,discovery_magic(%rip) /* PCD1 */
    leaq discovery_magic(%rip),%rsi
    movl $4,%ecx
    call discovery_emit
    DISCOVERY_TRIAL 1,DISCOVERY_WORK,DISCOVERY_BYTES,-16,1
    DISCOVERY_TRIAL 2,DISCOVERY_WORK+4,DISCOVERY_BYTES,-22
    DISCOVERY_TRIAL 3,DISCOVERY_WORK,DISCOVERY_BYTES-1,-22
    DISCOVERY_TRIAL 4,DISCOVERY_WORK,DISCOVERY_BYTES+1,-22
    DISCOVERY_TRIAL 5,DISCOVERY_WORK,DISCOVERY_BYTES,NATIVE_DISCOVERY_EXPECT
#if NATIVE_DISCOVERY_EXPECT == 0 && !defined(NATIVE_DISCOVERY_ONLY)
    INIT_TRIAL 6,-16,1
    INIT_TRIAL 7,-22,0,1
    INIT_TRIAL 8,-22,0,0x100000000
    INIT_TRIAL 9,-22,0,0,1
    INIT_TRIAL 10,-22,0,0,0x100000000
    INIT_TRIAL 11,-116,0,0,0x20000
    INIT_TRIAL 12,0
    INIT_TRIAL 13,0
    /* Only map the BAR address produced by native discovery, using mode glue. */
    movl DISCOVERY_WORK+4,%eax
    movl %eax,%ecx
    shrl $21,%ecx
    andl $511,%ecx
    andl $0xffe00000,%eax
    orl $0x9b,%eax
    leaq pd_mmio(%rip),%rdx
    movq %rax,(%rdx,%rcx,8)
    movq %cr3,%rax
    movq %rax,%cr3
#endif
    xorl %eax,%eax
discovery_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size native_pci_observe,.-native_pci_observe

discovery_trial:
    subq $8,%rsp
    cmpl $5,discovery_record(%rip)
    ja 1f
    movl $(DISCOVERY_WORK-16),%edi
    movl $((DISCOVERY_BYTES+32)/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
1:
    leaq discovery_before(%rip),%rdi
    call discovery_snapshot
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,discovery_record+40(%rip)
    movq discovery_record+48(%rip),%rdi
    movq discovery_record+56(%rip),%rsi
    cmpl $0,discovery_record+4(%rip)
    je 2f
    sti
2:
    pushfq
    popq discovery_record+24(%rip)
    cmpl $5,discovery_record(%rip)
    ja 3f
    call native_e1000_discover
    jmp 4f
3:
#if NATIVE_DISCOVERY_EXPECT == 0 && !defined(NATIVE_DISCOVERY_ONLY)
    call native_discovered_pci
#else
    ud2
#endif
4:
    movq %rax,discovery_record+16(%rip)
    pushfq
    popq discovery_record+32(%rip)
    cli
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,discovery_record+44(%rip)
    leaq discovery_after(%rip),%rdi
    call discovery_snapshot
    leaq discovery_before(%rip),%rsi
    leaq discovery_expected(%rip),%rdi
    movl $(CONFIG_BYTES/8),%ecx
    rep movsq
    cmpl $12,discovery_record(%rip)
    jb 5f
    movl DISCOVERY_WORK,%eax
    andl $0x7fffffff,%eax
    cmpl $CONFIG_BYTES,%eax
    jae discovery_bad
    leaq discovery_expected(%rip),%rdi
    movw $6,4(%rdi,%rax)
5:
    movl $1,discovery_record+64(%rip)
    movq discovery_record+8(%rip),%rax
    cmpq %rax,discovery_record+16(%rip)
    jne discovery_emit_record
    movq discovery_record+24(%rip),%rax
    xorq discovery_record+32(%rip),%rax
    testq $512,%rax
    jne discovery_emit_record
    movl discovery_record+40(%rip),%eax
    cmpl %eax,discovery_record+44(%rip)
    jne discovery_emit_record
    leaq discovery_expected(%rip),%rsi
    leaq discovery_after(%rip),%rdi
    movl $(CONFIG_BYTES/8),%ecx
    repe cmpsq
    jne discovery_emit_record
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,DISCOVERY_WORK-16
    jne discovery_emit_record
    cmpq %rax,DISCOVERY_WORK-8
    jne discovery_emit_record
    cmpq %rax,DISCOVERY_WORK+DISCOVERY_BYTES
    jne discovery_emit_record
    cmpq %rax,DISCOVERY_WORK+DISCOVERY_BYTES+8
    jne discovery_emit_record
    cmpl $5,discovery_record(%rip)
    jae 6f
    movl $DISCOVERY_WORK,%edi
    movl $(DISCOVERY_BYTES/8),%ecx
    repe scasq
    jne discovery_emit_record
6:
    movl $0,discovery_record+64(%rip)
    jmp discovery_emit_record
discovery_bad:
    movl $1,discovery_record+64(%rip)
discovery_emit_record:
    leaq discovery_record(%rip),%rsi
    movl $72,%ecx
    call discovery_emit
    movl $(DISCOVERY_WORK-16),%esi
    movl $(DISCOVERY_BYTES+32),%ecx
    call discovery_emit
    leaq discovery_before(%rip),%rsi
    call discovery_emit_snapshot
    leaq discovery_after(%rip),%rsi
    call discovery_emit_snapshot
    movl discovery_record+64(%rip),%eax
    addq $8,%rsp
    ret

discovery_snapshot:
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,%r8d
    xorl %r9d,%r9d
1:
    movl %r9d,%r11d
    shll $8,%r11d
    orl $0x80000000,%r11d
    movl %r11d,%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    stosl
    cmpw $0xffff,%ax
    jne 2f
    movl $-1,%eax
    movl $63,%ecx
    rep stosl
    jmp 4f
2:
    movl $4,%r10d
3:
    movl %r11d,%eax
    orl %r10d,%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    stosl
    addl $4,%r10d
    cmpl $256,%r10d
    jne 3b
4:
    incl %r9d
    cmpl $1024,%r9d
    jne 1b
    movl %r8d,%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    ret

discovery_emit_snapshot:
    movl $1024,%r9d
1:
    cmpw $0xffff,(%rsi)
    jne 2f
    xorl %eax,%eax
    outb %al,$0xea
    addq $256,%rsi
    jmp 4f
2:
    movb $1,%al
    outb %al,$0xea
    movl $256,%ecx
3:
    lodsb
    outb %al,$0xea
    loop 3b
4:
    decl %r9d
    jne 1b
    ret
discovery_emit:
    lodsb
    outb %al,$0xea
    loop discovery_emit
    ret
.section .bss,"aw",@nobits
.balign 8
discovery_magic: .skip 8
discovery_record: .skip 72
discovery_before: .skip CONFIG_BYTES
discovery_after: .skip CONFIG_BYTES
discovery_expected: .skip CONFIG_BYTES
.section .note.GNU-stack,"",@progbits
