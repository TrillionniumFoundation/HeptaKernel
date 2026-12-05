/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA independent observer: config reads, flags and a binary debug receipt.
 * Only native_e1000_pci may write PCI configuration data in this fixture.
 */
#ifndef NATIVE_PCI_EXPECT
#define NATIVE_PCI_EXPECT 0
#endif
.section .text,"ax",@progbits
.code64
.global native_pci_observe
.type native_pci_observe,@function
.macro PCI_TRIAL identifier,target,base,expected,interrupts=0
    movl $\identifier,pci_record(%rip)
    movq $\expected,pci_record+8(%rip)
    movl $\interrupts,pci_record+580(%rip)
    movabsq $\target,%rax
    movq %rax,pci_record+24(%rip)
    movabsq $\base,%rax
    movq %rax,pci_record+32(%rip)
    call pci_trial
    testq %rax,%rax
    jne pci_observe_return
.endm
native_pci_observe:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    /* Select a register distinct from every native transaction's last access. */
    movw $0xcf8,%dx
    movl $0x8000187c,%eax
    outl %eax,%dx
    movl $0x31494350,%eax /* PCI1, little endian. */
    movl %eax,pci_magic(%rip)
    leaq pci_magic(%rip),%rsi
    movl $4,%ecx
    call pci_emit
    PCI_TRIAL 1,0x80001800,0xf0000000,-16,1
    PCI_TRIAL 2,0x80002000,0xf0000000,-22
    PCI_TRIAL 3,0x80001800,0xe0000000,-22
    PCI_TRIAL 4,0x80001800,0xf0000001,-22
    PCI_TRIAL 5,0x180001800,0xf0000000,-22
    PCI_TRIAL 6,0x80001800,0x1f0000000,-22
    PCI_TRIAL 7,0,0xf0000000,-22
    PCI_TRIAL 8,0x80001800,0,-22
    PCI_TRIAL 9,0x80001800,0xf0000000,NATIVE_PCI_EXPECT
#if NATIVE_PCI_EXPECT == 0
    PCI_TRIAL 10,0x80001800,0xf0000000,0
#endif
    xorl %eax,%eax
pci_observe_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size native_pci_observe,.-native_pci_observe

pci_trial:
    subq $8,%rsp
    leaq pci_record+64(%rip),%rdi
    call pci_snapshot
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,pci_record+56(%rip)
    movq pci_record+24(%rip),%rdi
    movq pci_record+32(%rip),%rsi
    cmpl $1,pci_record+580(%rip)
    jne 1f
    sti
1:
    pushfq
    popq pci_record+40(%rip)
    call native_e1000_pci
    movq %rax,pci_record+16(%rip)
    pushfq
    popq pci_record+48(%rip)
    cli
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,pci_record+60(%rip)
    leaq pci_record+320(%rip),%rdi
    call pci_snapshot
    /* Construct the sole permitted data change without consulting native output. */
    leaq pci_record+64(%rip),%rsi
    leaq pci_expected(%rip),%rdi
    movl $32,%ecx
    rep movsq
    cmpq $0,pci_record+8(%rip)
    jne 2f
    movw $6,pci_expected+4(%rip)
    movl $0xf0000000,pci_expected+16(%rip)
2:
    movl $1,pci_record+576(%rip)
    movq pci_record+8(%rip),%rax
    cmpq %rax,pci_record+16(%rip)
    jne pci_trial_emit
    movq pci_record+40(%rip),%rax
    xorq pci_record+48(%rip),%rax
    testq $512,%rax
    jne pci_trial_emit
    movl pci_record+56(%rip),%eax
    cmpl %eax,pci_record+60(%rip)
    jne pci_trial_emit
    leaq pci_expected(%rip),%rsi
    leaq pci_record+320(%rip),%rdi
    movl $32,%ecx
    repe cmpsq
    jne pci_trial_emit
    movl $0,pci_record+576(%rip)
pci_trial_emit:
    leaq pci_record(%rip),%rsi
    movl $584,%ecx
    call pci_emit
    movl pci_record+576(%rip),%eax
    addq $8,%rsp
    ret

/* Read all 256 config bytes and preserve CF8, including absent-device bytes. */
pci_snapshot:
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,%r8d
    xorl %ecx,%ecx
1:
    movl $0x80001800,%eax
    orl %ecx,%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    stosl
    addl $4,%ecx
    cmpl $256,%ecx
    jne 1b
    movw $0xcf8,%dx
    movl %r8d,%eax
    outl %eax,%dx
    ret
pci_emit:
    lodsb
    outb %al,$0xea
    loop pci_emit
    ret

.section .bss,"aw",@nobits
.balign 8
pci_magic: .skip 8
pci_record: .skip 584
pci_expected: .skip 256
.section .note.GNU-stack,"",@progbits
