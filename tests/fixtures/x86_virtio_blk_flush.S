/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA boot, normal FLUSH/reopen stimulus and independent byte observation.
 * HIA owns PCI device writes, virtio initialization, queues and reclamation.
 * PCI observation writes only CF8 selectors and restores their prior value.
 */
.ifndef READER_MODE
.error "READER_MODE must be explicitly selected as 0 or 1"
.endif
.if READER_MODE
.if READER_MODE-1
.error "unsupported observer role"
.endif
.endif
.set DMA_BASE, 0x400000
.set DMA_BYTES, 0x9000
.set CTX_BASE, 0x500000
.set CTX_BYTES, 256
.set PAYLOAD, DMA_BASE+0x8200
.set CALL_BYTES, 200
.set RECORD_BYTES, 38608
.set LAST_CALL_AT, 256
.set SUBMIT_CALL_AT, 456
.set SUBMIT_CTX_AT, 656
.set COMPLETE_CTX_AT, 912
.set DMA_AT, 1168
.set INITIAL_PCI_AT, DMA_AT+DMA_BYTES
.set PCI_AT, INITIAL_PCI_AT+256
.set DEVICE_AT, PCI_AT+256
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    xorl %eax,%eax
    movl $__bss_start,%edi
    movl $__bss_end,%ecx
    subl %edi,%ecx
    shrl $2,%ecx
    rep stosl
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd_low,%eax
    orl $3,%eax
    movl %eax,pdpt
    xorl %ecx,%ecx
1:
    movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,pd_low(,%ecx,8)
    incl %ecx
    cmpl $4,%ecx
    jne 1b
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
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long_entry
fail32:
    movb $'F',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail32
.code64
.global long_entry
long_entry:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    leaq idt(%rip),%rdi
    leaq fault64(%rip),%rsi
    movl $256,%ecx
1:
    movw %si,0(%rdi)
    movw $0x18,2(%rdi)
    movw $0x8e00,4(%rdi)
    movq %rsi,%rax
    shrq $16,%rax
    movw %ax,6(%rdi)
    shrq $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    addq $16,%rdi
    loop 1b
    lidt idt_ptr(%rip)
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movl $CTX_BASE,%edi
    movl $(CTX_BYTES/8),%ecx
    xorl %eax,%eax
    rep stosq
    movl $DMA_BASE,%edi
    movl $(DMA_BYTES/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    leaq initial_pci_config(%rip),%rdi
    call observe_pci_only
    movabsq $0x1122334455667788,%rbx
    movabsq $0x2233445566778899,%rbp
    movabsq $0x33445566778899aa,%r12
    movabsq $0x445566778899aabb,%r13
    movabsq $0x5566778899aabbcc,%r14
    movabsq $0x66778899aabbccdd,%r15
    movb $'I',stage(%rip)
    xorl %edi,%edi
    xorl %r9d,%r9d
    call invoke_native
    testq %rax,%rax
    jne fail64
    call emit_record
.if READER_MODE
reader_loop:
    movq triplet(%rip),%rax
    leaq destination_sectors(%rip),%rdx
    movq (%rdx,%rax,8),%r9
    movl $1,%edi
    movq $4,request_phase(%rip)
    call perform_request
    incq triplet(%rip)
    cmpq $3,triplet(%rip)
    jne reader_loop
.else
triplet_loop:
    movq triplet(%rip),%rax
    leaq source_sectors(%rip),%rdx
    movq (%rdx,%rax,8),%r9
    movl $1,%edi
    movq $0,request_phase(%rip)
    call perform_request
    movq triplet(%rip),%rax
    incb %al
    movl $PAYLOAD,%edi
    movl $512,%ecx
1:
    xorb %al,(%rdi)
    incq %rdi
    loop 1b
    movq triplet(%rip),%rax
    leaq destination_sectors(%rip),%rdx
    movq (%rdx,%rax,8),%r9
    movl $2,%edi
    movq $1,request_phase(%rip)
    call perform_request
    movl $4,%edi
    xorl %r9d,%r9d
    movq $2,request_phase(%rip)
    call perform_request
    movq triplet(%rip),%rax
    leaq destination_sectors(%rip),%rdx
    movq (%rdx,%rax,8),%r9
    movl $1,%edi
    movq $3,request_phase(%rip)
    call perform_request
    incq triplet(%rip)
    cmpq $6,triplet(%rip)
    jne triplet_loop
.endif
    leaq pass_text(%rip),%rsi
    movl $10,%ecx
1:
    lodsb
    outb %al,$0xe9
    loop 1b
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

/* One public native call instruction, with every attempted/returned call counted. */
invoke_native:
    subq $8,%rsp
    movq %rdi,call_record+0(%rip)
    movq %r9,call_record+40(%rip)
    movq %rsp,call_record+56(%rip)
    pushfq
    popq %rax
    movq %rax,call_record+72(%rip)
    movw $0xcf8,%dx
    inl %dx,%eax
    movq %rax,call_record+88(%rip)
    movq %rbx,call_record+104(%rip)
    movq %rbp,call_record+112(%rip)
    movq %r12,call_record+120(%rip)
    movq %r13,call_record+128(%rip)
    movq %r14,call_record+136(%rip)
    movq %r15,call_record+144(%rip)
    movl $CTX_BASE,%esi
    movl $CTX_BYTES,%edx
    movl $DMA_BASE,%ecx
    movl $DMA_BYTES,%r8d
    movq %rsi,call_record+8(%rip)
    movq %rdx,call_record+16(%rip)
    movq %rcx,call_record+24(%rip)
    movq %r8,call_record+32(%rip)
    incq attempted_calls(%rip)
    cmpq $3,%rdi
    jne 1f
    incq poll_calls(%rip)
1:
.global native_call_site,native_return_site
native_call_site:
    call native_virtio_blk
native_return_site:
    movq %rax,call_record+48(%rip)
    movq %rsp,call_record+64(%rip)
    pushfq
    popq %rax
    movq %rax,call_record+80(%rip)
    movq %rbx,call_record+152(%rip)
    movq %rbp,call_record+160(%rip)
    movq %r12,call_record+168(%rip)
    movq %r13,call_record+176(%rip)
    movq %r14,call_record+184(%rip)
    movq %r15,call_record+192(%rip)
    movw $0xcf8,%dx
    inl %dx,%eax
    movq %rax,call_record+96(%rip)
    incq returned_calls(%rip)
    cmpq call_record+56(%rip),%rsp
    jne fail64
    cmpq call_record+88(%rip),%rax
    jne fail64
    movq call_record+80(%rip),%rax
    testq $0x600,%rax
    jne fail64
    leaq call_record+104(%rip),%rsi
    leaq call_record+152(%rip),%rdi
    movl $6,%ecx
    repe cmpsq
    jne fail64
    movq call_record+48(%rip),%rax
    addq $8,%rsp
    ret

/* Only normal mapped 512-byte requests, with no injected error or fault. */
perform_request:
    subq $8,%rsp
    movq %rdi,request_op(%rip)
    movq %r9,request_sector(%rip)
    movb $'S',stage(%rip)
    cmpq $1,%rdi
    jne 1f
    movl $PAYLOAD,%edi
    movl $64,%ecx
    movabsq $0xcccccccccccccccc,%rax
    rep stosq
1:
    movq request_op(%rip),%rdi
    movq request_sector(%rip),%r9
    call invoke_native
    testq %rax,%rax
    jne fail64
    incq submitted_requests(%rip)
    leaq call_record(%rip),%rsi
    leaq submit_record(%rip),%rdi
    movl $(CALL_BYTES/8),%ecx
    rep movsq
    movl $CTX_BASE,%esi
    leaq submit_context(%rip),%rdi
    movl $(CTX_BYTES/8),%ecx
    rep movsq
    movb $'P',stage(%rip)
poll_loop:
    movl $3,%edi
    xorl %r9d,%r9d
    call invoke_native
    testq %rax,%rax
    jnz 2f
    pause
    jmp poll_loop
2:
    cmpq $1,%rax
    jne fail64
    incq completed_requests(%rip)
    movq $1,event_kind(%rip)
    call emit_record
    addq $8,%rsp
    ret

/* Snapshot only after init or completed ownership transfer; output comes later. */
emit_record:
    subq $8,%rsp
    leaq output_record(%rip),%rdi
    movl $(RECORD_BYTES/8),%ecx
    xorl %eax,%eax
    rep stosq
    movabsq $0x313030554c465648,%rax /* HVFLU001 */
    movq %rax,output_record+0(%rip)
    movq $1,output_record+8(%rip)
    movq $RECORD_BYTES,output_record+16(%rip)
    movq event_kind(%rip),%rax
    movq %rax,output_record+24(%rip)
    movq completed_requests(%rip),%rax
    movq %rax,output_record+32(%rip)
    movq request_op(%rip),%rax
    movq %rax,output_record+40(%rip)
    movq request_sector(%rip),%rax
    movq %rax,output_record+48(%rip)
    movq triplet(%rip),%rax
    movq %rax,output_record+56(%rip)
    incq %rax
    movq %rax,output_record+72(%rip)
    movq request_phase(%rip),%rax
    movq %rax,output_record+64(%rip)
    movq attempted_calls(%rip),%rax
    movq %rax,output_record+80(%rip)
    movq returned_calls(%rip),%rax
    movq %rax,output_record+88(%rip)
    movq submitted_requests(%rip),%rax
    movq %rax,output_record+96(%rip)
    movq completed_requests(%rip),%rax
    movq %rax,output_record+104(%rip)
    movq poll_calls(%rip),%rax
    movq %rax,output_record+112(%rip)
    movq %cr0,%rax
    movq %rax,output_record+120(%rip)
    movq %cr3,%rax
    movq %rax,output_record+128(%rip)
    movq %cr4,%rax
    movq %rax,output_record+136(%rip)
    pushfq
    popq %rax
    movq %rax,output_record+144(%rip)
    movq record_sequence(%rip),%rax
    movq %rax,output_record+152(%rip)
    movl $0x80002000,output_record+160(%rip)
    leaq stack(%rip),%rax
    movq %rax,output_record+168(%rip)
    leaq stack_top(%rip),%rax
    movq %rax,output_record+176(%rip)
    leaq native_call_site(%rip),%rax
    movq %rax,output_record+184(%rip)
    leaq native_return_site(%rip),%rax
    movq %rax,output_record+192(%rip)
    movq $CTX_BASE,output_record+200(%rip)
    movq $DMA_BASE,output_record+208(%rip)
    movq fault_count(%rip),%rax
    movq %rax,output_record+216(%rip)
    movq $READER_MODE,output_record+224(%rip)
    leaq call_record(%rip),%rsi
    leaq output_record+LAST_CALL_AT(%rip),%rdi
    movl $(CALL_BYTES/8),%ecx
    rep movsq
    leaq submit_record(%rip),%rsi
    leaq output_record+SUBMIT_CALL_AT(%rip),%rdi
    movl $(CALL_BYTES/8),%ecx
    rep movsq
    leaq submit_context(%rip),%rsi
    leaq output_record+SUBMIT_CTX_AT(%rip),%rdi
    movl $(CTX_BYTES/8),%ecx
    rep movsq
    movl $CTX_BASE,%esi
    leaq output_record+COMPLETE_CTX_AT(%rip),%rdi
    movl $(CTX_BYTES/8),%ecx
    rep movsq
    movl $DMA_BASE,%esi
    leaq output_record+DMA_AT(%rip),%rdi
    movl $(DMA_BYTES/8),%ecx
    rep movsq
    leaq initial_pci_config(%rip),%rsi
    leaq output_record+INITIAL_PCI_AT(%rip),%rdi
    movl $32,%ecx
    rep movsq
    call observe_configuration
    leaq output_record(%rip),%rsi
    movl $RECORD_BYTES,%ecx
1:
    lodsb
    outb %al,$0xea
    loop 1b
    incq record_sequence(%rip)
    addq $8,%rsp
    ret

/* Known fixture slot4: no configuration-data or virtio-register writes here. */
observe_pci_only:
    movw $0xcf8,%dx
    inl %dx,%eax
    movl %eax,observation_cf8(%rip)
    xorl %r8d,%r8d
1:
    movl $0x80002000,%eax
    orl %r8d,%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    stosl
    addl $4,%r8d
    cmpl $256,%r8d
    jne 1b
    movl observation_cf8(%rip),%eax
    movw $0xcf8,%dx
    outl %eax,%dx
    ret
observe_configuration:
    subq $8,%rsp
    leaq output_record+PCI_AT(%rip),%rdi
    call observe_pci_only
    cmpl $0x10011af4,output_record+PCI_AT(%rip)
    jne fail64
    movl output_record+PCI_AT+16(%rip),%r10d
    testl $1,%r10d
    jz fail64
    andl $0xfffffffc,%r10d
    cmpl $0xffe4,%r10d
    ja fail64
    testl %r10d,%r10d
    jz fail64
    leaq output_record+DEVICE_AT(%rip),%rdi
    movw %r10w,%dx
    inl %dx,%eax
    stosq
    leal 4(%r10),%edx
    inl %dx,%eax
    stosq
    leal 8(%r10),%edx
    inl %dx,%eax
    stosq
    leal 12(%r10),%edx
    xorl %eax,%eax
    inw %dx,%ax
    stosq
    leal 14(%r10),%edx
    xorl %eax,%eax
    inw %dx,%ax
    stosq
    leal 18(%r10),%edx
    xorl %eax,%eax
    inb %dx,%al
    stosq
    leal 20(%r10),%edx
    inl %dx,%eax
    stosq
    leal 24(%r10),%edx
    inl %dx,%eax
    stosq
    addq $8,%rsp
    ret

fault64:
    cli
    incq fault_count(%rip)
    movb $'X',stage(%rip)
fail64:
    cli
    cld
    /* Passive failure evidence only: no further device access or native call. */
    movabsq $0x3130303046425648,%rax /* HVBF0001 */
    movq %rax,failure_record+0(%rip)
    movzbl stage(%rip),%eax
    movq %rax,failure_record+8(%rip)
    movq attempted_calls(%rip),%rax
    movq %rax,failure_record+16(%rip)
    movq returned_calls(%rip),%rax
    movq %rax,failure_record+24(%rip)
    leaq native_call_site(%rip),%rax
    movq %rax,failure_record+32(%rip)
    leaq native_return_site(%rip),%rax
    movq %rax,failure_record+40(%rip)
    movq $768,failure_record+48(%rip)
    leaq failure_record+56(%rip),%rdi
    leaq call_record(%rip),%rsi
    movl $CALL_BYTES,%ecx
    rep movsb
    movl $CTX_BASE,%esi
    movl $CTX_BYTES,%ecx
    rep movsb
    leaq initial_pci_config(%rip),%rsi
    movl $256,%ecx
    rep movsb
    leaq failure_record(%rip),%rsi
    movl $768,%ecx
1:
    lodsb
    outb %al,$0xea
    loop 1b
    movb $'F',%al
    outb %al,$0xe9
    movb stage(%rip),%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    hlt
    jmp fail64

.section .rodata,"a",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr:
    .word 31
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
source_sectors: .quad 5,9,17,31,47,63
destination_sectors: .quad 80,81,82,80,81,82
pass_text: .ascii "VFLU_PASS\n"
.section .bss,"aw",@nobits
.balign 4096
.global pml4,pdpt,pd_low
pml4: .skip 4096
pdpt: .skip 4096
pd_low: .skip 4096
idt: .skip 4096
.balign 16
stage: .skip 8
triplet: .skip 8
request_phase: .skip 8
request_op: .skip 8
request_sector: .skip 8
event_kind: .skip 8
attempted_calls: .skip 8
returned_calls: .skip 8
submitted_requests: .skip 8
completed_requests: .skip 8
poll_calls: .skip 8
record_sequence: .skip 8
fault_count: .skip 8
observation_cf8: .skip 8
initial_pci_config: .skip 256
call_record: .skip CALL_BYTES
submit_record: .skip CALL_BYTES
submit_context: .skip CTX_BYTES
failure_record: .skip 768
.global output_record
output_record: .skip RECORD_BYTES
.balign 16
.global stack,stack_top
stack: .skip 262144
stack_top:
.section .note.GNU-stack,"",@progbits
