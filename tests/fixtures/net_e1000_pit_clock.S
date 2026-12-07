/* The bounded transport is derived from net_e1000_irq.S by the exact
 * transformations checked by the PIT clock harness. Clock loops below are
 * independent test observations, not a TCP timer or retransmission policy. */
.set CLOCK_STATE,0x520000
.set CLOCK_BYTES,114816
/* SPDX-License-Identifier: GPL-2.0-only
 * Independent boot / CPU-frame / DMA observer for native e1000 INTx.
 * Native HIA owns IRQ dispatch, ICR clear, PIC acknowledgement, RX/TX
 * completion, queue transitions, PCI setup and the endpoint protocol.
 * Runtime workers wait only for IRQ-published state. No RX/TX polling.
 */
#define HEPTAKERNEL_NATIVE_E1000_PCI
#define HEPTAKERNEL_NATIVE_NDP_MCAST
.set IRQ_STATE,0x500000
.set IRQ_BYTES,65792
.set MMIO, 0xf0000000
.set DMA, 0x400000
.set DMA_BYTES, 0x14000
#ifdef HEPTAKERNEL_NATIVE_E1000_DISCOVERY
#define HEPTAKERNEL_NATIVE_E1000_PCI
#endif
.macro NET_LOAD_MMIO destination
#ifdef HEPTAKERNEL_NATIVE_E1000_DISCOVERY
    movl discovered_context+4(%rip),\destination
#else
    movl $MMIO,\destination
#endif
.endm
.macro NET_QUEUE_CALL operation
#ifdef HEPTAKERNEL_NATIVE_E1000_DISCOVERY
    .ifc \operation,net_init
    movl $discovered_context,%edx
    .else
    .ifc \operation,net_submit
    movl $discovered_context,%r8d
    .else
    movl $discovered_context,%ecx
    .endif
    .endif
#endif
    call \operation
.endm
#ifndef NET_FRAME_COUNT
#define NET_FRAME_COUNT 61
#endif
#ifndef NET_PROTOCOL_ENTRY
#define NET_PROTOCOL_ENTRY net_endpoint
#endif
#ifndef NET_MIN_REPLY
#define NET_MIN_REPLY 60
#endif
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
    movl $pd_mmio,%eax
    orl $3,%eax
    movl %eax,pdpt+24
    xorl %ecx,%ecx
1:
    movl %ecx,%eax
    shll $21,%eax
    orl $0x83,%eax
    movl %eax,pd_low(,%ecx,8)
    incl %ecx
    cmpl $4,%ecx
    jne 1b
    movl $(MMIO|0x9b),pd_mmio+384*8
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
    orl $0x80000001,%eax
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
    leaq native_kernel_rf_irq(%rip),%rax
    leaq idt+32*16(%rip),%rdi
    movl $16,%ecx
2:  call write_irq_gate
    addq $16,%rdi
    loop 2b
    leaq diagnostic_ud(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    call write_irq_gate
    leaq diagnostic_nmi(%rip),%rax
    leaq idt+2*16(%rip),%rdi
    call write_irq_gate
    leaq diagnostic_gp(%rip),%rax
    leaq idt+13*16(%rip),%rdi
    call write_irq_gate
    leaq diagnostic_pf(%rip),%rax
    leaq idt+14*16(%rip),%rdi
    call write_irq_gate
    leaq idt_ptr(%rip),%rdi
    call native_idt_activate
    testq %rax,%rax
    jne fail64
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movb $'I',stage(%rip)
#ifdef HEPTAKERNEL_NATIVE_E1000_PCI
    call native_pci_observe
    testq %rax,%rax
    jne fail64
#ifdef HEPTAKERNEL_NATIVE_PCI_STOP
    jmp pass_exit
#endif
#else
    /* Explicit transport provisions BAR0 and memory/bus-master decode. */
    movw $0xcf8,%dx
    movl $0x80001800,%eax
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    cmpl $0x100e8086,%eax
    jne fail64
    movw $0xcf8,%dx
    movl $0x80001804,%eax
    outl %eax,%dx
    movw $0xcfc,%dx
    xorw %ax,%ax
    outw %ax,%dx
    movw $0xcf8,%dx
    movl $0x80001810,%eax
    outl %eax,%dx
    movw $0xcfc,%dx
    NET_LOAD_MMIO %eax
    outl %eax,%dx
    movw $0xcf8,%dx
    movl $0x80001804,%eax
    outl %eax,%dx
    movw $0xcfc,%dx
    movw $6,%ax
    outw %ax,%dx
#endif
    movl $DMA,%edi
    movl $(DMA_BYTES/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    call snapshot_dma
    call snapshot_configuration
    movb $'A',stage(%rip)
    movl $0xe0000000,%edi
    movl $DMA,%esi
    NET_QUEUE_CALL net_init
    cmpq $-22,%rax
    jne fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movb $'B',stage(%rip)
    movl $0x800000,%esi
    NET_QUEUE_CALL net_init
    cmpq $-22,%rax
    jne fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movb $'S',stage(%rip)
    sti
    NET_QUEUE_CALL net_init
    pushfq
    popq %rdx
    cli
    cmpq $-16,%rax
    jne fail64
    testq $512,%rdx
    jz fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movb $'N',stage(%rip)
    NET_QUEUE_CALL net_init
    testq %rax,%rax
    jne fail64
    NET_LOAD_MMIO %ebx
    movb $'V',stage(%rip)
    leaq initial_registers(%rip),%rsi
    movl $((initial_registers_end-initial_registers)/8),%ecx
1:
    movl (%rsi),%edx
    movl 4(%rsi),%eax
    cmpl %eax,(%rbx,%rdx)
    jne register_fail64
    addq $8,%rsi
    loop 1b
    movb $'L',stage(%rip)
    call initial_dma
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    NET_QUEUE_CALL net_init
    cmpq $-16,%rax
    jne fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movl $16,%edx
    NET_QUEUE_CALL net_poll
    cmpq $-22,%rax
    jne fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    xorl %edx,%edx
    xorl %ecx,%ecx
    NET_QUEUE_CALL net_submit
    cmpq $-22,%rax
    jne fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movl $16,%edx
    NET_QUEUE_CALL net_rx_release
    cmpq $-22,%rax
    jne fail64
    call unchanged_dma
    call split_preflight
#ifdef HEPTAKERNEL_NATIVE_NDP_MCAST
    movb $'M',stage(%rip)
#ifdef HEPTAKERNEL_NATIVE_E1000_DISCOVERY
    NET_LOAD_MMIO %edi
#else
    movl $MMIO,%edi
#endif
    call native_ndp_mcast_observe
    testq %rax,%rax
    jne fail64
    call unchanged_dma
#endif

    movb $'K',stage(%rip)
    movl $(CLOCK_STATE-16),%edi
    movl $((CLOCK_BYTES+32)/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movl $CLOCK_STATE,%edi
    movl $16,%ecx
    xorl %eax,%eax
    rep stosq
    movl $CLOCK_STATE,%edi
    movl $512,%esi
    call native_pit_prepare
    cmpq $1,%rax
    jne fail64
    movb $'Q',stage(%rip)
    movl $(IRQ_STATE-16),%edi
    movl $((IRQ_BYTES+32)/8),%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    leaq native_e1000_irq_dispatch(%rip),%rax
    movq %rax,IRQ_STATE
    movl $IRQ_STATE,%edi
    movl $NET_FRAME_COUNT,%esi
    call native_e1000_irq_setup
    cmpq $8,%rax
    jb fail64
    cmpq $15,%rax
    ja fail64
    cmpq %rax,IRQ_STATE+8
    jne fail64
    movl $IRQ_STATE,%eax
    xorl %edx,%edx
    movl $0xc0000101,%ecx
    wrmsr
    movb $'J',stage(%rip)
    movl $CLOCK_STATE,%edi
    call native_pit_enable
    cmpq $1,%rax
    jne fail64
    /* A selector canary proves IRQ-time PCI reads restore CF8.
     * Selecting a config address does not write device configuration. */
    movw $0xcf8,%dx
    movl $0x80000010,%eax
    outl %eax,%dx
    inb $0x21,%al
    cmpb $0xfa,%al
    jne fail64
    NET_LOAD_MMIO %ebx
#ifdef NET_IRQ_MASKED
    cmpl $0,0xd0(%rbx)
#else
    cmpl $0x81,0xd0(%rbx)
#endif
    jne fail64
    call clock_pending_probe
    movb $'I',%al
    outb %al,$0xe9
    movl 0x410(%rbx),%eax
    call hex32
    movb $'R',%al
    outb %al,$0xe9
    xorl %r12d,%r12d
    xorl %r13d,%r13d
    xorl %r15d,%r15d
    jmp frame_loop

.macro SAVE_GPRS
    movq %r15,gpr_snapshot+0(%rip)
    movq %r14,gpr_snapshot+8(%rip)
    movq %r13,gpr_snapshot+16(%rip)
    movq %r12,gpr_snapshot+24(%rip)
    movq %r11,gpr_snapshot+32(%rip)
    movq %r10,gpr_snapshot+40(%rip)
    movq %r9,gpr_snapshot+48(%rip)
    movq %r8,gpr_snapshot+56(%rip)
    movq %rbp,gpr_snapshot+64(%rip)
    movq %rdi,gpr_snapshot+72(%rip)
    movq %rsi,gpr_snapshot+80(%rip)
    movq %rdx,gpr_snapshot+88(%rip)
    movq %rcx,gpr_snapshot+96(%rip)
    movq %rbx,gpr_snapshot+104(%rip)
    movq %rax,gpr_snapshot+112(%rip)
    movq %rsp,gpr_snapshot+120(%rip)
.endm
.macro CHECK_GPRS
    cmpq %r15,gpr_snapshot+0(%rip)
    jne fail64
    cmpq %r14,gpr_snapshot+8(%rip)
    jne fail64
    cmpq %r13,gpr_snapshot+16(%rip)
    jne fail64
    cmpq %r12,gpr_snapshot+24(%rip)
    jne fail64
    cmpq %r11,gpr_snapshot+32(%rip)
    jne fail64
    cmpq %r10,gpr_snapshot+40(%rip)
    jne fail64
    cmpq %r9,gpr_snapshot+48(%rip)
    jne fail64
    cmpq %r8,gpr_snapshot+56(%rip)
    jne fail64
    cmpq %rbp,gpr_snapshot+64(%rip)
    jne fail64
    cmpq %rdi,gpr_snapshot+72(%rip)
    jne fail64
    cmpq %rsi,gpr_snapshot+80(%rip)
    jne fail64
    cmpq %rdx,gpr_snapshot+88(%rip)
    jne fail64
    cmpq %rcx,gpr_snapshot+96(%rip)
    jne fail64
    cmpq %rbx,gpr_snapshot+104(%rip)
    jne fail64
    cmpq %rax,gpr_snapshot+112(%rip)
    jne fail64
    cmpq %rsp,gpr_snapshot+120(%rip)
    jne fail64
    incq gpr_checks(%rip)
.endm
.macro WAIT_PHASE pending,wanted,label
\label\()_check:
    cmpq $\wanted,IRQ_STATE+48
    je \label\()_ready
    cmpq $\pending,IRQ_STATE+48
    jne fail64
    incq clock_wait_attempts(%rip)
    movq clock_wait_attempts(%rip),%r10
    SAVE_GPRS
    call clock_emit_wait
\label\()_halt:
    sti
    hlt
\label\()_resume:
    cli
    incq wakeups(%rip)
    CHECK_GPRS
    jmp \label\()_check
\label\()_ready:
.endm

/* No queue completion call or descriptor polling occurs between these labels. */
frame_loop:
    movb $'R',stage(%rip)
    WAIT_PHASE 0,1,rx_wait
received:
    movl $1,%edi
    call clock_sample
    cmpq %r12,IRQ_STATE+88
    jne fail64
    cmpq %r13,IRQ_STATE+32
    jne fail64
    cmpq %r15,IRQ_STATE+40
    jne fail64
    movq IRQ_STATE+56,%r14
    cmpq $14,%r14
    jb fail64
    cmpq $1518,%r14
    ja fail64
    movq %r13,%rbp
    shlq $4,%rbp
    addq $DMA,%rbp
    movl 12(%rbp),%eax
    andl $0xff03,%eax
    cmpl $3,%eax
    jne fail64
    movzwl 8(%rbp),%eax
    cmpq %r14,%rax
    jne fail64
    cmpl $0,4(%rbp)
    jne fail64
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    cmpl %edi,0(%rbp)
    jne fail64
    cmpl $0xa5a5a5a5,2044(%rdi)
    jne fail64
    movb $'E',stage(%rip)
    movq %r15,%rdi
    shlq $11,%rdi
    addq $(DMA+0xa000),%rdi
    movl $256,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    call snapshot_dma
    call snapshot_configuration
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r15,%rdx
    shlq $11,%rdx
    addq $(DMA+0xa000),%rdx
    movq %r14,%rsi
    movl $2048,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call NET_PROTOCOL_ENTRY
    cmpl $-1,%eax
    je protocol_drop
    cmpl $NET_MIN_REPLY,%eax
    jb fail64
    cmpl $1518,%eax
    ja fail64
    movl %eax,%r14d
    movb $'.',result_marker(%rip)
    movb $'T',stage(%rip)
    movl $IRQ_STATE,%edi
    movq %r14,%rsi
    call native_e1000_irq_submit
    cmpq $1,%rax
    jne fail64
    movl $3,%edi
    call clock_sample
    leal 1(%r15),%eax
    andl $15,%eax
    cmpl %eax,0x3818(%rbx)
    jne fail64
    WAIT_PHASE 2,3,tx_wait
completed:
    movl $2,%edi
    call clock_sample
    movb $'C',stage(%rip)
    leal 1(%r15),%eax
    andl $15,%eax
    cmpl %eax,0x3810(%rbx)
    jne fail64
    movq %r15,%rax
    shlq $4,%rax
    cmpl $1,DMA+0x100c(%rax)
    jne fail64
    movq %r15,%rax
    shlq $11,%rax
    cmpl $0xa5a5a5a5,DMA+0xa000+2044(%rax)
    jne fail64
    movl 12(%rbp),%eax
    andl $0xff03,%eax
    cmpl $3,%eax
    jne fail64
    leal 15(%r13),%eax
    andl $15,%eax
    cmpl %eax,0x2818(%rbx)
    jne fail64
    call snapshot_dma
    call snapshot_configuration
    movl $IRQ_STATE,%edi
    call native_e1000_irq_complete
    cmpq $1,%rax
    jne fail64
    incl %r15d
    andl $15,%r15d
    jmp release_observer
protocol_drop:
    movb $'D',stage(%rip)
    call unchanged_dma
    movb $'d',result_marker(%rip)
    movl $IRQ_STATE,%edi
    xorl %esi,%esi
    call native_e1000_irq_submit
    cmpq $1,%rax
    jne fail64
release_observer:
    movb $'H',stage(%rip)
    movq %r13,%rax
    shlq $4,%rax
    leaq dma_snapshot(%rip),%rdi
    movq $0,8(%rdi,%rax)
    movl %r13d,config_snapshot+16(%rip)
    call unchanged_dma
    incl %r12d
    incl %r13d
    andl $15,%r13d
    cmpq %r12,IRQ_STATE+88
    jne fail64
    cmpq %r13,IRQ_STATE+32
    jne fail64
    cmpq %r15,IRQ_STATE+40
    jne fail64
    cmpq $0,IRQ_STATE+48
    jne fail64
    movb result_marker(%rip),%al
    outb %al,$0xe9
    cmpl $NET_FRAME_COUNT,%r12d
    jne frame_loop
pass_exit:
    call clock_wait
    movl $CLOCK_STATE,%edi
    call native_pit_stop
    cmpq $1,%rax
    jne fail64
    movl $5,%edi
    call clock_sample
    movb $'P',stage(%rip)
completion_fault:
    ud2

/* Independent preflight calls: both operations must refuse before access. */
.macro SPLIT_REFUSAL operation,base,dma,slot,errno
    .ifc \base,MMIO
    NET_LOAD_MMIO %edi
    .else
    movl $\base,%edi
    .endif
    movl $\dma,%esi
    movl $\slot,%edx
    NET_QUEUE_CALL \operation
    cmpq $\errno,%rax
    jne fail64
    call unchanged_dma
.endm
split_preflight:
    subq $8,%rsp
    movb $'G',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    SPLIT_REFUSAL net_tx_done,0xe0000000,DMA,0,-22
    SPLIT_REFUSAL net_tx_done,MMIO,0x800000,0,-22
    SPLIT_REFUSAL net_tx_done,MMIO,DMA,16,-22
    SPLIT_REFUSAL net_tx_done,MMIO,DMA,0,-5
    SPLIT_REFUSAL net_tx_done,MMIO,DMA,15,-5
    SPLIT_REFUSAL net_rx_release,0xe0000000,DMA,0,-22
    SPLIT_REFUSAL net_rx_release,MMIO,0x800000,0,-22
    SPLIT_REFUSAL net_rx_release,MMIO,DMA,16,-22
    SPLIT_REFUSAL net_rx_release,MMIO,DMA,0,-5
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    xorl %edx,%edx
    sti
    NET_QUEUE_CALL net_tx_done
    pushfq
    popq %rdx
    cli
    cmpq $-16,%rax
    jne fail64
    testq $512,%rdx
    jz fail64
    call unchanged_dma
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    xorl %edx,%edx
    sti
    NET_QUEUE_CALL net_rx_release
    pushfq
    popq %rdx
    cli
    cmpq $-16,%rax
    jne fail64
    testq $512,%rdx
    jz fail64
    call unchanged_dma
    addq $8,%rsp
    ret
initial_dma:
    movl $DMA,%edi
    movl $(DMA+0x1000),%esi
    movl $(DMA+0x2000),%edx
    movl $(DMA+0xa000),%r8d
    movl $16,%ecx
1:
    cmpq %rdx,(%rdi)
    jne fail64
    cmpq $0,8(%rdi)
    jne fail64
    cmpq %r8,(%rsi)
    jne fail64
    cmpl $0,8(%rsi)
    jne fail64
    cmpl $1,12(%rsi)
    jne fail64
    addq $16,%rdi
    addq $16,%rsi
    addq $2048,%rdx
    addq $2048,%r8
    loop 1b
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movl $(DMA+256),%edi
    movl $((4096-256)/8),%ecx
    repe scasq
    jne fail64
    movl $(DMA+4096+256),%edi
    movl $((4096-256)/8),%ecx
    repe scasq
    jne fail64
    movl $(DMA+0x2000),%edi
    movl $(0x12000/8),%ecx
    repe scasq
    jne fail64
    ret
hex32:
    movl %eax,%r10d
    movl $8,%ecx
1:
    roll $4,%r10d
    movl %r10d,%eax
    andl $15,%eax
    leaq hex_digits(%rip),%rdx
    movb (%rdx,%rax),%al
    outb %al,$0xe9
    loop 1b
    ret
snapshot_configuration:
    NET_LOAD_MMIO %r8d
    leaq initial_registers(%rip),%rsi
    leaq config_snapshot(%rip),%rdi
    movl $((initial_registers_end-initial_registers)/8),%ecx
1:
    movl (%rsi),%edx
    movl (%r8,%rdx),%eax
    stosl
    addq $8,%rsi
    loop 1b
    movl (%r8),%eax
    stosl
    ret
unchanged_configuration:
    NET_LOAD_MMIO %r8d
    leaq initial_registers(%rip),%rsi
    leaq config_snapshot(%rip),%rdi
    movl $((initial_registers_end-initial_registers)/8),%ecx
1:
    movl (%rsi),%edx
    movl (%r8,%rdx),%eax
#ifdef NET_BURST_RX
    cmpl $0,burst_active(%rip)
    je 2f
    cmpl $0x2810,%edx /* RDH is owned by the concurrently receiving device. */
    je 3f
2:
#endif
    cmpl (%rdi),%eax
    jne fail64
#ifdef NET_BURST_RX
3:
#endif
    addq $4,%rdi
    addq $8,%rsi
    loop 1b
    movl (%r8),%eax
    cmpl (%rdi),%eax
    jne fail64
    ret
snapshot_dma:
    movl $DMA,%esi
    leaq dma_snapshot(%rip),%rdi
    movl $(DMA_BYTES/8),%ecx
    rep movsq
    ret
unchanged_dma:
#ifdef NET_BURST_RX
    cmpl $0,burst_active(%rip)
    je 1f
    movl $DMA,%edi
    leaq dma_snapshot(%rip),%rsi
    movq %r13,%rdx
    call burst_check_dma
    testl %eax,%eax
    jne fail64
    jmp unchanged_configuration
1:
#endif
    movl $DMA,%esi
    leaq dma_snapshot(%rip),%rdi
    movl $(DMA_BYTES/8),%ecx
    repe cmpsq
    jne fail64
    jmp unchanged_configuration
register_fail64:
    movb %cl,stage(%rip)
    addb $65,stage(%rip)
    jmp fail64

write_irq_gate:
    movw %ax,0(%rdi)
    movw $0x18,2(%rdi)
    movw $0x8e00,4(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret
fail64:
    cli
worker_fault:
    ud2
fault64:
    cli
    pushq $0
    pushq $255
    jmp capture_diagnostic
diagnostic_ud:
    pushq $0
    pushq $6
    jmp capture_diagnostic
diagnostic_nmi:
    pushq $0
    pushq $2
    jmp capture_diagnostic
diagnostic_gp:
    pushq $13
    jmp capture_diagnostic
diagnostic_pf:
    pushq $14
capture_diagnostic:
    cli
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp,%rbp
    movq %rsp,%rsi
    leaq diagnostic(%rip),%rdi
    movl $15,%ecx
    rep movsq
    addq $16,%rsi
    movl $5,%ecx
    rep movsq
    movq 120(%rbp),%rax
    movq %rax,diagnostic+160(%rip)
    movb $0x0b,%al
    outb %al,$0x20
    outb %al,$0xa0
    inb $0x20,%al
    movzbl %al,%eax
    movq %rax,diagnostic+168(%rip)
    inb $0xa0,%al
    movzbl %al,%eax
    movq %rax,diagnostic+176(%rip)
    inb $0x21,%al
    movzbl %al,%eax
    movq %rax,diagnostic+184(%rip)
    inb $0xa1,%al
    movzbl %al,%eax
    movq %rax,diagnostic+192(%rip)
    movw $0xcf8,%dx
    inl %dx,%eax
    movq %rax,extra+24(%rip)
    movl $0x80001804,%eax
    outl %eax,%dx
    movw $0xcfc,%dx
    inl %dx,%eax
    movq %rax,diagnostic+200(%rip)
    movw $0xcf8,%dx
    movl extra+24(%rip),%eax
    outl %eax,%dx
    movl $MMIO,%ebx
    movl 0xc0(%rbx),%eax
    movq %rax,diagnostic+208(%rip)
    movl 0xd0(%rbx),%eax
    movq %rax,diagnostic+216(%rip)
    movl 0x2810(%rbx),%eax
    movq %rax,diagnostic+224(%rip)
    movl 0x2818(%rbx),%eax
    movq %rax,diagnostic+232(%rip)
    movl 0x3810(%rbx),%eax
    movq %rax,diagnostic+240(%rip)
    movl 0x3818(%rbx),%eax
    movq %rax,diagnostic+248(%rip)
    movq wakeups(%rip),%rax
    movq %rax,extra(%rip)
    movq gpr_checks(%rip),%rax
    movq %rax,extra+8(%rip)
    movw $0x4d1,%dx
    inb %dx,%al
    movzbl %al,%eax
    movq %rax,extra+16(%rip)
    leaq irq_magic(%rip),%rsi
    movl $5,%ecx
    call emit_diagnostic
    leaq diagnostic(%rip),%rsi
    movl $256,%ecx
    call emit_diagnostic
    leaq extra(%rip),%rsi
    movl $32,%ecx
    call emit_diagnostic
    leaq gpr_snapshot(%rip),%rsi
    movl $128,%ecx
    call emit_diagnostic
    leaq stack_top-160(%rip),%rsi
    movl $160,%ecx
    call emit_diagnostic
    movl $(IRQ_STATE-16),%esi
    movl $(IRQ_BYTES+32),%ecx
    call emit_diagnostic
    movl $DMA,%esi
    movl $DMA_BYTES,%ecx
    call emit_diagnostic
    call clock_dump
    cmpb $'P',stage(%rip)
    jne diagnostic_failure
    movb $'P',%al
    outb %al,$0xe9
    movl $16,%eax
    outl %eax,$0xf4
    jmp stopped
diagnostic_failure:
    movb $'F',%al
    outb %al,$0xe9
    movb stage(%rip),%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
stopped:
    cli
    hlt
    jmp stopped
emit_diagnostic:
    movw $0xec,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    ret
.section .rodata,"a",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_ptr:
    .word 31
    .long gdt
irq_magic: .ascii "EIRQ1"
.balign 16
idt_ptr:
    .word 4095
    .quad idt
hex_digits: .ascii "0123456789abcdef"
initial_registers:
    .long 0x2800,0x400000,0x2804,0,0x2808,256,0x2810,0,0x2818,15
    .long 0x3800,0x401000,0x3804,0,0x3808,256,0x3810,0,0x3818,0
    .long 0x100,0x04008002,0x400,0x4010a
    .long 0x5400,0x12005452,0x5404,0x80005634
initial_registers_end:
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd_low: .skip 4096
#ifdef HEPTAKERNEL_NATIVE_E1000_DISCOVERY
.global pd_mmio
#endif
pd_mmio: .skip 4096
idt: .skip 4096
.balign 16
stage: .skip 16
diagnostic: .skip 256
extra: .skip 32
gpr_snapshot: .skip 128
wakeups: .skip 8
gpr_checks: .skip 8
#ifdef NET_BURST_RX
burst_active: .skip 4
burst_result: .skip 4
#endif
result_marker: .skip 16
config_snapshot: .skip 128
dma_snapshot: .skip DMA_BYTES
.balign 16
stack: .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits


#include "net_pit_clock_observer.inc.S"
