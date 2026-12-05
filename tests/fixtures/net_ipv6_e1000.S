/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot/mode transport and independent DMA observer.
 * PCI setup is native HIA with HEPTAKERNEL_NATIVE_E1000_PCI; otherwise legacy.
 * Native HIA owns independent queues and Ethernet/ICMPv6 policy; no packets here.
 */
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
#define NET_FRAME_COUNT 81
#endif
#ifndef NET_PROTOCOL_ENTRY
#define NET_PROTOCOL_ENTRY net_ipv6_echo
#endif
#ifndef NET_MIN_REPLY
#define NET_MIN_REPLY 62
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
    lidt idt_ptr(%rip)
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
    movb $'I',%al
    outb %al,$0xe9
    movl 0x410(%rbx),%eax
    call hex32
    movb $'R',%al
    outb %al,$0xe9
    xorl %r12d,%r12d
    xorl %r13d,%r13d
    xorl %r15d,%r15d
#ifdef NET_BURST_RX
    movl $1,burst_active(%rip)
#endif
frame_loop:
    movb $'R',stage(%rip)
/* Host deadline is a failure boundary; no timeout can satisfy a test. */
poll_rx:
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r13,%rdx
    NET_QUEUE_CALL net_poll
    testq %rax,%rax
    jnz received
    pause
    jmp poll_rx
received:
    cmpq $14,%rax
    jb fail64
    cmpq $1518,%rax
    ja fail64
    movq %rax,%r14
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
#ifdef NET_BURST_RX
    movq %rbx,%rdi
    movl $DMA,%esi
    movq %r13,%rdx
    movq %r12,%rcx
    call burst_observe_rx
#endif
#if defined(NET_SPLIT_BAD_RX_ADDRESS) || defined(NET_SPLIT_BAD_RX_LENGTH) || defined(NET_SPLIT_BAD_RX_EOP) || defined(NET_SPLIT_BAD_RX_ERROR) || defined(NET_SPLIT_BAD_RX_OWNER) || defined(NET_SPLIT_BAD_GEOMETRY)
    movb $'J',stage(%rip)
#ifdef NET_SPLIT_BAD_RX_ADDRESS
    addl $4,0(%rbp)
#endif
#ifdef NET_SPLIT_BAD_RX_LENGTH
    movw $2049,8(%rbp)
#endif
#ifdef NET_SPLIT_BAD_RX_EOP
    andb $0xfd,12(%rbp)
#endif
#ifdef NET_SPLIT_BAD_RX_ERROR
    movb $1,13(%rbp)
#endif
#ifdef NET_SPLIT_BAD_RX_OWNER
    movl %r13d,0x2818(%rbx)
#endif
#ifdef NET_SPLIT_BAD_GEOMETRY
    movl $128,0x2808(%rbx)
#endif
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r13,%rdx
    NET_QUEUE_CALL net_rx_release
    cmpq $-5,%rax
    jne fail64
    call unchanged_dma
    movb $'J',%al
    outb %al,$0xe9
    jmp pass_exit
#endif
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
#ifdef NET_BURST_RX
    movl %eax,burst_result(%rip)
    movl $DMA,%edi
    leaq dma_snapshot(%rip),%rsi
    movq %r13,%rdx
    call burst_check_rx
    testl %eax,%eax
    jne fail64
    movl burst_result(%rip),%eax
#endif
    cmpl $-1,%eax
    je protocol_drop
    cmpl $NET_MIN_REPLY,%eax
    jb fail64
    cmpl $1518,%eax
    ja fail64
    movl %eax,%r14d
    movb $'.',result_marker(%rip)
    movb $'T',stage(%rip)
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r15,%rdx
    movq %r14,%rcx
    NET_QUEUE_CALL net_submit
    testq %rax,%rax
    jne fail64
    leal 1(%r15),%eax
    andl $15,%eax
    cmpl %eax,0x3818(%rbx)
    jne fail64
poll_tx:
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r15,%rdx
    NET_QUEUE_CALL net_tx_done
    testq %rax,%rax
    jnz completed
    pause
    jmp poll_tx
completed:
    movb $'C',stage(%rip)
    cmpq $1,%rax
    jne fail64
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
    /* TX completion must leave RX and its tail owned by the caller. */
    movl 12(%rbp),%eax
    andl $0xff03,%eax
    cmpl $3,%eax
    jne fail64
    cmpw $14,8(%rbp)
    jb fail64
    leal 15(%r13),%eax
    andl $15,%eax
    cmpl %eax,0x2818(%rbx)
    jne fail64
    /* Completion observation is idempotent and has no DMA/MMIO writes. */
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r15,%rdx
    NET_QUEUE_CALL net_tx_done
    cmpq $1,%rax
    jne fail64
    call unchanged_dma
#if defined(NET_SPLIT_BAD_TX_ADDRESS) || defined(NET_SPLIT_BAD_TX_STATUS) || defined(NET_SPLIT_BAD_TX_HEAD) || defined(NET_SPLIT_BAD_TX_TAIL) || defined(NET_SPLIT_BAD_TX_LENGTH) || defined(NET_SPLIT_BAD_TX_COMMAND)
    movb $'J',stage(%rip)
    movq %r15,%rax
    shlq $4,%rax
#ifdef NET_SPLIT_BAD_TX_ADDRESS
    addl $4,DMA+0x1000(%rax)
#endif
#ifdef NET_SPLIT_BAD_TX_STATUS
    movl $3,DMA+0x100c(%rax)
#endif
#ifdef NET_SPLIT_BAD_TX_LENGTH
    movw $13,DMA+0x1008(%rax)
#endif
#ifdef NET_SPLIT_BAD_TX_COMMAND
    movb $3,DMA+0x100b(%rax)
#endif
#ifdef NET_SPLIT_BAD_TX_HEAD
    movl %r15d,0x3810(%rbx)
#endif
#ifdef NET_SPLIT_BAD_TX_TAIL
    movl %r15d,0x3818(%rbx)
#endif
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r15,%rdx
    NET_QUEUE_CALL net_tx_done
    cmpq $-5,%rax
    jne fail64
    call unchanged_dma
    movb $'J',%al
    outb %al,$0xe9
    jmp pass_exit
#endif
    incl %r15d
    andl $15,%r15d
    jmp release_rx
protocol_drop:
    movb $'D',stage(%rip)
    call unchanged_dma
    movb $'d',result_marker(%rip)
release_rx:
    movb $'H',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r13,%rdx
    NET_QUEUE_CALL net_rx_release
    cmpq $1,%rax
    jne fail64
    /* Exact independent release footprint: eight descriptor bytes + RDT. */
    movq %r13,%rax
    shlq $4,%rax
    leaq dma_snapshot(%rip),%rdi
    movq $0,8(%rdi,%rax)
    movl %r13d,config_snapshot+16(%rip)
    call unchanged_dma
    call snapshot_dma
    call snapshot_configuration
    NET_LOAD_MMIO %edi
    movl $DMA,%esi
    movq %r13,%rdx
    NET_QUEUE_CALL net_rx_release
    cmpq $-5,%rax
    jne fail64
    call unchanged_dma
    incl %r12d
    incl %r13d
    andl $15,%r13d
    movb result_marker(%rip),%al
    outb %al,$0xe9
    cmpl $NET_FRAME_COUNT,%r12d
    jne frame_loop
    movb $'P',%al
    outb %al,$0xe9
pass_exit:
    movl $16,%eax
    outl %eax,$0xf4
    hlt
    jmp pass_exit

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
fault64:
    cli
    movb $'X',stage(%rip)
fail64:
    cli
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
