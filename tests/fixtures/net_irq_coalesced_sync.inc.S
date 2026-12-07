/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA TEST SYNCHRONIZATION, appended to the independent IRQ observer.
 * COM1 reports (gate kind, completed count), then accepts one 'g' byte.
 * The host sends actual Ethernet packets and reads DMA through QMP before
 * releasing the gate. These routines never fill a descriptor, publish a
 * driver phase, acknowledge an interrupt, or implement packet processing.
 * Polling here is restricted to the test UART, with guest IF remaining 0.
 * Mode 4 additionally injects a false device cause with no RX descriptor;
 * this is a declared negative fixture, never an implementation fallback.
 */
.section .text,"ax",@progbits
.code64
.global coalesced_gate_initial
.global coalesced_gate_tx
.global coalesced_gate_release
.global coalesced_before_submit
.global coalesced_uart_wait

.macro COALESCED_SAVE
    pushfq
    pushq %rax
    pushq %rcx
    pushq %rdx
.endm
.macro COALESCED_RESTORE
    popq %rdx
    popq %rcx
    popq %rax
    popfq
    ret
.endm

coalesced_gate_initial:
    COALESCED_SAVE
    movb $'I',%cl
    call coalesced_uart_gate
#if COALESCED_MODE == 4
    movl $0xf0000000,%edx
    movl $128,0xc8(%rdx)
#endif
    COALESCED_RESTORE

coalesced_gate_tx:
#if COALESCED_MODE == 1
    COALESCED_SAVE
    cmpq $0,IRQ_STATE+88
    jne 1f
    movb $'T',%cl
    call coalesced_uart_gate
1:
    COALESCED_RESTORE
#else
    ret
#endif

coalesced_gate_release:
#if COALESCED_MODE == 1 || COALESCED_MODE == 2
    COALESCED_SAVE
    movq IRQ_STATE+88,%rax
    cmpq $NET_FRAME_COUNT,%rax
    jae 1f
    xorl %edx,%edx
    movl $7,%ecx
    divq %rcx
    testq %rdx,%rdx
    jne 1f
    movb $'R',%cl
    call coalesced_uart_gate
1:
    COALESCED_RESTORE
#else
    ret
#endif

coalesced_before_submit:
#if COALESCED_MODE == 6
    /* Deliberately violate the worker's IMS=0 precondition before f8.
     * No state or descriptor is edited; f8 must refuse before TDT changes. */
    COALESCED_SAVE
    movl $0xf0000000,%edx
    movl $1,0xd0(%rdx)
    COALESCED_RESTORE
#else
    ret
#endif

coalesced_uart_gate:
    /* DLAB=0, IER=0: UART traffic cannot create another IRQ owner. */
    movw $0x3fb,%dx
    inb %dx,%al
    andb $0x7f,%al
    outb %al,%dx
    movw $0x3f9,%dx
    xorb %al,%al
    outb %al,%dx
    movw $0x3f8,%dx
    movb %cl,%al
    outb %al,%dx
    movq IRQ_STATE+88,%rax
    outb %al,%dx
coalesced_uart_wait:
    movw $0x3fd,%dx
    inb %dx,%al
    testb $1,%al
    jz coalesced_uart_wait
    movw $0x3f8,%dx
    inb %dx,%al
    cmpb $'g',%al
    jne fail64
    ret
.section .note.GNU-stack,"",@progbits
