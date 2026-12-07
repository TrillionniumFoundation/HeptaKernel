/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA independent ports/state observer and ABI transport.
 * All actual interrupt dispatch, counter publication, EOI and clock admission
 * are native HIA. The waits here establish test observations only.
 */
.section .text,"ax",@progbits
.code64
clock_observe_out:
    movb $0xe2,%al
    outb %al,$0x43
    inb $0x40,%al
    movzbl %al,%eax
    ret
clock_observe_ports:
    call clock_observe_out
    movq %rax,%r8
    movb $0x0a,%al
    outb %al,$0x20
    inb $0x20,%al
    movzbl %al,%edx
    movb $0x0b,%al
    outb %al,$0x20
    movq %r8,%rax
    ret
clock_observe_count:
    xorl %eax,%eax
    outb %al,$0x43
    inb $0x40,%al
    movzbl %al,%r8d
    inb $0x40,%al
    movzbl %al,%eax
    shll $8,%eax
    orl %r8d,%eax
    ret
clock_sample:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rdi,clock_sample_buffer(%rip)
    movl $CLOCK_STATE,%esi
    leaq clock_sample_buffer+16(%rip),%rdi
    movl $16,%ecx
    rep movsq
    call clock_observe_ports
    movq %rax,clock_sample_buffer+272(%rip)
    movq %rdx,clock_sample_buffer+288(%rip)
    movl $CLOCK_STATE,%edi
    call native_pit_epoch_read
    movq %rax,%r12
    movq %rax,clock_sample_buffer+8(%rip)
    movl $CLOCK_STATE,%esi
    leaq clock_sample_buffer+144(%rip),%rdi
    movl $16,%ecx
    rep movsq
    call clock_observe_ports
    movq %rax,clock_sample_buffer+280(%rip)
    movq %rdx,clock_sample_buffer+296(%rip)
    pushfq
    popq %rax
    movq %rax,clock_sample_buffer+304(%rip)
    movq $0x50495453,clock_sample_buffer+312(%rip)
    leaq clock_sample_buffer(%rip),%rsi
    movl $320,%ecx
    movw $0xe7,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    movq %r12,%rax
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
clock_pending_probe:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movl $100000000,%ecx
1:  call clock_observe_out
    testb $0x80,%al
    jnz 2f
    loop 1b
    jmp fail64
2:  movq %rax,clock_probe_data+16(%rip)
    call clock_observe_count
    movq %rax,clock_probe_data(%rip)
    /* Channel 0 is expired, IF is still clear and epoch is not serviced.
     * Two independent real channel-2 windows exceed a full 16-bit cycle.
     * Thus raw channel-0 count wrap must not be used as elapsed time. */
    movl $60000,%edi
    call native_pit2_prepare
    testq %rax,%rax
    jne fail64
    call native_pit2_start
    testq %rax,%rax
    jne fail64
    movl $1073741824,%edi
    call native_pit2_wait
    testq %rax,%rax
    jne fail64
    call native_pit2_stop
    testq %rax,%rax
    jne fail64
    movl $12000,%edi
    call native_pit2_prepare
    testq %rax,%rax
    jne fail64
    call native_pit2_start
    testq %rax,%rax
    jne fail64
    movl $1073741824,%edi
    call native_pit2_wait
    testq %rax,%rax
    jne fail64
    call native_pit2_stop
    testq %rax,%rax
    jne fail64
    call clock_observe_count
    movq %rax,clock_probe_data+8(%rip)
    call clock_observe_out
    movq %rax,clock_probe_data+24(%rip)
    movq CLOCK_STATE+16,%rax
    movq %rax,clock_probe_data+32(%rip)
    movl $0,%edi
    call clock_sample
    movl $6,%edi
    call clock_sample
    movq CLOCK_STATE+16,%rax
    movq %rax,clock_probe_data+40(%rip)
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
/* Emit an independent complete pre-STI wait snapshot. All scratch GPRs,
 * RSP and flags are restored before STI; each native IRQ is compared with this
 * observation, including IRQs delivered consecutively at one return RIP. */
clock_emit_wait:
    pushfq
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    movq clock_wait_attempts(%rip),%rax
    movq %rax,clock_wait_observation(%rip)
    movq 40(%rsp),%rax
    movq %rax,clock_wait_observation+8(%rip)
    leaq gpr_snapshot(%rip),%rsi
    leaq clock_wait_observation+16(%rip),%rdi
    movl $16,%ecx
    rep movsq
    leaq clock_wait_observation(%rip),%rsi
    movl $144,%ecx
    movw $0xee,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    popfq
    ret
clock_wait:
    pushq %rbp
clock_wait_check:
    movl $4,%edi
    call clock_sample
    cmpq $-1,%rax
    je fail64
    cmpq $-16,%rax
    je clock_wait_sleep
    cmpq $22,%rax
    jae clock_wait_done
clock_wait_sleep:
    incq clock_wait_attempts(%rip)
    movq clock_wait_attempts(%rip),%r10
    SAVE_GPRS
    call clock_emit_wait
clock_wait_halt:
    sti
    hlt
clock_wait_resume:
    cli
    incq wakeups(%rip)
    CHECK_GPRS
    jmp clock_wait_check
clock_wait_done:
    popq %rbp
    ret
clock_dump:
    movq clock_wait_attempts(%rip),%rax
    movq %rax,clock_probe_data+48(%rip)
    movq wakeups(%rip),%rax
    movq %rax,clock_probe_data+56(%rip)
    leaq clock_dump_magic(%rip),%rsi
    movl $5,%ecx
    call clock_dump_bytes
    leaq clock_probe_data(%rip),%rsi
    movl $64,%ecx
    call clock_dump_bytes
    movl $(CLOCK_STATE-16),%esi
    movl $(CLOCK_BYTES+32),%ecx
    call clock_dump_bytes
    ret
clock_dump_bytes:
    movw $0xed,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    ret
.section .rodata,"a",@progbits
clock_dump_magic: .ascii "PCLK1"
.section .bss,"aw",@nobits
.balign 16
clock_sample_buffer: .skip 320
clock_probe_data: .skip 64
clock_wait_attempts: .skip 8
clock_wait_observation: .skip 144
.section .note.GNU-stack,"",@progbits
