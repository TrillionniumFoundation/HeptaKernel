/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA observer for overlapping device RX and CPU packet processing.
 * Device-owned RX status/data and RDH may advance; descriptor addresses,
 * CPU-owned completed RX, all TX storage and reservation guards may not.
 * The host keeps at most eight frames in flight, below the 16-slot ring,
 * so the currently released descriptor cannot wrap and be reused during
 * its release-footprint observation.
 */
.section .text,"ax",@progbits
.code64
.global burst_check_rx
.global burst_check_dma
.global burst_observe_rx
burst_check_rx:
    movq %rdi,%r8
    movq %rsi,%r9
    movq %rdx,%r10
    shlq $4,%rdx
    movq (%r8,%rdx),%rax
    cmpq (%r9,%rdx),%rax
    jne burst_bad
    movq 8(%r8,%rdx),%rax
    cmpq 8(%r9,%rdx),%rax
    jne burst_bad
    shlq $11,%r10
    leaq 0x2000(%r8,%r10),%rdi
    leaq 0x2000(%r9,%r10),%rsi
    movl $256,%ecx
    repe cmpsq
    jne burst_bad
    xorl %eax,%eax
    ret

burst_check_dma:
    movq %rdi,%r8
    movq %rsi,%r9
    movq %rdx,%r10
    xorl %r11d,%r11d
1:
    movq %r11,%rdx
    shlq $4,%rdx
    movq (%r8,%rdx),%rax
    cmpq (%r9,%rdx),%rax
    jne burst_bad
    cmpq %r10,%r11
    je 2f
    testb $1,12(%r9,%rdx)
    jz 3f
2:
    movq 8(%r8,%rdx),%rax
    cmpq 8(%r9,%rdx),%rax
    jne burst_bad
    movq %r11,%rax
    shlq $11,%rax
    leaq 0x2000(%r8,%rax),%rdi
    leaq 0x2000(%r9,%rax),%rsi
    movl $256,%ecx
    repe cmpsq
    jne burst_bad
3:
    incl %r11d
    cmpl $16,%r11d
    jb 1b
    leaq 0x100(%r8),%rdi
    leaq 0x100(%r9),%rsi
    movl $((0x2000-0x100)/8),%ecx
    repe cmpsq
    jne burst_bad
    leaq 0xa000(%r8),%rdi
    leaq 0xa000(%r9),%rsi
    movl $((0x14000-0xa000)/8),%ecx
    repe cmpsq
    jne burst_bad
    xorl %eax,%eax
    ret
burst_bad:
    movl $1,%eax
    ret

/* (MMIO, DMA, current RX slot, completed frame count), five u32 words. */
burst_observe_rx:
    movl %ecx,burst_record(%rip)
    movl %edx,burst_record+4(%rip)
    movl 0x2810(%rdi),%eax
    movl %eax,burst_record+8(%rip)
    movl 0x2818(%rdi),%eax
    movl %eax,burst_record+12(%rip)
    xorl %r8d,%r8d
    xorl %ecx,%ecx
1:
    movl %ecx,%edx
    shll $4,%edx
    testb $1,12(%rsi,%rdx)
    jz 2f
    btsl %ecx,%r8d
2:
    incl %ecx
    cmpl $16,%ecx
    jb 1b
    movl %r8d,burst_record+16(%rip)
    cmpl $0,burst_record(%rip)
    jne 3f
    movb $'B',%al
    outb %al,$0xec
    movb $'U',%al
    outb %al,$0xec
    movb $'R',%al
    outb %al,$0xec
    movb $'1',%al
    outb %al,$0xec
3:
    leaq burst_record(%rip),%rsi
    movl $20,%ecx
4:
    lodsb
    outb %al,$0xec
    loop 4b
    ret
.section .bss,"aw",@nobits
.balign 16
burst_record: .skip 20
.section .note.GNU-stack,"",@progbits
