/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA diagnostic transport. It preserves every GPR and RFLAGS, copies
 * native state/descriptor bytes, and reads only non-clearing MMIO registers.
 * It owns no interrupt policy, packet parsing, completion, or ring release.
 */
.section .text,"ax",@progbits
.code64
.global coal_before
.global coal_after
.global coal_emit_wait
.global coal_worker_op
.global coal_wait_id
.global coal_wait_phase
.global coal_wait_flags
.extern gpr_snapshot

.macro COAL_SAVE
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
    pushfq
.endm
.macro COAL_RESTORE
    popfq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    ret
.endm

/* 816 bytes: GS header, both 256-byte descriptor arrays, six MMIO u64s. */
coal_snapshot:
    movl $0x500000,%esi
    movl $32,%ecx
    rep movsq
    movl $0x400000,%esi
    movl $32,%ecx
    rep movsq
    movl $0x401000,%esi
    movl $32,%ecx
    rep movsq
    movl $0xf0000000,%ebx
    movl 0xd0(%rbx),%eax
    stosq
    movl 0xc8(%rbx),%eax
    stosq
    movl 0x2810(%rbx),%eax
    stosq
    movl 0x2818(%rbx),%eax
    stosq
    movl 0x3810(%rbx),%eax
    stosq
    movl 0x3818(%rbx),%eax
    stosq
    ret

coal_before:
    COAL_SAVE
    cld
    movq %rdi,coal_record+24(%rip)
    movq %rsi,coal_record+32(%rip)
    movq (%rsp),%rax
    movq %rax,coal_record+40(%rip)
    movq coal_worker_op(%rip),%rax
    movq %rax,coal_record+8(%rip)
    leaq coal_record+64(%rip),%rdi
    call coal_snapshot
    COAL_RESTORE

coal_after:
    COAL_SAVE
    cld
    movq %rax,coal_record+16(%rip)
    movq (%rsp),%rax
    movq %rax,coal_record+48(%rip)
    incq coal_worker_sequence(%rip)
    movq coal_worker_sequence(%rip),%rax
    movq %rax,coal_record+56(%rip)
    leaq coal_record+880(%rip),%rdi
    call coal_snapshot
    leaq coal_record(%rip),%rsi
    movl $1696,%ecx
    call coal_emit
    COAL_RESTORE

/* 160 bytes: magic, wait generation, pending phase, flags, then 16 GPR words.
 * R10 equals generation before SAVE_GPRS, independently joining QEMU's CPU
 * event stream to exactly the snapshot taken before that STI/HLT interval.
 */
coal_emit_wait:
    COAL_SAVE
    cld
    movq coal_wait_id(%rip),%rax
    movq %rax,coal_wait_record+8(%rip)
    movq coal_wait_phase(%rip),%rax
    movq %rax,coal_wait_record+16(%rip)
    movq coal_wait_flags(%rip),%rax
    movq %rax,coal_wait_record+24(%rip)
    leaq gpr_snapshot(%rip),%rsi
    leaq coal_wait_record+32(%rip),%rdi
    movl $16,%ecx
    rep movsq
    leaq coal_wait_record(%rip),%rsi
    movl $160,%ecx
    call coal_emit
    COAL_RESTORE

coal_emit:
    movw $0xed,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    ret

.section .data,"aw",@progbits
.balign 16
coal_record: .ascii "COALW001"
    .skip 1688
coal_wait_record: .ascii "COALH001"
    .skip 152
.section .bss,"aw",@nobits
.balign 16
coal_worker_op: .skip 8
coal_worker_sequence: .skip 8
coal_wait_id: .skip 8
coal_wait_phase: .skip 8
coal_wait_flags: .skip 8
.section .note.GNU-stack,"",@progbits
