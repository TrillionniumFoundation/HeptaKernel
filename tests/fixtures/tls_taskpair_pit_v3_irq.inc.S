/* SPDX-License-Identifier: GPL-2.0-only */
.section .text.boot,"ax",@progbits
.code64
.global irq_fixture_start,irq_callback
irq_fixture_start:
irq_callback:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    pushq %r14
    pushq %r15
    subq $16,%rsp
    movq %rdi,%r14
    leaq pit_header(%rip),%rax
    cmpq %rax,%rsi
    jne irq_bad
    movq pit_header+24(%rip),%rbx
    cmpq $PIT_ROUNDS,%rbx
    ja irq_bad
    movq %rbx,%r15
    shlq $15,%r15
    leaq pit_rows(%rip),%rax
    addq %rax,%r15
    movq %rbx,0(%r15)
    movq authority+24(%rip),%rax
    movq %rax,8(%r15)
    movq %r14,24(%r15)
    leaq 8(%rbp),%rax
    movq %rax,32(%r15)
    leaq roots_allocation(%rip),%rsi
    leaq BEFORE(%r15),%rdi
    movl $ROOT_BYTES,%ecx
    rep movsb
    movq %r14,%rsi
    leaq RAW_BEFORE(%r15),%rdi
    movl $20,%ecx
    rep movsq
    leaq 128(%r15),%rsi
    call irq_observe
    testq %rax,%rax
    jne irq_failed
    leaq user_data0(%rip),%rsi
    cmpq $0,8(%r15)
    je 1f
    leaq user_data1(%rip),%rsi
1:  addq $3000,%rsi
    leaq RETURN_FRAME+160(%r15),%rdi
    movl $19,%ecx
    rep movsq
    movq $0,-8(%rsi)
    movb $0x0b,%al
    outb %al,$0x20
    xorl %eax,%eax
    inb $0x20,%al
    movq %rax,96(%r15)
    cmpq $1,%rax
    jne irq_bad
    call native_pic_eoi
    movb $0x0b,%al
    outb %al,$0x20
    xorl %eax,%eax
    inb $0x20,%al
    movq %rax,104(%r15)
    testq %rax,%rax
    jne irq_bad
    cmpq $PIT_ROUNDS,%rbx
    je irq_terminal
    leaq owner0(%rip),%r13
    cmpq $0,8(%r15)
    je 2f
    leaq owner1(%rip),%r13
2:  leaq 128(%r15),%rsi
    leaq authority_witness(%rip),%rdi
    movl $14,%ecx
    rep movsq
    movq %r13,%rsi
    leaq authority_witness+112(%rip),%rdi
    movl $160,%ecx
    rep movsq
    leaq transfer_config(%rip),%rsi
    leaq authority_witness+1392(%rip),%rdi
    movl $16,%ecx
    rep movsq
    movq %r14,%rdi
    movl $160,%esi
    leaq authority_witness(%rip),%rdx
    movl $1520,%ecx
    leaq authority(%rip),%r8
    movl $1408,%r9d
    call native_default_task_pit_capture_tls_v3
    movq %rax,40(%r15)
    testq %rax,%rax
    jne irq_failed
    movq $1,%rax
    subq 8(%r15),%rax
    shlq $6,%rax
    leaq authority(%rip),%rdx
    cmpq $2,232(%rdx,%rax)
    jne irq_bad
    leaq 128(%r15),%rdi
    call irq_transfer_witness
    leaq transfer_witness(%rip),%rdi
    movl $128,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    call native_tls_taskpair_observe_irq_v3
    movq %rax,48(%r15)
    testq %rax,%rax
    jne irq_failed
    leaq transfer_state(%rip),%rsi
    leaq OBSERVED(%r15),%rdi
    movl $448,%ecx
    rep movsq
    leaq authority(%rip),%rdi
    movl $1408,%esi
    call native_default_task_pit_schedule_tls_v3
    movq %rax,56(%r15)
    movq %rax,16(%r15)
    cmpq $1,%rax
    ja irq_failed
    cmpq 8(%r15),%rax
    je irq_bad
    leaq owner0(%rip),%rdx
    testq %rax,%rax
    je 3f
    leaq owner1(%rip),%rdx
3:  movq %r13,%rdi
    movl $1280,%esi
    movl $1280,%ecx
    leaq transfer_state(%rip),%r8
    movl $3584,%r9d
    call native_tls_taskpair_restore_v2
    movq %rax,64(%r15)
    testq %rax,%rax
    jne irq_failed
    cmpq $6,transfer_state+16(%rip)
    jne irq_bad
    leaq transfer_state(%rip),%rsi
    leaq RESTORED(%r15),%rdi
    movl $448,%ecx
    rep movsq
    leaq 256(%r15),%rsi
    call irq_observe
    testq %rax,%rax
    jne irq_failed
    movq 144(%r15),%rdi
    movq 16(%r15),%rax
    leaq transfer_config+64(%rip),%rdx
    movq (%rdx,%rax,8),%rsi
    movq physical_bits(%rip),%rdx
#if !PIT_BYPASS_CR3
    call native_tls_pair_cr3_switch
    movq %rax,72(%r15)
    testq %rax,%rax
    jne irq_failed
#endif
    leaq 384(%r15),%rsi
    call irq_observe
    testq %rax,%rax
    jne irq_failed
    leaq 384(%r15),%rdi
    call irq_transfer_witness
    leaq transfer_witness(%rip),%rsi
    leaq AFTER_WITNESS(%r15),%rdi
    movl $16,%ecx
    rep movsq
    leaq owner0(%rip),%rdi
    cmpq $0,16(%r15)
    je 4f
    leaq owner1(%rip),%rdi
4:  movl $1280,%esi
    leaq transfer_witness(%rip),%rdx
    movl $128,%ecx
    leaq transfer_state(%rip),%r8
    movl $3584,%r9d
#if !PIT_SKIP_ACTIVATION
    call native_tls_taskpair_activate_irq_v3
    movq %rax,80(%r15)
    testq %rax,%rax
    jne irq_failed
#endif
    call irq_selected
    movq %rax,88(%r15)
    movq %rax,%rdx
    shrq $63,%rdx
    testq %rdx,%rdx
    jne irq_failed
    movq %rax,%rsi
    leaq RETURN_FRAME(%r15),%rdi
    movl $20,%ecx
    rep movsq
    call save_after
    leaq user_data0(%rip),%rdx
    cmpq $0,16(%r15)
    je 5f
    leaq user_data1(%rip),%rdx
5:  movq $USER_CODE+(user_irq_probe-user_page),2992(%rdx)
    incq pit_header+24(%rip)
    movl $10000,%edi
    call native_pit_arm
    testq %rax,%rax
    jne irq_failed
#if PIT_RETURN_ORIGINAL_FRAME
    movq %r14,%rax
#else
    movq 88(%r15),%rax
#endif
    addq $16,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %rbx
    leave
    ret
irq_terminal:
    movq 8(%r15),%rax
    movq %rax,16(%r15)
    call irq_selected
    movq %rax,88(%r15)
    movq %rax,%rdx
    shrq $63,%rdx
    testq %rdx,%rdx
    jne irq_failed
    movq %rax,%rsi
    leaq RETURN_FRAME(%r15),%rdi
    movl $20,%ecx
    rep movsq
    movq $1,pit_header+16(%rip)
    jmp irq_publish
irq_bad:
    movq $0xbad,%rax
irq_failed:
    movq %rax,pit_header+32(%rip)
irq_publish:
    call save_after
    movq authority+24(%rip),%rax
    movq %rax,pit_header+40(%rip)
    movq %cr3,%rax
    movq %rax,pit_header+48(%rip)
    jmp publish_result
.global irq_observe,irq_selected,irq_transfer_witness
irq_observe:
    pushq %rbp
    movq %rsp,%rbp
    movq %r14,%rdi
    leaq tss(%rip),%rdx
    movq 32(%r15),%rcx
    xorl %r8d,%r8d
    movw %fs,%r8w
    xorl %r9d,%r9d
    movw %gs,%r9w
    call native_irq_observe
    leave
    ret
irq_selected:
    pushq %rbp
    movq %rsp,%rbp
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    call native_default_task_selected_frame_tls_v2
    leave
    ret
irq_transfer_witness:
    pushq %rbp
    movq %rsp,%rbp
    movq $2,transfer_witness(%rip)
    movq $0,transfer_witness+8(%rip)
.macro COPY source,target
    movq \source(%rdi),%rax
    movq %rax,transfer_witness+\target(%rip)
.endm
    COPY 16,16
    COPY 48,24
    COPY 64,32
    COPY 56,40
    COPY 96,48
    COPY 104,56
    COPY 88,64
    COPY 24,72
    COPY 32,80
    COPY 40,88
    COPY 72,96
    COPY 80,104
    movq authority+16(%rip),%rax
    movq %rax,transfer_witness+112(%rip)
    movq authority+24(%rip),%rax
    movq %rax,transfer_witness+120(%rip)
    leave
    ret
.global irq_fixture_end
irq_fixture_end:
.section .data,"aw",@progbits
.balign 16
.global pit_header
pit_header:
    .ascii "HTLPITV3"
    .quad PIT_ROUNDS,0,0,0,0,0,0
.section .bss,"aw",@nobits
.balign 16
.global pit_rows,pit_rows_end
pit_rows: .skip (PIT_ROUNDS+1)*RECORD_BYTES
pit_rows_end:
