/* SPDX-License-Identifier: GPL-2.0-only */
/* Bounded UP qualification bridge: native HIA selects the task and admits
 * return frames; assembly saves/restores CPU state and provisions PIC/PIT.
 * The explicit native kernel profile supplies IRQ0 EOI from typed HIA. */
.set PC3_A_STACK, 0x602000
.set PC3_B_STACK, 0x603000
.set PC3_RESUMED, 0x600000
.set PC3_TOUCHED, 0x600008
.set PC3_A_VISITS, 0x600010
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
.set PC3_FD_BUF, 0x600019
#endif
.set PC3_A_TAG,   0x41414141
.set PC3_B_TAG,   0x42424242

/* Fifteen GPRs precede the actual hardware frame. */
.set PC3_R12,   24
#if defined(HEPTAKERNEL_TEST_PIT_CR3_RX) || defined(HEPTAKERNEL_TEST_PIT_CR3_FD)
.set PC3_R13,   16
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
.set PC3_A_RX_TAG, 0x52584131
.set PC3_B_RX_TAG, 0x52584232
#endif
.set PC3_RAX,   112
.set PC3_RIP,   120
.set PC3_CS,    128
.set PC3_FLAGS, 136
.set PC3_RSP,   144
.set PC3_SS,    152
.set PC3_WORDS, 20
.set PC3_BYTES, 160
.set PC3_A_RIP, ARENA_MIN
.set PC3_B_RIP, ARENA_MIN+pit_cpl3_user_b-pit_cpl3_user_a
.set PC3_BAD_RIP, ARENA_MIN+pit_cpl3_user_bad-pit_cpl3_user_a
.set PC3_OK_RIP, ARENA_MIN+pit_cpl3_user_ok-pit_cpl3_user_a

.section .text.boot,"ax",@progbits
guest_pit_cpl3_start64:
    /* Two contexts in one fixed address space; stack accesses are in user NX
     * pages. Keep IF clear until the CPU enters A through the IRET frame. */
    movq $0, PC3_RESUMED
    movq $0, PC3_TOUCHED
    movq $0, PC3_A_VISITS
    movq $PC3_A_TAG, PC3_A_STACK-8
    movq $PC3_B_TAG, PC3_B_STACK-8
#ifdef HEPTAKERNEL_TEST_PIT_CR3
    call pit_cpl3_build_root64
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    call pit_fd_syscall_setup64
#endif
    leaq pit_cpl3_b(%rip), %rdi
    movq $PC3_B_TAG, PC3_RAX(%rdi)
    movq $PC3_B_TAG, PC3_R12(%rdi)
    movq $PC3_B_RIP, PC3_RIP(%rdi)
    movq $0x33, PC3_CS(%rdi)
    movq $0x202, PC3_FLAGS(%rdi)
    movq $PC3_B_STACK, PC3_RSP(%rdi)
    movq $0x3b, PC3_SS(%rdi)
    leaq pit_cpl3_a(%rip), %rdi
    movq $PC3_A_TAG, PC3_RAX(%rdi)
    movq $PC3_A_TAG, PC3_R12(%rdi)
    movq $PC3_A_RIP, PC3_RIP(%rdi)
    movq $0x33, PC3_CS(%rdi)
    movq $0x202, PC3_FLAGS(%rdi)
    movq $PC3_A_STACK, PC3_RSP(%rdi)
    movq $0x3b, PC3_SS(%rdi)
    movb $1, pit_cpl3_request+1(%rip)
    movb $1, pit_cpl3_request+2(%rip)
    movb $2, pit_cpl3_request+3(%rip)
    movb $1, pit_cpl3_request+4(%rip)

    /* Reset channel 0 output before configuring the paired 8259 PICs. */
    call pit_cpl3_arm64
#ifdef HEPTAKERNEL_NATIVE_PIC_PIT_INIT
    call guest_native_pic_init64
#else
    movb $0x11, %al
    outb %al, $0x20
    outb %al, $0xa0
    movb $0x20, %al
    outb %al, $0x21
    movb $0x28, %al
    outb %al, $0xa1
    movb $4, %al
    outb %al, $0x21
    movb $2, %al
    outb %al, $0xa1
    movb $1, %al
    outb %al, $0x21
    outb %al, $0xa1
    movb $0xff, %al
    outb %al, $0xa1
    movb $0xfe, %al
    outb %al, $0x21
#endif
    call pit_cpl3_arm64
    leaq pit_cpl3_a(%rip), %rdi
    jmp pit_cpl3_restore64

pit_cpl3_arm64:
#ifdef HEPTAKERNEL_NATIVE_PIC_PIT_INIT
    jmp guest_native_pit_arm64
#else
    movb $0x30, %al                /* mode 0, binary count, low/high bytes */
    outb %al, $0x43
    movw $32768, %ax
    outb %al, $0x40
    movb %ah, %al
    outb %al, $0x40
    ret
#endif

guest_pit_cpl3_irq64:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    /* HIA-provisioned RSP0 must own the exact five-qword CPL3 entry frame;
     * the incoming user stack is neither trusted nor used by the handler. */
    leaq stack_top(%rip), %rax
    cmpq %rax, tss64+4(%rip)
    jne pit_cpl3_frame_bad64
    leaq -PC3_BYTES(%rax), %rdx
    cmpq %rdx, %rsp
    jne pit_cpl3_frame_bad64
    cmpq $0x33, PC3_CS(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $0x3b, PC3_SS(%rsp)
    jne pit_cpl3_frame_bad64
    testq $0x200, PC3_FLAGS(%rsp)
    jz pit_cpl3_frame_bad64
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al                  /* actual IRQ0 was acknowledged by CPU */
    jz pit_cpl3_frame_bad64
#ifdef HEPTAKERNEL_NATIVE_PIC_EOI
    call guest_native_pic_eoi64
#else
    movb $0x60, %al
    outb %al, $0x20
#endif
    movb $0x0b, %al
    outb %al, $0x20
    inb $0x20, %al
    testb $1, %al
    jnz pit_cpl3_frame_bad64
    cld
    cmpb $0, pit_cpl3_request(%rip)
    je pit_cpl3_from_a64
    cmpb $1, pit_cpl3_request(%rip)
    jne pit_cpl3_frame_bad64

#ifdef HEPTAKERNEL_TEST_PIT_CR3
    leaq pit_cpl3_b_root(%rip), %rdx
    movq %cr3, %rax
    cmpq %rdx, %rax
    jne pit_cpl3_root_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    cmpq $PC3_B_RX_TAG, PC3_R13(%rsp)
    jne pit_cpl3_rx_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
    cmpq $0x79, PC3_R13(%rsp)
    jne pit_fd_bad64
#endif
    /* Second real interrupt must interrupt B, not an assembly-only handoff. */
    cmpq $PC3_B_STACK, PC3_RSP(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_B_TAG, PC3_RAX(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_B_TAG, PC3_R12(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_B_RIP, PC3_RIP(%rsp)
    jb pit_cpl3_frame_bad64
    cmpq $PC3_OK_RIP, PC3_RIP(%rsp)
    jae pit_cpl3_frame_bad64
    cmpq $PC3_B_TAG, PC3_TOUCHED
    jne pit_cpl3_frame_bad64
    call pit_cpl3_choose64
    cmpl $1, %eax
    jne pit_cpl3_order_bad64
    movb $2, pit_cpl3_request+1(%rip)
    movb $0xff, %al
    outb %al, $0x21
#ifndef HEPTAKERNEL_TEST_PIT_CR3
    movq $1, PC3_RESUMED
#endif
    leaq pit_cpl3_a(%rip), %rdi
#ifdef HEPTAKERNEL_TEST_PC3_LOST_GPR
    movq $0, PC3_R12(%rdi)        /* observer must catch a lost saved GPR */
#endif
#ifdef HEPTAKERNEL_TEST_PC3_RESTART_A
    movq $PC3_A_RIP, PC3_RIP(%rdi) /* observer rejects a fresh start */
#endif
    jmp pit_cpl3_restore64

pit_cpl3_from_a64:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
    cmpq $0x61, PC3_R13(%rsp)
    jne pit_fd_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    cmpq $PC3_A_RX_TAG, PC3_R13(%rsp)
    jne pit_cpl3_rx_bad64
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3
    leaq pml4(%rip), %rdx
    movq %cr3, %rax
    cmpq %rdx, %rax
    jne pit_cpl3_root_bad64
#endif
    cmpq $PC3_A_STACK, PC3_RSP(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_A_TAG, PC3_RAX(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_A_TAG, PC3_R12(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_A_RIP, PC3_RIP(%rsp)
    jb pit_cpl3_frame_bad64
    cmpq $PC3_B_RIP, PC3_RIP(%rsp)
    jae pit_cpl3_frame_bad64
    cmpq $0, PC3_TOUCHED
    jne pit_cpl3_frame_bad64
    cmpq $1, PC3_A_VISITS
    jne pit_cpl3_frame_bad64
    /* Save the actual interrupted A frame, never construct its resumed RIP. */
    movq %rsp, %rsi
    leaq pit_cpl3_a(%rip), %rdi
    movl $PC3_WORDS, %ecx
    rep movsq
    call pit_cpl3_choose64
    cmpl $2, %eax
    jne pit_cpl3_order_bad64
    movb $2, pit_cpl3_request+2(%rip)
    call pit_cpl3_arm64
    leaq pit_cpl3_b(%rip), %rdi
#ifdef HEPTAKERNEL_TEST_PC3_BAD_FRAME
    orq $8, PC3_FLAGS(%rdi)       /* native HIA refusal before hardware IRET */
#endif
    jmp pit_cpl3_restore64

pit_cpl3_choose64:
    incb pit_cpl3_request(%rip)
    leaq pit_cpl3_request(%rip), %rdi
    movl $5, %esi
    leaq pit_cpl3_placeholder(%rip), %rdx
    xorl %ecx, %ecx
    leaq pit_cpl3_placeholder+1(%rip), %r8
    xorl %r9d, %r9d
    subq $8, %rsp
    call guest_pit_dispatch_f0
    addq $8, %rsp
    ret

pit_cpl3_restore64:
    /* Inputs in the fixed fixture contexts are supervisor-only. The
     * native return predicate additionally admits selectors and RFLAGS. */
    movq %rdi, %r12
    movq PC3_RIP(%r12), %rdi
    movq PC3_RSP(%r12), %rsi
    movq PC3_FLAGS(%r12), %rdx
    /* Initial-user policy intentionally rejects RF. QEMU can put RF in a
     * genuine interrupted CPL3 frame. Ignore only that hardware-sourced
     * bit in the policy view, not in the exact frame copied to IRETQ. */
    cmpb $2, pit_cpl3_request(%rip)
    jne 1f
    leaq pit_cpl3_a(%rip), %rax
    cmpq %rax, %r12
    jne pit_cpl3_frame_bad64
    btrq $16, %rdx
1:
    movq PC3_CS(%r12), %rcx
    movq PC3_SS(%r12), %r8
    andq $-16, %rsp
    call iret_user_admit
    testl %eax, %eax
    jnz pit_cpl3_admit_bad64
#ifdef HEPTAKERNEL_TEST_PIT_CR3
    call pit_cpl3_switch_root64
    cmpb $2, pit_cpl3_request(%rip)
    jne 2f
    movq $1, PC3_RESUMED           /* publish into A's now-active private leaf */
2:
#endif
    /* Use a real supervisor-stack frame, not the stored context as RSP. */
    leaq stack_top-PC3_BYTES(%rip), %rsp
    movq %r12, %rsi
    movq %rsp, %rdi
    movl $PC3_WORDS, %ecx
    rep movsq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    iretq

/* Only the returned A user code can reach the observer's completion site. */
guest_pit_cpl3_done64:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    cmpq $PC3_A_RX_TAG, %r13
    jne pit_cpl3_rx_bad64
#endif
    leaq stack_top-40(%rip), %rdx
    cmpq %rdx, %rsp
    jne pit_cpl3_frame_bad64
#if defined(HEPTAKERNEL_TEST_PIT_CR3_FD) && !defined(HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL)
    leaq pit_fd_trap_rips(%rip), %rdx
    movq 0(%rsp), %rcx
    cmpq 0(%rdx), %rcx
    je pit_fd_read64
    cmpq 8(%rdx), %rcx
    je pit_fd_read64
    cmpq 16(%rdx), %rcx
    je pit_fd_read64
#endif
    cmpq $PC3_BAD_RIP, 0(%rsp)
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
    je pit_fd_bad64
#else
    je pit_cpl3_gpr_bad64
#endif
    cmpq $PC3_OK_RIP, 0(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $0x33, 8(%rsp)
    jne pit_cpl3_frame_bad64
    testq $0x200, 16(%rsp)
    jz pit_cpl3_frame_bad64
    cmpq $PC3_A_STACK, 24(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $0x3b, 32(%rsp)
    jne pit_cpl3_frame_bad64
    cmpq $PC3_A_TAG, %rax
    jne pit_cpl3_gpr_bad64
    cmpq $PC3_A_TAG, %r12
    jne pit_cpl3_gpr_bad64
    cmpq $1, PC3_A_VISITS
    jne pit_cpl3_restart_bad64
#ifdef HEPTAKERNEL_TEST_PIT_CR3
    leaq pml4(%rip), %rdx
    movq %cr3, %rax
    cmpq %rdx, %rax
    jne pit_cpl3_root_bad64
    cmpq $0, PC3_TOUCHED
    jne pit_cpl3_private_bad64
    cmpq $PC3_B_TAG, 0x800008
    jne pit_cpl3_private_bad64
#else
    cmpq $PC3_B_TAG, PC3_TOUCHED
    jne pit_cpl3_frame_bad64
#endif
    cmpb $2, pit_cpl3_request(%rip)
    jne pit_cpl3_frame_bad64
    cmpw $0x0202, pit_cpl3_request+1(%rip)
    jne pit_cpl3_order_bad64
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    cmpq $8, pit_fd_abi_calls(%rip)
#else
    cmpq $7, pit_fd_abi_calls(%rip)
#endif
    jne pit_fd_bad64
#endif
    cmpq $3, pit_fd_calls(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_a+16(%rip)
    jne pit_fd_bad64
    cmpq $2, pit_fd_file_b+16(%rip)
    jne pit_fd_bad64
    cmpq $1002, pit_fd_file_a(%rip)
    jne pit_fd_bad64
    cmpq $2001, pit_fd_file_b(%rip)
    jne pit_fd_bad64
#endif
    leaq pit_cpl3_pass(%rip), %rsi
    call puts64
    movl $26, %eax
    jmp debug_exit64

pit_cpl3_frame_bad64:
    leaq pit_cpl3_bad_frame(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_gpr_bad64:
    leaq pit_cpl3_bad_gpr(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_restart_bad64:
    leaq pit_cpl3_bad_restart(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_admit_bad64:
    cmpl $4, %eax                 /* reserved RFLAGS bit must be the refusal */
    jne pit_cpl3_frame_bad64
    leaq pit_cpl3_bad_admit(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_order_bad64:
    leaq pit_cpl3_bad_order(%rip), %rsi
pit_cpl3_refuse64:
    movb $0xff, %al
    outb %al, $0x21
    call puts64
    movl $27, %eax
    jmp debug_exit64

#ifdef HEPTAKERNEL_TEST_PIT_CR3
/* Duplicate kernel mappings, with a separate user RW/NX physical leaf for B.
 * The supervisor's fixed 0x800000 identity alias remains supervisor-only. */
pit_cpl3_build_root64:
    subq $8, %rsp
    /* Extend this fixture's actual boot admission to B's second backing.
     * The original A range and three real reservations already passed. */
    movq $0x800000, e820_request(%rip)
    movq $512, e820_request+8(%rip)
    leaq e820_request(%rip), %rdi
    movq e820_request+16(%rip), %rsi
    imulq $24, %rsi, %rsi
    addq $24, %rsi
    leaq e820_reply(%rip), %rdx
    movl $16, %ecx
    leaq e820_unused(%rip), %r8
    movl $16, %r9d
    call e820_f0
    testl %eax, %eax
    jne pit_cpl3_backing_bad64
    cmpq $0, e820_reply(%rip)
    jne pit_cpl3_backing_bad64
    cmpq $512, e820_reply+8(%rip)
    jne pit_cpl3_backing_bad64

    movq $0x800000, reservation_request(%rip)
    movq $512, reservation_request+8(%rip)
    leaq reservation_request(%rip), %rdi
    movl $80, %esi
    leaq reservation_reply(%rip), %rdx
    movl $16, %ecx
    leaq reservation_unused(%rip), %r8
    movl $16, %r9d
    call reservation_f0
    testl %eax, %eax
    jne pit_cpl3_backing_bad64
    cmpq $0, reservation_reply(%rip)
    jne pit_cpl3_backing_bad64
    cmpq $512, reservation_reply+8(%rip)
    jne pit_cpl3_backing_bad64
    leaq pml4(%rip), %rsi
    leaq pit_cpl3_b_root(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq pdpt(%rip), %rsi
    leaq pit_cpl3_b_pdpt(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq page_directory(%rip), %rsi
    leaq pit_cpl3_b_pd(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq pit_cpl3_b_pdpt(%rip), %rax
    orq $7, %rax
    movq %rax, pit_cpl3_b_root(%rip)
    leaq pit_cpl3_b_pd(%rip), %rax
    orq $7, %rax
    movq %rax, pit_cpl3_b_pdpt(%rip)
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    movq $0xa00000, e820_request(%rip)
    movq $512, e820_request+8(%rip)
    leaq e820_request(%rip), %rdi
    movq e820_request+16(%rip), %rsi
    imulq $24, %rsi, %rsi
    addq $24, %rsi
    leaq e820_reply(%rip), %rdx
    movl $16, %ecx
    leaq e820_unused(%rip), %r8
    movl $16, %r9d
    call e820_f0
    testl %eax, %eax
    jne pit_cpl3_backing_bad64
    cmpq $0, e820_reply(%rip)
    jne pit_cpl3_backing_bad64
    cmpq $512, e820_reply+8(%rip)
    jne pit_cpl3_backing_bad64

    movq $0xa00000, reservation_request(%rip)
    movq $512, reservation_request+8(%rip)
    leaq reservation_request(%rip), %rdi
    movl $80, %esi
    leaq reservation_reply(%rip), %rdx
    movl $16, %ecx
    leaq reservation_unused(%rip), %r8
    movl $16, %r9d
    call reservation_f0
    testl %eax, %eax
    jne pit_cpl3_backing_bad64
    cmpq $0, reservation_reply(%rip)
    jne pit_cpl3_backing_bad64
    cmpq $512, reservation_reply+8(%rip)
    jne pit_cpl3_backing_bad64

    leaq pit_cpl3_user_a(%rip), %rsi
    movq $0xa00000, %rdi
    movl $(pit_cpl3_user_end-pit_cpl3_user_a), %ecx
    rep movsb
#ifndef HEPTAKERNEL_TEST_PC3_SAME_RX_BYTES
    movl $PC3_B_RX_TAG, 0xa00000+(pit_cpl3_user_rx_tag-pit_cpl3_user_a)
#endif
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_RX
    movq $2, pde_2m_request(%rip)
    movq pit_cpl3_b_pd+16(%rip), %rax
    movq %rax, pde_2m_request+8(%rip)
    movq $0xa00085, pde_2m_request+16(%rip) /* present, user, read/execute */
    leaq pde_2m_request(%rip), %rdi
    movl $32, %esi
    leaq pde_2m_reply(%rip), %rdx
    movl $16, %ecx
    leaq pit_cpl3_b_pd(%rip), %r8
    movl $4096, %r9d
    call pde_2m_f0
    testl %eax, %eax
    jne pit_cpl3_rx_bad64
    cmpq $0, pde_2m_reply(%rip)
    jne pit_cpl3_rx_bad64
    cmpq $0xa00085, pde_2m_reply+8(%rip)
    jne pit_cpl3_rx_bad64
    cmpq $0xa00085, pit_cpl3_b_pd+16(%rip)
    jne pit_cpl3_rx_bad64
#endif
#endif
    movq $0, 0x800008
    movq $PC3_B_TAG, 0x802ff8
#ifndef HEPTAKERNEL_TEST_PC3_SHARED_LEAF
    movq $3, pde_2m_request(%rip)
    movq pit_cpl3_b_pd+24(%rip), %rax
    movq %rax, pde_2m_request+8(%rip)
    movabsq $0x8000000000800087, %rax
    movq %rax, pde_2m_request+16(%rip)
    leaq pde_2m_request(%rip), %rdi
    movl $32, %esi
    leaq pde_2m_reply(%rip), %rdx
    movl $16, %ecx
    leaq pit_cpl3_b_pd(%rip), %r8
    movl $4096, %r9d
    call pde_2m_f0
    testl %eax, %eax
    jne pit_cpl3_private_bad64
    movabsq $0x8000000000800087, %rax
    cmpq %rax, pit_cpl3_b_pd+24(%rip)
    jne pit_cpl3_private_bad64
#endif
    addq $8, %rsp
    ret

/* The existing native gate consumes actual long-mode control-register state.
 * The fixture selects from two owned static roots, never from user data. */
pit_cpl3_switch_root64:
    pushq %r13
    pushq %r14
    pushq %r15
    leaq pml4(%rip), %r13
    leaq pit_cpl3_b(%rip), %rax
    cmpq %rax, %r12
    jne 1f
    leaq pit_cpl3_b_root(%rip), %r13
#ifdef HEPTAKERNEL_TEST_PC3_BAD_ROOT
    orq $1, %r13
#endif
1:
    movq %cr3, %r14
    movl $0xc0000080, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rax, %rdx
    movq %rdx, %rcx
    movq %cr4, %rdx
    movq %cr0, %rsi
    movq %r13, %rdi
    movzbl pte_caps(%rip), %r8d     /* width previously sampled from CPUID */
    call cr3_probe_f0
    testl %eax, %eax
    jnz pit_cpl3_root_policy_bad64
#ifdef HEPTAKERNEL_TEST_PC3_SKIP_ROOT
    cmpb $1, pit_cpl3_request(%rip)
    je 2f                          /* deliberate skipped switch into B */
#endif
#ifdef HEPTAKERNEL_NATIVE_CR3_SWITCH
    call guest_native_cr3_switch64
#else
    movq %r13, %cr3
#endif
    movq %cr3, %rax
    cmpq %r13, %rax
    jne pit_cpl3_root_bad64
2:
    popq %r15
    popq %r14
    popq %r13
    ret
pit_cpl3_root_policy_bad64:
    cmpl $4, %eax
    jne pit_cpl3_root_bad64
    movq %cr3, %rax
    cmpq %r14, %rax
    jne pit_cpl3_root_bad64
    leaq pit_cpl3_bad_root_policy(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_root_bad64:
    leaq pit_cpl3_bad_root(%rip), %rsi
    jmp pit_cpl3_refuse64
pit_cpl3_backing_bad64:
    leaq pit_cpl3_bad_backing(%rip), %rsi
    jmp pit_cpl3_refuse64
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
pit_cpl3_rx_bad64:
    leaq pit_cpl3_bad_rx(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif
pit_cpl3_private_bad64:
    leaq pit_cpl3_bad_private(%rip), %rsi
    jmp pit_cpl3_refuse64
#endif

/* Position-independent benign user continuations copied to the admitted RX
 * region. Two different canaries are fetched from the actual user stacks. */
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
.macro pc3_abi_prepare
    movq $0x5acc3d, PC3_FD_BUF-1
    xorl %eax, %eax
    xorl %edi, %edi
    movl $PC3_FD_BUF, %esi
    movl $1, %edx
.endm
.macro pc3_abi_flags
    leaq -8(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 8(%rsp), %rsp
.endm
#endif
pit_cpl3_user_a:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    pc3_abi_prepare
    movl $-1, %eax
    pc3_abi_flags
pit_fd_abi_unknown:
    syscall
pit_fd_abi_unknown_return:
    cmpq $-38, %rax
    jne pit_cpl3_user_bad
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    pc3_abi_prepare
    xorl %edx, %edx
    pc3_abi_flags
pit_fd_abi_zero:
    syscall
pit_fd_abi_zero_return:
    testq %rax, %rax
    jne pit_cpl3_user_bad
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    pc3_abi_prepare
    movl $1, %edi
    pc3_abi_flags
pit_fd_abi_badfd:
    syscall
pit_fd_abi_badfd_return:
    cmpq $-9, %rax
    jne pit_cpl3_user_bad
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    pc3_abi_prepare
    movl $PC3_FD_BUF+1, %esi    /* adjacent mapped byte is not the I/O slot */
    pc3_abi_flags
pit_fd_abi_badbuf:
    syscall
pit_fd_abi_badbuf_return:
    cmpq $-14, %rax
    jne pit_cpl3_user_bad
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT
    pc3_abi_prepare
    movl $2, %edx
    pc3_abi_flags
pit_fd_abi_badlen:
    syscall
pit_fd_abi_badlen_return:
    cmpq $-22, %rax
    jne pit_cpl3_user_bad
    cmpq $0x5acc3d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
#endif
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    subq $8, %rsp                /* keep the existing canary at -8 */
    call pit_cpl3_user_rx_probe
    addq $8, %rsp
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    pc3_abi_prepare
#else
    xorl %edi, %edi
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    /* Exact user flags for the common native return-frame gate. Scratch
     * sits below the user stack canary and nowhere near a kernel stack. */
    leaq -8(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 8(%rsp), %rsp
#endif
pit_fd_a_first:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    syscall
#else
    ud2
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
pit_fd_a_first_return:
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    cmpq $1, %rax
    jne pit_cpl3_user_bad
    cmpq $0, %r13       /* syscall must preserve the prior user tag */
    jne pit_cpl3_user_bad
    movzbq PC3_FD_BUF, %r13  /* expose only the byte actually read by CPL3 */
    cmpq $0x5a613d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    movq $PC3_A_TAG, %rax
#else
    cmpq $0x61, %r13
    jne pit_cpl3_user_bad
#endif
#endif
    incq PC3_A_VISITS
1:  pause
    cmpq $1, PC3_RESUMED
    jne 1b
    cmpq $PC3_A_TAG, -8(%rsp)
    jne pit_cpl3_user_bad
    cmpq $PC3_A_TAG, %r12
    jne pit_cpl3_user_bad
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    xor %r13d, %r13d             /* demand a fresh RX result after resume */
    subq $8, %rsp                /* keep the existing canary at -8 */
    call pit_cpl3_user_rx_probe
    addq $8, %rsp
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    pc3_abi_prepare
#else
    xorl %edi, %edi
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    /* Exact user flags for the common native return-frame gate. Scratch
     * sits below the user stack canary and nowhere near a kernel stack. */
    leaq -8(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 8(%rsp), %rsp
#endif
pit_fd_a_second:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    syscall
#else
    ud2
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
pit_fd_a_second_return:
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    cmpq $1, %rax
    jne pit_cpl3_user_bad
    cmpq $97, %r13       /* syscall must preserve the prior user tag */
    jne pit_cpl3_user_bad
    movzbq PC3_FD_BUF, %r13  /* expose only the byte actually read by CPL3 */
    cmpq $0x5a623d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    movq $PC3_A_TAG, %rax
#else
    cmpq $0x62, %r13
    jne pit_cpl3_user_bad
#endif
#endif
    jmp pit_cpl3_user_ok
pit_cpl3_user_b:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
    subq $8, %rsp                /* keep the existing canary at -8 */
    call pit_cpl3_user_rx_probe
    addq $8, %rsp
#endif

#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    pc3_abi_prepare
#else
    xorl %edi, %edi
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    /* Exact user flags for the common native return-frame gate. Scratch
     * sits below the user stack canary and nowhere near a kernel stack. */
    leaq -8(%rsp), %rsp
    pushq $0x202
    popfq
    leaq 8(%rsp), %rsp
#endif
pit_fd_b_read:
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
    syscall
#else
    ud2
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL
pit_fd_b_read_return:
#endif
#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI
    cmpq $1, %rax
    jne pit_cpl3_user_bad
    cmpq $0, %r13       /* syscall must preserve the prior user tag */
    jne pit_cpl3_user_bad
    movzbq PC3_FD_BUF, %r13  /* expose only the byte actually read by CPL3 */
    cmpq $0x5a793d, PC3_FD_BUF-1
    jne pit_cpl3_user_bad
    movq $PC3_B_TAG, %rax
#else
    cmpq $0x79, %r13
    jne pit_cpl3_user_bad
#endif
#endif
    cmpq $PC3_B_TAG, -8(%rsp)
    jne pit_cpl3_user_bad
    movq %r12, PC3_TOUCHED
1:  pause
    jmp 1b
pit_cpl3_user_ok:
    ud2
pit_cpl3_user_bad:
    ud2
#ifdef HEPTAKERNEL_TEST_PIT_CR3_RX
pit_cpl3_user_rx_probe:
    .byte 0x41, 0xbd               /* mov imm32, %r13d */
pit_cpl3_user_rx_tag:
    .long PC3_A_RX_TAG
    ret
#endif
pit_cpl3_user_end:

.section .rodata.boot,"a",@progbits
#ifdef HEPTAKERNEL_TEST_PIT_CR3
#if defined(HEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI)
pit_cpl3_pass:      .asciz "HIA PIT CR3 A B A PRIVATE READ ABI PASS\r\n"
#elif defined(HEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL)
pit_cpl3_pass:      .asciz "HIA PIT CR3 A B A PRIVATE FD SYSCALL PASS\r\n"
#elif defined(HEPTAKERNEL_TEST_PIT_CR3_FD)
pit_cpl3_pass:      .asciz "HIA PIT CR3 A B A PRIVATE FD PASS\r\n"
#elif defined(HEPTAKERNEL_TEST_PIT_CR3_RX)
pit_cpl3_pass:      .asciz "HIA PIT CR3 A B A PRIVATE RX PASS\r\n"
pit_cpl3_bad_rx:    .asciz "HIA PIT CR3 WRONG EXECUTED RX REFUSED\r\n"
#else
pit_cpl3_pass:      .asciz "HIA PIT CR3 A B A PRIVATE LEAF PASS\r\n"
#endif
pit_cpl3_bad_root_policy: .asciz "HIA PIT CR3 ROOT POLICY REFUSED\r\n"
pit_cpl3_bad_root:    .asciz "HIA PIT CR3 WRONG LIVE ROOT REFUSED\r\n"
pit_cpl3_bad_backing: .asciz "HIA PIT CR3 PRIVATE RAM REFUSED\r\n"
pit_cpl3_bad_private: .asciz "HIA PIT CR3 SHARED LEAF REFUSED\r\n"
#else
pit_cpl3_pass:      .asciz "HIA PIT CPL3 A B A RESUME PASS\r\n"
#endif
pit_cpl3_bad_frame: .asciz "HIA PIT CPL3 HARDWARE FRAME REFUSED\r\n"
pit_cpl3_bad_gpr:   .asciz "HIA PIT CPL3 SAVED CONTEXT REFUSED\r\n"
pit_cpl3_bad_restart: .asciz "HIA PIT CPL3 FRESH START REFUSED\r\n"
pit_cpl3_bad_admit: .asciz "HIA PIT CPL3 RETURN POLICY REFUSED\r\n"
pit_cpl3_bad_order: .asciz "HIA PIT CPL3 WRONG ORDER REFUSED\r\n"

.section .bss.boot,"aw",@nobits
.balign 16
pit_cpl3_a: .skip PC3_BYTES
pit_cpl3_b: .skip PC3_BYTES
pit_cpl3_request: .skip 5
pit_cpl3_placeholder: .skip 2

#ifdef HEPTAKERNEL_TEST_PIT_CR3
.balign 4096
pit_cpl3_b_root: .skip 4096
pit_cpl3_b_pdpt: .skip 4096
pit_cpl3_b_pd: .skip 4096
#endif

#ifdef HEPTAKERNEL_TEST_PIT_CR3_FD
.section .text.boot,"ax",@progbits
#include "guest_pit_fd.inc"
#endif
