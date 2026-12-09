/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated NON-HIA transport and independent byte observation only.
 * HIA constructs packet224, copies real user4096 into the first4192 bytes of private arena33264,
 * selects/executes its unchanged owner, then copies only the user prefix back.
 * The router receives the complete private arena33264; both staging calls
 * still receive exactly4192. Every observation includes the complete arena
 * and its outer guards. Reply96 and all vector scratch are private storage. This fixture never constructs a reply,
 * chooses an errno, updates canonical state, or claims arbitrary user copying.
 */
.pushsection .text.boot,"ax",@progbits
.code64
gopen_unified:
    incq unified_counter(%rip)
    movq unified_counter(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    leaq gopen_saved(%rip), %rax
    movq %rax, unified_observation+16(%rip)
    movq $128, unified_observation+24(%rip)
    leaq gopen_namespace(%rip), %rax
    movq %rax, unified_observation+32(%rip)
    movq $96, unified_observation+40(%rip)
    leaq unified_call(%rip), %rax
    movq %rax, unified_observation+48(%rip)
    movq $224, unified_observation+56(%rip)
    leaq gopen_saved(%rip), %rsi
    leaq unified_observation+80(%rip), %rdi
    movl $16, %ecx
    rep movsq
    leaq gopen_namespace(%rip), %rsi
    leaq unified_observation+208(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+304(%rip), %rdi
    movl $30, %ecx
    rep movsq
    movq unified_observation+16(%rip), %rdi
    movq unified_observation+24(%rip), %rsi
    movq unified_observation+32(%rip), %rdx
    movq unified_observation+40(%rip), %rcx
    movq unified_observation+48(%rip), %r8
    movq unified_observation+56(%rip), %r9
    call native_vfs_open_packet
.Lunified_returned_P:
    movl %eax, %eax
    movq %rax, unified_observation+64(%rip)
    leaq gopen_saved(%rip), %rsi
    leaq unified_observation+544(%rip), %rdi
    movl $16, %ecx
    rep movsq
    leaq gopen_namespace(%rip), %rsi
    leaq unified_observation+672(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+768(%rip), %rdi
    movl $30, %ecx
    rep movsq
    movb $'P', %al
    leaq unified_observation(%rip), %rdi
    movl $1008, %esi
    call unified_emit
    cmpq $0, unified_observation+64(%rip)
    jne gopen_internal
    movq unified_counter(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    movl $0x600000, %eax
    movq %rax, unified_observation+16(%rip)
    movq $4096, unified_observation+24(%rip)
    leaq unified_arena(%rip), %rax
    movq %rax, unified_observation+32(%rip)
    movq $4192, unified_observation+40(%rip)
    xorl %eax, %eax
    movq %rax, unified_observation+48(%rip)
    movq $0, unified_observation+56(%rip)
    movl $0x600000, %esi
    leaq unified_observation+80(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movl $0x601000, %esi
    leaq unified_observation+4176(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+4272(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    movq unified_observation+16(%rip), %rdi
    movq unified_observation+24(%rip), %rsi
    movq unified_observation+32(%rip), %rdx
    movq unified_observation+40(%rip), %rcx
    call native_vfs_user_stage_in
.Lunified_returned_I:
    movl %eax, %eax
    movq %rax, unified_observation+64(%rip)
    movl $0x600000, %esi
    leaq unified_observation+37560(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movl $0x601000, %esi
    leaq unified_observation+41656(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+41752(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    movb $'I', %al
    leaq unified_observation(%rip), %rdi
    movl $75040, %esi
    call unified_emit
    cmpq $0, unified_observation+64(%rip)
    jne gopen_internal
    movq unified_counter(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    leaq unified_call(%rip), %rax
    movq %rax, unified_observation+16(%rip)
    movq $224, unified_observation+24(%rip)
    leaq unified_arena(%rip), %rax
    movq %rax, unified_observation+32(%rip)
    movq $33272, unified_observation+40(%rip)
    leaq gopen_state(%rip), %rax
    movq %rax, unified_observation+48(%rip)
    movq $9024, unified_observation+56(%rip)
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+80(%rip), %rdi
    movl $30, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+320(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    leaq gopen_before(%rip), %rsi
    leaq unified_observation+33608(%rip), %rdi
    movl $1130, %ecx
    rep movsq
    movq unified_observation+16(%rip), %rdi
    movq unified_observation+24(%rip), %rsi
    movq unified_observation+32(%rip), %rdx
    movq unified_observation+40(%rip), %rcx
    movq unified_observation+48(%rip), %r8
    movq unified_observation+56(%rip), %r9
#ifdef HEPTAKERNEL_UNIFIED_RESULT_CONTROL
    /* TEST-ONLY compiled function selection after a real exec publication. */
    cmpq $0, gopen_state+9008(%rip)
    je .Lunified_original_R
    call native_linux_vfs_dispatch_control
    jmp .Lunified_returned_R
.Lunified_original_R:
#endif
    call native_linux_vfs_dispatch
.Lunified_returned_R:
    movq %rax, unified_observation+64(%rip)
    movq %rax, unified_result(%rip)
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+42648(%rip), %rdi
    movl $30, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+42888(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    leaq gopen_before(%rip), %rsi
    leaq unified_observation+76176(%rip), %rdi
    movl $1130, %ecx
    rep movsq
    movb $'R', %al
    leaq unified_observation(%rip), %rdi
    movl $85216, %esi
    call unified_emit
    movq unified_counter(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    leaq unified_arena(%rip), %rax
    movq %rax, unified_observation+16(%rip)
    movq $4192, unified_observation+24(%rip)
    movl $0x600000, %eax
    movq %rax, unified_observation+32(%rip)
    movq $4096, unified_observation+40(%rip)
    xorl %eax, %eax
    movq %rax, unified_observation+48(%rip)
    movq $0, unified_observation+56(%rip)
    movl $0x600000, %esi
    leaq unified_observation+80(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movl $0x601000, %esi
    leaq unified_observation+4176(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+4272(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    movq unified_observation+16(%rip), %rdi
    movq unified_observation+24(%rip), %rsi
    movq unified_observation+32(%rip), %rdx
    movq unified_observation+40(%rip), %rcx
#ifdef HEPTAKERNEL_UNIFIED_STAGE_OUT_CONTROL
    /* TEST-ONLY compiled function selection after a real exec publication. */
    cmpq $0, gopen_state+9008(%rip)
    je .Lunified_original_O
    call native_vfs_user_stage_out_control
    jmp .Lunified_returned_O
.Lunified_original_O:
#endif
    call native_vfs_user_stage_out
.Lunified_returned_O:
    movl %eax, %eax
    movq %rax, unified_observation+64(%rip)
    movl $0x600000, %esi
    leaq unified_observation+37560(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movl $0x601000, %esi
    leaq unified_observation+41656(%rip), %rdi
    movl $12, %ecx
    rep movsq
    leaq unified_arena_left(%rip), %rsi
    leaq unified_observation+41752(%rip), %rdi
    movl $4161, %ecx
    rep movsq
    movb $'O', %al
    leaq unified_observation(%rip), %rdi
    movl $75040, %esi
    call unified_emit
    cmpq $0, unified_observation+64(%rip)
    jne gopen_internal
    /* Preserve all 64 result bits across the separately checked stage-out. */
    movq unified_result(%rip), %rax
    jmp gopen_dispatch_return

/* AL kind, RDI actual observed bytes, RSI size; no syscall/result decision. */
unified_emit:
    outb %al, $0xe5
    movq %rsi, %rdx
    movl $8, %ecx
1:
    movb %dl, %al
    outb %al, $0xe5
    shrq $8, %rdx
    loop 1b
2:
    testq %rsi, %rsi
    jz 3f
    movb (%rdi), %al
    outb %al, $0xe5
    incq %rdi
    decq %rsi
    jmp 2b
3:
    ret

/* Diagnostic: record the actual hardware PF frame before any old handler
 * interprets it, actual CPL3 first-entry bytes and the same private reply. */
unified_private_fault:
    movq %rdi, unified_observation+16(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq %cr2, %rax
    movq %rax, unified_observation+8(%rip)
    leaq unified_arena(%rip), %rax
    movq %rax, unified_observation+24(%rip)
    leaq unified_arena+4096(%rip), %rax
    movq %rax, unified_observation+32(%rip)
    movq %rdi, %rsi
    leaq unified_observation+40(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movl $0x601800, %esi
    leaq unified_observation+88(%rip), %rdi
    movl $22, %ecx
    rep movsq
    leaq unified_arena+4096(%rip), %rsi
    leaq unified_observation+264(%rip), %rdi
    movl $12, %ecx
    rep movsq
    movq unified_arena_left(%rip), %rax
    movq %rax, unified_observation+360(%rip)
    movq unified_arena_right(%rip), %rax
    movq %rax, unified_observation+368(%rip)
    movb $'F', %al
    leaq unified_observation(%rip), %rdi
    movl $376, %esi
    call unified_emit
    ret
.popsection
.pushsection .data.boot,"aw",@progbits
.balign 16
unified_counter: .quad 0
unified_result: .quad 0
unified_call_left: .quad 6146931107633120337
unified_call: .fill 224,1,0xa5
unified_call_right: .quad 5782977387085186382
.balign 16
unified_arena_left: .quad 4706900762960872774
unified_arena: .fill 33272,1,0xa6
unified_arena_right: .quad 4706900762961267015
.popsection
.pushsection .bss.boot,"aw",@nobits
.balign 16
unified_observation: .skip 85216
.popsection
