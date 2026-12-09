/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit NON-HIA transport. File/argument admission, image contents,
 * CLOEXEC/OFD publication and the single parent-page CAS belong to HIA.
 * The single CPU holds IF=0 and exclusively owns all buffers and six frames.
 */
gexec_prepare_backing64:
    subq $8, %rsp
    movl $0x800000, %edi
    movl $6, %esi
    call owner_admit64
    /* Existing boot reservations were populated and admitted before this call. */
    movq $0x800000, reservation_request(%rip)
    movq $6, reservation_request+8(%rip)
    leaq reservation_request(%rip), %rdi
    movl $80, %esi
    leaq reservation_reply(%rip), %rdx
    movl $16, %ecx
    leaq reservation_unused(%rip), %r8
    movl $16, %r9d
    call reservation_f0
    testl %eax, %eax
    jne fail64
    cmpq $6, reservation_reply+8(%rip)
    jne fail64
    movq $0, gexec_pmm_q(%rip)
    movq $6, gexec_pmm_q+8(%rip)
    movq $0x800000, gexec_pmm_q+16(%rip)
    call gexec_pmm_call
    testl %eax, %eax
    jne fail64
    cmpq $6, gexec_pmm_reply+8(%rip)
    jne fail64
    movq $4, gexec_pmm_q(%rip)
    movq $1, gexec_pmm_q+16(%rip)
    call gexec_pmm_call
    testl %eax, %eax
    jne fail64
    cmpq $0x800000, gexec_pmm_reply+8(%rip)
    jne fail64
    cmpb $0x3f, gexec_pmm_state+64(%rip)
    jne fail64
    cmpq $0, gexec_pmm_state+32(%rip)
    jne fail64
    leaq gexec_backing_pass(%rip), %rsi
    call puts64
    addq $8, %rsp
    ret
gexec_pmm_call:
    leaq gexec_pmm_q(%rip), %rdi
    movl $32, %esi
    leaq gexec_pmm_reply(%rip), %rdx
    movl $16, %ecx
    leaq gexec_pmm_state(%rip), %r8
    movl $65, %r9d
    jmp f0

gexec_open_gate:
    subq $8, %rsp
    movq $3, gexec_gate_q(%rip)
    movq gopen_path_reply+16(%rip), %rax
    movq %rax, gexec_gate_q+8(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gexec_gate_q+16(%rip)
    leaq gexec_gate_q(%rip), %rdi
    movl $24, %esi
    leaq gexec_gate_reply(%rip), %rdx
    movl $24, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
    call gexec_image_f0
    testl %eax, %eax
    jne 1f
    movq gexec_gate_reply+8(%rip), %rax
    addq $8, %rsp
    ret
1:
    movq $-5, %rax
    addq $8, %rsp
    ret

gexec_dispatch:
    /* Observer snapshots do not supply data or decisions to native HIA. */
    call gexec_snapshot
    movl $0x600000, %edi
    movl $4096, %esi
    leaq gexec_tx+56(%rip), %rdx
    movl $4096, %ecx
    call gexec_copy
    testl %eax, %eax
    jne gopen_internal
    leaq gexec_tx+56(%rip), %rdi
    movl $4096, %esi
    leaq gopen_path_q+32(%rip), %rdx
    movl $4096, %ecx
    call gexec_copy
    testl %eax, %eax
    jne gopen_internal
    movq $-100, gopen_path_q(%rip)
    movq $0, gopen_path_q+8(%rip)
    movq gopen_saved+24(%rip), %rax
    movq %rax, gopen_path_q+16(%rip)
    movq $0x600000, gopen_path_q+24(%rip)
    leaq gopen_path_q(%rip), %rdi
    movl $4128, %esi
    leaq gopen_path_reply(%rip), %rdx
    movl $48, %ecx
    leaq gopen_namespace(%rip), %r8
    movl $96, %r9d
    call gopen_path_f0
    testl %eax, %eax
    jne gopen_internal
    movq gopen_path_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    movq $0, gexec_tx(%rip)
    movq gopen_path_reply+16(%rip), %rax
    movq %rax, gexec_tx+8(%rip)
    movq gopen_saved+32(%rip), %rax
    movq %rax, gexec_tx+16(%rip)
    movq gopen_saved+40(%rip), %rax
    movq %rax, gexec_tx+24(%rip)
    movq $0x600000, gexec_tx+32(%rip)
    movq $0x601000, gexec_tx+40(%rip)
    movq $0, gexec_tx+48(%rip)
    movl $4152, %esi
    call gexec_native
    testl %eax, %eax
    jne gopen_internal
    movq gexec_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    /* The general original ELF walker and page planner consume only the
     * canonical file snapshot, after the bounded executable profile admits it. */
    leaq gexec_reply+832(%rip), %rdi
    movq gexec_reply+32(%rip), %rsi
    leaq gexec_elf_receipt(%rip), %rdx
    movl $16, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call gexec_elf_load
    testl %eax, %eax
    jne gopen_internal
    /* Copy the complete plan into the immutable transaction capture. */
    leaq gexec_reply(%rip), %rsi
    leaq gexec_tx+4152(%rip), %rdi
    movl $1128, %ecx
    rep movsq
    leaq gexec_tx+13176(%rip), %rdi
    movl $27, %ecx
    xorl %eax, %eax
    rep stosq
    leaq gexec_close_q(%rip), %rdi
    movl $8, %esi
    leaq gexec_tx+13176(%rip), %rdx
    movl $216, %ecx
    leaq gexec_tx+4216(%rip), %r8
    movl $384, %r9d
    call gexec_close_f0
    testl %eax, %eax
    jne gopen_internal
    movq $1, gexec_tx(%rip)
    movl $13456, %esi
    call gexec_native
    testl %eax, %eax
    jne gopen_internal
    movq gexec_reply+8(%rip), %rax
    testq %rax, %rax
    jne gopen_dispatch_return
    movq gexec_reply+48(%rip), %rdi
    movq gexec_reply+56(%rip), %rsi
    movl $0x202, %edx
    call sysret_admit_f0
    testl %eax, %eax
    jne gopen_internal
    movq gexec_reply+40(%rip), %rax
    andl $1, %eax
    imulq $12288, %rax, %rax
    addq $0x800000, %rax
    movq %rax, gexec_physical(%rip)
    movabsq $gexec_tables_a, %rdx
    movabsq $gexec_tables_b, %rcx
    testq $1, gexec_reply+40(%rip)
    cmovnzq %rcx, %rdx
    movq %rdx, gexec_newpd(%rip)
    movq $0, gexec_selector(%rip)
    movq $0, gexec_selector+8(%rip)
    movq $0, gexec_page_number(%rip)
1:
    leaq gexec_reply+832(%rip), %rdi
    movq gexec_reply+32(%rip), %rsi
    leaq gexec_selector(%rip), %rdx
    movl $16, %ecx
    leaq gexec_envelope(%rip), %r8
    movl $40, %r9d
    call gexec_page_plan
    testl %eax, %eax
    jne gopen_internal
    leaq gexec_reply+832(%rip), %rdi
    movq gexec_reply+32(%rip), %rsi
    leaq gexec_envelope+40(%rip), %rdx
    movq %rsi, %rcx
    call gexec_copy
    testl %eax, %eax
    jne gopen_internal
    leaq gexec_envelope(%rip), %rdi
    movq gexec_reply+32(%rip), %rsi
    addq $40, %rsi
    leaq gexec_elf_receipt(%rip), %rdx
    movl $16, %ecx
    movq gexec_page_number(%rip), %r8
    shlq $12, %r8
    addq gexec_physical(%rip), %r8
    movl $4096, %r9d
    call gexec_page_fill
    testl %eax, %eax
    jne gopen_internal
    incq gexec_page_number(%rip)
    cmpq $3, gexec_page_number(%rip)
    je 2f
    movq $1, gexec_selector(%rip)
    movq gexec_page_number(%rip), %rax
    decq %rax
    movq %rax, gexec_selector+8(%rip)
    jmp 1b
2:
    leaq gexec_reply+4928(%rip), %rdi
    movl $4096, %esi
    movq gexec_physical(%rip), %rdx
    addq $8192, %rdx
    movl $4096, %ecx
    call gexec_copy
    testl %eax, %eax
    jne gopen_internal
    /* Shadow tables remain supervisor-only. The HIA publisher rechecks every
     * directory/leaf entry and all 12288 materialized bytes before its CAS. */
    movq pdpt(%rip), %rsi
    movq %rsi, gexec_tx+13448(%rip)
    andq $-4096, %rsi
    movq %rsi, gexec_tx+13408(%rip)
    movq gexec_newpd(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movq gexec_newpd(%rip), %rdi
    addq $4096, %rdi
    movl $1024, %ecx
    xorl %eax, %eax
    rep stosq
    movq gexec_newpd(%rip), %rdx
    leaq 4096(%rdx), %rax
    movq %rax, gexec_tx+13424(%rip)
    orq $7, %rax
    movq %rax, 16(%rdx)
    leaq 8192(%rdx), %rax
    movq %rax, gexec_tx+13432(%rip)
    orq $7, %rax
    movq %rax, 24(%rdx)
    movq gexec_physical(%rip), %rax
    orq $5, %rax
    movq %rax, 4096(%rdx)
    movq gexec_physical(%rip), %rax
    addq $4096, %rax
    movabsq $0x8000000000000007, %rcx
    orq %rcx, %rax
    movq %rax, 8192(%rdx)
    addq $4096, %rax
    movq %rax, 8200(%rdx)
    movabsq $pml4, %rax
    movq %rax, gexec_tx+13392(%rip)
    movabsq $pdpt, %rax
    movq %rax, gexec_tx+13400(%rip)
    movq gexec_newpd(%rip), %rax
    movq %rax, gexec_tx+13416(%rip)
    movq gexec_physical(%rip), %rax
    movq %rax, gexec_tx+13440(%rip)
#if defined(HEPTAKERNEL_EXEC_REFUSE_MATERIALIZATION) || defined(HEPTAKERNEL_EXEC_REFUSE_CAS) || defined(HEPTAKERNEL_EXEC_REFUSE_CLOEXEC)
#ifdef HEPTAKERNEL_REEXEC_REFUSE_GENERATION
    /* Exercise refusal while a prior native-published image is running. */
    cmpq $HEPTAKERNEL_REEXEC_REFUSE_GENERATION, gopen_state+9000(%rip)
    jne 3f
#endif
    cmpq $0, gexec_injected(%rip)
    jne 3f
    incq gexec_injected(%rip)
#ifdef HEPTAKERNEL_EXEC_REFUSE_MATERIALIZATION
    movq gexec_physical(%rip), %rax
    xorb $1, 12096(%rax)
#elif defined(HEPTAKERNEL_EXEC_REFUSE_CAS)
    xorq $0x20, gexec_tx+13448(%rip)
#else
    xorq $1, gexec_tx+4216+32(%rip)
#endif
3:
#endif
#ifdef HEPTAKERNEL_EXEC_MODE_OBSERVER
    call gexec_mode_before
#endif
    movq $2, gexec_tx(%rip)
    movl $13456, %esi
    call gexec_native
#ifdef HEPTAKERNEL_EXEC_MODE_OBSERVER
    call gexec_mode_after
#endif
    testl %eax, %eax
    jne gopen_internal
    /* No fallible operation follows successful publication. */
    movq gexec_reply+48(%rip), %rax
    movq %rax, gopen_saved+104(%rip)
    movq $0x202, gopen_saved+112(%rip)
    movq gexec_reply+56(%rip), %rax
    movq %rax, gopen_stack_exchange(%rip)
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_REEXEC
    call gexec_reexec_observe_publication
#endif
    leaq gexec_published(%rip), %rsi
    call puts64
    xorl %eax, %eax
    jmp gopen_dispatch_return

gexec_native:
    leaq gexec_tx(%rip), %rdi
    leaq gexec_reply(%rip), %rdx
    movl $9024, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
    jmp gexec_image_f0
gexec_copy:
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    jmp gopen_copy_f0

gexec_snapshot:
    movq pdpt(%rip), %rax
    movq %rax, gexec_pdpt_snapshot(%rip)
    andq $-4096, %rax
    movq %rax, %rsi
    leaq gexec_pd_snapshot(%rip), %rdi
    movl $512, %ecx
    rep movsq
    movl $32768, %ecx
    cmpq $0, gopen_state+9008(%rip)
    je 1f
    movl $4096, %ecx
1:  movq %rcx, gexec_snapshot_size(%rip)
    movl $0x400000, %esi
    leaq gexec_code_snapshot(%rip), %rdi
    rep movsb
    movl $0x600000, %esi
    leaq gexec_data_snapshot(%rip), %rdi
    movl $8192, %ecx
    rep movsb
    ret
gexec_refused:
    movq pdpt(%rip), %rax
    movq %rax, %rdx
    xorq gexec_pdpt_snapshot(%rip), %rdx
    andq $-33, %rdx
    jne gopen_bad_state
    andq $-4096, %rax
    movq %rax, %rsi
    leaq gexec_pd_snapshot(%rip), %rdi
    movl $512, %ecx
    /* Accessing the private staging frames can set hardware A/D in the
     * old identity directory. Compare every other address and permission bit. */
1:  movq (%rsi), %rax
    xorq (%rdi), %rax
    andq $-97, %rax
    jne gopen_bad_state
    addq $8, %rsi
    addq $8, %rdi
    loop 1b
    movl $0x400000, %esi
    leaq gexec_code_snapshot(%rip), %rdi
    movq gexec_snapshot_size(%rip), %rcx
    repe cmpsb
    jne gopen_bad_state
    movl $0x600000, %esi
    leaq gexec_data_snapshot(%rip), %rdi
    movl $8192, %ecx
    repe cmpsb
    jne gopen_bad_state
    leaq gexec_unchanged(%rip), %rsi
    call puts64
    ret

gexec_exit:
    cmpq $0, gopen_saved+24(%rip)
    jne gopen_bad_user
    incq gopen_phase(%rip)
    jmp gexec_observe
gexec_fault:
    cmpq $GEXEC_BAD_RIP, (%rsp)
    je gopen_bad_user
    jmp gopen_bad_state
gexec_page_fault64:
    cli
    movq %cr2, %rax
    cmpq $0x500000, %rax
    jne gopen_bad_state
    cmpq $4, (%rsp)
    jne gopen_bad_state
    cmpq $GEXEC_PROBE_RIP, 8(%rsp)
    jne gopen_bad_state
    cmpq $0x43, 16(%rsp)
    jne gopen_bad_state
    cmpq $0x602000, 32(%rsp)
    jne gopen_bad_state
    leaq gexec_removed(%rip), %rsi
    call puts64
    jmp gexec_observe
gexec_observe:
#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_REEXEC
    cmpq $3, gexec_reexec_count(%rip)
    jne gopen_bad_state
    cmpb $0x3f, gexec_pmm_state+64(%rip)
    jne gopen_bad_state
    cmpq $0, gexec_pmm_state+32(%rip)
    jne gopen_bad_state
#endif
    cmpq $GOPEN_CALLS, gopen_phase(%rip)
    jne gopen_bad_state
    leaq gopen_state(%rip), %rsi
    leaq gopen_expected_state(%rip), %rdi
    movl $9024, %ecx
    repe cmpsb
    jne gopen_bad_state
    movq pdpt(%rip), %rax
    andq $-4096, %rax
    cmpq gexec_newpd(%rip), %rax
    jne gopen_bad_state
    movq 16(%rax), %rdx
    andq $-4096, %rdx
    movl $511, %ecx
    addq $8, %rdx
1:  cmpq $0, (%rdx)
    jne gopen_bad_state
    addq $8, %rdx
    loop 1b
    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    movabsq $0x71b4938adc512ef0, %rax
    cmpq %rax, gopen_state_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gexec_tx_after(%rip)
    jne gopen_bad_state
    cmpq %rax, gexec_reply_after(%rip)
    jne gopen_bad_state
    leaq emergency_stack_top(%rip), %rsp
    leaq gexec_pass(%rip), %rsi
    call puts64
    movl $0x16, %eax
    jmp debug_exit64

.pushsection .data.boot,"aw",@progbits
.balign 8
gexec_pmm_q: .zero 32
gexec_pmm_reply: .zero 16
gexec_pmm_state: .zero 65
.balign 8
gexec_gate_q: .zero 24
gexec_gate_reply: .zero 24
gexec_close_q: .quad 1
gexec_tx: .zero 13456
gexec_tx_after: .quad 0x71b4938adc512ef0
gexec_reply: .zero 9024
gexec_reply_after: .quad 0x71b4938adc512ef0
gexec_selector: .zero 16
gexec_envelope: .zero 4136
gexec_elf_receipt: .zero 16
gexec_physical: .quad 0
gexec_page_number: .quad 0
gexec_newpd: .quad 0
gexec_injected: .quad 0
gexec_pdpt_snapshot: .quad 0
gexec_snapshot_size: .quad 0
gexec_pd_snapshot: .zero 4096
gexec_code_snapshot: .zero 32768
gexec_data_snapshot: .zero 8192
.balign 4096
gexec_tables_a: .zero 12288
gexec_tables_b: .zero 12288
gexec_backing_pass: .asciz "HIA FILE EXEC PRIVATE E820 PMM BACKING PASS\n"
gexec_published: .asciz "HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED\n"
gexec_unchanged: .asciz "HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED\n"
gexec_removed: .asciz "HIA FILE EXEC OLD CODE HARDWARE FAULT PASS\n"
gexec_pass: .asciz "HIA CPL3 CANONICAL FILE EXECVE PASS\n"
.popsection

#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_REEXEC
#include "vfs_guest_file_reexec_observer.inc.S"
#endif

#ifdef HEPTAKERNEL_EXEC_MODE_OBSERVER
#include "../../tests/fixtures/vfs_exec_paging_mode.inc.S"
#endif
