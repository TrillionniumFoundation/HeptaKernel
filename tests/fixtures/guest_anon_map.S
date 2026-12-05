/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA bootstrap/syscall transport and independent CPL3 observer.
 * Native HIA owns parsing, discovery, PMM allocation, admission, ledger
 * transition, zeroing, shadow construction and live atomic publication.
 */
#define GUEST_ANON_MAP 1
#if defined(HEPTAKERNEL_NATIVE_SYSCALL_SETUP) != defined(HEPTAKERNEL_NATIVE_IRET_USER)
#error "Anonymous native entry requires both pinned typed components"
#endif
#if defined(HEPTAKERNEL_NATIVE_USER_RETURN) && !defined(HEPTAKERNEL_NATIVE_IRET_USER)
#error "Native user return requires typed native initial entry"
#endif
#if defined(REFUSE_PARENT) || defined(REFUSE_SHADOW) || defined(REFUSE_ALIAS) || defined(REFUSE_IF) || defined(REFUSE_FLAGS) || defined(REFUSE_CR3)
#define ANON_REFUSAL 1
#endif
#if defined(REFUSE_PREFIX_PARENT) || defined(REFUSE_PREFIX_SHADOW) || defined(REFUSE_PREFIX_EPOCH)
#define PREFIX_REFUSAL 1
#endif
#include "pmm_multi_init.S"
.set ANON_BASE,0x40000000
.set USER_BASE,0x80000000
.set USER_TOP,0x80003000
#ifdef PREFIX_REFUSAL
.set ANON_INITIAL_FAULT,9
#else
.set ANON_INITIAL_FAULT,11
#endif
.set ANON_EXEC_FAULT,ANON_INITIAL_FAULT+3
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
.set ANON_PF_ERROR,128
#else
.set ANON_PF_ERROR,80
#endif
.set ANON_PF_RIP,ANON_PF_ERROR+8
.set ANON_PF_CS,ANON_PF_ERROR+16
.set ANON_PF_FLAGS,ANON_PF_ERROR+24
.set ANON_PF_RSP,ANON_PF_ERROR+32
.set ANON_PF_SS,ANON_PF_ERROR+40
.section .text.boot,"ax",@progbits
.code64
.macro CHECK_ZERO
    testl %eax,%eax
    jnz anon_failure
.endm
.macro COPY source,destination,size
    leaq \source(%rip),%rdi
    leaq \destination(%rip),%rdx
    movq $\size,%rax
    call anon_copy
.endm
.macro FRAME kind,source,size
    movb $\kind,%al
    leaq \source(%rip),%rdi
    movq $\size,%rsi
    call emit_frame
.endm
.macro CORE entry,request,request_size,reply,reply_size,state,state_size
    leaq \request(%rip),%rdi
    movq $\request_size,%rsi
    leaq \reply(%rip),%rdx
    movq $\reply_size,%rcx
    leaq \state(%rip),%r8
    movq $\state_size,%r9
    call \entry
    CHECK_ZERO
.endm
.macro ANON_MSR_READ index,destination
    movl $\index,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,\destination(%rip)
.endm

anon_start:
    movq $1,anon_stage(%rip)
    cmpq $4120,state_size(%rip)
    ja anon_failure
    movabsq $0x313030304d564b48,%rax
    movq %rax,anon_book(%rip)
    movq $1,anon_book+8(%rip)
    movq $1,anon_book+16(%rip)
    movq $64,anon_book+24(%rip)
    leaq anon_pt_a(%rip),%rax
    movq %rax,anon_active(%rip)
    leaq anon_pt_b(%rip),%rax
    movq %rax,anon_spare(%rip)
#ifdef PMM_EXHAUST
    /* Real allocator occupancy, not a forged free-count or a host model. */
    movq total_pages(%rip),%r12
    subq $2,%r12
    movq %r12,anon_held_count(%rip)
    xorl %r13d,%r13d
    movq $0,pmm_request(%rip)
    movq $1,pmm_request+8(%rip)
anon_hold:
    call allocate
    CHECK_ZERO
    leaq addresses(%rip),%rax
    movq reply+8(%rip),%rdi
    movq %rdi,(%rax,%r13,8)
    movabsq $0x1234432166778899,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    rep stosq
    incq %r13
    cmpq %r12,%r13
    jb anon_hold
    leaq addresses(%rip),%rdi
    leaq (,%r12,8),%rsi
    movb $'H',%al
    call emit_frame
    leaq state(%rip),%rdi
    leaq original_state(%rip),%rdx
    movq state_size(%rip),%rax
    call anon_copy
#endif
    movq $201,anon_stage(%rip)
    CORE user_gdt_f0,anon_descriptor_request,16,anon_reply,16,anon_gdt,64
    movq anon_gdt+56(%rip),%rax
    movq %rax,anon_descriptor_request+8(%rip)
    movq $202,anon_stage(%rip)
    CORE sysret_gdt_f0,anon_descriptor_request,16,anon_reply,16,anon_gdt,72
    leaq stack_top(%rip),%rax
    movq %rax,anon_tss_request(%rip)
    movq %rax,anon_exchange(%rip)
    leaq anon_ist_top(%rip),%rax
    movq %rax,anon_tss_request+8(%rip)
    movq $203,anon_stage(%rip)
    CORE tss_state_f0,anon_tss_request,40,anon_reply,16,anon_tss,104
    leaq anon_tss(%rip),%rax
    movq %rax,anon_descriptor_request(%rip)
    movq $103,anon_descriptor_request+8(%rip)
    movq $204,anon_stage(%rip)
    CORE tss_gdt_f0,anon_descriptor_request,32,anon_reply,16,anon_gdt,48
    lgdt anon_gdt_ptr(%rip)
    movw $0x20,%ax
    ltr %ax
    str %ax
    cmpw $0x20,%ax
    jne anon_failure
    /* Kernel identity PD stays supervisor. Anonymous/code/stack aliases
     * have separate user parent chains; all table pages are reserved. */
    orq $4,pml4(%rip)
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
    /* The locked setup primitive admits a supervisor high-half target.
     * Its gateway jumps to the original low transport without clobbering
     * any user register or changing the native memory pointer contracts. */
    leaq pdpt(%rip),%rax
    orq $3,%rax
    movq %rax,pml4+2048(%rip)
#endif
    leaq anon_pd(%rip),%rax
    orq $7,%rax
    movq %rax,pdpt+8(%rip)
    leaq anon_code_pd(%rip),%rax
    orq $7,%rax
    movq %rax,pdpt+16(%rip)
    leaq anon_pt_a(%rip),%rax
    orq $7,%rax
    movq %rax,anon_pd(%rip)
    leaq anon_code_pt(%rip),%rax
    orq $7,%rax
    movq %rax,anon_code_pd(%rip)
    leaq anon_user_page(%rip),%rax
    orq $5,%rax
    movq %rax,anon_code_pt(%rip)
    leaq anon_user_page+4096(%rip),%rax
    orq $5,%rax
    movq %rax,anon_code_pt+8(%rip)
    leaq anon_user_stack(%rip),%rax
    movabsq $0x8000000000000007,%rdx
    orq %rdx,%rax
    movq %rax,anon_code_pt+16(%rip)
    leaq anon_fault(%rip),%rax
    leaq idt+14*16(%rip),%rdi
    call anon_gate
    leaq anon_ud(%rip),%rax
    leaq idt+6*16(%rip),%rdi
    call anon_gate
#ifndef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x801,%eax
    wrmsr
#endif
    leaq pml4(%rip),%rax
    movq %rax,%cr3
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
    call anon_native_setup
#else
    movl $0xc0000081,%ecx
    xorl %eax,%eax
    movl $0x00300008,%edx
    wrmsr
    movl $0xc0000082,%ecx
    leaq anon_syscall(%rip),%rax
    movq %rax,%rdx
    shrq $32,%rdx
    wrmsr
    movl $0xc0000084,%ecx
    movl $0x40700,%eax
    xorl %edx,%edx
    wrmsr
#endif
    FRAME 71,pml4,12288
    movq $3,anon_stage(%rip)
    movq $0x11223344,%rbx
    movq $0x22334455,%rbp
    movq $0x33445566,%r12
    movq $0x44556677,%r13
    movq $0x55667788,%r14
    xorl %r15d,%r15d
#ifdef HEPTAKERNEL_NATIVE_IRET_USER
    movq $207,anon_stage(%rip)
    movq %rsp,anon_entry_record(%rip)
    leaq stack_top(%rip),%rax
    cmpq %rax,%rsp
    jne anon_failure
    movabsq $(USER_BASE+anon_user_start-anon_user_page),%rax
    movq %rax,anon_entry_record+8(%rip)
    movq $0x43,anon_entry_record+16(%rip)
#ifdef ANON_NATIVE_IRET_MISSING_BIT
    movq $0x200,anon_entry_record+24(%rip)
#else
    movq $0x202,anon_entry_record+24(%rip)
#endif
    movl $USER_TOP,%eax
    movq %rax,anon_entry_record+32(%rip)
    movq $0x3b,anon_entry_record+40(%rip)
    movabsq $0x735441434b475541,%rax
    movq %rax,anon_user_stack+4088(%rip)
    FRAME 101,anon_entry_record,48
    movq anon_entry_record+8(%rip),%rdi
    movq anon_entry_record+16(%rip),%rsi
    movq anon_entry_record+24(%rip),%rdx
    movq anon_entry_record+32(%rip),%rcx
    movq anon_entry_record+40(%rip),%r8
    call native_iret_user
    jmp anon_failure
#else
    movq $USER_TOP,%rsp
    movq $0x202,%r11
    movabsq $(USER_BASE+anon_user_start-anon_user_page),%rcx
    sysretq
#endif

#ifdef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
anon_syscall_gateway:
    jmp *anon_syscall_low(%rip)

anon_native_setup:
    subq $8,%rsp
    movq $205,anon_stage(%rip)
    sgdt anon_native_gdtr(%rip)
    cmpw $71,anon_native_gdtr(%rip)
    jne anon_failure
    leaq anon_gdt(%rip),%rax
    cmpq %rax,anon_native_gdtr+2(%rip)
    jne anon_failure
    COPY anon_gdt,anon_native_gdt_before,72
    ANON_MSR_READ 0xc0000081,anon_native_msrs
    ANON_MSR_READ 0xc0000084,anon_native_msrs+8
    ANON_MSR_READ 0xc0000082,anon_native_msrs+16
    ANON_MSR_READ 0xc0000080,anon_native_msrs+24
    leaq anon_gdt(%rip),%rdi
    leaq anon_syscall_gateway(%rip),%rsi
    movabsq $0xffff800000000000,%rax
    addq %rax,%rsi
    movq %rsi,anon_native_lstar(%rip)
    movq anon_native_msrs(%rip),%rdx
    movq anon_native_msrs+8(%rip),%rcx
    movq anon_native_msrs+16(%rip),%r8
    movq anon_native_msrs+24(%rip),%r9
#ifdef ANON_NATIVE_MSR_STALE
    xorq $1,%r8
#endif
    call native_syscall_setup
    movq %rax,anon_native_msrs+64(%rip)
    ANON_MSR_READ 0xc0000081,anon_native_msrs+32
    ANON_MSR_READ 0xc0000084,anon_native_msrs+40
    ANON_MSR_READ 0xc0000082,anon_native_msrs+48
    ANON_MSR_READ 0xc0000080,anon_native_msrs+56
    pushfq
    popq %rax
    movq %rax,anon_native_msrs+72(%rip)
    FRAME 110,anon_native_msrs,80
    leaq anon_gdt(%rip),%rsi
    leaq anon_native_gdt_before(%rip),%rdi
    movl $9,%ecx
    repe cmpsq
    jne anon_failure
    cmpq $0,anon_native_msrs+64(%rip)
    jne anon_failure
    testq $0x200,anon_native_msrs+72(%rip)
    jnz anon_failure
    movabsq $0x0030000800000000,%rax
    cmpq %rax,anon_native_msrs+32(%rip)
    jne anon_failure
    cmpq $0x47700,anon_native_msrs+40(%rip)
    jne anon_failure
    movq anon_native_lstar(%rip),%rax
    cmpq %rax,anon_native_msrs+48(%rip)
    jne anon_failure
    movq anon_native_msrs+24(%rip),%rax
    orq $1,%rax
    cmpq %rax,anon_native_msrs+56(%rip)
    jne anon_failure
    addq $8,%rsp
    ret
#endif

anon_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret
/* Source RDI, destination RDX, equal length RAX; no external copy helper. */
anon_copy:
    movq %rax,%rsi
    movq %rax,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    subq $8,%rsp
    call copy_f0
    addq $8,%rsp
    CHECK_ZERO
    ret

anon_syscall:
    /* SYSCALL does not switch RSP. Save every register on owned storage. */
    xchgq %rsp,anon_exchange(%rip)
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %rbp
    pushq %rbx
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rax
    subq $8,%rsp
    cld
#ifdef HEPTAKERNEL_NATIVE_IRET_USER
    /* Native initial IRET must never use the user page as its CPL0 stack. */
    movabsq $0x735441434b475541,%rax
    cmpq %rax,anon_user_stack+4088(%rip)
    jne anon_failure
#endif
    movq $10,anon_stage(%rip)
    movq %rsp,anon_saved_stack(%rip)
    movq anon_exchange(%rip),%rdi
    leaq 128(%rsp),%rsi
    movq anon_tss+4(%rip),%rdx
    call stack_admit_f0
    CHECK_ZERO
    movabsq $USER_TOP,%rax
    cmpq %rax,anon_exchange(%rip)
    jne anon_failure
    movq anon_sequence(%rip),%rax
    cmpq $(anon_returns_end-anon_returns)/8,%rax
    jae anon_failure
    leaq anon_returns(%rip),%rdx
    movq (%rdx,%rax,8),%rdi
    movq 16(%rsp),%rsi
    movq 72(%rsp),%rdx
    movq %rdx,%rcx
    movq $USER_TOP,%r8
    movq anon_exchange(%rip),%r9
    call return_admit_f0
    CHECK_ZERO
    movq $0,anon_request(%rip)
    movq 8(%rsp),%rax
    movq %rax,anon_request+8(%rip)
    movq 40(%rsp),%rax
    movq %rax,anon_request+16(%rip)
    movq 32(%rsp),%rax
    movq %rax,anon_request+24(%rip)
    movq 24(%rsp),%rax
    movq %rax,anon_request+32(%rip)
    movq 64(%rsp),%rax
    movq %rax,anon_request+40(%rip)
    movq 48(%rsp),%rax
    movq %rax,anon_request+48(%rip)
    movq 56(%rsp),%rax
    movq %rax,anon_request+56(%rip)
    COPY anon_request,anon_trace,64
    movq anon_sequence(%rip),%rax
    movq %rax,anon_trace(%rip)
    movq $-1,anon_trace+72(%rip)
    movq anon_pd(%rip),%rax
    movq %rax,anon_trace+80(%rip)
    movq %cr3,%rax
    movq %rax,anon_trace+96(%rip)
    COPY anon_book,anon_before_book,544
    leaq state(%rip),%rdi
    leaq anon_before_pmm(%rip),%rdx
    movq state_size(%rip),%rax
    call anon_copy
    movq anon_active(%rip),%rdi
    leaq anon_before_pt(%rip),%rdx
    movl $4096,%eax
    call anon_copy
    CORE map_f0,anon_request,64,anon_reply,32,anon_book,544
    movq anon_reply+8(%rip),%rax
    movq %rax,anon_result(%rip)
    movq anon_reply+16(%rip),%rax
    movq %rax,anon_first(%rip)
    movq anon_reply+24(%rip),%rax
    movq %rax,anon_count(%rip)
    testq %rax,%rax
    jz anon_return
    movq $11,anon_stage(%rip)
    /* Releasing all owned pages on a disposable PMM clone authenticates
     * occupancy/membership without changing the live allocator. */
    call anon_clone_pmm
    xorl %r12d,%r12d
anon_validate_owner:
    leaq anon_book+32(%rip),%rax
    movq (%rax,%r12,8),%rax
    testq %rax,%rax
    jz anon_owner_next
    movq %rax,pmm_request+8(%rip)
    movq $1,pmm_request(%rip)
    call anon_stage_allocate
    testl %eax,%eax
    jnz anon_io_error
anon_owner_next:
    incq %r12
    cmpq $64,%r12
    jb anon_validate_owner
    call anon_clone_pmm
    COPY anon_book,anon_stage_book,544
    movq anon_first(%rip),%rax
    movq %rax,anon_transition+8(%rip)
    movq anon_count(%rip),%rax
    movq %rax,anon_transition+16(%rip)
    movq anon_book+16(%rip),%rax
    movq %rax,anon_transition+24(%rip)
    movq $32,anon_transition_size(%rip)
    xorl %r12d,%r12d
    cmpq $10,anon_request+8(%rip)
    je anon_protect_stage
    cmpq $9,anon_request+8(%rip)
    jne anon_unmap_stage
    movq $7,anon_transition(%rip)
    cmpq $0,anon_request+32(%rip)
    je anon_map_permission_ready
    movq $6,anon_transition(%rip)
    cmpq $1,anon_request+32(%rip)
    je anon_map_permission_ready
    movq $8,anon_transition(%rip)
    cmpq $5,anon_request+32(%rip)
    je anon_map_permission_ready
    movq $9,anon_transition(%rip)
    cmpq $6,anon_request+32(%rip)
    jae anon_map_permission_ready
    movq $1,anon_transition(%rip)
anon_map_permission_ready:
    movq $0,pmm_request(%rip)
    movq $1,pmm_request+8(%rip)
    movq $12,anon_stage(%rip)
anon_map_stage:
    call anon_stage_allocate
    cmpl $5,%eax
    je anon_no_memory
    CHECK_ZERO
    movq anon_pmm_reply+8(%rip),%r13
    leaq anon_transition+32(%rip),%rax
    movq %r13,(%rax,%r12,8)
    xorl %edi,%edi
    xorl %esi,%esi
    leaq anon_zero_reply(%rip),%rdx
    movl $16,%ecx
    movq %r13,%r8
    movl $4096,%r9d
    call zero_f0
    CHECK_ZERO
    incq %r12
    cmpq anon_count(%rip),%r12
    jb anon_map_stage
    leaq 32(,%r12,8),%rax
    movq %rax,anon_transition_size(%rip)
    jmp anon_transition_book
anon_protect_stage:
    movq $5,anon_transition(%rip)
    cmpq $0,anon_request+32(%rip)
    je anon_transition_book
    movq $3,anon_transition(%rip)
    cmpq $1,anon_request+32(%rip)
    je anon_transition_book
    movq $10,anon_transition(%rip)
    cmpq $5,anon_request+32(%rip)
    je anon_transition_book
    movq $11,anon_transition(%rip)
    cmpq $6,anon_request+32(%rip)
    jae anon_transition_book
    movq $4,anon_transition(%rip)
    jmp anon_transition_book
anon_unmap_stage:
    movq $2,anon_transition(%rip)
    movq $1,pmm_request(%rip)
    movq $13,anon_stage(%rip)
anon_release_stage:
    movq anon_first(%rip),%rax
    addq %r12,%rax
    leaq anon_book+32(%rip),%rdx
    movq (%rdx,%rax,8),%rax
    testq %rax,%rax
    jz anon_release_next
    movq %rax,pmm_request+8(%rip)
    call anon_stage_allocate
    CHECK_ZERO
anon_release_next:
    incq %r12
    cmpq anon_count(%rip),%r12
    jb anon_release_stage
anon_transition_book:
    movq $14,anon_stage(%rip)
#ifdef REFUSE_PREFIX_EPOCH
    cmpq $43,anon_sequence(%rip)
    jne anon_transition_ready
    addq $1,anon_transition+24(%rip)
anon_transition_ready:
#endif
    leaq anon_transition(%rip),%rdi
    movq anon_transition_size(%rip),%rsi
    leaq anon_reply(%rip),%rdx
    movl $32,%ecx
    leaq anon_stage_book(%rip),%r8
    movl $544,%r9d
    call map_f0
    testl %eax,%eax
    jz anon_transition_accepted
    movq %rax,anon_trace+72(%rip)
    jmp anon_io_error
anon_transition_accepted:
    COPY anon_transition,anon_shadow_request,32
    COPY anon_book,anon_shadow_request+32,544
    COPY anon_stage_book,anon_shadow_request+576,544
    COPY anon_before_pt,anon_shadow_request+1120,4096
    leaq anon_shadow_request(%rip),%rdi
    movl $5216,%esi
    leaq anon_shadow_reply(%rip),%rdx
    movl $16,%ecx
    movq anon_spare(%rip),%r8
    movl $4096,%r9d
    call shadow_f0
    CHECK_ZERO
    movq $15,anon_stage(%rip)
    leaq pml4(%rip),%rdi
    leaq pdpt(%rip),%rsi
    leaq pd(%rip),%rdx
    leaq anon_pd(%rip),%rcx
    movq anon_active(%rip),%r8
    movq anon_spare(%rip),%r9
#ifdef ANON_REFUSAL
    cmpq $5,anon_sequence(%rip)
    jne anon_publish
#ifdef REFUSE_PARENT
    xchgq %r8,%r9
#endif
#ifdef REFUSE_SHADOW
    movq $1,4088(%r9)
#endif
#ifdef REFUSE_ALIAS
    movq %r8,%r9
#endif
#ifdef REFUSE_FLAGS
    orq $8,anon_pd(%rip)
    movq anon_pd(%rip),%rax
    movq %rax,anon_trace+80(%rip)
#endif
#ifdef REFUSE_CR3
    leaq anon_code_pd(%rip),%rdi
#endif
#ifdef REFUSE_IF
    sti
#endif
#endif
anon_publish:
#ifdef PREFIX_REFUSAL
    cmpq $43,anon_sequence(%rip)
    jne anon_prefix_ready
#ifdef REFUSE_PREFIX_PARENT
    xchgq %r8,%r9
#endif
#ifdef REFUSE_PREFIX_SHADOW
    movq $1,4088(%r9)
#endif
anon_prefix_ready:
#endif
    call publish_f0
    cli
    movq %rax,anon_trace+72(%rip)
    testq %rax,%rax
    jnz anon_io_error
    /* No fallible operation remains: owned mapped equal-size HIA copies
     * under exclusive ownership and IF=0, then rotate the two reserved PTs. */
    leaq anon_stage_pmm(%rip),%rdi
    leaq state(%rip),%rdx
    movq state_size(%rip),%rax
    call anon_copy
    COPY anon_stage_book,anon_book,544
    movq anon_active(%rip),%rax
    movq anon_spare(%rip),%rdx
    movq %rdx,anon_active(%rip)
    movq %rax,anon_spare(%rip)
    jmp anon_return
anon_no_memory:
    movq $5,anon_trace+72(%rip)
    movq $-12,anon_result(%rip)
    jmp anon_return
anon_io_error:
    movq $-5,anon_result(%rip)
anon_return:
    movq $16,anon_stage(%rip)
    movq anon_result(%rip),%rax
    movq %rax,anon_trace+64(%rip)
    movq anon_pd(%rip),%rax
    movq %rax,anon_trace+88(%rip)
    movq %cr3,%rax
    movq %rax,anon_trace+104(%rip)
    FRAME 113,anon_trace,112
    FRAME 98,anon_before_book,544
    FRAME 108,anon_book,544
    movb $'s',%al
    leaq anon_before_pmm(%rip),%rdi
    movq state_size(%rip),%rsi
    call emit_frame
    movb $'m',%al
    leaq state(%rip),%rdi
    movq state_size(%rip),%rsi
    call emit_frame
    FRAME 117,anon_before_pt,4096
    movb $'t',%al
    movq anon_active(%rip),%rdi
    movl $4096,%esi
    call emit_frame
    incq anon_sequence(%rip)
    call check_tail
    movq anon_saved_stack(%rip),%rsp
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    movq $1,anon_return_request(%rip)
    movq anon_result(%rip),%rax
    movq %rax,anon_return_request+8(%rip)
    movq 16(%rsp),%rax
    movq %rax,anon_return_request+16(%rip)
    movq $0x43,anon_return_request+24(%rip)
    movq 72(%rsp),%rax
    movq %rax,anon_return_request+32(%rip)
    movq anon_exchange(%rip),%rax
    movq %rax,anon_return_request+40(%rip)
    movq $0x3b,anon_return_request+48(%rip)
    leaq 8(%rsp),%rdi
    leaq anon_return_request+56(%rip),%rdx
    movl $120,%eax
    call anon_copy
    call anon_prepare_user_return
    /* Native IRET abandons this stack; the next SYSCALL must acquire its top. */
    leaq stack_top(%rip),%rax
    movq %rax,anon_exchange(%rip)
    /* Independent poison makes an omitted saved-register restore observable. */
    movabsq $0xdecafbad12345678,%r12
    leaq anon_return_frame(%rip),%rdi
    call native_restore_user_frame
    jmp anon_failure
#else
    movq anon_result(%rip),%rax
    movq %rax,8(%rsp)
    addq $8,%rsp
    popq %rax
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %r8
    popq %r9
    popq %r10
    popq %r11
    popq %rbx
    popq %rbp
    popq %r12
    popq %r13
    popq %r14
    popq %r15
    xchgq %rsp,anon_exchange(%rip)
    sysretq
#endif
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
anon_prepare_user_return:
    subq $8,%rsp
    CORE return_frame_f0,anon_return_request,176,anon_return_reply,16,anon_return_frame,160
    FRAME 99,anon_return_request,176
    FRAME 114,anon_return_frame,160
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,anon_return_context(%rip)
    xorl %eax,%eax
    movw %ss,%ax
    movq %rax,anon_return_context+8(%rip)
    pushfq
    popq %rax
    movq %rax,anon_return_context+16(%rip)
    movq %rsp,anon_return_context+24(%rip)
    FRAME 104,anon_return_context,32
    addq $8,%rsp
    ret
#endif
anon_clone_pmm:
    leaq state(%rip),%rdi
    leaq anon_stage_pmm(%rip),%rdx
    movq state_size(%rip),%rax
    subq $8,%rsp
    call anon_copy
    addq $8,%rsp
    ret
anon_stage_allocate:
    leaq pmm_request(%rip),%rdi
    movl $32,%esi
    leaq anon_pmm_reply(%rip),%rdx
    movl $24,%ecx
    leaq anon_stage_pmm(%rip),%r8
    movq state_size(%rip),%r9
    subq $8,%rsp
    call pmm_f0
    addq $8,%rsp
    ret

anon_fault:
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    /* Capture every user integer register before any compiler-generated code. */
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %rbp
    pushq %rbx
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rax
#else
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
#endif
    subq $8,%rsp
    cld
    movq $20,anon_stage(%rip)
    leaq stack_top-ANON_PF_ERROR-48(%rip),%rax
    cmpq %rax,%rsp
    jne anon_failure
    cmpq $0x43,ANON_PF_CS(%rsp)
    jne anon_failure
    movabsq $USER_TOP,%rax
    cmpq %rax,ANON_PF_RSP(%rsp)
    jne anon_failure
    cmpq $0x3b,ANON_PF_SS(%rsp)
    jne anon_failure
    movq anon_faults(%rip),%rax
    cmpq $2,%rax
    jae anon_protection_fault
    cmpq $4,ANON_PF_ERROR(%rsp)
    jne anon_failure
    testq %rax,%rax
    jnz anon_second_fault
    movabsq $(USER_BASE+anon_fault_load1-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $(ANON_BASE+4096),%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault1-anon_user_page),%rdx
    jmp anon_fault_record
anon_second_fault:
    cmpq $1,%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_load2-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault2-anon_user_page),%rdx
    jmp anon_fault_record
anon_protection_fault:
    cmpq $4,%rax
    jae anon_noaccess_fault
    cmpq $7,ANON_PF_ERROR(%rsp)
    jne anon_failure
    cmpq $2,%rax
    jne anon_fourth_fault
    movabsq $(USER_BASE+anon_fault_store3-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $(ANON_BASE+4096),%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault3-anon_user_page),%rdx
    jmp anon_fault_record
anon_fourth_fault:
    cmpq $3,%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_store4-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault4-anon_user_page),%rdx
    jmp anon_fault_record
anon_noaccess_fault:
    cmpq $4,%rax
    jne anon_original_none_fault
    cmpq $7,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_prefix_ro-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $(ANON_BASE+8192),%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_prefix_ro-anon_user_page),%rdx
    jmp anon_fault_record
anon_original_none_fault:
    cmpq $5,%rax
    jne anon_none_write_fault
    cmpq $4,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_none_read5-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault5-anon_user_page),%rdx
    jmp anon_none_address
anon_none_write_fault:
    cmpq $6,%rax
    jne anon_restored_readonly_fault
    cmpq $6,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_none_write6-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault6-anon_user_page),%rdx
    jmp anon_none_address
anon_restored_readonly_fault:
    cmpq $7,%rax
    jne anon_prefix_none_fault
    cmpq $7,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_restored_ro7-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_fault7-anon_user_page),%rdx
anon_none_address:
    movq %cr2,%rax
    cmpq $(ANON_BASE+4096),%rax
    jne anon_failure
    jmp anon_fault_record
anon_prefix_none_fault:
#ifdef PREFIX_REFUSAL
    cmpq $8,%rax
    jne anon_initial_fault
    jmp anon_boundary_fault
#else
    cmpq $8,%rax
    jne anon_prefix_none_write_fault
    cmpq $4,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_prefix_none_read-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_prefix_none_read-anon_user_page),%rdx
    jmp anon_prefix_none_address
anon_prefix_none_write_fault:
    cmpq $9,%rax
    jne anon_boundary_fault_index
    cmpq $6,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_prefix_none_write-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_prefix_none_write-anon_user_page),%rdx
anon_prefix_none_address:
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    jmp anon_fault_record
anon_boundary_fault_index:
    cmpq $10,%rax
    jne anon_initial_fault
#endif
anon_boundary_fault:
    cmpq $4,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_window_boundary-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $(ANON_BASE+63*4096),%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_window_boundary-anon_user_page),%rdx
    jmp anon_fault_record
anon_initial_fault:
    cmpq $ANON_INITIAL_FAULT,%rax
    jne anon_initial_none_read_fault
    cmpq $7,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_initial_ro-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_initial_ro-anon_user_page),%rdx
    jmp anon_initial_first_page
anon_initial_none_read_fault:
    cmpq $(ANON_INITIAL_FAULT+1),%rax
    jne anon_initial_none_write_fault
    cmpq $4,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_initial_none_read-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_after_initial_none_read-anon_user_page),%rdx
anon_initial_first_page:
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    jmp anon_fault_record
anon_initial_none_write_fault:
    cmpq $(ANON_INITIAL_FAULT+2),%rax
    jne anon_execute_fault
    cmpq $6,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_initial_none_write-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $(ANON_BASE+4096),%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_initial_none_write-anon_user_page),%rdx
    jmp anon_fault_record
anon_execute_fault:
    cmpq $ANON_EXEC_FAULT,%rax
    jne anon_revoked_execute_fault
    movabsq $(USER_BASE+anon_after_nx_initial-anon_user_page),%rdx
    jmp anon_nx_fault
anon_revoked_execute_fault:
    cmpq $(ANON_EXEC_FAULT+1),%rax
    jne anon_initial_rx_fault
    movabsq $(USER_BASE+anon_after_nx_revoke-anon_user_page),%rdx
anon_nx_fault:
    cmpq $21,ANON_PF_ERROR(%rsp)
    jne anon_failure
    cmpq $ANON_BASE,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    jmp anon_fault_record
anon_initial_rx_fault:
    cmpq $(ANON_EXEC_FAULT+2),%rax
    jne anon_failure
    cmpq $7,ANON_PF_ERROR(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_fault_initial_rx_write-anon_user_page),%rax
    cmpq %rax,ANON_PF_RIP(%rsp)
    jne anon_failure
    movq %cr2,%rax
    cmpq $ANON_BASE,%rax
    jne anon_failure
    movabsq $(USER_BASE+anon_after_initial_rx_write-anon_user_page),%rdx
anon_fault_record:
    movq %rax,anon_fault_record_bytes(%rip)
    movq anon_faults(%rip),%rax
    movq %rax,anon_fault_record_bytes+8(%rip)
    leaq ANON_PF_ERROR(%rsp),%rsi
    leaq anon_fault_record_bytes+16(%rip),%rdi
    movl $6,%ecx
    rep movsq
    movq %rdx,ANON_PF_RIP(%rsp)
    incq anon_faults(%rip)
    FRAME 102,anon_fault_record_bytes,64
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    movq $2,anon_return_request(%rip)
    movq $0,anon_return_request+8(%rip)
    movq ANON_PF_RIP(%rsp),%rax
    movq %rax,anon_return_request+16(%rip)
    movq ANON_PF_CS(%rsp),%rax
    movq %rax,anon_return_request+24(%rip)
    movq ANON_PF_FLAGS(%rsp),%rax
    movq %rax,anon_return_request+32(%rip)
    movq ANON_PF_RSP(%rsp),%rax
    movq %rax,anon_return_request+40(%rip)
    movq ANON_PF_SS(%rsp),%rax
    movq %rax,anon_return_request+48(%rip)
    leaq 8(%rsp),%rdi
    leaq anon_return_request+56(%rip),%rdx
    movl $120,%eax
    call anon_copy
    call anon_prepare_user_return
    leaq stack_top(%rip),%rax
    cmpq %rax,anon_exchange(%rip)
    jne anon_failure
    /* Independent poison makes an omitted saved-register restore observable. */
    movabsq $0xdecafbad12345678,%r12
    leaq anon_return_frame(%rip),%rdi
    call native_restore_user_frame
    jmp anon_failure
#else
    addq $8,%rsp
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    addq $8,%rsp
    iretq
#endif
anon_ud:
    cli
    cld
#ifdef HEPTAKERNEL_NATIVE_IRET_USER
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    cmpq $0x08,8(%rsp)
    je anon_ud_kernel
#endif
    cmpq $0x18,8(%rsp)
    jne anon_ud_user
anon_ud_kernel:
    movq %rsp,%rdi
    movl $40,%esi
    movb $100,%al
    call emit_frame
    jmp anon_failure
anon_ud_user:
#endif
    movq %rax,anon_bad_registers(%rip)
    movq %rdi,anon_bad_registers+8(%rip)
    movq %rcx,anon_bad_registers+16(%rip)
    movq %r15,anon_bad_registers+24(%rip)
    movq %r15,anon_user_stage(%rip)
    cmpq $0x43,8(%rsp)
    jne anon_failure
    movabsq $USER_TOP,%rax
    cmpq %rax,24(%rsp)
    jne anon_failure
    cmpq $0x3b,32(%rsp)
    jne anon_failure
    movabsq $(USER_BASE+anon_user_done-anon_user_page),%rax
    cmpq %rax,(%rsp)
    jne anon_bad_ud
    cmpq $0x11223344,%rbx
    jne anon_failure
    cmpq $0x22334455,%rbp
    jne anon_failure
    cmpq $0x33445566,%r12
    jne anon_failure
    cmpq $0x44556677,%r13
    jne anon_failure
    cmpq $0x55667788,%r14
    jne anon_failure
    leaq stack_top(%rip),%rsp
    movq $30,anon_stage(%rip)
#if defined(ANON_REFUSAL) || defined(PMM_EXHAUST)
    cmpq $0,anon_faults(%rip)
#elif defined(PREFIX_REFUSAL)
    cmpq $15,anon_faults(%rip)
#else
    cmpq $17,anon_faults(%rip)
#endif
    jne anon_failure
#ifndef ANON_REFUSAL
    leaq state(%rip),%rsi
    leaq original_state(%rip),%rdi
    movq state_size(%rip),%rcx
    repe cmpsb
    jne anon_failure
    leaq anon_book+32(%rip),%rdi
    xorl %eax,%eax
    movl $64,%ecx
    repe scasq
    jne anon_failure
#endif
#ifdef PMM_EXHAUST
    xorl %r12d,%r12d
anon_check_held:
    leaq addresses(%rip),%rax
    movq (%rax,%r12,8),%rdi
    movabsq $0x1234432166778899,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    repe scasq
    jne anon_failure
    incq %r12
    cmpq anon_held_count(%rip),%r12
    jb anon_check_held
#endif
    call check_tail
    leaq sentinel_pages(%rip),%r12
    movl $7,%r13d
anon_reserved_check:
    movq (%r12),%rdi
    movabsq $0xddaa668812345600,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    repe scasq
    jne anon_failure
    addq $8,%r12
    decl %r13d
    jnz anon_reserved_check
    FRAME 103,pml4,12288
    FRAME 122,anon_faults,24
    movb $'P',%al
    jmp success
anon_bad_ud:
    leaq stack_top(%rip),%rsp
    FRAME 118,anon_bad_registers,32
anon_failure:
    cli
    movb $'!',%al
    outb %al,$0xe9
    movq anon_stage(%rip),%rax
    movl $8,%ecx
anon_failure_stage:
    outb %al,$0xe9
    shrq $8,%rax
    loop anon_failure_stage
    movq anon_user_stage(%rip),%rax
    movl $8,%ecx
anon_failure_user:
    outb %al,$0xe9
    shrq $8,%rax
    loop anon_failure_user
    movb $'F',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    jmp halt

.section .text.anon_user,"ax",@progbits
.balign 4096
anon_user_page:
.macro MMAP length,protection=3,flags=0x22,offset=0
    movl $9,%eax
    xorl %edi,%edi
    movq $\length,%rsi
    movq $\protection,%rdx
    movq $\flags,%r10
    movq $-1,%r8
    movq $\offset,%r9
.endm
.macro MUNMAP address,length
    movl $11,%eax
    movq $\address,%rdi
    movq $\length,%rsi
.endm
.macro MPROTECT address,length,protection
    movl $10,%eax
    movq $\address,%rdi
    movq $\length,%rsi
    movq $\protection,%rdx
.endm
.macro ANON_CALL
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    leaq .Lanon_saved_\@(%rip),%rcx
    jmp anon_save_user_registers
.Lanon_saved_\@:
#endif
    syscall
.endm
.macro ANON_FAULT_SAVE
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    /* Keep the kernel-stack sentinel at USER_TOP-8 untouched. */
    subq $8,%rsp
    call anon_save_fault_registers
    addq $8,%rsp
#endif
.endm
.macro ANON_FAULT_CHECK
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    subq $8,%rsp
    call anon_check_fault_registers
    addq $8,%rsp
#endif
.endm
.macro ANON_RETURN_CHECK
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
    leaq .Lanon_checked_\@(%rip),%r11
    jmp anon_check_user_registers
.Lanon_checked_\@:
#endif
.endm
.macro EXPECT value
    cmpq $\value,%rax
    jne anon_user_bad
.endm
.macro SCAN count
    movl $\count,%ecx
    repe scasq
    jne anon_user_scan_bad
.endm
anon_user_start:
#ifdef HEPTAKERNEL_NATIVE_IRET_USER
    /* Initial-user IRET is terminal, not a general register restoration. */
    movq $0x11223344,%rbx
    movq $0x22334455,%rbp
    movq $0x33445566,%r12
    movq $0x44556677,%r13
    movq $0x55667788,%r14
#endif
#ifdef PMM_EXHAUST
    movl $101,%r15d
    MMAP 12288
    ANON_CALL
anon_exhaust_return:
    ANON_RETURN_CHECK
    EXPECT -12
    jmp anon_user_done
#else
    movl $1,%r15d
    MMAP 0
    ANON_CALL
anon_ret0:
    ANON_RETURN_CHECK
    EXPECT -22
    MMAP 4096,3,0x22,1
    ANON_CALL
anon_ret1:
    ANON_RETURN_CHECK
    EXPECT -22
    MMAP 4096,4
    ANON_CALL
anon_ret2:
    ANON_RETURN_CHECK
    EXPECT -95
    movl $2,%r15d
    MMAP 12288
    ANON_CALL
anon_ret3:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq $ANON_BASE,%rdi
    xorl %eax,%eax
    SCAN 1536
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $1536,%ecx
    rep stosq
    MUNMAP (ANON_BASE+1),4096
    ANON_CALL
anon_ret4:
    ANON_RETURN_CHECK
    EXPECT -22
    movl $3,%r15d
    MUNMAP (ANON_BASE+4096),1
    ANON_CALL
anon_ret5:
    ANON_RETURN_CHECK
#ifdef ANON_REFUSAL
    EXPECT -5
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 1536
    jmp anon_user_done
#else
    EXPECT 0
    movl $4,%r15d
    movq $(ANON_BASE+4096),%rdi
    ANON_FAULT_SAVE
anon_fault_load1:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault1:
    ANON_FAULT_CHECK
    movl $5,%r15d
    MMAP 4096
    ANON_CALL
anon_ret6:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+4096)
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 512
    movq $(ANON_BASE+8192),%rdi
    SCAN 512
    movl $6,%r15d
    MMAP (61*4096)
    ANON_CALL
anon_ret7:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+12288)
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN (61*512)
    MMAP 4096
    ANON_CALL
anon_ret8:
    ANON_RETURN_CHECK
    EXPECT -12
    movl $7,%r15d
    MUNMAP ANON_BASE,(64*4096)
    ANON_CALL
anon_ret9:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_load2:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault2:
    ANON_FAULT_CHECK
    movl $8,%r15d
    MUNMAP ANON_BASE,4096
    ANON_CALL
anon_ret10:
    ANON_RETURN_CHECK
    EXPECT 0
    MMAP 4096
    ANON_CALL
anon_ret11:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    MUNMAP ANON_BASE,4096
    ANON_CALL
anon_ret12:
    ANON_RETURN_CHECK
    EXPECT 0
    MUNMAP ANON_BASE,0
    ANON_CALL
anon_ret13:
    ANON_RETURN_CHECK
    EXPECT -22
    MUNMAP ANON_BASE,-1
    ANON_CALL
anon_ret14:
    ANON_RETURN_CHECK
    EXPECT -22
    movl $1024,%eax
    ANON_CALL
anon_ret15:
    ANON_RETURN_CHECK
    EXPECT -38
    movl $9,%r15d
    MMAP 12288
    ANON_CALL
anon_ret16:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $1536,%ecx
    rep stosq
    /* Warm writable translations before asking HIA to revoke them. */
    movq $(ANON_BASE+4096),%rdi
    movq (%rdi),%rax
    MPROTECT (ANON_BASE+4096),1,1
    ANON_CALL
anon_ret17:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $10,%r15d
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 1536
    movq $(ANON_BASE+4096),%rdi
    ANON_FAULT_SAVE
anon_fault_store3:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault3:
    ANON_FAULT_CHECK
    movq (%rdi),%rax
    movabsq $0x76543210aabbccdd,%rdx
    cmpq %rdx,%rax
    jne anon_user_bad
    MPROTECT (ANON_BASE+4096),4096,3
    ANON_CALL
anon_ret18:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $(ANON_BASE+4096),%rdi
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    EXPECT 0x13579bdf
    MPROTECT ANON_BASE,12288,1
    ANON_CALL
anon_ret19:
    ANON_RETURN_CHECK
    EXPECT 0
    /* Unrelated map/unmap operations must retain the three RO pages. */
    MMAP 4096
    ANON_CALL
anon_ret20:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+12288)
    MUNMAP (ANON_BASE+12288),4096
    ANON_CALL
anon_ret21:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $11,%r15d
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_store4:
    movq $0x2468ace0,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault4:
    ANON_FAULT_CHECK
    movq (%rdi),%rax
    movabsq $0x76543210aabbccdd,%rdx
    cmpq %rdx,%rax
    jne anon_user_bad
    MPROTECT (ANON_BASE+4096),1,1
    ANON_CALL
anon_ret22:
    ANON_RETURN_CHECK
    EXPECT 0
    MPROTECT ANON_BASE,12288,3
    ANON_CALL
anon_ret23:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movq $0x2468ace0,%rax
    movl $1536,%ecx
    rep stosq
    movq $ANON_BASE,%rdi
    SCAN 1536
    MPROTECT (ANON_BASE+1),4096,1
    ANON_CALL
anon_ret24:
    ANON_RETURN_CHECK
    EXPECT -22
    MPROTECT (ANON_BASE+12288),4096,1
    ANON_CALL
anon_ret25:
    ANON_RETURN_CHECK
    EXPECT -12
    MPROTECT (ANON_BASE+8192),8192,1
    ANON_CALL
anon_ret26:
    ANON_RETURN_CHECK
    EXPECT -12
    /* Linux applies the live prefix before reporting the following hole. */
    movl $16,%r15d
    movq $(ANON_BASE+8192),%rdi
    ANON_FAULT_SAVE
anon_fault_prefix_ro:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_prefix_ro:
    ANON_FAULT_CHECK
    movq (%rdi),%rax
    EXPECT 0x2468ace0
    MPROTECT ANON_BASE,0,1
    ANON_CALL
anon_ret27:
    ANON_RETURN_CHECK
    EXPECT 0
    MPROTECT ANON_BASE,4096,4
    ANON_CALL
anon_ret28:
    ANON_RETURN_CHECK
    EXPECT -95
    MUNMAP ANON_BASE,12288
    ANON_CALL
anon_ret29:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $12,%r15d
    MMAP 8192
    ANON_CALL
anon_ret30:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $1024,%ecx
    rep stosq
    MPROTECT (ANON_BASE+4096),4096,0
    ANON_CALL
anon_ret31:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $13,%r15d
    movq $(ANON_BASE+4096),%rdi
    ANON_FAULT_SAVE
anon_fault_none_read5:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault5:
    ANON_FAULT_CHECK
    movl $14,%r15d
    ANON_FAULT_SAVE
anon_fault_none_write6:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault6:
    ANON_FAULT_CHECK
    /* A nonpresent PROT_NONE PTE still owns its physical frame and slot. */
    MMAP 4096
    ANON_CALL
anon_ret32:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+8192)
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    MPROTECT (ANON_BASE+4096),4096,1
    ANON_CALL
anon_ret33:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 1024
    movl $15,%r15d
    movq $(ANON_BASE+4096),%rdi
    ANON_FAULT_SAVE
anon_fault_restored_ro7:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_fault7:
    ANON_FAULT_CHECK
    MPROTECT ANON_BASE,8192,0
    ANON_CALL
anon_ret34:
    ANON_RETURN_CHECK
    EXPECT 0
    MPROTECT ANON_BASE,8192,3
    ANON_CALL
anon_ret35:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 1024
    movq $ANON_BASE,%rdi
    movq $0x2468ace0,%rax
    movl $1024,%ecx
    rep stosq
    movq $ANON_BASE,%rdi
    SCAN 1024
    MPROTECT ANON_BASE,8192,0
    ANON_CALL
anon_ret36:
    ANON_RETURN_CHECK
    EXPECT 0
    MUNMAP ANON_BASE,8192
    ANON_CALL
anon_ret37:
    ANON_RETURN_CHECK
    EXPECT 0
    MMAP 8192
    ANON_CALL
anon_ret38:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 1024
    MUNMAP ANON_BASE,12288
    ANON_CALL
anon_ret39:
    ANON_RETURN_CHECK
    EXPECT 0
    MPROTECT (ANON_BASE+4096),4096,0
    ANON_CALL
anon_ret40:
    ANON_RETURN_CHECK
    EXPECT -12
    movl $17,%r15d
    MMAP 16384
    ANON_CALL
anon_ret41:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $2048,%ecx
    rep stosq
    MUNMAP (ANON_BASE+4096),4096
    ANON_CALL
anon_ret42:
    ANON_RETURN_CHECK
    EXPECT 0
    MPROTECT ANON_BASE,12288,0
    ANON_CALL
anon_ret43:
    ANON_RETURN_CHECK
#ifdef PREFIX_REFUSAL
    EXPECT -5
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movq %rax,(%rdi)
    jmp anon_prefix_none_complete
#else
    EXPECT -12
#endif
    movl $18,%r15d
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_prefix_none_read:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_prefix_none_read:
    ANON_FAULT_CHECK
    movl $19,%r15d
    ANON_FAULT_SAVE
anon_fault_prefix_none_write:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_prefix_none_write:
    ANON_FAULT_CHECK
anon_prefix_none_complete:
    movq $(ANON_BASE+8192),%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 1024
    movq $(ANON_BASE+8192),%rdi
    movq %rax,(%rdi)
    MPROTECT ANON_BASE,12288,3
    ANON_CALL
anon_ret44:
    ANON_RETURN_CHECK
    EXPECT -12
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 512
    movq $ANON_BASE,%rdi
    movq %rax,(%rdi)
    MPROTECT (ANON_BASE+4096),8192,0
    ANON_CALL
anon_ret45:
    ANON_RETURN_CHECK
    EXPECT -12
    MPROTECT ANON_BASE,12288,4
    ANON_CALL
anon_ret46:
    ANON_RETURN_CHECK
    EXPECT -95
    MPROTECT (ANON_BASE+1),12288,0
    ANON_CALL
anon_ret47:
    ANON_RETURN_CHECK
    EXPECT -22
    MPROTECT ANON_BASE,-1,0
    ANON_CALL
anon_ret48:
    ANON_RETURN_CHECK
    EXPECT -12
    movq $ANON_BASE,%rdi
    movq $0x2468ace0,(%rdi)
    movq $(ANON_BASE+8192),%rdi
    movq $0x2468ace0,(%rdi)
    MUNMAP ANON_BASE,16384
    ANON_CALL
anon_ret49:
    ANON_RETURN_CHECK
    EXPECT 0
    MMAP (64*4096)
    ANON_CALL
anon_ret50:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $(64*512),%ecx
    rep stosq
    MPROTECT (ANON_BASE+63*4096),8192,0
    ANON_CALL
anon_ret51:
    ANON_RETURN_CHECK
    EXPECT -12
    movl $20,%r15d
    movq $(ANON_BASE+63*4096),%rdi
    ANON_FAULT_SAVE
anon_fault_window_boundary:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_window_boundary:
    ANON_FAULT_CHECK
    MPROTECT (ANON_BASE+63*4096),8192,3
    ANON_CALL
anon_ret52:
    ANON_RETURN_CHECK
    EXPECT -12
    movq $(ANON_BASE+63*4096),%rdi
    movabsq $0x76543210aabbccdd,%rax
    SCAN 512
    movq $(ANON_BASE+63*4096),%rdi
    movq %rax,(%rdi)
    MUNMAP ANON_BASE,(64*4096)
    ANON_CALL
anon_ret53:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $21,%r15d
    MMAP 8192,1
    ANON_CALL
anon_ret54:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 1024
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_initial_ro:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_initial_ro:
    ANON_FAULT_CHECK
    movq (%rdi),%rax
    EXPECT 0
    MPROTECT ANON_BASE,8192,3
    ANON_CALL
anon_ret55:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $1024,%ecx
    rep stosq
    MUNMAP ANON_BASE,8192
    ANON_CALL
anon_ret56:
    ANON_RETURN_CHECK
    EXPECT 0
    MMAP 8192,0
    ANON_CALL
anon_ret57:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movl $22,%r15d
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_initial_none_read:
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_initial_none_read:
    ANON_FAULT_CHECK
    movl $23,%r15d
    movq $(ANON_BASE+4096),%rdi
    ANON_FAULT_SAVE
anon_fault_initial_none_write:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_initial_none_write:
    ANON_FAULT_CHECK
    MMAP 4096
    ANON_CALL
anon_ret58:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+8192)
    MPROTECT ANON_BASE,4096,1
    ANON_CALL
anon_ret59:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    xorl %eax,%eax
    SCAN 512
    MPROTECT ANON_BASE,4096,3
    ANON_CALL
anon_ret60:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $0x76543210aabbccdd,%rax
    movl $512,%ecx
    rep stosq
    MUNMAP (ANON_BASE+4096),4096
    ANON_CALL
anon_ret61:
    ANON_RETURN_CHECK
    EXPECT 0
    MMAP 4096,1
    ANON_CALL
anon_ret62:
    ANON_RETURN_CHECK
    EXPECT (ANON_BASE+4096)
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    MUNMAP ANON_BASE,12288
    ANON_CALL
anon_ret63:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $24,%r15d
    MMAP 4096,2
    ANON_CALL
anon_ret64:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    movq $ANON_BASE,%rdi
    leaq anon_exec_template(%rip),%rsi
    movl $(anon_exec_template_end-anon_exec_template),%ecx
    rep movsb
    movq $ANON_BASE,%rdi
    movabsq $(USER_BASE+anon_unexpected_exec_initial-anon_user_page),%rsi
    ANON_FAULT_SAVE
    jmp *%rdi
anon_unexpected_exec_initial:
    jmp anon_user_bad
anon_after_nx_initial:
    ANON_FAULT_CHECK
    MPROTECT ANON_BASE,4096,5
    ANON_CALL
anon_ret65:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $(USER_BASE+anon_after_rx-anon_user_page),%rsi
    jmp *%rdi
anon_after_rx:
    EXPECT 0x13579bdf
    movl $25,%r15d
    MPROTECT ANON_BASE,4096,1
    ANON_CALL
anon_ret66:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $(USER_BASE+anon_unexpected_exec_revoke-anon_user_page),%rsi
    ANON_FAULT_SAVE
    jmp *%rdi
anon_unexpected_exec_revoke:
    jmp anon_user_bad
anon_after_nx_revoke:
    ANON_FAULT_CHECK
    MUNMAP ANON_BASE,4096
    ANON_CALL
anon_ret67:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $26,%r15d
    MMAP 4096,7
    ANON_CALL
anon_ret68:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    movq $ANON_BASE,%rdi
    leaq anon_exec_template(%rip),%rsi
    movl $(anon_exec_template_end-anon_exec_template),%ecx
    rep movsb
    movq $ANON_BASE,%rdi
    movabsq $(USER_BASE+anon_after_initial_rwx-anon_user_page),%rsi
    jmp *%rdi
anon_after_initial_rwx:
    EXPECT 0x13579bdf
    MPROTECT ANON_BASE,4096,6
    ANON_CALL
anon_ret69:
    ANON_RETURN_CHECK
    EXPECT 0
    movq $ANON_BASE,%rdi
    movabsq $(USER_BASE+anon_after_write_exec-anon_user_page),%rsi
    jmp *%rdi
anon_after_write_exec:
    EXPECT 0x13579bdf
    MUNMAP ANON_BASE,4096
    ANON_CALL
anon_ret70:
    ANON_RETURN_CHECK
    EXPECT 0
    movl $27,%r15d
    MMAP 4096,5
    ANON_CALL
anon_ret71:
    ANON_RETURN_CHECK
    EXPECT ANON_BASE
    movq %rax,%rdi
    xorl %eax,%eax
    SCAN 512
    movq $ANON_BASE,%rdi
    ANON_FAULT_SAVE
anon_fault_initial_rx_write:
    movq $0x13579bdf,(%rdi)
    movq (%rdi),%rax
    jmp anon_user_bad
anon_after_initial_rx_write:
    ANON_FAULT_CHECK
    MUNMAP ANON_BASE,4096
    ANON_CALL
anon_ret72:
    ANON_RETURN_CHECK
    EXPECT 0
#endif
#endif
anon_user_done:
    ud2
anon_user_scan_bad:
    movq -8(%rdi),%rax
    jmp anon_user_bad
anon_user_bad:
    ud2
    jmp anon_user_bad
#if defined(ANON_REFUSAL) || defined(PMM_EXHAUST)
anon_fault_load1:
anon_after_fault1:
anon_fault_load2:
anon_after_fault2:
anon_fault_store3:
anon_after_fault3:
anon_fault_store4:
anon_after_fault4:
anon_fault_none_read5:
anon_after_fault5:
anon_fault_none_write6:
anon_after_fault6:
anon_fault_restored_ro7:
anon_after_fault7:
anon_fault_prefix_ro:
anon_after_prefix_ro:
anon_fault_prefix_none_read:
anon_after_prefix_none_read:
anon_fault_prefix_none_write:
anon_after_prefix_none_write:
anon_fault_window_boundary:
anon_after_window_boundary:
anon_fault_initial_ro:
anon_after_initial_ro:
anon_fault_initial_none_read:
anon_after_initial_none_read:
anon_fault_initial_none_write:
anon_after_initial_none_write:
anon_after_nx_initial:
anon_after_nx_revoke:
anon_fault_initial_rx_write:
anon_after_initial_rx_write:
    ud2
#endif
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
anon_save_user_registers:
    movq %rbx,-16(%rsp)
    movq %rbp,-24(%rsp)
    movq %rdi,-32(%rsp)
    movq %rsi,-40(%rsp)
    movq %rdx,-48(%rsp)
    movq %r8,-56(%rsp)
    movq %r9,-64(%rsp)
    movq %r10,-72(%rsp)
    movq %r12,-80(%rsp)
    movq %r13,-88(%rsp)
    movq %r14,-96(%rsp)
    movq %r15,-104(%rsp)
    jmp *%rcx
anon_check_user_registers:
    cmpq -16(%rsp),%rbx
    je .Lanon_gpr_0
    movq %rbx,%rax
    movl $0,%edi
    jmp anon_user_bad
.Lanon_gpr_0:
    cmpq -24(%rsp),%rbp
    je .Lanon_gpr_1
    movq %rbp,%rax
    movl $1,%edi
    jmp anon_user_bad
.Lanon_gpr_1:
    cmpq -32(%rsp),%rdi
    je .Lanon_gpr_2
    movq %rdi,%rax
    movl $2,%edi
    jmp anon_user_bad
.Lanon_gpr_2:
    cmpq -40(%rsp),%rsi
    je .Lanon_gpr_3
    movq %rsi,%rax
    movl $3,%edi
    jmp anon_user_bad
.Lanon_gpr_3:
    cmpq -48(%rsp),%rdx
    je .Lanon_gpr_4
    movq %rdx,%rax
    movl $4,%edi
    jmp anon_user_bad
.Lanon_gpr_4:
    cmpq -56(%rsp),%r8
    je .Lanon_gpr_5
    movq %r8,%rax
    movl $5,%edi
    jmp anon_user_bad
.Lanon_gpr_5:
    cmpq -64(%rsp),%r9
    je .Lanon_gpr_6
    movq %r9,%rax
    movl $6,%edi
    jmp anon_user_bad
.Lanon_gpr_6:
    cmpq -72(%rsp),%r10
    je .Lanon_gpr_7
    movq %r10,%rax
    movl $7,%edi
    jmp anon_user_bad
.Lanon_gpr_7:
    cmpq -80(%rsp),%r12
    je .Lanon_gpr_8
    movq %r12,%rax
    movl $8,%edi
    jmp anon_user_bad
.Lanon_gpr_8:
    cmpq -88(%rsp),%r13
    je .Lanon_gpr_9
    movq %r13,%rax
    movl $9,%edi
    jmp anon_user_bad
.Lanon_gpr_9:
    cmpq -96(%rsp),%r14
    je .Lanon_gpr_10
    movq %r14,%rax
    movl $10,%edi
    jmp anon_user_bad
.Lanon_gpr_10:
    cmpq -104(%rsp),%r15
    je .Lanon_gpr_11
    movq %r15,%rax
    movl $11,%edi
    jmp anon_user_bad
.Lanon_gpr_11:
    jmp *%r11
anon_save_fault_registers:
    movq %rax,-112(%rsp)
    movq %rcx,-120(%rsp)
    movq %rdx,-128(%rsp)
    movq %rsi,-136(%rsp)
    movq %rdi,-144(%rsp)
    movq %r8,-152(%rsp)
    movq %r9,-160(%rsp)
    movq %r10,-168(%rsp)
    movq %r11,-176(%rsp)
    movq %rbx,-184(%rsp)
    movq %rbp,-192(%rsp)
    movq %r12,-200(%rsp)
    movq %r13,-208(%rsp)
    movq %r14,-216(%rsp)
    movq %r15,-224(%rsp)
    ret
anon_check_fault_registers:
    cmpq -112(%rsp),%rax
    jne anon_fault_register_bad
    cmpq -120(%rsp),%rcx
    jne anon_fault_register_bad
    cmpq -128(%rsp),%rdx
    jne anon_fault_register_bad
    cmpq -136(%rsp),%rsi
    jne anon_fault_register_bad
    cmpq -144(%rsp),%rdi
    jne anon_fault_register_bad
    cmpq -152(%rsp),%r8
    jne anon_fault_register_bad
    cmpq -160(%rsp),%r9
    jne anon_fault_register_bad
    cmpq -168(%rsp),%r10
    jne anon_fault_register_bad
    cmpq -176(%rsp),%r11
    jne anon_fault_register_bad
    cmpq -184(%rsp),%rbx
    jne anon_fault_register_bad
    cmpq -192(%rsp),%rbp
    jne anon_fault_register_bad
    cmpq -200(%rsp),%r12
    jne anon_fault_register_bad
    cmpq -208(%rsp),%r13
    jne anon_fault_register_bad
    cmpq -216(%rsp),%r14
    jne anon_fault_register_bad
    cmpq -224(%rsp),%r15
    jne anon_fault_register_bad
    ret
anon_fault_register_bad:
    addq $16,%rsp
    jmp anon_user_bad
#endif
anon_exec_template:
    movl $0x13579bdf,%eax
    jmp *%rsi
anon_exec_template_end:
anon_user_end:
.org anon_user_page+8192
.section .rodata,"a",@progbits
.balign 8
anon_returns:
#ifdef PMM_EXHAUST
    .quad USER_BASE+anon_exhaust_return-anon_user_page
#else
    .quad USER_BASE+anon_ret0-anon_user_page,USER_BASE+anon_ret1-anon_user_page
    .quad USER_BASE+anon_ret2-anon_user_page,USER_BASE+anon_ret3-anon_user_page
    .quad USER_BASE+anon_ret4-anon_user_page,USER_BASE+anon_ret5-anon_user_page
#ifndef ANON_REFUSAL
    .quad USER_BASE+anon_ret6-anon_user_page,USER_BASE+anon_ret7-anon_user_page
    .quad USER_BASE+anon_ret8-anon_user_page,USER_BASE+anon_ret9-anon_user_page
    .quad USER_BASE+anon_ret10-anon_user_page,USER_BASE+anon_ret11-anon_user_page
    .quad USER_BASE+anon_ret12-anon_user_page,USER_BASE+anon_ret13-anon_user_page
    .quad USER_BASE+anon_ret14-anon_user_page,USER_BASE+anon_ret15-anon_user_page
    .quad USER_BASE+anon_ret16-anon_user_page,USER_BASE+anon_ret17-anon_user_page
    .quad USER_BASE+anon_ret18-anon_user_page,USER_BASE+anon_ret19-anon_user_page
    .quad USER_BASE+anon_ret20-anon_user_page,USER_BASE+anon_ret21-anon_user_page
    .quad USER_BASE+anon_ret22-anon_user_page,USER_BASE+anon_ret23-anon_user_page
    .quad USER_BASE+anon_ret24-anon_user_page,USER_BASE+anon_ret25-anon_user_page
    .quad USER_BASE+anon_ret26-anon_user_page,USER_BASE+anon_ret27-anon_user_page
    .quad USER_BASE+anon_ret28-anon_user_page,USER_BASE+anon_ret29-anon_user_page
    .quad USER_BASE+anon_ret30-anon_user_page,USER_BASE+anon_ret31-anon_user_page
    .quad USER_BASE+anon_ret32-anon_user_page,USER_BASE+anon_ret33-anon_user_page
    .quad USER_BASE+anon_ret34-anon_user_page,USER_BASE+anon_ret35-anon_user_page
    .quad USER_BASE+anon_ret36-anon_user_page,USER_BASE+anon_ret37-anon_user_page
    .quad USER_BASE+anon_ret38-anon_user_page,USER_BASE+anon_ret39-anon_user_page
    .quad USER_BASE+anon_ret40-anon_user_page,USER_BASE+anon_ret41-anon_user_page
    .quad USER_BASE+anon_ret42-anon_user_page,USER_BASE+anon_ret43-anon_user_page
    .quad USER_BASE+anon_ret44-anon_user_page,USER_BASE+anon_ret45-anon_user_page
    .quad USER_BASE+anon_ret46-anon_user_page,USER_BASE+anon_ret47-anon_user_page
    .quad USER_BASE+anon_ret48-anon_user_page,USER_BASE+anon_ret49-anon_user_page
    .quad USER_BASE+anon_ret50-anon_user_page,USER_BASE+anon_ret51-anon_user_page
    .quad USER_BASE+anon_ret52-anon_user_page,USER_BASE+anon_ret53-anon_user_page
    .quad USER_BASE+anon_ret54-anon_user_page,USER_BASE+anon_ret55-anon_user_page
    .quad USER_BASE+anon_ret56-anon_user_page,USER_BASE+anon_ret57-anon_user_page
    .quad USER_BASE+anon_ret58-anon_user_page,USER_BASE+anon_ret59-anon_user_page
    .quad USER_BASE+anon_ret60-anon_user_page,USER_BASE+anon_ret61-anon_user_page
    .quad USER_BASE+anon_ret62-anon_user_page,USER_BASE+anon_ret63-anon_user_page
    .quad USER_BASE+anon_ret64-anon_user_page
    .quad USER_BASE+anon_ret65-anon_user_page
    .quad USER_BASE+anon_ret66-anon_user_page
    .quad USER_BASE+anon_ret67-anon_user_page
    .quad USER_BASE+anon_ret68-anon_user_page
    .quad USER_BASE+anon_ret69-anon_user_page
    .quad USER_BASE+anon_ret70-anon_user_page
    .quad USER_BASE+anon_ret71-anon_user_page
    .quad USER_BASE+anon_ret72-anon_user_page
#endif
#endif
anon_returns_end:
anon_gdt_ptr:
    .word 71
    .quad anon_gdt
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
anon_syscall_low: .quad anon_syscall
#endif
.section .data,"aw",@progbits
.balign 16
anon_gdt:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0,0
.section .bss,"aw",@nobits
.balign 4096
anon_pd: .skip 4096
anon_pt_a: .skip 4096
anon_pt_b: .skip 4096
anon_code_pd: .skip 4096
anon_code_pt: .skip 4096
anon_user_stack: .skip 4096
.balign 16
anon_book: .skip 544
anon_before_book: .skip 544
anon_stage_book: .skip 544
anon_before_pmm: .skip 4120
anon_stage_pmm: .skip 4120
anon_before_pt: .skip 4096
anon_shadow_request: .skip 5216
anon_transition: .skip 544
anon_request: .skip 64
anon_trace: .skip 112
anon_reply: .skip 32
anon_pmm_reply: .skip 24
anon_shadow_reply: .skip 16
anon_zero_reply: .skip 16
anon_descriptor_request: .skip 40
anon_tss_request: .skip 40
.balign 16
anon_tss: .skip 104
anon_active: .skip 8
anon_spare: .skip 8
anon_exchange: .skip 8
anon_saved_stack: .skip 8
#ifdef HEPTAKERNEL_NATIVE_USER_RETURN
.balign 16
anon_return_request: .skip 176
anon_return_reply: .skip 16
anon_return_frame: .skip 160
anon_return_context: .skip 32
#endif
anon_transition_size: .skip 8
anon_first: .skip 8
anon_count: .skip 8
anon_result: .skip 8
anon_stage: .skip 8
anon_held_count: .skip 8
anon_bad_registers: .skip 32
anon_fault_record_bytes: .skip 64
anon_faults: .skip 8
anon_sequence: .skip 8
anon_user_stage: .skip 8
#ifdef HEPTAKERNEL_NATIVE_SYSCALL_SETUP
anon_native_gdtr: .skip 16
anon_native_gdt_before: .skip 72
anon_native_msrs: .skip 80
anon_native_lstar: .skip 8
anon_entry_record: .skip 48
#endif
.balign 16
anon_ist: .skip 16384
anon_ist_top:
.section .note.GNU-stack,"",@progbits
