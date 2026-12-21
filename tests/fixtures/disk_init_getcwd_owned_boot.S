/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed one-BSP disk-init runtime bootstrap. Native HIA owns admission,
 * storage, ELF materialization, syscall entry/return and VFS decisions.
 * There is no test completion gate, call limit, expected-result routing or exit.
 * The loader must provide readable low Multiboot info/map bytes below
 * 0xa0000, disjoint from this PT_LOAD image. Extra metadata after the kernel
 * is read only after native E820 admission of its separate physical window.
 */
.set USER_CODE,0x40000000
.set USER_STACK,0x40002000
.set USER_DATA,0x40004000
.set USER_DATA_BYTES,16384
.set COPY_BASE,0x600000
.set USER_LOAD,0x610000
.set HIGH_ALIAS,0xffff800000000000
.set DISK,0x800000
.set DISK_BYTES,4194304
.set CTX,0x5f0000
.set DMA,0x5e0000
.set ELF_MAX,65536
.macro PHASE value
    movq $\value,runtime_state+16(%rip)
.endm
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    movl %eax,boot_request
    movl %ebx,boot_request+8
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $boot_top,%esp
    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    andl $~4,%eax
    movl %eax,pml4+256*8
    movl $kernel_pd,%eax
    orl $7,%eax
    movl %eax,pdpt
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* Only the supervisor identity map exists until HIA memory admission
     * and late user-page publication. The three leaf-table pages are zero. */
    movl %cr4,%eax
    andl $~0x211000,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml4,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq boot_top(%rip),%rsp
    /* HIA validates and constructs all late descriptor-table bytes. The
     * already loaded bootstrap GDT remains usable throughout publication. */
    incq descriptor_state(%rip)
descriptor_arguments_site:
    leaq descriptor_request(%rip),%rdi
    movl $2128,%esi
    leaq idt(%rip),%rdx
    movl $4200,%ecx
    leaq gdt(%rip),%r8
    movl $72,%r9d
descriptors_call_site:
    call native_disk_init_descriptor_tables
descriptors_call_return:
    movl %eax,%eax
    movq %rax,descriptor_state+8(%rip)
    testl %eax,%eax
    jne fatal_status
descriptor_activate_site:
    incq activation_state(%rip)
idt_activate_arguments_site:
    leaq idt_ptr(%rip),%rdi
idt_activate_call_site:
    call native_disk_init_idt_activate
idt_activate_call_return:
    movq %rax,activation_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
idt_activate_guard_return:
    incq activation_state+16(%rip)
tss_activate_arguments_site:
    movl $0x20,%edi
tss_activate_call_site:
    call native_disk_init_tss_activate
tss_activate_call_return:
    movq %rax,activation_state+24(%rip)
    testq %rax,%rax
    jne fatal_status
descriptor_activate_return:

/* Fixed device/DMA resources remain untouched until admission returns zero. */
    PHASE 1
    movq %rsp,runtime_state+29*8(%rip)
    incq runtime_state+16*8(%rip)
    leaq boot_request(%rip),%rsi
    leaq boot_work(%rip),%rdi
    movl $4,%ecx
    rep movsq
    xorl %edi,%edi
    movl $1048576,%esi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq boot_work(%rip),%r8
    movl $16384,%r9d
memory_call_site:
    call native_disk_boot_memory
memory_call_return:
    movq %rax,runtime_state+17*8(%rip)
    testq %rax,%rax
    jne fatal_status
    PHASE 2
    /* Publish bounded PMM metadata from the admitted immutable handoff.
     * The allocation window excludes all fixed runtime resources. */
pmm_count_site:
    incq pmm_init_state(%rip)
pmm_arguments_site:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq pmm_work(%rip),%rdx
    movl $12288,%ecx
    leaq pmm_metadata(%rip),%r8
    movl $4096,%r9d
pmm_call_site:
    call native_disk_init_pmm
pmm_call_return:
    movq %rax,pmm_init_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
pmm_guard_return:
    /* The first allocator consumer owns stack, code and four data frames.
     * HIA stages all six allocations before publishing the original receipt. */
user_memory_claim_count_site:
    incq user_memory_claim_state(%rip)
user_memory_claim_arguments_site:
    leaq pmm_work(%rip),%rdi
    movl $12288,%esi
    leaq pmm_metadata(%rip),%rdx
    movl $4096,%ecx
    leaq user_memory_work(%rip),%r8
    movl $12288,%r9d
user_memory_claim_call_site:
    call native_disk_init_user_memory_claim
user_memory_claim_call_return:
    movq %rax,user_memory_claim_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
user_memory_claim_guard_return:
    /* No actor may use the changed low or high aliases until publication
     * and CR3 reload finish. Active code, stacks and roots remain below6MiB;
     * the diagnostic trap path uses only those unaffected identity aliases.
     * Devices and user code have not started. HIA owns all twelve entries. */
paging_count_site:
    incq runtime_state+30*8(%rip)
paging_arguments_site:
    leaq paging_request(%rip),%rdi
    movl $320,%esi
    leaq pml4(%rip),%rdx
    movl $24576,%ecx
    leaq paging_receipt(%rip),%r8
    movl $32,%r9d
paging_call_site:
    call native_disk_init_user_paging
paging_call_return:
    movl %eax,%eax
    movq %rax,runtime_state+31*8(%rip)
    testl %eax,%eax
    jne fatal_status
paging_cr3_reload_site:
    /* The fixed bootstrap owns the exact root below6MiB without PCID or
     * no-flush flags. The qualified native owner checks IF and live CR3. */
    incq paging_reload_state(%rip)
paging_reload_arguments_site:
    leaq pml4(%rip),%rdi
    leaq pml4(%rip),%rsi
    movl $32,%edx
paging_reload_call_site:
    call native_disk_init_cr3_reload
paging_reload_call_return:
    movq %rax,paging_reload_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
paging_cr3_reload_return:
pic_mask_count_site:
    incq pic_mask_state(%rip)
pic_mask_call_site:
    call native_disk_init_pic_mask_all
pic_mask_call_return:
    movq %rax,pic_mask_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
pic_mask_guard_return:
    /* Only the admitted boot owns these aliases and fixed device resources. */
    movl $CTX,%edi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    movq $1,runtime_state+18*8(%rip)
    PHASE 3
    incq runtime_state+6*8(%rip)
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    xorl %edx,%edx
    movl $8192,%ecx
    movl $1000000,%r8d
snapshot_call_site:
    call native_vfs_snapshot
snapshot_call_return:
    testq %rax,%rax
    jne fatal_status
    PHASE 4
    incq runtime_state+7*8(%rip)
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq import_request(%rip),%rdx
    movl $(import_request_end-import_request),%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_call_site:
    call ext2_vfs_import
import_call_return:
    testq %rax,%rax
    jne fatal_status
    PHASE 5
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_stat_request(%rip),%rdx
    movl $41,%ecx
    leaq file_stat(%rip),%r8
    movl $48,%r9d
    call invoke_parser
    cmpq $48,%rax
    jne fatal_status
    movq file_stat+16(%rip),%rax
    movq %rax,runtime_state+20*8(%rip)
    cmpq $ELF_MAX,%rax
    ja file_too_large
    PHASE 6
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_read_request(%rip),%rdx
    movl $41,%ecx
    leaq elf_file(%rip),%r8
    movl $ELF_MAX,%r9d
    call invoke_parser
    cmpq runtime_state+20*8(%rip),%rax
    jne fatal_status
    PHASE 7
    incq runtime_state+9*8(%rip)
    leaq elf_file(%rip),%rdi
    movq runtime_state+20*8(%rip),%rsi
    leaq load_reply(%rip),%rdx
    movl $32,%ecx
    leaq load_scratch(%rip),%r8
    movl $64,%r9d
load_call_site:
    call native_disk_exec_load
load_call_return:
    testl %eax,%eax
    jne fatal_status
    /* Native HIA checks the fixed mapping policy over the same admitted
     * immutable image and publishes the complete initial-stack request. */
    leaq elf_file(%rip),%rdi
    movq runtime_state+20*8(%rip),%rsi
    leaq load_reply(%rip),%rdx
    movl $32,%ecx
    leaq stack_request(%rip),%r8
    movl $40,%r9d
layout_call_site:
    call native_disk_init_elf_layout
layout_call_return:
    testl %eax,%eax
    jne layout_refusal
    movq load_reply(%rip),%rax
    movq %rax,runtime_state+21*8(%rip)
    PHASE 8
    /* HIA owns selectors, all five plans, staging and all five page fills. */
    incq elf_pages_state(%rip)
elf_pages_arguments_site:
    leaq elf_envelope(%rip),%rdi
    movq runtime_state+20*8(%rip),%rsi
    addq $40,%rsi
    movl $USER_LOAD,%edx
    movl $20480,%ecx
    leaq elf_page_work(%rip),%r8
    movl $488,%r9d
pages_call_site:
    call native_disk_init_elf_pages
pages_call_return:
    movl %eax,%eax
    movq %rax,elf_pages_state+8(%rip)
    movq elf_pages_summary+24(%rip),%rcx
    movq %rcx,runtime_state+10*8(%rip)
    movq elf_pages_summary+32(%rip),%rcx
    movq %rcx,runtime_state+11*8(%rip)
    movq elf_pages_summary+16(%rip),%rcx
    movq %rcx,runtime_state+26*8(%rip)
    testl %eax,%eax
    jne fatal_status
elf_pages_guard_return:
    /* The loader has finished using all five temporary writable aliases.
     * HIA validates their original ownership, removes them and reloads CR3
     * before publishing success. User mappings and physical owners remain. */
loader_alias_retire_count_site:
    incq loader_alias_retire_state(%rip)
loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire
loader_alias_retire_call_return:
    movq %rax,loader_alias_retire_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
anon_init_count_site:
    incq anon_init_state(%rip)
anon_init_arguments_site:
    leaq pmm_work(%rip),%rdi
    movl $12288,%esi
    leaq user_memory_work(%rip),%rdx
    movl $12288,%ecx
    leaq anon_context(%rip),%r8
    movl $40960,%r9d
anon_init_call_site:
    call native_disk_init_anon_init
anon_init_call_return:
    movq %rax,anon_init_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
anon_init_guard_return:
stack_phase_site:
    PHASE 9
    /* The native stack owner validates all inputs before clearing the whole
     * page and publishing argv/auxv. The caller does not prewrite the page. */
stack_count_site:
    incq runtime_state+12*8(%rip)
stack_arguments_site:
    leaq stack_request(%rip),%rdi
    movl $40,%esi
    movq user_memory_work+128(%rip),%rdx
    movl $4096,%ecx
    leaq stack_receipt(%rip),%r8
    movl $16,%r9d
stack_call_site:
    call native_disk_exec_stack
stack_call_return:
    testl %eax,%eax
    jne fatal_status
stack_guard_return:
    movq stack_receipt(%rip),%rax
    movq %rax,runtime_state+22*8(%rip)
    PHASE 10
user_context_count_site:
    incq user_context_state(%rip)
user_context_arguments_site:
    leaq user_context_request(%rip),%rdi
    movl $80,%esi
    leaq startup(%rip),%rdx
    movl $88,%ecx
    leaq user_context(%rip),%r8
    movl $192,%r9d
user_context_call_site:
    call native_disk_init_user_context
user_context_call_return:
    movl %eax,%eax
    movq %rax,user_context_state+8(%rip)
    testl %eax,%eax
    jne fatal_status
user_context_guard_return:
gs_arguments_site:
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
gs_call_site:
    call native_vfs_syscall_gs
gs_call_return:
    testq %rax,%rax
    jne fatal_status
    leaq gdt(%rip),%rdi
    leaq native_syscall_capture(%rip),%rsi
    movabsq $HIGH_ALIAS,%rax
    addq %rax,%rsi
    xorl %edx,%edx
    xorl %ecx,%ecx
    xorl %r8d,%r8d
    movl $0xd00,%r9d
setup_call_site:
    call native_syscall_setup
setup_call_return:
    testq %rax,%rax
    jne fatal_status
    /* IF remains clear until native user entry restores its admitted frame. */
timer_start_count_site:
    incq timer_start_state(%rip)
timer_start_arguments_site:
    leaq irq_state(%rip),%rdi
    leaq gs_descriptor(%rip),%rsi
    leaq irq_top(%rip),%rdx
timer_start_call_site:
    call native_disk_init_timer_start
timer_start_call_return:
    movq %rax,timer_start_state+8(%rip)
    testq %rax,%rax
    jne fatal_status
timer_start_guard_return:
    PHASE 11
    incq runtime_state+13*8(%rip)
    leaq initial_frame(%rip),%rdi
enter_call_site:
    call native_enter_user
enter_call_return:
    PHASE 14
    movq $1,%rax
    jmp fatal_status
file_too_large:
    movq $-27,%rax
    jmp fatal_status
layout_refusal:
    movq $-8,%rax
    jmp fatal_status
invoke_parser:
    subq $8,%rsp
    incq runtime_state+8*8(%rip)
parser_call_site:
    call native_disk_exec_parser
parser_call_return:
    addq $8,%rsp
    ret

/* One synchronous native frame bridge owns snapshot, VFS sequencing and
 * full-width result publication. Assembly supplies views and observations. */
syscall_callback:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    cld
    movq %rdi,captured_frame(%rip)
    movq %rdi,runtime_state+24*8(%rip)
    movq %rsp,runtime_state+23*8(%rip)
    incq runtime_state+4*8(%rip)
    PHASE 12
bridge_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
bridge_call_site:
    call native_disk_init_getcwd_owned_frame
bridge_call_return:
    cmpl $16,%eax
    je process_exit
    testl %eax,%eax
    jne fatal_status
    PHASE 13
    movq captured_frame(%rip),%rax
    movq 112(%rax),%rdx
    movq %rdx,runtime_state+14*8(%rip)
    incq runtime_state+5*8(%rip)
    movq captured_frame(%rip),%rax
    movq %rax,runtime_state+25*8(%rip)
    PHASE 11
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
/* The sole process has terminated. Native HIA has already published its
 * exit record and closed its descriptors. No user return follows this path. */
process_exit:
    movq process_state+8(%rip),%rax
    movq %rax,runtime_state+27*8(%rip)
    movq process_state+16(%rip),%rax
    movq %rax,runtime_state+28*8(%rip)
    PHASE 16
    cli
process_halt:
    hlt
    jmp process_halt
/* IRQ0 uses the direct native gate. Other interrupts/exceptions retain
 * diagnosed fail-stop; process termination uses native SYSCALL. */
.altmacro
.macro TRAP_STUB number
trap_\number:
.if (\number != 8)&&(\number != 10)&&(\number != 11)&&(\number != 12)&&(\number != 13)&&(\number != 14)&&(\number != 17)&&(\number != 21)&&(\number != 29)&&(\number != 30)
    pushq $0
.endif
    pushq $\number
    jmp fatal_trap
.endm
.set vector_id,0
.rept 256
    TRAP_STUB %vector_id
    .set vector_id,vector_id+1
.endr
.noaltmacro
fatal_trap:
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
    cld
    movq %rsp,%rsi
    leaq fault_record(%rip),%rdi
    movl $22,%ecx
    rep movsq
    movq %cr2,%rax
    movq %rax,fault_record+176(%rip)
    movq %cr3,%rax
    movq %rax,fault_record+184(%rip)
    movq %cr0,%rax
    movq %rax,fault_record+192(%rip)
    movq %cr4,%rax
    movq %rax,fault_record+200(%rip)
    PHASE 15
    movq fault_record+120(%rip),%rax
    shlq $32,%rax
    orq fault_record+128(%rip),%rax
fatal_status:
    cli
    movq %rax,runtime_state+3*8(%rip)
    movq $1,runtime_state+15*8(%rip)
stop_report_count_site:
    incq stop_report_state(%rip)
stop_report_arguments_site:
    pushq %r12
    movq %rsp,%r12
    andq $-16,%rsp
    movq runtime_state+2*8(%rip),%rdi
    movq runtime_state+3*8(%rip),%rsi
stop_report_call_site:
    call native_disk_init_stop_report
stop_report_call_return:
    movq %rax,stop_report_state+8(%rip)
    movq %r12,%rsp
    popq %r12
stop_report_restore_return:
halt_forever:
    cli
    hlt
    jmp halt_forever
.section .rodata,"a",@progbits
.balign 8
gdt_ptr: .word 71
    .quad gdt
.balign 16
idt_ptr: .word 4095
    .quad idt
.balign 8
descriptor_request: .quad 2,__kernel_start,__kernel_end,gdt,idt,tss,fault_stack,fault_top,irq_stack,irq_top
trap_table:
.altmacro
.macro TRAP_POINTER number
.if \number == 32
    .quad native_disk_init_irq_user
.else
    .quad trap_\number
.endif
.endm
.set vector_id,0
.rept 256
    TRAP_POINTER %vector_id
    .set vector_id,vector_id+1
.endr
.noaltmacro
.balign 8
user_context_request: .quad 2,__kernel_start,__kernel_end,syscall_callback,syscall_stack,syscall_top,user_context,0,native_disk_init_timer_irq,irq_state
import_request:
    .quad import_first_end-import_first,import_second_end-import_second
import_first:
    .quad 1,0,0,import_first_path_end-import_first_path
import_first_path: .ascii "/vfs/alpha.bin"
import_first_path_end:
import_first_end:
import_second:
    .quad 1,0,0,import_second_path_end-import_second_path
import_second_path: .ascii "/vfs/beta.bin"
import_second_path_end:
import_second_end:
import_request_end:
.balign 8
exec_stat_request: .quad 0,0,0,9
    .ascii "/bin/init"
exec_read_request: .quad 1,0,ELF_MAX,9
    .ascii "/bin/init"

.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
boot_request: .quad 0,0,__kernel_start,__kernel_end
runtime_state:
    .ascii "HDKINIT1"
    .quad 1
    .fill 30,8,0
.balign 4096
system_context:
anon_context:
    .ascii "HKVMC001"
    .quad 1,__kernel_start,__kernel_end,pml4,pdpt,kernel_pd,user_pd
    .quad anon_context,40960,anon_pt_a,anon_pt_b,0x40200000,64,0xc01000,0x4000000
    .quad pmm_work,12288,user_memory_work,12288,4096,544,4096
    .fill 9,8,0
anon_state: .fill 128,1,0
anon_request: .fill 64,1,0
anon_map_reply: .fill 32,1,0
anon_pmm_request: .fill 32,1,0
anon_pmm_reply: .fill 24,1,0
    .fill 8,1,0
anon_publish_request: .fill 128,1,0
anon_zero_request: .fill 64,1,0
anon_shadow_reply: .fill 16,1,0
    .fill 4096-(.-anon_context),1,0
pmm_metadata: .fill 4096,1,0
anon_book: .fill 544,1,0
    .fill 9280-(.-anon_context),1,0
anon_transition_request: .fill 544,1,0
    .fill 12288-(.-anon_context),1,0
anon_stage_metadata: .fill 4096,1,0
anon_stage_book: .fill 544,1,0
    .fill 20480-(.-anon_context),1,0
anon_before_metadata: .fill 4096,1,0
anon_shadow_request: .fill 5216,1,0
    .fill 32768-(.-anon_context),1,0
anon_pt_a: .fill 4096,1,0
anon_pt_b: .fill 4096,1,0
anon_context_end:
pmm_work: .fill 12288,1,0
paging_request: .quad 3,__kernel_start,__kernel_end,pml4,0,0,0,user_first
user_memory_work: .fill 12288,1,0
user_memory_work_end:
paging_request_end:
.if user_memory_work-paging_request != 64
.error "native user-memory claim must directly follow the fixed paging header"
.endif
.if paging_request_end-paging_request != 12352
.error "composite paging and user-memory root must remain 12352 bytes"
.endif
frame_bridge_context:
bridge_context:
namespace: .quad 1,5
    .ascii "alpha"
    .fill 27,1,0
    .quad 2,4
    .ascii "beta"
    .fill 28,1,0
packet: .fill 224,1,0
arena: .fill 4192,1,0
state: .fill 9024,1,0
bridge_context_end:
saved: .fill 128,1,0
adapter_request: .fill 16,1,0
process_state: .fill 32,1,0
frame_bridge_context_end:
    .fill 122880-(.-system_context),1,0
system_context_end:
.if anon_context_end-anon_context != 40960
.error "anonymous context must remain 40960 bytes"
.endif
.if pmm_metadata-anon_context != 4096
.error "official metadata must directly precede the live anonymous book"
.endif
.if anon_book-pmm_metadata != 4096
.error "ownership guard root requires contiguous metadata and book"
.endif
.if pmm_work-system_context != 40960
.error "retained original PMM root moved"
.endif
.if paging_request-system_context != 53248
.error "paging header must follow the retained PMM root"
.endif
.if user_memory_work-system_context != 53312
.error "retained initial claim root moved"
.endif
.if frame_bridge_context-system_context != 65600
.error "retained VFS frame context moved"
.endif
.if system_context_end-system_context != 122880
.error "owned RWF iovec system context must be 122880 bytes"
.endif
.if state-bridge_context != 4512
.error "resident canonical state offset must remain4512"
.endif
.if bridge_context_end-bridge_context != 13536
.error "resident bridge owns exactly13536 bytes"
.endif
.if process_state-frame_bridge_context != 13680
.error "native process state begins at13680"
.endif
.if frame_bridge_context_end-frame_bridge_context != 13712
.error "native frame bridge owns exactly13712 bytes"
.endif

.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
copy_pt: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
idt: .skip 4096
tss: .skip 104
.balign 4096
user_first: .skip 4096
user_second: .skip 4096
boot_work: .skip 16384
.balign 16
.global boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top,irq_stack,irq_top
/* Exact linked-image proof is mandatory in build_disk_init_runtime.py.
 * The synchronous boot bound includes manual frames and return addresses;
 * fault, IRQ and syscall stacks retain their separate entry contracts. */
boot_stack: .skip 65536
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 262144
syscall_top:
irq_stack: .skip 262144
irq_top:
.balign 16
user_context:
gs_descriptor: .skip 32
initial_frame: .skip 160
user_context_end:
captured_frame: .skip 8
.balign 16
fault_record: .skip 256
file_stat: .skip 48
.balign 16
startup:
load_reply: .skip 32
stack_request: .skip 40
stack_receipt: .skip 16
startup_end:
load_scratch: .skip 64
.balign 16
elf_page_work:
elf_page_selectors: .skip 80
load_plans: .skip 200
plan_status: .skip 40
fill_receipts: .skip 80
fill_status: .skip 40
elf_pages_summary: .skip 48
elf_page_work_end:
.if elf_page_work_end-elf_page_work != 488
.error "native ELF page coordinator work root must remain 488 bytes"
.endif
.balign 16
paging_receipt: .skip 32
paging_reload_state: .skip 16
pic_mask_state: .skip 16
stop_report_state: .skip 16
descriptor_state: .skip 16
elf_pages_state: .skip 16
activation_state: .skip 32
user_context_state: .skip 16
.balign 16
irq_state: .skip 256
timer_start_state: .skip 16
pmm_init_state: .skip 16
user_memory_claim_state: .skip 16
loader_alias_retire_state: .skip 16
loader_alias_retire_receipt: .skip 64
anon_init_state: .skip 16
.balign 16
elf_envelope: .skip 40
elf_file: .skip ELF_MAX
.section .note.GNU-stack,"",@progbits
