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
descriptor_start_arguments_site:
descriptor_arguments_site:
    leaq descriptor_request(%rip),%rdi
    movl $2128,%esi
    leaq idt(%rip),%rdx
    movl $4216,%ecx
    leaq gdt(%rip),%r8
    movl $72,%r9d
descriptor_start_call_site:
descriptors_call_site:
    call native_disk_init_descriptor_start
descriptor_start_call_return:
descriptors_call_return:
    testq %rax,%rax
    jne fatal_status
descriptor_start_guard_return:
descriptor_activate_site:
activation_start_arguments_site:
    leaq activation_state(%rip),%rdi
    movl $32,%esi
    leaq idt_ptr(%rip),%rdx
    movl $0x20,%ecx
activation_start_call_site:
    call native_disk_init_activation_start
activation_start_call_return:
    testq %rax,%rax
    jne fatal_status
activation_start_guard_return:
descriptor_activate_return:

/* Fixed device/DMA resources remain untouched until admission returns zero.
 * Capture the machine RSP immediately before HIA publishes phase 1. IF is
 * clear and this is the sole BSP; provider-visible order and records remain. */
memory_rsp_capture_site:
    movq %rsp,runtime_state+29*8(%rip)
memory_arguments_site:
    xorl %edi,%edi
    movl $1048576,%esi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq boot_request(%rip),%r8
    movl $184240,%r9d
memory_call_site:
    call native_disk_init_memory_commit
memory_call_return:
    testq %rax,%rax
    jne fatal_status
    /* HIA owns PMM publication, first claim, and both observation records.
     * The original physically adjacent storage and provider roots remain. */
memory_start_arguments_site:
    leaq boot_work(%rip),%rdi
    movl $16384,%esi
    leaq pmm_metadata(%rip),%rdx
    movl $61504,%ecx
    leaq pmm_init_state(%rip),%r8
    movl $32,%r9d
memory_start_call_site:
    call native_disk_init_memory_start
memory_start_call_return:
    testq %rax,%rax
    jne fatal_status
memory_start_guard_return:
    /* Native HIA publishes the cold paging header before its first read.
     * The adjacent native user-memory claim remains outside this view. */
paging_config_arguments_site:
    leaq paging_request(%rip),%rdi
    movl $64,%esi
    leaq runtime_state+16(%rip),%rdx
    movl $8,%ecx
    leaq paging_config_request(%rip),%r8
    movl $40,%r9d
paging_config_call_site:
    call native_disk_init_paging_config
paging_config_call_return:
    testq %rax,%rax
    jne fatal_status
paging_config_guard_return:
    /* No actor may use the changed low or high aliases until publication
     * and CR3 reload finish. Active code, stacks and roots remain below6MiB;
     * the diagnostic trap path uses only those unaffected identity aliases.
     * Devices and user code have not started. HIA owns all published entries. */
    /* HIA owns the counter and status, borrowing the original request and
     * table views from startup storage that ends before the live stack. */
paging_arguments_site:
    leaq boot_request(%rip),%rdi
    movl $184240,%esi
    leaq paging_receipt(%rip),%rdx
    movl $32,%ecx
paging_call_site:
    call native_disk_init_paging_start
paging_call_return:
    testq %rax,%rax
    jne fatal_status
paging_cr3_reload_site:
    /* The fixed bootstrap owns the exact root below6MiB without PCID or
     * no-flush flags. HIA owns CR3 then PIC sequencing and both adjacent
     * observation records; the original terminals retain all privileges. */
paging_activate_arguments_site:
    leaq paging_reload_state(%rip),%rdi
    movl $32,%esi
    leaq pml4(%rip),%rdx
    leaq pml4(%rip),%rcx
    movl $32,%r8d
paging_activate_call_site:
    call native_disk_init_paging_activate
paging_activate_call_return:
    testq %rax,%rax
    jne fatal_status
paging_activate_guard_return:
paging_cr3_reload_return:
device_context_initialize_site:
device_prepare_arguments_site:
    /* Existing admitted RAM only; HIA owns device zeroing and the handoff. */
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
    movl $CTX,%edx
    movl $256,%ecx
device_prepare_call_site:
    call native_disk_init_device_prepare
device_prepare_call_return:
    testq %rax,%rax
    jne fatal_status
device_prepare_guard_return:
device_context_initialize_return:
snapshot_arguments_site:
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
snapshot_guard_return:
import_prepare_arguments_site:
    /* Only snapshot success reaches the ordinary HIA import handoff. */
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
import_prepare_call_site:
    call native_disk_init_import_prepare
import_prepare_call_return:
    testq %rax,%rax
    jne fatal_status
import_prepare_guard_return:
import_arguments_site:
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
import_guard_return:
    /* One ordinary HIA owner sequences fetch and ELF preparation. It keeps
     * the existing providers, observations and full-width fatal diagnostic. */
exec_start_arguments_site:
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    leaq startup(%rip),%r8
    movl $66792,%r9d
exec_start_call_site:
    call native_disk_init_exec_start
exec_start_call_return:
    testl %eax,%eax
    jne exec_start_refusal
exec_start_guard_return:
    /* HIA owns phase/count, bounded envelope sizing, and all three summary
     * publications on success or refusal. Existing provider roots remain. */
elf_pages_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    leaq startup(%rip),%rdx
    movl $66792,%ecx
    movl $USER_LOAD,%r8d
    movl $20480,%r9d
pages_call_site:
    call native_disk_init_pages_start
pages_call_return:
    testq %rax,%rax
    jne fatal_status
elf_pages_guard_return:
    /* The loader has finished using all five temporary writable aliases.
     * HIA validates their original ownership, removes them and reloads CR3
     * before publishing success. User mappings and physical owners remain. */
loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
    leaq loader_alias_retire_state(%rip),%rcx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire_start
loader_alias_retire_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
    /* Use the existing phase slot after loader-alias retirement succeeds.
     * HIA validates the original production layout before any header write. */
anon_config_arguments_site:
    leaq system_context(%rip),%rdi
    movl $65600,%esi
    leaq runtime_state+16(%rip),%rdx
    movl $8,%ecx
    leaq anon_config_request(%rip),%r8
    movl $32,%r9d
anon_config_call_site:
    call native_disk_init_anon_config
anon_config_call_return:
    testq %rax,%rax
    jne fatal_status
anon_config_guard_return:
    /* The privileged HIA coordinator owns the wrapped count and full status;
     * the original initializer still receives its exact three borrowed views. */
anon_init_arguments_site:
    leaq system_context(%rip),%rdi
    movl $65600,%esi
    leaq anon_init_state(%rip),%rdx
    movl $16,%ecx
anon_init_call_site:
    call native_disk_init_anon_start
anon_init_call_return:
    testq %rax,%rax
    jne fatal_status
anon_init_guard_return:
    /* The HIA coordinator owns phase/count publication, the unchanged stack
     * provider, and success-only initial RSP publication. No outer pre-clear. */
stack_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    leaq startup(%rip),%rdx
    movl $88,%ecx
    movq user_memory_work+128(%rip),%r8
    movl $4096,%r9d
stack_call_site:
    call native_disk_init_stack_start
stack_call_return:
    testq %rax,%rax
    jne fatal_status
stack_guard_return:
    /* HIA owns invocation count and status publication around the original
     * context constructor. Its late aggregate starts after all active stacks. */
user_context_arguments_site:
    leaq user_context_request(%rip),%rdi
    movl $80,%esi
    leaq user_context(%rip),%rdx
    movl $1280,%ecx
user_context_call_site:
    call native_disk_init_context_start
user_context_call_return:
    testq %rax,%rax
    jne fatal_status
user_context_guard_return:
syscall_start_arguments_site:
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_callback(%rip),%rsi
    leaq syscall_top(%rip),%rdx
    leaq gdt(%rip),%rcx
    leaq native_syscall_capture(%rip),%r8
syscall_start_call_site:
    call native_disk_init_syscall_start
syscall_start_call_return:
    testq %rax,%rax
    jne fatal_status
syscall_start_guard_return:
    /* IF remains clear until native user entry restores its admitted frame. */
timer_activate_arguments_site:
    leaq timer_start_state(%rip),%rdi
    movl $16,%esi
    leaq irq_state(%rip),%rdx
    leaq gs_descriptor(%rip),%rcx
    leaq irq_top(%rip),%r8
timer_activate_call_site:
    call native_disk_init_timer_activate
timer_activate_call_return:
    testq %rax,%rax
    jne fatal_status
timer_activate_guard_return:
    /* HIA publishes phase 11 and the complete wrapped entry count. */
user_entry_begin_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    xorl %edx,%edx
user_entry_begin_call_site:
    call native_disk_init_user_entry_state
user_entry_begin_call_return:
    testq %rax,%rax
    jne fatal_status
user_entry_begin_guard_return:
initial_task_identity_boot_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    leaq system_context+79280(%rip),%rdx
    movl $32,%ecx
    leaq initial_task_identity_owner(%rip),%r8
    movl $256,%r9d
initial_task_identity_boot_call_site:
    call native_initial_task_identity_boot_v1
initial_task_identity_boot_call_return:
    testq %rax,%rax
    jne fatal_status
initial_task_identity_boot_guard_return:
initial_task_identity_original_frame_site:
    leaq initial_frame(%rip),%rdi
enter_call_site:
    call native_enter_user
enter_call_return:
    /* Unexpected terminal return retains the original fatal status one. */
user_entry_return_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    movl $1,%edx
user_entry_return_call_site:
    call native_disk_init_user_entry_state
user_entry_return_call_return:
    jmp fatal_status
exec_start_refusal:
    movq runtime_state+24(%rip),%rax
    jmp fatal_status
boot_flow_end:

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
    /* Preserve the incoming frame and current callback RSP before HIA
     * publishes the captured slot, observations, wrapped count and phase. */
callback_observe_arguments_site:
    movq %rdi,%r8
    movq %rsp,%r9
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
    leaq captured_frame(%rip),%rdx
    movl $8,%ecx
callback_observe_call_site:
    call native_disk_init_callback_observe
callback_observe_call_return:
    testq %rax,%rax
    jne fatal_status
callback_observe_guard_return:
initial_task_identity_select_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
initial_task_identity_select_call_site:
    call native_initial_task_identity_select_v1
initial_task_identity_select_call_return:
    testq %rax,%rax
    je getrusage_select_arguments_site
initial_task_identity_select_legacy_guard_return:
    cmpq $1,%rax
    jne fatal_status
initial_task_identity_select_owned_guard_return:
initial_task_identity_frame_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context+79280(%rip),%rdx
    movl $32,%ecx
    leaq initial_task_identity_owner(%rip),%r8
    movl $256,%r9d
initial_task_identity_frame_call_site:
    call native_initial_task_identity_frame_v1
initial_task_identity_frame_call_return:
    testq %rax,%rax
    jne fatal_status
initial_task_identity_frame_status_guard_return:
    jmp bridge_call_return
initial_task_identity_transport_end:
getrusage_select_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
getrusage_select_call_site:
    call native_disk_init_getrusage_nochild_select_v1
getrusage_select_call_return:
    testq %rax,%rax
    je bridge_arguments_site
getrusage_select_legacy_guard_return:
    cmpq $1,%rax
    jne fatal_status
getrusage_select_owned_guard_return:
getrusage_nochild_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context(%rip),%rdx
    movl $65600,%ecx
    leaq getrusage_nochild_context(%rip),%r8
    movl $5344,%r9d
getrusage_nochild_call_site:
    call native_disk_init_getrusage_nochild_frame_v1
getrusage_nochild_call_return:
    testq %rax,%rax
    jne fatal_status
getrusage_nochild_status_guard_return:
    jmp bridge_call_return
getrusage_nochild_transport_end:
bridge_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
bridge_call_site:
    call native_disk_init_usercopy_frame
bridge_call_return:
callback_dispatch_arguments_site:
    movq %rax,%r9
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    movq %rdi,%r8
callback_dispatch_call_site:
    call native_disk_init_callback_dispatch
callback_dispatch_call_return:
callback_dispatch_action_site:
    cmpq $16,%rax
    je process_exit
callback_dispatch_action_return:
    testq %rax,%rax
    jne fatal_status
callback_dispatch_guard_return:
callback_finish_restore_frame_site:
    /* The HIA result is status; architectural capture expects the frame. */
    movq captured_frame(%rip),%rax
callback_finish_restore_return:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
callback_finish_return_end:
/* The sole process has terminated. Native HIA has already published its
 * exit record and closed its descriptors. No user return follows this path. */
process_exit:
exit_publish_arguments_site:
    leaq process_state(%rip),%rdi
    movl $32,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
exit_publish_call_site:
    call native_disk_init_exit_publish
exit_publish_call_return:
    testq %rax,%rax
    jne fatal_status
exit_publish_guard_return:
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
    /* The original saved frame remains intact. Four temporary words extend
     * its readonly capture with CR2, CR3, CR0 and CR4 for the HIA publisher. */
    movq %cr4,%rax
    pushq %rax
    movq %cr0,%rax
    pushq %rax
    movq %cr3,%rax
    pushq %rax
    movq %cr2,%rax
    pushq %rax
fault_publish_arguments_site:
    movq %rsp,%rdi
    movl $208,%esi
    leaq fault_record(%rip),%rdx
    movl $256,%ecx
    leaq exec_fetch_context(%rip),%r8
    movl $512,%r9d
fault_publish_call_site:
    call native_disk_init_fault_publish
fault_publish_call_return:
    addq $32,%rsp
fault_publish_restore_return:
fatal_status:
    cli
stop_report_arguments_site:
    pushq %r12
    movq %rsp,%r12
    andq $-16,%rsp
    /* Native HIA publishes the original status and observes its reporter. */
    movq %rax,%r8
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
    leaq stop_report_state(%rip),%rdx
    movl $16,%ecx
stop_report_call_site:
    call native_disk_init_stop_start
stop_report_call_return:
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

.balign 8
anon_config_request:
    .quad system_context,pml4,__kernel_end,1
anon_config_request_end:
.if anon_config_request_end-anon_config_request != 32
.error "production anonymous configuration request must remain 32 bytes"
.endif

.balign 8
paging_config_request:
    .quad paging_request,pml4,user_first,__kernel_end,1
paging_config_request_end:
.if paging_config_request_end-paging_config_request != 40
.error "cold paging configuration geometry must remain 40 bytes"
.endif

.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
boot_request: .quad 0,0,__kernel_start,__kernel_end
exec_fetch_context:
runtime_state:
    .ascii "HDKINIT1"
    .quad 1
    .fill 30,8,0
exec_fetch_work: .fill 256,1,0
exec_fetch_context_end:
.set file_stat,exec_fetch_context+416
.if exec_fetch_work-exec_fetch_context != 256
.error "runtime observations must precede private exec-fetch work"
.endif
.if exec_fetch_context_end-exec_fetch_context != 512
.error "exec-fetch composite must remain 512 bytes"
.endif
.balign 4096
system_context:
anon_context:
    /* The production HIA configuration owner publishes these 32 words. */
    .fill 32,8,0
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
paging_request: .fill 64,1,0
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
descriptor_state: .skip 16
descriptor_tables_observation_end:
.if descriptor_state-idt != 4200
.error "descriptor observations must follow the original IDT/TSS root"
.endif
.if descriptor_tables_observation_end-idt != 4216
.error "descriptor table and observation authority must remain 4216 bytes"
.endif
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
.balign 16
startup:
load_reply: .skip 32
stack_request: .skip 40
stack_receipt: .skip 16
startup_end:
load_scratch: .skip 64
exec_prepare_startup_end:
.if load_scratch-startup != 88
.error "ELF preparation must preserve the original 88-byte startup prefix"
.endif
.if exec_prepare_startup_end-startup != 152
.error "ELF preparation aggregate must remain 152 bytes"
.endif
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
/* Keep the former observation slot and every subsequent address. */
descriptor_state_reserved: .skip 16
elf_pages_state: .skip 16
activation_state: .skip 32
user_context_state: .skip 16
.balign 16
irq_state: .skip 256
timer_start_state: .skip 16
pmm_init_state: .skip 16
user_memory_claim_state: .skip 16
memory_start_counters_end:
.if user_memory_claim_state - pmm_init_state != 16
.error "memory-start observation records must remain adjacent"
.endif
.if memory_start_counters_end - pmm_init_state != 32
.error "memory-start observation root must remain 32 bytes"
.endif
loader_alias_retire_state: .skip 16
loader_alias_retire_receipt: .skip 64
anon_init_state: .skip 16
.balign 16
elf_envelope: .skip 40
elf_file: .skip ELF_MAX
exec_start_late_end:
/* Cross-alignment offsets are proved from actual final ELF symbols by
 * exec_start_physical_views in the mandatory runtime build verifier. */
.section .note.GNU-stack,"",@progbits

/* Dedicated supervisor workspace beyond every retained runtime105 resource. */
.section .bss,"aw",@nobits
.balign 4096
getrusage_nochild_pages:
getrusage_nochild_context:
    .skip 5344
getrusage_nochild_context_end:
    .skip 2848
getrusage_nochild_pages_end:
.if getrusage_nochild_context_end-getrusage_nochild_context != 5344
.error "getrusage scratch must be exactly 5344 bytes"
.endif
.if getrusage_nochild_pages_end-getrusage_nochild_pages != 8192
.error "getrusage scratch must own exactly two pages"
.endif

/* A new supervisor page after both retained no-child getrusage pages. */
.section .bss,"aw",@nobits
.balign 4096
initial_task_identity_page:
initial_task_identity_owner:
    .skip 256
initial_task_identity_owner_end:
    .skip 3840
initial_task_identity_page_end:
.if initial_task_identity_owner_end-initial_task_identity_owner != 256
.error "initial identity owner must be exactly 256 bytes"
.endif
.if initial_task_identity_page_end-initial_task_identity_page != 4096
.error "initial identity must own exactly one separate page"
.endif
