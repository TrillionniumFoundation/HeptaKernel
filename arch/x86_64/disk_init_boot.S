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
.set HIGH_ALIAS,0xffff800000000000
.set DISK,0x800000
.set DISK_BYTES,4194304
.set CTX,0x500000
.set DMA,0x400000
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
    movl $user_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,user_pd
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* Low identity mappings remain intact until native memory admission. */
    movl $user_first,%eax
    orl $7,%eax
    movl %eax,copy_pt
    movl $0x80000000,copy_pt+4
    movl $user_second,%eax
    orl $7,%eax
    movl %eax,copy_pt+8
    movl $0x80000000,copy_pt+12
    /* The snapshot's left guard lies at the end of this otherwise sparse
     * 6..8MiB page table. Give its page a supervisor-only identity leaf. */
    movl $0x7ff003,copy_pt+511*8
    movl $0x80000000,copy_pt+511*8+4
    movl $user_page,%eax
    orl $5,%eax
    movl %eax,user_pt
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+16
    movl $0x80000000,user_pt+20
    movl $user_data,%eax
    orl $7,%eax
    movl %eax,user_pt+32
    movl $0x80000000,user_pt+36
    movl $(user_data+4096),%eax
    orl $7,%eax
    movl %eax,user_pt+40
    movl $0x80000000,user_pt+44
    movl $(user_data+8192),%eax
    orl $7,%eax
    movl %eax,user_pt+48
    movl $0x80000000,user_pt+52
    movl $(user_data+12288),%eax
    orl $7,%eax
    movl %eax,user_pt+56
    movl $0x80000000,user_pt+60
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
    movabsq $0x00af9a000000ffff,%rax
    movq %rax,gdt+8(%rip)
    leaq trap_table(%rip),%r8
    leaq idt(%rip),%rdi
    movl $256,%ecx
1:  movq (%r8),%rax
    call write_gate
    addq $8,%r8
    addq $16,%rdi
    loop 1b
    lidt idt_ptr(%rip)
    leaq tss(%rip),%rax
    movw $103,gdt+32(%rip)
    movw %ax,gdt+34(%rip)
    shrq $16,%rax
    movb %al,gdt+36(%rip)
    movb $0x89,gdt+37(%rip)
    movb $0,gdt+38(%rip)
    movb %ah,gdt+39(%rip)
    shrq $16,%rax
    movl %eax,gdt+40(%rip)
    movl $0,gdt+44(%rip)
    leaq fault_top(%rip),%rax
    movq %rax,tss+4(%rip)
    movq %rax,tss+36(%rip)
    movw $104,tss+102(%rip)
    movw $0x20,%ax
    ltr %ax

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
    movl $0x3ff000,%ecx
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
    /* Only the admitted boot owns these aliases and fixed device resources. */
    movl $CTX,%edi
    xorl %eax,%eax
    movl $32,%ecx
    rep stosq
    leaq copy_pt(%rip),%rax
    orq $7,%rax
    movq %rax,kernel_pd+3*8(%rip)
    movq %cr3,%rax
    movq %rax,%cr3
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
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
    /* The fixed address-space owner maps exactly these two PT_LOAD ranges. */
    cmpq $64,load_reply+8(%rip)
    jne layout_refusal
    cmpq $56,load_reply+16(%rip)
    jne layout_refusal
    cmpq $2,load_reply+24(%rip)
    jne layout_refusal
    cmpw $2,elf_file+16(%rip)
    jne layout_refusal
    cmpl $1,elf_file+64(%rip)
    jne layout_refusal
    cmpl $5,elf_file+68(%rip)
    jne layout_refusal
    cmpq $0,elf_file+72(%rip)
    jne layout_refusal
    cmpq $USER_CODE,elf_file+80(%rip)
    jne layout_refusal
    cmpq $176,elf_file+96(%rip)
    jb layout_refusal
    cmpq $4096,elf_file+104(%rip)
    jne layout_refusal
    cmpl $1,elf_file+120(%rip)
    jne layout_refusal
    cmpl $6,elf_file+124(%rip)
    jne layout_refusal
    cmpq $4096,elf_file+128(%rip)
    jne layout_refusal
    cmpq $USER_DATA,elf_file+136(%rip)
    jne layout_refusal
    cmpq $USER_DATA_BYTES,elf_file+160(%rip)
    jne layout_refusal
    movq load_reply(%rip),%rax
    movq %rax,runtime_state+21*8(%rip)
    movq %rax,stack_request+8(%rip)
    movq load_reply+8(%rip),%rax
    addq $USER_CODE,%rax
    movq %rax,stack_request+16(%rip)
    movq load_reply+16(%rip),%rax
    movq %rax,stack_request+24(%rip)
    movq load_reply+24(%rip),%rax
    movq %rax,stack_request+32(%rip)
    PHASE 8
plan_pages:
    movq runtime_state+26*8(%rip),%rax
    shlq $4,%rax
    leaq load_selectors(%rip),%rdx
    addq %rax,%rdx
    movq runtime_state+26*8(%rip),%rax
    imulq $40,%rax,%rax
    leaq load_plans(%rip),%r8
    addq %rax,%r8
    leaq elf_file(%rip),%rdi
    movq runtime_state+20*8(%rip),%rsi
    movl $16,%ecx
    movl $40,%r9d
    incq runtime_state+10*8(%rip)
plan_call_site:
    call native_disk_exec_plan
plan_call_return:
    movq runtime_state+26*8(%rip),%rcx
    leaq plan_status(%rip),%rdx
    movq %rax,(%rdx,%rcx,8)
    testl %eax,%eax
    jne fatal_status
    incq runtime_state+26*8(%rip)
    cmpq $5,runtime_state+26*8(%rip)
    jb plan_pages
    movq $0,runtime_state+26*8(%rip)
fill_pages:
    movq runtime_state+26*8(%rip),%rax
    imulq $40,%rax,%rax
    leaq load_plans(%rip),%rsi
    addq %rax,%rsi
    leaq elf_envelope(%rip),%rdi
    movl $5,%ecx
    rep movsq
    movq runtime_state+26*8(%rip),%rax
    shlq $4,%rax
    leaq fill_receipts(%rip),%rdx
    addq %rax,%rdx
    movq runtime_state+26*8(%rip),%rax
    leaq page_targets(%rip),%r8
    movq (%r8,%rax,8),%r8
    leaq elf_envelope(%rip),%rdi
    movq runtime_state+20*8(%rip),%rsi
    addq $40,%rsi
    movl $16,%ecx
    movl $4096,%r9d
    incq runtime_state+11*8(%rip)
fill_call_site:
    call native_disk_exec_fill
fill_call_return:
    movq runtime_state+26*8(%rip),%rcx
    leaq fill_status(%rip),%rdx
    movq %rax,(%rdx,%rcx,8)
    testl %eax,%eax
    jne fatal_status
    incq runtime_state+26*8(%rip)
    cmpq $5,runtime_state+26*8(%rip)
    jb fill_pages
    PHASE 9
    leaq user_stack(%rip),%rdi
    xorl %eax,%eax
    movl $512,%ecx
    rep stosq
    incq runtime_state+12*8(%rip)
    leaq stack_request(%rip),%rdi
    movl $40,%esi
    leaq user_stack(%rip),%rdx
    movl $4096,%ecx
    leaq stack_receipt(%rip),%r8
    movl $16,%r9d
stack_call_site:
    call native_disk_exec_stack
stack_call_return:
    testl %eax,%eax
    jne fatal_status
    movq stack_receipt(%rip),%rax
    movq %rax,runtime_state+22*8(%rip)
    PHASE 10
    leaq syscall_callback(%rip),%rsi
    movq %rsi,gs_descriptor(%rip)
    leaq syscall_top(%rip),%rdx
    movq %rdx,gs_descriptor+8(%rip)
    leaq gs_descriptor(%rip),%rdi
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
    movq load_reply(%rip),%rax
    movq %rax,initial_frame+120(%rip)
    movq $0x43,initial_frame+128(%rip)
    movq $0x202,initial_frame+136(%rip)
    movq stack_receipt(%rip),%rax
    movq %rax,initial_frame+144(%rip)
    movq $0x3b,initial_frame+152(%rip)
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

/* Unbounded synchronous callback for one process/BSP. Negative syscall
 * results are returned unchanged; only an invalid internal frame stops boot. */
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
    movq $0,adapter_request(%rip)
    movq $0,adapter_request+8(%rip)
    call adapt_frame
    testl %eax,%eax
    jne fatal_status
    leaq saved(%rip),%rdi
    movl $128,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq bridge_context(%rip),%r8
    movl $13536,%r9d
bridge_call_site:
    call native_vfs_resident_bridge
bridge_call_return:
    movq %rax,runtime_state+14*8(%rip)
    movq %rax,adapter_request+8(%rip)
    movq $1,adapter_request(%rip)
    PHASE 13
    call adapt_frame
    testl %eax,%eax
    jne fatal_status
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
adapt_frame:
    subq $8,%rsp
    leaq adapter_request(%rip),%rdi
    movl $16,%esi
    leaq saved(%rip),%rdx
    movl $128,%ecx
    movq captured_frame(%rip),%r8
    movl $160,%r9d
adapter_call_site:
    call native_vfs_syscall_frame
adapter_call_return:
    addq $8,%rsp
    ret
write_gate:
    movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $1,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    movl $0,12(%rdi)
    ret

/* Every interrupt is a kernel-only diagnosed fail-stop. There is no DPL3
 * observation interrupt or process exit service in this bounded runtime. */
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
    leaq stop_text(%rip),%rsi
    call print_text
    movq runtime_state+2*8(%rip),%rax
    call print_hex
    leaq status_text(%rip),%rsi
    call print_text
    movq runtime_state+3*8(%rip),%rax
    call print_hex
    movb $10,%al
    outb %al,$0xe9
halt_forever:
    cli
    hlt
    jmp halt_forever
print_text:
    lodsb
    testb %al,%al
    je 1f
    outb %al,$0xe9
    jmp print_text
1:  ret
print_hex:
    movq %rax,%r8
    leaq hex_digits(%rip),%rdx
    movl $16,%ecx
1:  rolq $4,%r8
    movq %r8,%rax
    andl $15,%eax
    movb (%rdx,%rax),%al
    outb %al,$0xe9
    loop 1b
    ret

.section .rodata,"a",@progbits
stop_text: .asciz "disk-init stop phase=0x"
status_text: .asciz " status=0x"
hex_digits: .ascii "0123456789abcdef"
.balign 8
gdt_ptr: .word 71
    .quad gdt
idt_ptr: .word 4095
    .quad idt
trap_table:
.altmacro
.macro TRAP_POINTER number
    .quad trap_\number
.endm
.set vector_id,0
.rept 256
    TRAP_POINTER %vector_id
    .set vector_id,vector_id+1
.endr
.noaltmacro
.balign 8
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
.balign 8
load_selectors: .quad 0,0,1,0,1,1,1,2,1,3
page_targets: .quad user_page,user_data,user_data+4096,user_data+8192,user_data+12288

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
stack_request: .quad USER_STACK,0,USER_CODE+64,56,2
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
.if state-bridge_context != 4512
.error "resident canonical state offset must remain4512"
.endif
.if bridge_context_end-bridge_context != 13536
.error "resident bridge owns exactly13536 bytes"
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
user_page: .skip 4096
user_data: .skip USER_DATA_BYTES
user_stack: .skip 4096
user_first: .skip 4096
user_second: .skip 4096
boot_work: .skip 16384
.balign 16
tss: .skip 104
.balign 16
.global boot_stack,boot_top,syscall_stack,syscall_top
boot_stack: .skip 262144
boot_top:
fault_stack: .skip 16384
fault_top:
syscall_stack: .skip 262144
syscall_top:
.balign 16
gs_descriptor: .skip 16
saved: .skip 128
adapter_request: .skip 16
captured_frame: .skip 8
.balign 16
initial_frame: .skip 160
fault_record: .skip 256
file_stat: .skip 48
load_reply: .skip 32
load_scratch: .skip 64
load_plans: .skip 200
plan_status: .skip 40
fill_receipts: .skip 80
fill_status: .skip 40
stack_receipt: .skip 16
.balign 16
elf_envelope: .skip 40
elf_file: .skip ELF_MAX
.section .note.GNU-stack,"",@progbits
