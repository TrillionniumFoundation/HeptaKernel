/* SPDX-License-Identifier: GPL-2.0-only
 * Independent fixture transport for the exact native coordinator.
 * All roots and six synthetic physical frames are explicit ELF LOAD storage.
 * This is not an allocator/ELF-loader receipt or default-runtime qualification.
 */
#ifndef CASE
#define CASE 0
#endif
.section .multiboot,"a",@progbits
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    lgdt gdt_ptr
    ljmp $8,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $boot_top,%esp
    /* Mask both legacy PICs before the bounded IF-refusal fixture. */
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movl $retire_tables,%esi
    movl $alternate_root,%edi
    movl $1024,%ecx
    rep movsl
    movl $0x20,%eax
    movl %eax,%cr4
#if CASE == 4
    movl $alternate_root,%eax
#else
    movl $retire_tables,%eax
#endif
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x900,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
.code64
.macro CPU_BODY destination
    movq %cr0,%rax
    movq %rax,\destination+8(%rip)
    movq %cr3,%rax
    movq %rax,\destination+16(%rip)
    movq %cr4,%rax
    movq %rax,\destination+24(%rip)
    movl $0xc0000080,%ecx
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,\destination+32(%rip)
.endm
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq boot_top(%rip),%rsp
    call serial_init
    leaq before_roots(%rip),%rdi
    call snapshot_roots
#if CASE == 6
    sti
#endif
    CPU_BODY before_cpu
    pushfq
    popq before_cpu(%rip)
    movq %rsp,before_rsp(%rip)
.global coordinator_transport,coordinator_call,coordinator_return
coordinator_transport:
#if CASE == 2
    movabsq $retire_request+1,%rdi
#else
    movabsq $retire_request,%rdi
#endif
    movabsq $retire_tables,%rsi
    movabsq $retire_receipt,%rdx
#if CASE == 7
    movabsq $0xfffffffffffffff8,%rcx
#elif CASE == 8
    movabsq $retire_receipt,%rcx
#else
    movabsq $retire_state,%rcx
#endif
    movq %rdi,actual_arguments(%rip)
    movq %rsi,actual_arguments+8(%rip)
    movq %rdx,actual_arguments+16(%rip)
    movq %rcx,actual_arguments+24(%rip)
coordinator_call:
    call native_disk_init_loader_alias_retire_start
coordinator_return:
    movq %rax,actual_return(%rip)
    pushfq
    popq after_cpu(%rip)
    CPU_BODY after_cpu
    movq %rsp,after_rsp(%rip)
    cli
    leaq after_roots(%rip),%rdi
    call snapshot_roots

    leaq prefix(%rip),%rsi
    call puts
    movl $CASE,%eax
    call hex_line
    leaq label_arguments(%rip),%rsi
    leaq actual_arguments(%rip),%r13
    movl $4,%r14d
    call emit_words
    leaq label_before_cpu(%rip),%rsi
    leaq before_cpu(%rip),%r13
    movl $5,%r14d
    call emit_words
    leaq label_after_cpu(%rip),%rsi
    leaq after_cpu(%rip),%r13
    movl $5,%r14d
    call emit_words
    leaq label_rsp(%rip),%rsi
    leaq before_rsp(%rip),%r13
    movl $2,%r14d
    call emit_words
    leaq label_return(%rip),%rsi
    leaq actual_return(%rip),%r13
    movl $1,%r14d
    call emit_words
    leaq label_before(%rip),%rsi
    leaq before_roots(%rip),%r13
    movl $3122,%r14d
    call emit_words
    leaq label_after(%rip),%rsi
    leaq after_roots(%rip),%r13
    movl $3122,%r14d
    call emit_words
    leaq done(%rip),%rsi
    call puts
    movl $0x10,%eax
    movl $0xf4,%edx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b

snapshot_roots:
    cld
    leaq retire_request(%rip),%rsi
    movl $40,%ecx
    rep movsq
    leaq retire_tables(%rip),%rsi
    movl $3072,%ecx
    rep movsq
    leaq retire_receipt(%rip),%rsi
    movl $8,%ecx
    rep movsq
    leaq retire_state(%rip),%rsi
    movl $2,%ecx
    rep movsq
    ret
emit_words:
    call puts
1:  movq (%r13),%rax
    call hex_line
    addq $8,%r13
    decq %r14
    jne 1b
    ret
hex_line:
    call hex64
    movb $10,%al
    call putc
    ret
serial_init:
    movw $0x3f9,%dx
    xorl %eax,%eax
    outb %al,%dx
    movw $0x3fb,%dx
    movb $0x80,%al
    outb %al,%dx
    movw $0x3f8,%dx
    movb $1,%al
    outb %al,%dx
    movw $0x3f9,%dx
    xorl %eax,%eax
    outb %al,%dx
    movw $0x3fb,%dx
    movb $3,%al
    outb %al,%dx
    ret
putc:
    pushq %rax
    pushq %rdx
    movb %al,%ah
    movw $0x3fd,%dx
1:  inb %dx,%al
    testb $0x20,%al
    jz 1b
    movb %ah,%al
    movw $0x3f8,%dx
    outb %al,%dx
    popq %rdx
    popq %rax
    ret
puts:
    lodsb
    testb %al,%al
    je 1f
    call putc
    jmp puts
1:  ret
hex64:
    pushq %rbx
    pushq %rcx
    pushq %rsi
    movq %rax,%rbx
    movl $16,%ecx
    leaq digits(%rip),%rsi
1:  rolq $4,%rbx
    movq %rbx,%rax
    andl $15,%eax
    movb (%rsi,%rax),%al
    call putc
    loop 1b
    popq %rsi
    popq %rcx
    popq %rbx
    ret

.section .rodata,"a",@progbits
gdt_ptr: .word 31
    .quad gdt
prefix: .asciz "HIA LOADER ALIAS START V1\n"
label_arguments: .asciz "ARGUMENTS\n"
label_before_cpu: .asciz "BEFORE_CPU\n"
label_after_cpu: .asciz "AFTER_CPU\n"
label_rsp: .asciz "STACK\n"
label_return: .asciz "RETURN\n"
label_before: .asciz "BEFORE_ROOTS\n"
label_after: .asciz "AFTER_ROOTS\n"
done: .asciz "HIA LOADER ALIAS START DONE\n"
digits: .ascii "0123456789abcdef"

.section .request,"aw",@progbits
.global retire_request
retire_request: .incbin "request.bin"
.section .tables,"aw",@progbits
.global retire_tables
retire_tables: .incbin "tables.bin"
.section .root_data,"aw",@progbits
.global copy_window,alternate_root,retire_state,retire_receipt
.global before_roots,after_roots,before_cpu,after_cpu
.global before_rsp,after_rsp,actual_arguments,actual_return
copy_window: .skip 8192
alternate_root: .skip 4096
.skip 0x8000-(.-copy_window)
retire_state: .incbin "state.bin"
.skip 0x8100-(.-copy_window)
retire_receipt: .incbin "receipt.bin"
.balign 16
before_roots: .skip 24976
after_roots: .skip 24976
before_cpu: .skip 40
after_cpu: .skip 40
before_rsp: .quad 0
after_rsp: .quad 0
actual_arguments: .skip 32
actual_return: .quad 0
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff

.section .stack,"aw",@nobits
.balign 16
.global boot_stack,boot_top,kernel_end
boot_stack: .skip 65536
boot_top: .skip 0x40000
kernel_end:
.section .frames,"aw",@progbits
.global synthetic_frames,synthetic_frames_end
synthetic_frames:
    .fill 4096,1,0x11
    .skip 8192
    .fill 4096,1,0x22
    .skip 8192
    .fill 4096,1,0x33
    .skip 8192
    .fill 4096,1,0x44
    .skip 8192
    .fill 4096,1,0x55
    .skip 8192
    .fill 4096,1,0x66
synthetic_frames_end:
.section .note.GNU-stack,"",@progbits
