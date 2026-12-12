/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent one-BSP observer for the unchanged native HIA CR3 owner.
 * Ordinary supervisor alias 4 MiB initially names page A. After an ordinary
 * PTE store changes it to page B, only the native owner may invalidate it.
 * This fixture supplies its own boot tables; it is not the disk-init image.
 */
#ifndef RELOAD_CASE
#define RELOAD_CASE 0
#endif

.set ALIAS,0x400000
.set OLD_VALUE,0x1122334455667788
.set NEW_VALUE,0xa1b2c3d4e5f60718
#if RELOAD_CASE == 1
.set EXPECTED_STATUS,16
#elif RELOAD_CASE == 2 || RELOAD_CASE == 3
.set EXPECTED_STATUS,9
#elif RELOAD_CASE >= 4
.set EXPECTED_STATUS,6
#else
.set EXPECTED_STATUS,0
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
    movl $__bss_start,%edi
    movl $__bss_end,%ecx
    subl %edi,%ecx
    shrl $2,%ecx
    xorl %eax,%eax
    rep stosl
    movl $stack_top,%esp
    lgdt gdt_pointer
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $0x83,pd
    movl $alias_pt,%eax
    orl $3,%eax
    movl %eax,pd+16
    movl $page_a,%eax
    orl $3,%eax
    movl %eax,alias_pt
    movl $0x20,%eax
    movl %eax,%cr4
    movl $pml4,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x100,%eax
    wrmsr
    movl %cr0,%eax
    orl $0x80010000,%eax
    movl %eax,%cr0
    ljmp $8,$long_mode

.code64
long_mode:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    /* Mask the PIC before the bounded IF-enabled admission case. */
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    movq $1,phase(%rip)
    movq %cr3,%rax
    movq %rax,before_root(%rip)
    leaq pml4(%rip),%rcx
    cmpq %rcx,%rax
    jne failed
    movq $2,phase(%rip)
    movl $ALIAS,%edx
    movq (%rdx),%rax
    movq %rax,primed(%rip)
    movabsq $OLD_VALUE,%rcx
    cmpq %rcx,%rax
    jne failed
    /* This is an ordinary page-table store, without any implicit flush. */
    leaq page_b(%rip),%rax
    orq $3,%rax
    movq %rax,alias_pt(%rip)
    movq $3,phase(%rip)
    movq (%rdx),%rax
    movq %rax,stale(%rip)
    cmpq %rcx,%rax
    jne failed
    leaq pml4(%rip),%rdi
    movq %rdi,%rsi
    movl $32,%edx
#if RELOAD_CASE == 1
    sti
#elif RELOAD_CASE == 2
    addq $4096,%rdi
#elif RELOAD_CASE == 3
    orq $8,%rdi
#elif RELOAD_CASE == 4
    xorl %esi,%esi
#elif RELOAD_CASE == 5
    orq $1,%rsi
#elif RELOAD_CASE == 6
    movl $31,%edx
#elif RELOAD_CASE == 7
    movl $53,%edx
#elif RELOAD_CASE == 8
    movabsq $0x10000000000000,%rsi
#endif
.global native_call_site,native_call_return
native_call_site:
    call native_cr3_switch
native_call_return:
    movq %rax,native_status(%rip)
    pushfq
    popq %rax
    movq %rax,returned_flags(%rip)
    cli
    movq $4,phase(%rip)
    cmpq $EXPECTED_STATUS,native_status(%rip)
    jne failed
    movq $5,phase(%rip)
    andl $512,%eax
#if RELOAD_CASE == 1
    cmpl $512,%eax
#else
    testl %eax,%eax
#endif
    jne failed
    movq $6,phase(%rip)
    movq %cr3,%rax
    movq %rax,after_root(%rip)
    cmpq before_root(%rip),%rax
    jne failed
    movq $7,phase(%rip)
    movl $ALIAS,%edx
    movq (%rdx),%rax
    movq %rax,final_value(%rip)
#if RELOAD_CASE == 0
    movabsq $NEW_VALUE,%rcx
#else
    movabsq $OLD_VALUE,%rcx
#endif
    cmpq %rcx,%rax
    jne failed
    movq $8,phase(%rip)
    jmp report
failed:
    cli
    movq $1,result(%rip)
report:
    leaq heading(%rip),%rsi
    call puts
    leaq record(%rip),%r12
    movl $9,%r13d
1:  movq (%r12),%rax
    call hex64
    movb $' ',%al
    outb %al,$0xe9
    addq $8,%r12
    decl %r13d
    jnz 1b
    movb $10,%al
    outb %al,$0xe9
    movl $49,%eax
    cmpq $0,result(%rip)
    je 2f
    movl $63,%eax
2:  outl %eax,$0xf4
3:  cli
    hlt
    jmp 3b
puts:
    lodsb
    testb %al,%al
    je 1f
    outb %al,$0xe9
    jmp puts
1:  ret
hex64:
    movq %rax,%r8
    movl $16,%ecx
    leaq digits(%rip),%r9
1:  rolq $4,%r8
    movq %r8,%rax
    andl $15,%eax
    movb (%r9,%rax),%al
    outb %al,$0xe9
    loop 1b
    ret

.section .rodata,"a",@progbits
.balign 16
gdt:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff
gdt_pointer:
    .word 23
    .quad gdt
heading: .asciz "HIA-CR3-RELOAD "
digits: .ascii "0123456789abcdef"

.section .data,"aw",@progbits
.balign 4096
page_a: .quad OLD_VALUE
.skip 4088
page_b: .quad NEW_VALUE
.skip 4088

.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
alias_pt: .skip 4096
.balign 16
record:
result: .skip 8
native_status: .skip 8
before_root: .skip 8
after_root: .skip 8
primed: .skip 8
stale: .skip 8
final_value: .skip 8
returned_flags: .skip 8
phase: .skip 8
.balign 16
stack: .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
