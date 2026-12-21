/* SPDX-License-Identifier: GPL-2.0-only
 * Independent hardware observer for the exact native coordinator object.
 * Bootstrap, observations and CPL3 roundtrip below are test-only transport.
 */
#ifndef CASE
#define CASE 0
#endif
.set USER_CODE,0x40000000
.set USER_STACK_TOP,0x40002000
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
    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    andl $~4,%eax
    movl %eax,pml4+256*8
    movl $kernel_pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $user_pd,%eax
    orl $7,%eax
    movl %eax,pdpt+8
    movl $user_pt,%eax
    orl $7,%eax
    movl %eax,user_pd
    movl $user_code,%eax
    orl $5,%eax
    movl %eax,user_pt
    movl $user_stack,%eax
    orl $7,%eax
    movl %eax,user_pt+8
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
    call serial_init
#if CASE == 3
    movl $0xc0000081,%ecx
    movl $1,%eax
    xorl %edx,%edx
    wrmsr
#endif
#if CASE == 5
    movl $0xc0000102,%ecx
    movl $0x333,%eax
    xorl %edx,%edx
    wrmsr
#endif
    leaq gs_descriptor(%rip),%rdi
    leaq syscall_target(%rip),%rsi
    leaq syscall_top(%rip),%rdx
    leaq gdt(%rip),%rcx
    leaq syscall_target(%rip),%r8
#if CASE == 1
    incq %rsi
#endif
#if CASE == 2
    incq %rcx
#endif
#if CASE == 4
    xorq %r8,%r8
#endif
coordinator_call:
    call native_disk_init_syscall_start
coordinator_return:
    movq %rax,observations(%rip)
    leaq observations+8(%rip),%rdi
    movl $0xc0000101,%ecx
    call save_msr
    movl $0xc0000102,%ecx
    call save_msr
    movl $0xc0000081,%ecx
    call save_msr
    movl $0xc0000084,%ecx
    call save_msr
    movl $0xc0000082,%ecx
    call save_msr
    movl $0xc0000080,%ecx
    call save_msr
    leaq prefix(%rip),%rsi
    call puts
    movl $CASE,%eax
    call hex64
    movb $32,%al
    call putc
    leaq observations(%rip),%r13
    movl $7,%r14d
snapshot_loop:
    movq (%r13),%rax
    call hex64
    movb $32,%al
    call putc
    addq $8,%r13
    decq %r14
    jne snapshot_loop
    movb $10,%al
    call putc
#if CASE == 0
    cmpq $0,observations(%rip)
    jne fail
    /* Only the dedicated RX user page and RW user stack have user leaves. */
    pushq $0x3b
    pushq $USER_STACK_TOP
    pushq $2
    pushq $0x43
    pushq $USER_CODE
    iretq
#else
    leaq refusal_pass(%rip),%rsi
    call puts
    jmp pass
#endif
save_msr:
    rdmsr
    shlq $32,%rdx
    orq %rdx,%rax
    movq %rax,(%rdi)
    addq $8,%rdi
    ret
syscall_target:
    swapgs
    movq %rsp,%r12
    movq %gs:8,%rsp
    incq user_calls(%rip)
    cmpq $0xabc,%rax
    jne second_call
    cmpq $1,user_calls(%rip)
    jne fail
    movq $0x1234,%rax
    movq %r12,%rsp
    swapgs
    sysretq
second_call:
    cmpq $0xdef,%rax
    jne fail
    cmpq $2,user_calls(%rip)
    jne fail
    cmpq $USER_STACK_TOP,%r12
    jne fail
    leaq user_pass(%rip),%rsi
    call puts
    movq user_calls(%rip),%rax
    call hex64
    movb $10,%al
    call putc
pass:
    movl $0x10,%eax
    movl $0xf4,%edx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
fail:
    leaq failure(%rip),%rsi
    call puts
    movl $0x11,%eax
    movl $0xf4,%edx
    outl %eax,%dx
    jmp pass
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
.section .text.user,"ax",@progbits
.balign 4096
user_code:
    movl $0xabc,%eax
    syscall
    cmpq $0x1234,%rax
    jne user_bad
    movl $0xdef,%eax
    syscall
user_bad:
    movl $0xbad,%eax
    syscall
    ud2
.skip 4096-(.-user_code)
.section .rodata,"a",@progbits
gdt_ptr: .word 71
    .quad gdt
prefix: .asciz "HIA SYSCALL START "
refusal_pass: .asciz "HIA SYSCALL START REFUSAL RETURN\n"
user_pass: .asciz "HIA SYSCALL START CPL3 RETURNS "
failure: .asciz "HIA SYSCALL START FIXTURE FAIL\n"
digits: .ascii "0123456789abcdef"
.section .data,"aw",@progbits
.balign 16
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
gs_descriptor: .quad syscall_target,syscall_top,0,0
observations: .fill 7,8,0
user_calls: .quad 0
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
user_pd: .skip 4096
user_pt: .skip 4096
user_stack: .skip 4096
.balign 16
boot_stack: .skip 65536
boot_top:
syscall_stack: .skip 262144
syscall_top:
.section .note.GNU-stack,"",@progbits
