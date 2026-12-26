/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed four-CPU bootstrap from ../x86_smp_exchange/start.S. The HIA
 * admission routine starts the APs. Controller stacks are 64 KiB apart.
 */
.section .multiboot,"a"
.long 0x1badb002,3,-(0x1badb002+3)
.section .text.boot,"ax"
.code32
.global _start
_start:
    cli
    cld
    lgdt gdt_pointer
    xor %ebp,%ebp
    ljmp $8,$protected
protected:
    mov $16,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    test %ebp,%ebp
    jnz paging
    mov $stub,%esi
    mov $0x8000,%edi
    mov $(stub_end-stub),%ecx
    rep movsb
    mov $(pdpt+3),%eax
    mov %eax,pml4
    mov $(ram+3),%eax
    mov %eax,pdpt
    mov $(devices+3),%eax
    mov %eax,pdpt+24
    movl $0x83,ram
    movl $0x200083,ram+8
    movl $0x400083,ram+16
    movl $0xfee0009b,devices+503*8
paging:
    mov %cr4,%eax
    or $0x20,%eax
    mov %eax,%cr4
    mov $pml4,%eax
    mov %eax,%cr3
    mov $0xc0000080,%ecx
    rdmsr
    or $0x100,%eax
    wrmsr
    mov %cr0,%eax
    or $0x80010000,%eax
    mov %eax,%cr0
    ljmp $24,$enter64
.code16
stub:
    cli
    cld
    lgdtl %cs:(ap_gdt_pointer-stub)
    mov %cr0,%eax
    or $1,%eax
    mov %eax,%cr0
    mov $1,%ebp
    ljmpl $8,$protected
ap_gdt_pointer:
    .word (gdt_end-gdt-1)
    .long gdt
stub_end:
.code64
enter64:
    mov $16,%eax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov $1,%eax
    cpuid
    shr $24,%ebx
    cmp $3,%ebx
    ja park
    mov %ebx,%ebp
    shl $16,%ebx
    lea bsp_top(%rip),%rsp
    add %rbx,%rsp
    lea controllers(%rip),%rax
    call *(%rax,%rbp,8)
    lea results(%rip),%rdi
    mov %rax,(%rdi,%rbp,8)
    test %ebp,%ebp
    jz collect
park:
    cli
    hlt
    jmp park
collect:
    test %rax,%rax
    js dump
    mov $10000000,%ecx
wait_ap:
    pause
    cmpq $0,results+8(%rip)
    je .Lwaiting
    cmpq $0,results+16(%rip)
    je .Lwaiting
    cmpq $0,results+24(%rip)
    jne dump
.Lwaiting:
    loop wait_ap
.global report
report:
dump:
    lea arena(%rip),%rsi
    mov $capture_bytes,%ecx
    mov $0xe9,%edx
    rep outsb
    mov $16,%eax
    outl %eax,$0xf4
    jmp park
.balign 8
gdt:
    .quad 0,0xcf9a000000ffff,0xcf92000000ffff,0xaf9a000000ffff
gdt_end:
gdt_pointer:
    .word (gdt_end-gdt-1)
    .long gdt
.section .rodata,"a"
.balign 8
controllers: .quad guest_0,guest_1,guest_2,guest_3
.global scenario
scenario: .quad variant
.section .data,"aw"
.balign 4096
.global arena
arena: .zero 36864
results: .zero 64
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
ram: .skip 4096
devices: .skip 4096
.global controllers_low
controllers_low: .skip 65536
bsp_top:
    .skip 196608
.section .note.GNU-stack,"",@progbits
