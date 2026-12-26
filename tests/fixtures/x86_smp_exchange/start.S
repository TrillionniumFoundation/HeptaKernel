/* SPDX-License-Identifier: GPL-2.0-only
 * PC/Q35 test fixture only. Fixed Multiboot and SIPI entry, two stacks,
 * no IDT or timers. HIA owns CPU admission, IPI delivery and all traffic.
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
    lea bsp_top(%rip),%rsp
    lea ap_top(%rip),%rax
    test %ebp,%ebp
    cmovne %rax,%rsp
    mov $arena,%edi
    .ifndef extent
    .set extent,4096
    .endif
    mov $extent,%esi
    mov %ebp,%edx
    .ifdef wrong_role
    xor $1,%edx
    .endif
    call f3
    test %ebp,%ebp
    jz collect
    mov %rax,ap_return(%rip)
    movl $1,returned(%rip)
park:
    cli
    hlt
    jmp park
collect:
    mov %rax,bsp_return(%rip)
    test %rax,%rax
    js dump
    mov $10000000,%ecx
wait_ap:
    pause
    cmpl $1,returned(%rip)
    je dump
    loop wait_ap
dump:
    lea arena(%rip),%rsi
    mov $4120,%ecx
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
.section .data,"aw"
.balign 4096
arena: .zero 4096
bsp_return: .quad 0
ap_return: .quad 0
returned: .quad 0
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
ram: .skip 4096
devices: .skip 4096
bsp_stack: .skip 65536
bsp_top:
ap_stack: .skip 65536
ap_top:
.section .note.GNU-stack,"",@progbits
