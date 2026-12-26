/* SPDX-License-Identifier: GPL-2.0-only
 * Single-BSP subset of ../x86_smp_exchange/start.S. Only establish the
 * existing 64-bit fixture environment and transport a fixed byte range.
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
    mov $(pdpt+3),%eax
    mov %eax,pml4
    mov $(ram+3),%eax
    mov %eax,pdpt
    movl $0x83,ram
    movl $0x200083,ram+8
    movl $0x400083,ram+16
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
.code64
enter64:
    mov $16,%eax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    lea bsp_top(%rip),%rsp
    call guest
.global report
report:
    lea capture(%rip),%rsi
    mov $capture_bytes,%ecx
    mov $0xe9,%edx
    rep outsb
    mov $16,%eax
    outl %eax,$0xf4
park:
    hlt
    jmp park
.balign 8
gdt:
    .quad 0,0xcf9a000000ffff,0xcf92000000ffff,0xaf9a000000ffff
gdt_end:
gdt_pointer:
    .word (gdt_end-gdt-1)
    .long gdt
.section .data,"aw"
.balign 8
.global scenario
scenario: .quad variant
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
ram: .skip 4096
.global bsp_stack, bsp_top
bsp_stack: .skip 65536
bsp_top:
.section .note.GNU-stack,"",@progbits
