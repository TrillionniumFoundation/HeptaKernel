/* SPDX-License-Identifier: GPL-2.0-only
 * PC/Q35 test fixture only. Fixed Multiboot and SIPI entry, per-CPU stacks,
 * optional PIT tests. HIA owns interrupt setup, entry and task state.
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
    .ifdef four_workers
    mov $1,%eax
    cpuid
    shr $24,%ebx
    cmp $3,%ebx
    ja park
    mov %ebx,%ebp
    shl $16,%ebx
    lea bsp_top(%rip),%rsp
    add %rbx,%rsp
    .else
    lea bsp_top(%rip),%rsp
    lea ap_top(%rip),%rax
    test %ebp,%ebp
    cmovne %rax,%rsp
    .endif
    mov $arena,%edi
    .ifndef extent
    .ifdef four_workers
    .set extent,36864
    .else
    .set extent,4096
    .endif
    .endif
    mov $extent,%esi
    mov %ebp,%edx
    .ifdef wrong_role
    xor $1,%edx
    .endif
    .ifdef preempt_irq
    mov $irq_enter,%ecx
    mov $f10,%r8d
    lea second_start(%rip),%r9
    call f9
    mov %rax,bsp_return(%rip)
    jmp dump
second_start:
    call f11
    ud2
    .endif
    .ifdef deadline_irq
    mov $irq_enter,%ecx
    mov $f10,%r8d
    call f9
    mov %rax,bsp_return(%rip)
    jmp dump
    .endif
    .ifdef pit_timeout
    call f9
    mov %rax,bsp_return(%rip)
    jmp dump
    .endif
    .ifdef ready_set
    call f5
    .else
    call f3
    .endif
    .ifdef four_workers
    lea results(%rip),%rdi
    mov %rax,(%rdi,%rbp,8)
    test %ebp,%ebp
    jz collect
    .else
    test %ebp,%ebp
    jz collect
    mov %rax,ap_return(%rip)
    movl $1,returned(%rip)
    .endif
park:
    cli
    hlt
    jmp park
collect:
    .ifndef four_workers
    mov %rax,bsp_return(%rip)
    .endif
    test %rax,%rax
    js dump
    mov $10000000,%ecx
wait_ap:
    pause
    .ifdef four_workers
    cmpq $0,results+8(%rip)
    je .Lwaiting
    cmpq $0,results+16(%rip)
    je .Lwaiting
    cmpq $0,results+24(%rip)
    jne dump
    .else
    cmpl $1,returned(%rip)
    je dump
    .endif
.Lwaiting:
    loop wait_ap
dump:
    lea arena(%rip),%rsi
    .ifdef four_workers
    mov $36896,%ecx
    .else
    mov $4120,%ecx
    .endif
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
.ifdef four_workers
arena: .zero 36864
results: .zero 32
.else
arena: .zero 4096
bsp_return: .quad 0
ap_return: .quad 0
returned: .quad 0
.endif
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
ram: .skip 4096
devices: .skip 4096
bsp_stack: .skip 65536
bsp_top:
ap_stack:
.ifdef four_workers
    .skip 196608
.else
    .skip 65536
.endif
ap_top:
.section .note.GNU-stack,"",@progbits
