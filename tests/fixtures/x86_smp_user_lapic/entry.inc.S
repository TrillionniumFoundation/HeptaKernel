/* SPDX-License-Identifier: GPL-2.0-only
 * Test-only continuation of x86_smp_cooperative/start.S. Bootstrap private
 * mappings and descriptors. Switching and IRQ dispatch are HIA operations.
 */
    mov $arena,%edi
    mov $36864,%esi
    mov %ebp,%edx
    call admit_cpu
    lea results(%rip),%rdi
    mov %rax,(%rdi,%rbp,8)
    lea 1(%rbp),%rcx
    cmp %rcx,%rax
    jne failed
    test %ebp,%ebp
    jz coordinator
    cmp $3,%ebp
    je observer
    mov $ap1,%r12d
    cmp $1,%ebp
    je private_tables
    mov $ap2,%r12d

/* Within each AP region, the writable leaves are distinct for each
 * task. Only the supervisor identity region and read-only code page
 * are shared across all four roots. */
.macro root root_offset,pdpt_offset,pd_offset,pt_offset,data_offset,stack_offset
    lea \pdpt_offset+7(%r12),%rax
    mov %rax,\root_offset(%r12)
    movq $(ram+3),\pdpt_offset(%r12)
    lea \pd_offset+7(%r12),%rax
    mov %rax,\pdpt_offset+8(%r12)
    movq $(devices+3),\pdpt_offset+24(%r12)
    lea \pt_offset+7(%r12),%rax
    mov %rax,\pd_offset(%r12)
    movq $(user_page+5),\pt_offset(%r12)
    lea \data_offset+7(%r12),%rax
    bts $63,%rax
    mov %rax,\pt_offset+8(%r12)
    lea \stack_offset+7(%r12),%rax
    bts $63,%rax
    mov %rax,\pt_offset+16(%r12)
.endm
private_tables:
    root 0x1000,0x15000,0x17000,0x19000,0x1b000,0x1d000
    root 0x2000,0x16000,0x18000,0x1a000,0x1c000,0x1e000
    lea 0x1000(%r12),%rax
    mov %rax,%cr3
    lea gdt_template(%rip),%rsi
    lea 0x14200(%r12),%rdi
    mov $11,%ecx
    rep movsq
    lea 0x14100(%r12),%rax
    movw $103,0x14220(%r12)
    mov %ax,0x14222(%r12)
    shr $16,%rax
    mov %al,0x14224(%r12)
    movb $0x89,0x14225(%r12)
    shr $8,%eax
    mov %al,0x14227(%r12)
    lea 0x14000(%r12),%rax
    mov %rax,0x14104(%r12)
    movw $104,0x14166(%r12)
    lea 0x14200(%r12),%rax
    movw $87,0x14270(%r12)
    mov %rax,0x14272(%r12)
    lgdt 0x14270(%r12)
    mov $0x20,%ax
    ltr %ax
    movabs $0xfeedcafe11223344,%rax
    mov %rax,0x3ff8(%r12)
    mov %rax,0x14000(%r12)
    lea 0x1f000(%r12),%rdi
    movw $4095,0x14280(%r12)
    mov %rdi,0x14282(%r12)
    lea failed(%rip),%rax
    mov $256,%ecx
1:  call write_gate
    add $16,%rdi
    loop 1b
    lea handler_ud(%rip),%rax
    lea 0x1f060(%r12),%rdi
    call write_gate
    lea native_irq_user(%rip),%rax
    mov %ebp,%edi
    shl $4,%edi
    lea 0x1f300(%r12,%rdi),%rdi
    call write_gate
    lidt 0x14280(%r12)
    call synchronize
    mov %r12,%rdi
    mov $4096,%esi
    lea 0x1000(%r12),%rdx
    lea 0x2000(%r12),%rcx
    lea 0x13f60(%r12),%r9
.if variant == 1
    dec %esi
.elseif variant == 2
    mov %rdx,%rcx
.elseif variant == 3
    xor $0x20000,%r9
.endif
    lea callbacks(%rip),%rax
    mov -8(%rax,%rbp,8),%r8
.if variant == 4
    mov $3,%ecx
    sub %ebp,%ecx
    mov -8(%rax,%rcx,8),%r8
.endif
    lea startups(%rip),%rax
    call *-8(%rax,%rbp,8)
.if variant == 0
    lea 512(%r12),%rcx
    cmp %rcx,%rax
    jne failed
    mov %rax,%rdi
    call native_enter_user
    jmp failed
.else
    cmp $-19,%rax
    jne failed
    lea results+32(%rip),%rdi
    mov %rax,(%rdi,%rbp,8)
    jmp park
.endif
write_gate:
    mov %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    mov %rax,%rdx
    shr $16,%rdx
    mov %dx,6(%rdi)
    shr $16,%rdx
    mov %edx,8(%rdi)
    movl $0,12(%rdi)
    ret
synchronize:
    sub $8,%rsp
    mov $arena,%edi
    mov %ebp,%esi
    mov $1,%edx
    call rendezvous
    add $8,%rsp
    cmp $1,%rax
    jne failed
    ret
observer:
    call synchronize
    jmp park
coordinator:
    mov $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    call synchronize
    mov $100000000,%ecx
1:  pause
    cmpq $0,results+40(%rip)
    je 2f
    cmpq $0,results+48(%rip)
    jne report
2:  loop 1b
failed:
    mov $0x13,%eax
    outl %eax,$0xf4
park:
    cli
    hlt
    jmp park
handler_ud:
    push %rax
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %rbp
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    cld
    cmpq $0x43,128(%rsp)
    jne failed
    mov $1,%eax
    cpuid
    shr $24,%ebx
    cmp $1,%ebx
    jb failed
    cmp $2,%ebx
    ja failed
    lea -0x13f60(%rsp),%r12
    mov %cr3,%rax
    mov %rax,0x14008(%r12)
    lea results+32(%rip),%rdi
    mov $1,%eax
    xchg %rax,(%rdi,%rbx,8)
    jmp park

.macro emit ptr,size
    lea \ptr(%rip),%rsi
    mov $\size,%ecx
    rep outsb
.endm
.macro capture ptr
    emit \ptr,4096
.if variant == 0
    emit \ptr+0x1b000,32
    emit \ptr+0x1c000,32
    emit \ptr+0x1dff0,16
    emit \ptr+0x1eff0,16
    emit \ptr+0x3ff8,8
    emit \ptr+0x14000,8
    emit \ptr+0x13f60,160
    emit \ptr+0x14008,8
    emit \ptr+0x1000,8
    emit \ptr+0x15000,32
    emit \ptr+0x17000,8
    emit \ptr+0x19000,32
    emit \ptr+0x2000,8
    emit \ptr+0x16000,32
    emit \ptr+0x18000,8
    emit \ptr+0x1a000,32
    emit \ptr+0x14104,8
    emit \ptr+0x14272,8
    emit \ptr+0x14282,8
.endif
.endm
report:
    mov $0xe9,%edx
    emit arena,36864
    emit results,64
    capture ap1
    capture ap2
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
/* Keep both callback addresses fixed for every refusal image. */
.org 0x800
.section .rodata,"a"
.balign 8
startups: .quad ap1_f9,ap2_f9
callbacks: .quad ap1_f10,ap2_f10
gdt_template:
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
    .quad 0x40cff2003ff8ffff,0x00cf92000000ffff
.section .fixed,"aw",@nobits
.balign 4096
arena: .skip 36864
results: .skip 64
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
ram: .skip 4096
devices: .skip 4096
controllers_low: .skip 65536
bsp_top:
    .skip 196608
.section .regions,"aw",@nobits
ap1: .skip 0x20000
ap2: .skip 0x20000
.section .note.GNU-stack,"",@progbits
