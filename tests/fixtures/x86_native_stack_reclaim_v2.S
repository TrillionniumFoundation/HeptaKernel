/* SPDX-License-Identifier: GPL-2.0-only
 * Bounded old-stack reclamation v2: independent NON-HIA boot and observer.
 * Native HIA owns claim/retire/recycle and the terminal restore/IRET.
 * One BSP, IF=0, PIC masked, no DMA/NMI and no scheduler resume roots.
 * Original v1 recycler and v5 terminal sources are unchanged.
 */
.set MB_MAGIC, 0x1badb002
.set MB_FLAGS, 3
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC, MB_FLAGS, -(MB_MAGIC + MB_FLAGS)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $control_stack_top,%esp
    xorl %eax,%eax
    movl $pml4,%edi
    movl $4096,%ecx
    rep stosl
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd0,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd3,%eax
    orl $3,%eax
    movl %eax,pdpt+3*8
    movl $pd0,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    movl $0,4(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl $0xfee0009b,pd3+503*8
    movl %cr4,%eax
    orl $0x20,%eax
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
    ljmp $0x18,$long64
fail32:
    movl $0x11,%eax
    movw $0xf4,%dx
    outl %eax,%dx
1:  hlt
    jmp 1b
.code64
.macro CHECK offset,generation,operation,result
    incq call_count(%rip)
    leaq pool+\offset(%rip),%rdi
    movabsq $\generation,%rsi
    movl $\operation,%edx
    call page_recycle
    cmpq $\result,%rax
    jne failure
.endm
.macro GENERATION offset,value
    movabsq $\value,%rax
    cmpq %rax,slab+3584+\offset(%rip)
    jne generation_failure
.endm
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq control_stack_top(%rip),%rsp
    movb $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    leaq slab(%rip),%rax
    movl $0xc0000100,%ecx
    movq %rax,%rdx
    shrq $32,%rdx
    wrmsr
    movl $0xc0000101,%ecx
    wrmsr
    leaq slab+3584(%rip),%rdi
    movl $64,%ecx
    movl $5120,%eax
    rep stosq
    leaq pool(%rip),%rdi
    movl $32768,%ecx
    movabsq $0x12345678a5a5f00d,%rax
    rep stosq
    movabsq $0x1122334455667788,%rax
    movq %rax,control_guard_low(%rip)
    movabsq $0x8877665544332211,%rax
    movq %rax,control_guard_high(%rip)
    CHECK 0,5,0,0
    CHECK 4096,5,0,0
    CHECK 8192,5,0,0
    CHECK 12288,5,0,0
    GENERATION 0,5121
    GENERATION 8,5121
    GENERATION 16,5121
    GENERATION 24,5121
    /* Initial boot transport has no cross-stack CALL or retained task frame. */
    leaq old_stack_top(%rip),%rsp
    jmp task_entry
.global task_entry,native_restore_call,old_unexpected_return,control_entry
task_entry:
    movq %rsp,observed_old_rsp(%rip)
    leaq old_stack_top(%rip),%rax
    cmpq %rax,%rsp
    jne failure
    leaq old_stack_bottom+512(%rip),%rbp
    leaq old_stack_bottom+1024(%rip),%r12
    movb $'T',%al
    outb %al,$0xe9
    /* Retirement excludes new claims; this exclusive task still owns access
     * until its nonreturning native handoff. No recycling runs on this stack. */
    CHECK 0,5,1,0
    CHECK 4096,5,1,0
    CHECK 8192,5,1,0
    CHECK 12288,5,1,0
    GENERATION 0,5633
    GENERATION 8,5633
    GENERATION 16,5633
    GENERATION 24,5633
    leaq restore_frame(%rip),%rdi
native_restore_call:
    call hia_restore_frame
old_unexpected_return:
    /* A returning provider must never reach the recycler. */
    movq $1,unexpected_return(%rip)
    movb $'U',%al
    outb %al,$0xe9
    jmp failure
control_entry:
    /* Every instruction through control_entry_stack_admitted avoids stack
     * memory, PUSH, POP, CALL and RET. Capture all incoming GPRs first. */
    movq %r15,observed_gprs+0(%rip)
    movq %r14,observed_gprs+8(%rip)
    movq %r13,observed_gprs+16(%rip)
    movq %r12,observed_gprs+24(%rip)
    movq %r11,observed_gprs+32(%rip)
    movq %r10,observed_gprs+40(%rip)
    movq %r9,observed_gprs+48(%rip)
    movq %r8,observed_gprs+56(%rip)
    movq %rbp,observed_gprs+64(%rip)
    movq %rdi,observed_gprs+72(%rip)
    movq %rsi,observed_gprs+80(%rip)
    movq %rdx,observed_gprs+88(%rip)
    movq %rcx,observed_gprs+96(%rip)
    movq %rbx,observed_gprs+104(%rip)
    movq %rax,observed_gprs+112(%rip)
    movq %rsp,observed_control_rsp(%rip)
    leaq control_stack_top(%rip),%r11
    cmpq %r11,%rsp
    jne alias_refused
    cmpq $0,observed_gprs+64(%rip)
    jne failure
    movabsq $5308689,%r11
    cmpq %r11,observed_gprs+0(%rip)
    jne failure
    movabsq $5308962,%r11
    cmpq %r11,observed_gprs+8(%rip)
    jne failure
    movabsq $5309235,%r11
    cmpq %r11,observed_gprs+16(%rip)
    jne failure
    movabsq $5309508,%r11
    cmpq %r11,observed_gprs+24(%rip)
    jne failure
    movabsq $5309781,%r11
    cmpq %r11,observed_gprs+32(%rip)
    jne failure
    movabsq $5310054,%r11
    cmpq %r11,observed_gprs+40(%rip)
    jne failure
    movabsq $5310327,%r11
    cmpq %r11,observed_gprs+48(%rip)
    jne failure
    movabsq $5310600,%r11
    cmpq %r11,observed_gprs+56(%rip)
    jne failure
    movabsq $5311146,%r11
    cmpq %r11,observed_gprs+72(%rip)
    jne failure
    movabsq $5311419,%r11
    cmpq %r11,observed_gprs+80(%rip)
    jne failure
    movabsq $5311692,%r11
    cmpq %r11,observed_gprs+88(%rip)
    jne failure
    movabsq $5311965,%r11
    cmpq %r11,observed_gprs+96(%rip)
    jne failure
    movabsq $5312238,%r11
    cmpq %r11,observed_gprs+104(%rip)
    jne failure
    movabsq $5312511,%r11
    cmpq %r11,observed_gprs+112(%rip)
    jne failure
    movw %cs,%ax
    cmpw $24,%ax
    jne failure
    movw %ss,%ax
    cmpw $16,%ax
    jne failure
.global control_entry_stack_admitted
control_entry_stack_admitted:
    pushfq
    popq %rax
    movq %rax,observed_control_flags(%rip)
    testq $0x600,%rax
    jnz failure
    /* The two old CALL records are observed as data, never restored. */
    leaq old_unexpected_return(%rip),%rax
    cmpq %rax,old_stack_top-8(%rip)
    jne failure
    movq %rax,observed_old_return(%rip)
    leaq hia_restore_private_return(%rip),%rax
    cmpq %rax,old_stack_top-RESTORE_PRIVATE_SLOT(%rip)
    jne failure
    movq %rax,observed_private_return(%rip)
    movq $1,handoff_admitted(%rip)
    movb $'H',%al
    outb %al,$0xe9
    CHECK 0,5,2,0
    GENERATION 0,6144
    CHECK 4096,5,2,0
    GENERATION 8,6144
    CHECK 8192,5,2,0
    GENERATION 16,6144
    CHECK 12288,5,2,0
    GENERATION 24,6144
    leaq old_stack_bottom(%rip),%rdi
    movl $2048,%ecx
    xorl %eax,%eax
    call check_words
    movq $4,first_recycled_pages(%rip)
    CHECK 0,6,0,0
    CHECK 4096,6,0,0
    CHECK 8192,6,0,0
    CHECK 12288,6,0,0
    GENERATION 0,6145
    GENERATION 8,6145
    GENERATION 16,6145
    GENERATION 24,6145
    leaq old_stack_bottom(%rip),%rdi
    movl $2048,%ecx
    movabsq $0xdeadbeefcafebabe,%rax
    rep stosq
    /* All old-generation calls must refuse after actual next-owner reuse. */
    CHECK 0,5,0,9
    CHECK 0,5,1,9
    CHECK 0,5,2,9
    CHECK 4096,5,0,9
    CHECK 4096,5,1,9
    CHECK 4096,5,2,9
    CHECK 8192,5,0,9
    CHECK 8192,5,1,9
    CHECK 8192,5,2,9
    CHECK 12288,5,0,9
    CHECK 12288,5,1,9
    CHECK 12288,5,2,9
    leaq old_stack_bottom(%rip),%rdi
    movl $2048,%ecx
    movabsq $0xdeadbeefcafebabe,%rax
    call check_words
    leaq old_stack_bottom(%rip),%rsi
    leaq reused_snapshot(%rip),%rdi
    movl $2048,%ecx
    rep movsq
    movq $4,reused_pages(%rip)
    CHECK 0,6,1,0
    CHECK 4096,6,1,0
    CHECK 8192,6,1,0
    CHECK 12288,6,1,0
    CHECK 0,6,2,0
    GENERATION 0,7168
    CHECK 4096,6,2,0
    GENERATION 8,7168
    CHECK 8192,6,2,0
    GENERATION 16,7168
    CHECK 12288,6,2,0
    GENERATION 24,7168
    CHECK 0,6,0,9
    CHECK 0,6,1,9
    CHECK 0,6,2,9
    CHECK 4096,6,0,9
    CHECK 4096,6,1,9
    CHECK 4096,6,2,9
    CHECK 8192,6,0,9
    CHECK 8192,6,1,9
    CHECK 8192,6,2,9
    CHECK 12288,6,0,9
    CHECK 12288,6,1,9
    CHECK 12288,6,2,9
    CHECK 0,7,2,9
    CHECK 4096,7,2,9
    CHECK 8192,7,2,9
    CHECK 12288,7,2,9
    leaq old_stack_bottom(%rip),%rdi
    movl $2048,%ecx
    xorl %eax,%eax
    call check_words
    movq $4,second_recycled_pages(%rip)
    leaq pool+16384(%rip),%rdi
    movl $30720,%ecx
    movabsq $0x12345678a5a5f00d,%rax
    call check_words
    leaq slab+3616(%rip),%rdi
    movl $60,%ecx
    movl $5120,%eax
    call check_words
    movabsq $0x1122334455667788,%rax
    cmpq %rax,control_guard_low(%rip)
    jne failure
    movabsq $0x8877665544332211,%rax
    cmpq %rax,control_guard_high(%rip)
    jne failure
    cmpq $52,call_count(%rip)
    jne failure
    cmpq $0,unexpected_return(%rip)
    jne failure
    cmpq $0,alias_rejection(%rip)
    jne failure
    movq $1,completed(%rip)
    movb $'P',%al
    outb %al,$0xe9
    jmp finished
check_words:
1:  cmpq %rax,(%rdi)
    jne failure
    addq $8,%rdi
    loop 1b
    ret
alias_refused:
    movq $1,alias_rejection(%rip)
    movb $'A',%al
    outb %al,$0xe9
    jmp failure
generation_failure:
    movq $1,generation_rejection(%rip)
    movb $'G',%al
    outb %al,$0xe9
    jmp failure
failure:
    movq $1,failed(%rip)
    movb $'F',%al
    outb %al,$0xe9
.global finished,finished_end
finished:
    cli
1:  hlt
    jmp 1b
finished_end:
.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0
    /* Accessed bits are initially set: CPU descriptor loads must not mutate
     * the image whose complete physical bytes the observer retains. */
    .quad 0x00cf9b000000ffff
    .quad 0x00cf93000000ffff
    .quad 0x00af9b000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
.balign 16
restore_frame_guard_low:
    .quad 0x0badcafe12345678,0
restore_frame:
    .quad 5308689 /* r15 */
    .quad 5308962 /* r14 */
    .quad 5309235 /* r13 */
    .quad 5309508 /* r12 */
    .quad 5309781 /* r11 */
    .quad 5310054 /* r10 */
    .quad 5310327 /* r9 */
    .quad 5310600 /* r8 */
    .quad 0 /* rbp */
    .quad 5311146 /* rdi */
    .quad 5311419 /* rsi */
    .quad 5311692 /* rdx */
    .quad 5311965 /* rcx */
    .quad 5312238 /* rbx */
    .quad 5312511 /* rax */
    .quad control_entry,24,2
#ifdef RESTORE_STACK_ALIAS
    .quad old_stack_top
#else
    .quad control_stack_top
#endif
    .quad 16
restore_frame_end:
restore_frame_guard_high:
    .quad 0xc001d00d87654321,0
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd0: .skip 4096
pd3: .skip 4096
slab: .skip 45056
pool:
old_stack_bottom: .skip 16384
old_stack_top: .skip 245760
pool_end:
.balign 16
control_guard_low: .skip 16
control_stack: .skip 65536
control_stack_top:
control_guard_high: .skip 16
observed_gprs: .skip 120
observed_old_rsp: .skip 8
observed_control_rsp: .skip 8
observed_control_flags: .skip 8
observed_old_return: .skip 8
observed_private_return: .skip 8
handoff_admitted: .skip 8
first_recycled_pages: .skip 8
reused_pages: .skip 8
second_recycled_pages: .skip 8
unexpected_return: .skip 8
alias_rejection: .skip 8
generation_rejection: .skip 8
call_count: .skip 8
completed: .skip 8
failed: .skip 8
.balign 16
reused_snapshot: .skip 16384
.section .note.GNU-stack,"",@progbits
