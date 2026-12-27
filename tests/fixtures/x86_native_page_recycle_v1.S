/* SPDX-License-Identifier: GPL-2.0-only
 * Independent NON-HIA one-BSP startup and physical-page observer.
 * Page contents and ownership transitions are changed by the native HIA body.
 * Deliberate initial states below are test stimuli, not allocator operations.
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
    movl $stack_top,%esp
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
    leaq pool+\offset(%rip),%rdi
    movabsq $\generation,%rsi
    movl $\operation,%edx
    call page_recycle
    cmpq $\result,%rax
    jne failure
.endm
.macro LEDGER offset,value
    movabsq $\value,%rax
    cmpq %rax,slab+3584+\offset(%rip)
    jne failure
.endm
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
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
    /* The fixed allocator arena, scheduler slab and caller stack are disjoint. */
    CHECK -4096,5,2,6
    CHECK 262144,5,2,6
    CHECK 1,5,2,6
    CHECK 0,0,2,6
    CHECK 0,18014398509481984,2,6
    CHECK 0,5,3,6
    /* A valid page cannot be recycled from free or live-owned state. */
    CHECK 0,5,2,9
    LEDGER 0,5120
    CHECK 0,5,0,0
    LEDGER 0,5121
    CHECK 0,5,2,9
    LEDGER 0,5121
    CHECK 0,4,1,9
    CHECK 0,5,1,0
    LEDGER 0,5633
    CHECK 0,5,1,9
    CHECK 0,5,0,9
    /* Retired memory still retains the data until native recycling executes. */
    leaq pool(%rip),%rdi
    movabsq $0x12345678a5a5f00d,%rax
    call check_page
    CHECK 0,5,2,0
    LEDGER 0,6144
    leaq pool(%rip),%rdi
    xorl %eax,%eax
    call check_page
    /* No stale generation may recycle, claim or retire the available frame. */
    CHECK 0,5,2,9
    CHECK 0,5,0,9
    CHECK 0,5,1,9
    CHECK 0,6,2,9
    LEDGER 0,6144
    CHECK 0,6,0,0
    LEDGER 0,6145
    /* The next owner can actually reuse the same physical page. */
    leaq pool(%rip),%rdi
    movl $512,%ecx
    movabsq $0xdeadbeefcafebabe,%rax
    rep stosq
    CHECK 0,5,2,9
    leaq pool(%rip),%rdi
    movabsq $0xdeadbeefcafebabe,%rax
    call check_page
    CHECK 0,6,1,0
    CHECK 0,6,2,0
    LEDGER 0,7168
    leaq pool(%rip),%rdi
    xorl %eax,%eax
    call check_page
    /* Foreign and in-progress entries are never scrubbed or re-published. */
    movq $5634,slab+3592(%rip)
    CHECK 4096,5,2,9
    LEDGER 8,5634
    movq $5889,slab+3600(%rip)
    CHECK 8192,5,2,9
    LEDGER 16,5889
    leaq pool+4096(%rip),%rdi
    movabsq $0x12345678a5a5f00d,%rax
    call check_page
    leaq pool+8192(%rip),%rdi
    call check_page
    /* Last generation can retire but can never wrap to generation zero. */
    movabsq $0xfffffffffffffc00,%rax
    movq %rax,slab+4088(%rip)
    CHECK 258048,18014398509481983,0,0
    CHECK 258048,18014398509481983,1,0
    LEDGER 504,0xfffffffffffffe01
    CHECK 258048,18014398509481983,2,6
    LEDGER 504,0xfffffffffffffe01
    leaq pool+258048(%rip),%rdi
    movabsq $0x12345678a5a5f00d,%rax
    call check_page
    /* Every other byte and ledger entry remains unchanged. */
    leaq slab+3608(%rip),%rdi
    movl $60,%ecx
1:  cmpq $5120,(%rdi)
    jne failure
    addq $8,%rdi
    loop 1b
    leaq pool+12288(%rip),%rdi
    movl $31232,%ecx
    movabsq $0x12345678a5a5f00d,%rax
1:  cmpq %rax,(%rdi)
    jne failure
    addq $8,%rdi
    loop 1b
    movb $'P',%al
    outb %al,$0xe9
    movl $0x10,%eax
    jmp finish
check_page:
    movl $512,%ecx
1:  cmpq %rax,(%rdi)
    jne failure
    addq $8,%rdi
    loop 1b
    ret
failure:
    movb $'F',%al
    outb %al,$0xe9
    movl $0x11,%eax
finish:
    movw $0xf4,%dx
    outl %eax,%dx
1:  cli
    hlt
    jmp 1b
.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd0: .skip 4096
pd3: .skip 4096
slab: .skip 45056
pool: .skip 262144
pool_end:
.balign 16
stack: .skip 65536
stack_top:
.section .note.GNU-stack,"",@progbits
