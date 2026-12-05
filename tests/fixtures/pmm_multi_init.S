/* SPDX-License-Identifier: GPL-2.0-only
 * NON-HIA Multiboot transport and independent physical-memory observer.
 * Record parsing, canonicalization, discovery, initialization and allocation
 * run in original HIA. Assembly only bounds/copies the raw transport buffer.
 */
.set MB_MAGIC, 0x1badb002
.set MB_FLAGS, 3
.section .multiboot,"a",@progbits
.balign 4
.long MB_MAGIC, MB_FLAGS, -(MB_MAGIC+MB_FLAGS)
.section .text.boot,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne fail32
    testl %ebx,%ebx
    jz fail32
    cmpl $0x3fff00,%ebx
    jae fail32
    xorl %eax,%eax
    movl $__bss_start,%edi
    movl $__bss_end,%ecx
    subl $__bss_start,%ecx
    shrl $2,%ecx
    rep stosl
    movl %ebx,boot_info
    lgdt gdt_ptr
    ljmp $0x08,$protected32
protected32:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movl $stack_top,%esp
    testl $0x40,(%ebx)
    jz fail32
    testl $8,(%ebx)
    jz no_modules
    cmpl $0,20(%ebx)
    jne fail32
no_modules:
    movl 44(%ebx),%ecx
    testl %ecx,%ecx
    jz fail32
    movl 48(%ebx),%esi
    testl %esi,%esi
    jz fail32
    movl %esi,%eax
    addl %ecx,%eax
    jc fail32
    cmpl $0x400000,%eax
    ja fail32
    cmpl $3584,%ecx
    ja fail32
    movl $1,mmap_request
    movl %ecx,mmap_request+16
    movl $mmap_request+32,%edi
    rep movsb
#ifdef MALFORMED_MMAP
    cmpl $3559,mmap_request+16
    ja fail32
    movl $21,(%edi)
    addl $25,mmap_request+16
#endif
    movl mmap_request+16,%eax
    addl $32,%eax
    movl %eax,mmap_request_size
    movl $pdpt,%eax
    orl $3,%eax
    movl %eax,pml4
    movl $pd,%eax
    orl $3,%eax
    movl %eax,pdpt
    movl $pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    movl %cr4,%eax
    orl $0x20,%eax
    movl %eax,%cr4
    movl $pml4,%eax
    movl %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
#if defined(GUEST_ANON_MAP) && defined(HEPTAKERNEL_NATIVE_SYSCALL_SETUP)
    /* Long-mode/NX bootstrap only; native HIA enables SYSCALL later. */
    orl $0x900,%eax
#else
    orl $0x100,%eax
#endif
    wrmsr
    movl %cr0,%eax
    orl $0x80010001,%eax
    movl %eax,%cr0
    ljmp $0x18,$long64
fail32:
    movb $'B',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
2:  cli
    hlt
    jmp 2b
.code64
long64:
    movw $0x10,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    leaq stack_top(%rip),%rsp
    leaq idt(%rip),%rdi
    leaq fail64(%rip),%rax
    movl $256,%ecx
3:  movw %ax,(%rdi)
    movw $0x18,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    movq %rax,%rdx
    shrq $16,%rdx
    movw %dx,6(%rdi)
    shrq $16,%rdx
    movl %edx,8(%rdi)
    addq $16,%rdi
    loop 3b
    lidt idt_ptr(%rip)

    /* Forward raw loader bytes; HIA owns all per-record interpretation. */
    movb $'T',%al
    outb %al,$0xe9
    movabsq $0x9192939495969798,%rax
    movq %rax,reply_guard_before(%rip)
    movq %rax,reply_guard_after(%rip)
    leaq init_request+64(%rip),%rdi
    movl $3072,%ecx
    movb $0xbd,%al
    rep stosb
    leaq mmap_request(%rip),%rdi
    movl mmap_request_size(%rip),%esi
    movb $'W',%al
    call emit_frame
    xorl %r9d,%r9d
    call canonicalize
    pushq %rax
    leaq reply(%rip),%rdi
    movl $24,%esi
    movb $'V',%al
    call emit_frame
    popq %rax
#ifdef MALFORMED_MMAP
    cmpl $3,%eax
    jne fail64
    cmpq $3,reply(%rip)
    jne fail64
    call check_canonical_tail
    movq $1,mmap_request+8(%rip)
    movl $3072,%r9d
    call canonicalize
    pushq %rax
    leaq reply(%rip),%rdi
    movl $24,%esi
    movb $'K',%al
    call emit_frame
    popq %rax
    cmpl $3,%eax
    jne fail64
    cmpq $3,reply(%rip)
    jne fail64
    call check_canonical_tail
    movb $'R',%al
    jmp success
#endif
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply(%rip)
    jne fail64
    movq reply+8(%rip),%r12
    cmpq $24,%r12
    jb fail64
    cmpq $3072,%r12
    ja fail64
    movq reply+16(%rip),%r13
    testq %r13,%r13
    jz fail64
    cmpq $128,%r13
    ja fail64
    imulq $24,%r13,%rax
    cmpq %r12,%rax
    jne fail64
    call check_canonical_tail
    movq %r12,canonical_size(%rip)
    movq %r13,canonical_rows(%rip)
    movq $1,mmap_request+8(%rip)
    movq %r12,%r9
    call canonicalize
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply(%rip)
    jne fail64
    cmpq %r12,reply+8(%rip)
    jne fail64
    cmpq %r13,reply+16(%rip)
    jne fail64
    call check_canonical_tail
    leaq reply(%rip),%rdi
    movl $24,%esi
    movb $'K',%al
    call emit_frame
    leaq init_request+64(%rip),%rdi
    movq %r12,%rsi
    movb $'C',%al
    call emit_frame
    movq $1,init_request(%rip)
    movq $0x400000,init_request+16(%rip)
    movq $0xc00000,init_request+24(%rip)
    movq %r13,init_request+32(%rip)
    movq $3,init_request+40(%rip)
    leaq init_request+64(%rip),%rdi
    addq %r12,%rdi
    movq $0x500001,0(%rdi)
    movq $1,8(%rdi)
    movq $0x600000,16(%rdi)
    movq $12289,24(%rdi)
    movq $0x6fffff,32(%rdi)
    movq $2,40(%rdi)
    leaq 24(%r12),%rax
    movq %rax,map_size_bytes(%rip)
    leaq 112(%r12),%rax
#ifdef LATE_INVALID
    movq $4,init_request+40(%rip)
    movq $0x401000,48(%rdi)
    movq $0,56(%rdi)
    addq $16,%rax
#endif
    movq %rax,request_size(%rip)

    /* Admit the physical sentinel pages using the actual canonical firmware map. */
    leaq init_request+64(%rip),%rsi
    leaq e820_request+24(%rip),%rdi
    movl map_size_bytes(%rip),%ecx
    subl $24,%ecx
    rep movsb
    movq $0x500000,e820_request(%rip)
    movq $513,e820_request+8(%rip)
    movq init_request+32(%rip),%rax
    movq %rax,e820_request+16(%rip)
    leaq e820_request(%rip),%rdi
    movl map_size_bytes(%rip),%esi
    leaq reply(%rip),%rdx
    movl $16,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call e820_f0
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply(%rip)
    jne fail64
    cmpq $513,reply+8(%rip)
    jne fail64
    movb $'E',%al
    outb %al,$0xe9

    leaq sentinel_pages(%rip),%r12
    movl $7,%r13d
seed_sentinels:
    movq (%r12),%rdi
    movabsq $0xddaa668812345600,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    rep stosq
    addq $8,%r12
    decl %r13d
    jnz seed_sentinels
    leaq state(%rip),%rdi
    movl $264480,%ecx
    movb $0xbd,%al
    rep stosb
    movabsq $0x9192939495969798,%rax
    movq %rax,state_guard_before(%rip)
    movq %rax,state_guard_after(%rip)
    movq %rax,reply_guard_before(%rip)
    movq %rax,reply_guard_after(%rip)
    leaq init_request(%rip),%rdi
    movl request_size(%rip),%esi
    movb $'I',%al
    call emit_frame
    xorl %r9d,%r9d
    call initialize
    pushq %rax
    leaq reply(%rip),%rdi
    movl $32,%esi
    movb $'M',%al
    call emit_frame
    popq %rax
#ifdef LATE_INVALID
    cmpl $3,%eax
    jne fail64
    cmpq $3,reply(%rip)
    jne fail64
    movq $1,init_request+8(%rip)
    xorl %r9d,%r9d
    call initialize
    pushq %rax
    leaq reply(%rip),%rdi
    movl $32,%esi
    movb $'J',%al
    call emit_frame
    popq %rax
    cmpl $3,%eax
    jne fail64
    cmpq $3,reply(%rip)
    jne fail64
    call check_tail
    movb $'R',%al
    jmp success
#else
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply(%rip)
    jne fail64
    movq reply+8(%rip),%rax
    cmpq $105,%rax
    jb fail64
    cmpq $264480,%rax
    ja fail64
    movq %rax,state_size(%rip)
    cmpq $1,reply+16(%rip)
    jb fail64
    cmpq $32,reply+16(%rip)
    ja fail64
    movq reply+24(%rip),%rax
    testq %rax,%rax
    jz fail64
    cmpq $2048,%rax
    ja fail64
    movq %rax,total_pages(%rip)
    leaq reply(%rip),%rsi
    leaq measure_reply(%rip),%rdi
    movl $32,%ecx
    rep movsb
    /* Measurement must leave the full buffer unchanged. */
    movq state_size(%rip),%r12
    movq $0,state_size(%rip)
    call check_tail
    movq %r12,state_size(%rip)
    movq $1,init_request+8(%rip)
    movq state_size(%rip),%r9
    call initialize
    testl %eax,%eax
    jnz fail64
    leaq measure_reply(%rip),%rsi
    leaq reply(%rip),%rdi
    movl $32,%ecx
    repe cmpsb
    jne fail64
    call check_tail
    leaq reply(%rip),%rdi
    movl $32,%esi
    movb $'J',%al
    call emit_frame
    leaq state(%rip),%rdi
    movq state_size(%rip),%rsi
    movb $'S',%al
    call emit_frame
    leaq state(%rip),%rsi
    leaq original_state(%rip),%rdi
    movq state_size(%rip),%rcx
    rep movsb

#ifdef GUEST_ANON_MAP
    /* Isolated consumer of the exact runtime-discovered native PMM state. */
    jmp anon_start
#endif

    movq $2,pmm_request(%rip)
    movq $0,pmm_request+8(%rip)
    call allocate
    testl %eax,%eax
    jnz fail64
    movq total_pages(%rip),%rax
    cmpq %rax,reply+8(%rip)
    jne fail64
    movq $0,pmm_request(%rip)
    movq $1,pmm_request+8(%rip)
    xorl %r12d,%r12d
    xorl %r13d,%r13d
claim_loop:
    call allocate
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply(%rip)
    jne fail64
    movq reply+8(%rip),%rdi
    cmpq %r13,%rdi
    jbe fail64
    cmpq $0x400000,%rdi
    jb fail64
    cmpq $0xc00000,%rdi
    jae fail64
    testq $4095,%rdi
    jnz fail64
    movq %rdi,%r13
    leaq addresses(%rip),%rax
    movq %rdi,(%rax,%r12,8)
    movabsq $0xa5b6c7d812345678,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    rep stosq
#ifdef CORRUPT_PHYSICAL
    testq %r12,%r12
    jnz no_corrupt
    movq $1,(%r13)
no_corrupt:
#endif
    incq %r12
    cmpq total_pages(%rip),%r12
    jb claim_loop
    leaq addresses(%rip),%rdi
    movq %r12,%rsi
    shlq $3,%rsi
    movb $'A',%al
    call emit_frame
    call allocate
    cmpl $5,%eax
    jne fail64
    cmpq $5,reply(%rip)
    jne fail64
    movq $2,pmm_request(%rip)
    movq $0,pmm_request+8(%rip)
    call allocate
    testl %eax,%eax
    jnz fail64
    cmpq $0,reply+8(%rip)
    jne fail64
    movq $1,pmm_request(%rip)
release_loop:
    decq %r12
    leaq addresses(%rip),%rax
    movq (%rax,%r12,8),%r13
    movq %r13,%rdi
    movabsq $0xa5b6c7d812345678,%rax
    xorq %rdi,%rax
    movl $512,%ecx
read_physical:
    cmpq %rax,(%rdi)
    jne fail64
    addq $8,%rdi
    loop read_physical
    movq %r13,pmm_request+8(%rip)
    call allocate
    testl %eax,%eax
    jnz fail64
    cmpq %r13,reply+8(%rip)
    jne fail64
    testq %r12,%r12
    jnz release_loop
    leaq sentinel_pages(%rip),%r12
    movl $7,%r13d
sentinel_loop:
    movq (%r12),%rdi
    movabsq $0xddaa668812345600,%rax
    xorq %rdi,%rax
    movl $512,%ecx
read_sentinel:
    cmpq %rax,(%rdi)
    jne fail64
    addq $8,%rdi
    loop read_sentinel
    addq $8,%r12
    decl %r13d
    jnz sentinel_loop
    leaq original_state(%rip),%rsi
    leaq state(%rip),%rdi
    movq state_size(%rip),%rcx
    repe cmpsb
    jne fail64
    call check_tail
    movq $2,pmm_request(%rip)
    movq $0,pmm_request+8(%rip)
    call allocate
    testl %eax,%eax
    jnz fail64
    movq total_pages(%rip),%rax
    cmpq %rax,reply+8(%rip)
    jne fail64
    leaq state(%rip),%rdi
    movq state_size(%rip),%rsi
    movb $'D',%al
    call emit_frame
    movb $'P',%al
#endif
success:
    outb %al,$0xe9
    movl $16,%eax
    outl %eax,$0xf4
halt:
    cli
    hlt
    jmp halt
fail64:
    movb $'F',%al
    outb %al,$0xe9
    movl $17,%eax
    outl %eax,$0xf4
    jmp halt

initialize:
    leaq init_request(%rip),%rdi
    movl request_size(%rip),%esi
    leaq reply(%rip),%rdx
    movl $32,%ecx
    leaq state(%rip),%r8
    subq $8,%rsp
    call init_f0
    addq $8,%rsp
    ret
canonicalize:
    movabsq $0x8182838485868788,%r10
    movq %r10,reply+24(%rip)
    leaq mmap_request(%rip),%rdi
    movl mmap_request_size(%rip),%esi
    leaq reply(%rip),%rdx
    movl $24,%ecx
    leaq init_request+64(%rip),%r8
    subq $8,%rsp
    call mmap_f0
    addq $8,%rsp
    movabsq $0x8182838485868788,%r10
    cmpq %r10,reply+24(%rip)
    jne fail64
    ret
check_canonical_tail:
    leaq init_request+64(%rip),%rdi
    leaq 3072(%rdi),%rsi
    addq canonical_size(%rip),%rdi
canonical_tail_loop:
    cmpq %rsi,%rdi
    jae canonical_tail_done
    cmpb $0xbd,(%rdi)
    jne fail64
    incq %rdi
    jmp canonical_tail_loop
canonical_tail_done:
    movabsq $0x9192939495969798,%rax
    cmpq %rax,reply_guard_before(%rip)
    jne fail64
    cmpq %rax,reply_guard_after(%rip)
    jne fail64
    ret
allocate:
    movabsq $0x8182838485868788,%r10
    movq %r10,reply+24(%rip)
    leaq pmm_request(%rip),%rdi
    movl $32,%esi
    leaq reply(%rip),%rdx
    movl $24,%ecx
    leaq state(%rip),%r8
    movq state_size(%rip),%r9
    subq $8,%rsp
    call pmm_f0
    addq $8,%rsp
    movabsq $0x8182838485868788,%r10
    cmpq %r10,reply+24(%rip)
    jne fail64
    ret
check_tail:
    movabsq $0x9192939495969798,%rax
    cmpq %rax,state_guard_before(%rip)
    jne fail64
    cmpq %rax,state_guard_after(%rip)
    jne fail64
    cmpq %rax,reply_guard_before(%rip)
    jne fail64
    cmpq %rax,reply_guard_after(%rip)
    jne fail64
    leaq state(%rip),%rdi
    addq state_size(%rip),%rdi
    leaq state_guard_after(%rip),%rsi
tail_loop:
    cmpq %rsi,%rdi
    jae tail_done
    cmpb $0xbd,(%rdi)
    jne fail64
    incq %rdi
    jmp tail_loop
tail_done:
    ret
/* Frame = kind byte, little-endian u64 byte count, payload. */
emit_frame:
    outb %al,$0xe9
    movq %rsi,%r8
    movl $8,%ecx
emit_size:
    movq %r8,%rax
    outb %al,$0xe9
    shrq $8,%r8
    loop emit_size
    movq %rsi,%rcx
    testq %rcx,%rcx
    jz emit_done
emit_byte:
    movb (%rdi),%al
    outb %al,$0xe9
    incq %rdi
    loop emit_byte
emit_done:
    ret

.section .rodata,"a",@progbits
.balign 8
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
sentinel_pages:
    .quad 0x500000,0x600000,0x601000,0x602000,0x603000,0x6ff000,0x700000

.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.balign 16
boot_info: .skip 8
map_size_bytes: .skip 8
request_size: .skip 8
mmap_request_size: .skip 8
canonical_size: .skip 8
canonical_rows: .skip 8
mmap_request: .skip 32+3584
init_request: .skip 64+128*24+128*16
e820_request: .skip 24+128*24
pmm_request: .skip 32
reply_guard_before: .skip 8
reply: .skip 32
reply_guard_after: .skip 8
measure_reply: .skip 32
state_size: .skip 8
total_pages: .skip 8
state_guard_before: .skip 8
state: .skip 264480
state_guard_after: .skip 8
original_state: .skip 264480
addresses: .skip 2048*8
.balign 16
stack: .skip 131072
stack_top:
.section .note.GNU-stack,"",@progbits
