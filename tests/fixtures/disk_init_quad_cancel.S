/* SPDX-License-Identifier: GPL-2.0-only */
.section .text,"ax"
.global _start, after_request
_start:
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne failure
    mov $0x40006ff0,%esp
    xor %r14d,%r14d
    xor %r13d,%r13d
    mov $0x101,%r15d
    mov $0x50f00,%edi
    mov $0x40007ff0,%esi
    jmp create
.org 64
create:
    mov $56,%eax
    syscall
    test %rax,%rax
    je worker
    cmp $2,%rax
    jne failure
    jmp pair_loop
worker:
    cmp %rsp,%rsi
    jne failure
    mov $0x102,%r15d
    jmp pair_loop
.org 128
pair_loop:
    inc %r14
    mov %r14,(%rsp)
    test %r13,%r13
    jz pair_loop
    test %r14,%r14
    jz failure
    mov $rounds,%r12d
    cmp $0x102,%r15
    je ask
    movl $0,0x600020
    movl $0xcafe,0x600000
    mov $0x50f00,%edi
    mov $0x40005ff0,%esi
    xor %edx,%edx
    jmp third
failure:
    ud2
.org 256
new_worker:
    cmp $0x40004ff0,%rsp
    jne failure
    mov $0x104,%r15d
    jmp ask
more:
.if retry
    mov $0x40005ff0,%esi
.else
    mov $0x40004ff0,%esi
.endif
    xor %edx,%edx
    jmp third
.org 1088
third:
    mov $56,%eax
    syscall
    test %rax,%rax
    je sibling
.if retry
    cmp $-22,%rax
    je again
.endif
    cmp $3,%rax
    je more
    cmp $4,%rax
    jne failure
    jmp ask
sibling:
    cmp $0x40004ff0,%rsp
    je new_worker
    cmp $0x40005ff0,%rsp
    jne failure
    mov $0x103,%r15d
    jmp ask
again:
    mov $0x40004ff0,%esi
    xor %edx,%edx
    jmp third
ask:
    xor %edi,%edi
    xor %esi,%esi
    xor %edx,%edx
    jmp identity
.org 1216
identity:
    mov $186,%eax
    syscall
    lea 0x100(%rax),%rdi
    cmp %r15,%rdi
    jne failure
    mov %eax,%edi
    lea (,%r9,4),%rdx
    lea -1(%rdx,%rax),%rdx
    cmp %edx,0x600020
    jne failure
    cmp $1,%r9
    jb update
    jne failure
    cmp $actor,%edi
    je stop_group
update:
    incl 0x600020
    inc %r9
    mov %r9,8(%rsp)
    cmp $2,%r9
    je queue
voluntarily:
    xor %edx,%edx
    jmp next
stop_group:
    mov $42,%edi
    xor %edx,%edx
    jmp end_group
.org 1344
next:
    mov $24,%eax
submit:
    syscall
after_request:
    cmp $129,%esi
    je notified
    test %rsi,%rsi
    jnz failure
    test %rax,%rax
    jnz failure
    cmp %r9,8(%rsp)
    jne failure
    jmp ask
.org 1536
end_group:
    mov $231,%eax
    syscall
    ud2
.org 1600
queue:
    cmp $2,%edi
    ja signal
    mov $0xcafe,%edx
    mov $128,%esi
    jmp futex
signal:
    cmp $3,%edi
    jne failure
    mov $quota,%edx
    mov $129,%esi
futex:
    mov $0x600000,%edi
    mov $202,%eax
    xor %r10d,%r10d
    jmp submit
notified:
    cmp $0x103,%r15
    jne failure
    cmp $quota,%rax
    jne failure
    mov $3,%edi
    xor %esi,%esi
    jmp voluntarily
