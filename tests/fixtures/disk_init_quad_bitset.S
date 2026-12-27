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
    cmp %r9,%r12
    je parent
    incl 0x600020
    inc %r9
    mov %r9,8(%rsp)
    cmp $2,%r9
    je queue
    cmp $1,%edi
    je voluntarily
    cmp %r12,%r9
    je leave
voluntarily:
    xor %edx,%edx
    jmp next
leave:
    xor %edx,%edx
    jmp end_one
.org 1344
next:
    mov $24,%eax
submit:
    syscall
after_request:
    cmp $137,%esi
    je response
    cmp $138,%esi
    je response
check_yield:
    test %rax,%rax
    jnz failure
    cmp %r9,8(%rsp)
    jne failure
    jmp ask
.org 1408
end_one:
    mov $60,%eax
    syscall
    ud2
parent:
    cmp $1,%edi
    jne failure
    cmp %r12,0x40004ff8
    jne failure
    cmp %r12,0x40005ff8
    jne failure
    cmp %r12,0x40006ff8
    jne failure
    cmp %r12,0x40007ff8
    jne failure
    mov $42,%edi
    xor %edx,%edx
    jmp end_group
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
    mov $137,%esi
    jmp futex
signal:
    mov $2,%edx
    cmp $3,%edi
    jne last
    mov $quota,%edx
last:
    mov $138,%esi
futex:
    mov $0x600000,%edi
    xor %r10d,%r10d
.if empty
    xor %r9d,%r9d
    jmp issue
.endif
apply:
    mov $head,%r9d
    cmp $0x101,%r15
    je issue
    mov $tail,%r9d
    cmp $0x102,%r15
    je issue
    mov $mask,%r9d
    cmp $0x103,%r15
    je issue
    mov $0xffffffff,%r9d
issue:
    mov $202,%eax
    xor %r8d,%r8d
    jmp submit
response:
.if empty
    test %r9,%r9
    jnz valid
    cmp $-22,%rax
    jne failure
    jmp apply
valid:
.endif
    cmp $137,%esi
    je waited
    cmp $0x103,%r15
    jne second
    mov $mask,%r8d
    cmp %r8,%r9
    jne failure
    cmp $first,%rax
    jne failure
    mov $3,%edi
    jmp done
second:
    cmp $0x104,%r15
    jne failure
    mov $0xffffffff,%r8d
    cmp %r8,%r9
    jne failure
    cmp $(2-first),%rax
    jne failure
    mov $4,%edi
done:
    xor %r8d,%r8d
    xor %esi,%esi
    mov 8(%rsp),%r9
    jmp voluntarily
waited:
    cmpl $0xcafe,0x600000
    jne failure
    cmpl $8,0x600020
    jb failure
    mov $head,%r8d
    cmp $0x101,%r15
    je validate
    mov $tail,%r8d
validate:
    cmp %r8,%r9
    jne failure
    xor %r8d,%r8d
    mov 8(%rsp),%r9
    jmp check_yield
