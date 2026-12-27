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
    movl $0,0x600000
    mov $0x50f00,%edi
.if retry
    mov $0x40007ff0,%esi
.else
    mov $0x40005ff0,%esi
.endif
    xor %edx,%edx
    jmp third
failure:
    ud2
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
    jne failure
    jmp ask
sibling:
    cmp $0x40005ff0,%rsp
    jne failure
    mov $0x103,%r15d
    jmp ask
again:
    mov $0x40005ff0,%esi
    xor %edx,%edx
    jmp third
ask:
    cmp $0x101,%r15
    je read_id
    lea 1(%r9),%rax
    cmp %r12,%rax
    je wake_one
read_id:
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
    lea (%r9,%r9,2),%rdx
    lea -1(%rdx,%rax),%rdx
    cmp %edx,0x600000
    jne failure
    cmp %r9,%r12
    je parent
    incl 0x600000
    inc %r9
    mov %r9,8(%rsp)
    cmp $1,%r9
    je voluntarily
    cmp %r12,%r9
    jne wait_slice
    cmp $1,%edi
    je wait_one
    jmp leave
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
    cmp $129,%esi
    je woke
    cmp $128,%esi
    je returned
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
wait_slice:
    xor %eax,%eax
    xor %edx,%edx
    xor %r8d,%r8d
    jmp work
.org 1664
work:
    inc %r8
    mov %r8,-8(%rsp)
    cmp $2,%r13
    jne work
    test %r8,%r8
    jz failure
    cmp %r8,-8(%rsp)
    jne failure
    cmp %r9,8(%rsp)
    jne failure
    mov $1,%r13d
    xor %r8d,%r8d
    jmp ask
wait_one:
    movq $0,0x600008
    movq $nanos,0x600010
    mov $0x600000,%edi
    mov $128,%esi
    mov $(3*(rounds-1)+1),%edx
    mov $0x600008,%r10d
    xor %r8d,%r8d
    jmp futex
wake_one:
.if passive
    cmp $0x102,%r15
    jne notify
    xor %eax,%eax
    xor %r8d,%r8d
    jmp sleep_loop
.endif
notify:
    mov $0x600000,%edi
    mov $129,%esi
    mov $1,%edx
    xor %r10d,%r10d
futex:
    mov $202,%eax
    jmp submit
returned:
.if passive
    cmp $-110,%rax
.else
    test %rax,%rax
.endif
    jne failure
    cmpl $(3*rounds),0x600000
    jne failure
    cmpq $nanos,0x600010
    jne failure
    cmpq $0,0x600008
    jne failure
    xor %r10d,%r10d
    xor %eax,%eax
    jmp check_yield
woke:
    cmp $0x103,%r15
    je second_wake
    cmp $(1-passive),%rax
    jne failure
    jmp read_id
second_wake:
    test %rax,%rax
    jne failure
    jmp read_id
.org 2048
sleep_loop:
    inc %r8
    mov %r8,-8(%rsp)
    cmp $2,%r13
    jne sleep_loop
    test %r8,%r8
    jz failure
    cmp %r8,-8(%rsp)
    jne failure
    mov $1,%r13d
    xor %r8d,%r8d
    jmp notify
