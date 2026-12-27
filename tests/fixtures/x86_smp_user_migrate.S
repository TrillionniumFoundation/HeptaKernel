/* SPDX-License-Identifier: GPL-2.0-only */
/* Appended to the four-CPU weighted observer after its first capture. */
.section .fair_fixture,"ax"
.macro transfer length,other,permit,capacity,at
    mov %r12,%rdi
    mov $\length,%esi
    mov %r13,%rdx
.if \other
    xor $1,%edx
.endif
.if \permit
    mov %r15,%rcx
.else
    xor %ecx,%ecx
.endif
    lea \at(%r12),%r8
    mov $\capacity,%r9d
    call native_fair_handoff_v1
.endm
.macro transfer_rejected
    test %rax,%rax
    jnz failed
    shlq $1,456(%r12)
    orq $1,456(%r12)
.endm

migration_start:
    mov $1,%eax
    xchg %rax,fair_handoff_ready(%rip)
migration_wait:
    post_wait fair_handoff_ready(%rip)
    mov $1,%eax
    cpuid
    shr $24,%ebx
    cmp %r13,%rbx
    jne failed
    xor $1,%ebx
    shl $13,%ebx
    lea fair_records(%rbx),%r12
    mov %r13,432(%r12)
    mov %rsp,440(%r12)
    mov 32(%r12),%r8
    mov %r8,448(%r12)
    mov 40(%r12),%r8
    mov %r8,464(%r12)
    mov 48(%r12),%r8
    mov %r8,472(%r12)
    mov %r13d,%ecx
    and $2,%ecx
    mov $3,%r15d
    shl %cl,%r15d
    lea 640(%r12),%rdi
    movabs $0xa5a5a5a5a5a5a5a5,%rax
    mov $12,%ecx
    rep stosq
    transfer 375,0,1,96,640
    transfer_rejected
    transfer 376,1,1,96,640
    transfer_rejected
    transfer 376,0,0,96,640
    transfer_rejected
    transfer 376,0,1,95,640
    transfer_rejected
    transfer 376,0,1,96,512
    cmp $1,%rax
    jne failed
    mov $3,%eax
    xchg %rax,16(%r12)
    cmp $2,%rax
    jne failed
    transfer 376,0,1,96,640
    transfer_rejected
    lea 512(%r12),%rsi
    lea 256(%r12),%rdi
    mov $12,%ecx
    rep movsq
    all_phases 3
    lea 1024(%r12),%r14
    jmp fair_round

migration_done:
    mov $4,%eax
    xchg %rax,16(%r12)
    cmp $3,%rax
    jne failed
    test %r13,%r13
    jnz user_park
    all_phases 4
    mov $0xe9,%edx
    emit fair_records,32768
    mov $16,%eax
    outl %eax,$0xf4
    jmp user_park
