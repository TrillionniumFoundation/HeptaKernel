/* SPDX-License-Identifier: GPL-2.0-only */
/* Included by the post-user test. No changes to the boot or IRQ entry. */
.section .fair_fixture,"ax"
.macro all_phases phase
.irp other,0,1,2,3
    mov $1000000000,%ecx
1:  pause
    cmpq $\phase,fair_records+16+8192*\other(%rip)
    jae 2f
    loop 1b
    jmp failed
2:
.endr
.endm

.macro decide length,at
    lea 64(%r12),%rdi
    mov $\length,%esi
    lea 256(%r12),%rdx
    mov $96,%ecx
    lea \at,%r8
    mov $48,%r9d
    call native_fair_cpu_v1
.endm

.macro reject
    test %rax,%rax
    jnz failed
    shlq $1,24(%r12)
    orq $1,24(%r12)
.endm

.macro prepare slot
    mov %r13,%rax
    shl $15,%rax
    add $(fair_stacks+16384*\slot),%rax
    movq $\slot,-64(%rax)
    mov %r12,-40(%rax)
    movq $fair_worker,-16(%rax)
    movq $0x4a4f42,-8(%rax)
    sub $64,%rax
    mov %rax,32+8*\slot(%r12)
.endm

fair_boot:
    mov $1,%eax
    xchg %rax,fair_begin(%rip)
fair_wait:
    post_wait fair_begin(%rip)
    mov $1,%eax
    cpuid
    shr $24,%ebx
    cmp $3,%ebx
    ja failed
    mov %ebx,%r13d
    mov %ebx,%r12d
    shl $13,%r12
    add $fair_records,%r12
    mov %r13,(%r12)
    mov %rsp,8(%r12)
    imul $312,%r13,%rsi
    add $fair_inputs,%rsi
    lea 64(%r12),%rdi
    mov $39,%ecx
    rep movsq
    prepare 1
    prepare 2

    /* Actual calls with malformed inputs, preserving all output bytes. */
    lea 384(%r12),%rdi
    movabs $0x5a5a5a5a5a5a5a5a,%rax
    mov $6,%ecx
    rep stosq
    decide 191,384(%r12)
    reject
    movq $4,264(%r12)
    decide 192,384(%r12)
    reject
    mov %r13,264(%r12)
    mov 320(%r12),%r15
    movq $5,320(%r12)
    decide 192,384(%r12)
    reject
    mov %r15,320(%r12)
    lea 352(%r12),%rdi
    mov $24,%esi
    mov $4,%edx
    mov $1,%ecx
    call native_fair_wait_pick_v1
    reject
    lea 352(%r12),%rdi
    mov $24,%esi
    mov $1,%edx
    mov $2,%ecx
    lea 384(%r12),%r8
    mov $24,%r9d
    call native_fair_wait_step_v1
    reject
    lea 144(%r12),%rdi
    mov $39,%esi
    mov $1,%edx
    lea 384(%r12),%rcx
    mov $40,%r8d
    call native_fair_charge_v1
    reject

    mov $1,%eax
    xchg %rax,16(%r12)
    all_phases 1
    lea 1024(%r12),%r14
fair_round:
    mov %r14,56(%r12)
    decide 192,(%r14)
    cmp $1,%rax
    jne failed
    lea 352(%r12),%rdi
    mov $24,%esi
    mov (%r14),%rdx
    mov 40(%r14),%rcx
    call native_fair_wait_pick_v1
    cmp $1,%rax
    jb failed
    cmp $2,%rax
    ja failed
    mov %rax,48(%r14)
    lea 352(%r12),%rdi
    mov $24,%esi
    mov (%r14),%rdx
    mov %eax,%ecx
    dec %ecx
    mov $1,%eax
    shl %cl,%eax
    mov %eax,%ecx
    lea 88(%r14),%r8
    mov $24,%r9d
    call native_fair_wait_step_v1
    cmp $1,%rax
    jne failed

    /* Only the HIA-selected slot indexes the two suspended contexts. */
    mov 48(%r14),%r15
    lea 32(%r12),%rdi
    mov 32(%r12,%r15,8),%rsi
    call hia_context_switch
fair_return:
    cmp 72(%r14),%r15
    jne failed
    cmp 64(%r14),%r13
    jne failed
    lea 88(%r12),%rdi
    mov $40,%esi
    mov $1,%edx
    lea 152(%r14),%rcx
    mov $40,%r8d
    call native_fair_charge_v1
    cmp $1,%rax
    jne failed
    lea 88(%r14),%rsi
    lea 352(%r12),%rdi
    mov $3,%ecx
    rep movsq
    imul $56,%r15,%rdi
    lea 88(%r12,%rdi),%rdi
    mov $5,%ecx
    rep movsq
    lea 88(%r12),%rdi
    mov $5,%ecx
    rep movsq
    and $1,%r15
    mov %r15,136(%r12)
    add $192,%r14
    lea 7168(%r12),%rax
    cmp %rax,%r14
    jb fair_round
    mov $2,%eax
    xchg %rax,16(%r12)
    test %r13,%r13
    jnz user_park
    all_phases 2
    mov $0xe9,%edx
    emit fair_records,32768
    mov $16,%eax
    outl %eax,$0xf4
    jmp user_park

/* A distinct stack supplies each task's persistent slot and grant count. */
fair_worker:
    sub $8,%rsp
fair_job:
    mov 56(%r12),%r14
    mov %rsp,56(%r14)
    mov $1,%eax
    cpuid
    shr $24,%ebx
    mov %rbx,64(%r14)
    mov %r15,72(%r14)
    inc %r13
    mov %r13,80(%r14)
    imul $56,%r15,%rdi
    lea 88(%r12,%rdi),%rdi
    mov $40,%esi
    mov $1,%edx
    lea 112(%r14),%rcx
    mov $40,%r8d
    call native_fair_charge_v1
    cmp $1,%rax
    jne failed
    cmpq $0x4a4f42,8(%rsp)
    jne failed
    lea 32(%r12,%r15,8),%rdi
    mov 32(%r12),%rsi
    call hia_context_switch
    jmp fair_job

.balign 8
fair_inputs: .incbin "queues.bin"
.section .fair_data,"aw",@nobits
fair_records: .skip 32768
fair_begin: .skip 8
.balign 65536
fair_stacks: .skip 131072
