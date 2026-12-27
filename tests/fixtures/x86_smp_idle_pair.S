/* SPDX-License-Identifier: GPL-2.0-only */
.section .idle_asm,"ax"
.macro launch_worker base,entry
    lea \entry(%rip),%rax
    mov %rax,\base+0x7ff0(%rip)
    movq $0x5a11c0de,\base+0x4000(%rip)
    mov $idle_f2,%edi
    mov $\base,%esi
    call idle_f0
    cmp $(\base+0x7fc0),%rax
    jne failed
    mov %rax,%rsi
    lea \base+0xc38(%rip),%rdi
    call hia_context_switch
    mov \base+0xc30(%rip),%rdi
    mov $\base,%esi
    call idle_f1
    cmp $1,%rax
    jne failed
.endm
idle_actor:
    sub $8,%rsp
    launch_worker idle_ready,worker_a
    launch_worker second_ready,worker_b
    xor %edi,%edi
    call idle_f4
    cmp $1,%rax
    jne failed
    mov $1,%edi
    call idle_f4
    test %rax,%rax
    jnz failed
    call synchronize
idle_again:
    xor %eax,%eax
    sti
    hlt
idle_delivered:
    cli
    mov idle_ready+0xd40(%rip),%rcx
    mov 0xc20(%rcx),%rsi
    cmp 0xc30(%rcx),%rsi
    jne failed
    lea 0xc38(%rcx),%rdi
    call hia_context_switch
    mov idle_ready+0xd40(%rip),%rsi
    mov 0xc30(%rsi),%rdi
    call idle_f3
    cmp $1,%rax
    je idle_again
    cmp $2,%rax
    jne failed
    mov $1,%edi
    call idle_f4
    cmp $1,%rax
    jne failed
    add $8,%rsp
    ret

.macro worker base,sentinel,entry,resume
\entry:
    push %rbp
    movabs $\sentinel,%r12
    mov %rsp,\base+0xc40(%rip)
    lea \base+0xc30(%rip),%rdi
    mov \base+0xc38(%rip),%rsi
    call hia_context_switch
\resume:
    mov %r12,\base+0xc50(%rip)
    mov %rsp,\base+0xc48(%rip)
    lea \base+0xc30(%rip),%rdi
    mov \base+0xc38(%rip),%rsi
    call hia_context_switch
    jmp failed
.endm
worker idle_ready,0x123456abcdef0102,worker_a,resumed_a
worker second_ready,0x123456abcdef0201,worker_b,resumed_b

.section .idle_data,"aw",@nobits
idle_ready: .skip 16384
idle_base: .skip 16384
idle_top: .skip 32768
second_ready: .skip 16384
second_base: .skip 16384
