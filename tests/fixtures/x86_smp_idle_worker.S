/* SPDX-License-Identifier: GPL-2.0-only */
/* Dedicated AP3 idle context. HIA owns the ready tickets, stack choice and EOI. */
.section .idle_asm,"ax"
idle_actor:
    sub $8,%rsp
    lea idle_worker(%rip),%rax
    mov %rax,idle_top-16(%rip)
    movq $0x5a11c0de,idle_base(%rip)
    mov $idle_f2,%edi
    call idle_f0
    cmp $(idle_top-64),%rax
    jne failed
    mov %rax,%rsi
    lea idle_home(%rip),%rdi
    call hia_context_switch
    mov idle_saved(%rip),%rdi
    call idle_f1
    cmp $1,%rax
    jne failed
    call synchronize
    xor %eax,%eax
    sti
    hlt
idle_delivered:
    cli
    mov idle_selected(%rip),%rsi
    cmp idle_saved(%rip),%rsi
    jne failed
    lea idle_home(%rip),%rdi
    call hia_context_switch
    mov idle_saved(%rip),%rdi
    call idle_f3
    cmp $1,%rax
    jne failed
    mov %rax,idle_complete(%rip)
    add $8,%rsp
    ret

idle_worker:
    push %rbp
    movabs $0x123456abcdef0102,%r12
    mov %rsp,idle_first(%rip)
    lea idle_saved(%rip),%rdi
    mov idle_home(%rip),%rsi
    call hia_context_switch
idle_resumed:
    mov %r12,idle_marker(%rip)
    mov %rsp,idle_second(%rip)
    lea idle_saved(%rip),%rdi
    mov idle_home(%rip),%rsi
    call hia_context_switch
    jmp failed

.section .idle_data,"aw",@nobits
idle_ready: .skip 512
idle_metadata: .skip 2560
idle_slot: .skip 32
idle_selected: .skip 16
idle_saved: .skip 8
idle_home: .skip 8
idle_first: .skip 8
idle_second: .skip 8
idle_marker: .skip 8
idle_complete: .skip 8
.skip 928
.skip 12288
idle_base: .skip 16384
idle_top:
