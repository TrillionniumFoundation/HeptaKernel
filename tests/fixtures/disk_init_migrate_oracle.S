/* SPDX-License-Identifier: GPL-2.0-only */
/* Linux x86-64 comparison process, never linked with the kernel.
 * stdin contains four syscall arguments followed by one user page.
 * stdout returns the raw syscall result followed by that entire page. */
.section .probe,"aw",@nobits
.balign 4096
page:
    .skip 4096
.section .bss
.balign 16
args:
    .skip 32
answer:
    .skip 8
.section .text
.global _start
_start:
    mov $args,%esi
    mov $32,%edx
    xor %edi,%edi
    xor %eax,%eax
    syscall
    test %rax,%rax
    jz exit
    cmp $32,%rax
    jne fail
    mov $page,%esi
    mov $4096,%edx
    xor %eax,%eax
    call transfer
    mov args(%rip),%rdi
    mov args+8(%rip),%rsi
    mov args+16(%rip),%rdx
    mov args+24(%rip),%r10
    mov $256,%eax
    syscall
    mov %rax,answer(%rip)
    mov $answer,%esi
    mov $8,%edx
    mov $1,%edi
    mov $1,%eax
    call transfer
    mov $page,%esi
    mov $4096,%edx
    mov $1,%eax
    call transfer
    jmp _start
transfer:
    mov %eax,%r8d
more:
    mov %r8d,%eax
    syscall
    test %rax,%rax
    jle fail
    add %rax,%rsi
    sub %rax,%rdx
    jne more
    ret
fail:
    mov $1,%edi
    jmp quit
exit:
    xor %edi,%edi
quit:
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
