/* SPDX-License-Identifier: GPL-2.0-only */
/* Retain the original syscall number across the unmodified HIA frame bridge. */
.section .text,"ax"
.global __wrap_native_disk_init_usercopy_frame
__wrap_native_disk_init_usercopy_frame:
    push %rdi
    pushq 112(%rdi)
    sub $8,%rsp
    call __real_native_disk_init_usercopy_frame
    add $8,%rsp
    pop %rsi
    pop %rdi
    mov %eax,%edx
    jmp native_disk_init_yield
.section .note.GNU-stack,"",@progbits
