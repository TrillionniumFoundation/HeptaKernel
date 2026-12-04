/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent non-HIA user observer, linked as a distinct static ELF64. */
#define GFX_BUILD_ELF_B 1
.set GFX_USER_BAD, gfxb_user_bad
#include "../../arch/x86_64/vfs_guest_fd_exec_user.inc.S"
.section .text,"ax",@progbits
.global _start
_start:
    cmpq $0x4242, %rax
    jne gfxb_user_bad
    gfx_call 25, 72, 0, 1, 0, -9
    gfx_call 26, 72, 1, 1, 0, -9
    gfx_call 27, 72, 2, 1, 0, 0
    gfx_call 28, 72, 3, 1, 0, 0
    gfx_read_user 29, 2, 0x63, 1
    gfx_read_user 30, 3, 0x56, 1
    gfx_call 31, 33, 2, 0, 0, 0
    gfx_call 32, 72, 0, 1, 0, 0
    gfx_read_user 33, 0, 0x5a, 0
    gfx_call 34, 3, 2, 0, 0, 0
    gfx_call 35, 72, 2, 1, 0, -9
gfxb_user_ok:
    ud2
gfxb_user_bad:
    ud2
