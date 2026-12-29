/* SPDX-License-Identifier: GPL-2.0-only
 * alpha marks fd aliases, exercises failed exec, and runs again after beta.
 */
#include "guest_file_reexec_close_range_common_v1.inc.S"
#include "fixtures/vfs_native_exec_entry_snapshot.inc.S"
.global _start, rex_child, rex_child_end
.section .text,"ax",@progbits
_start:
    native_exec_entry_snapshot
.global native_exec_after_snapshot
native_exec_after_snapshot:
    movq 8(%rsp), %rbx
    xorl %r13d, %r13d
    cmpl $0x68706c61, (%rbx)
    jne 1f
    cmpw $0x0061, 4(%rbx)
    jne rex_bad
    jmp 2f
1:  cmpl $0x656e6f64, (%rbx)
    jne rex_bad
    cmpb $0, 4(%rbx)
    jne rex_bad
    movl $1, %r13d
2:  rex_start
    testl %r13d, %r13d
    jnz rex_final
    rex_call 8, 2, 0, 1, 2
    leaq rex_child(%rip), %rsi
    movl $0x600000, %edi
    movl $(rex_child_end-rex_child), %ecx
    rep movsb
    rex_call 18, 2, 0x600000, (rex_child_end-rex_child), (rex_child_end-rex_child)
    rex_call 77, 2, (rex_child_end-rex_child)
    rex_call 3, 2
    rex_call 257, -100, 0x600f00, 0, 0
    rex_call 32, 0, 0, 0, 1
    rex_call 32, 0, 0, 0, 2
    rex_call 436, 0, 1, 4
    rex_call 72, 0, 1, 0, 1
    rex_call 72, 1, 1, 0, 1
    rex_call 72, 2, 1
    rex_call 8, 0, 5, 0, 5
    rex_call 8, 2, 0, 1, 5
    movl $0x61746562, 0x600f80
    movb $0, 0x600f84
    rex_call 59, 0x600f10, 0x5fffff, 0, -14
    rex_call 72, 0, 1, 0, 1
    rex_call 72, 1, 1, 0, 1
    rex_call 8, 2, 0, 1, 5
#ifdef HEPTAKERNEL_REEXEC_REFUSE_SECOND
    rex_call 59, 0x600f10, 0x600f40, 0, -5
    rex_call 72, 0, 1, 0, 1
    rex_call 8, 2, 0, 1, 5
#endif
    rex_call 59, 0x600f10, 0x600f40
    jmp rex_bad
rex_final:
    rex_call 72, 0, 1, 0, -9
    rex_call 72, 1, 1
    rex_call 8, 1, 0, 1, 7
    rex_call 8, 2, 0, 1, 5
    rex_call 8, 4, 0, 1, 3
    rex_call 257, -100, 0x600f10
    rex_call 72, 0, 1
    rex_call 436, 0, 0, 0
    rex_call 32, 1, 0, 0, 0
    rex_call 72, 0, 1
    rex_call 8, 0, 11, 0, 11
    rex_call 8, 1, 0, 1, 11
    rex_call 60, 0
    jmp rex_bad
    rex_helpers
rex_child:
    .incbin "build/guest-file-reexec-close-range-child.bin"
rex_child_end:
