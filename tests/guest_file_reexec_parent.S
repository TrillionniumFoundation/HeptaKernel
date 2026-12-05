/* SPDX-License-Identifier: GPL-2.0-only
 * alpha runs twice: create/exec beta, then verify reuse and its released pin.
 */
#include "guest_file_reexec_common.inc.S"
.global _start, rex_child, rex_child_end
.section .text,"ax",@progbits
_start:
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
    rex_call 72, 1, 1, 0, -9
    rex_call 72, 3, 1, 0, -9
    rex_call 72, 5, 1, 0, -9
    rex_call 8, 2, 0, 1, 2
    rex_call 8, 4, 0, 1, 3
    rex_call 8, 6, 0, 1, 0
    leaq rex_child(%rip), %rsi
    movl $0x600000, %edi
    movl $(rex_child_end-rex_child), %ecx
    rep movsb
    rex_call 18, 2, 0x600000, (rex_child_end-rex_child), (rex_child_end-rex_child)
    rex_call 77, 2, (rex_child_end-rex_child)
    rex_call 257, -100, 0x600f00, 1, -26
    movl $0x61746562, 0x600f80
    movb $0, 0x600f84
    rex_call 59, 0x600f10, 0x600f40, 0, -26
    rex_call 3, 2
    rex_call 257, -100, 0x600f00, 524288, 0
#ifdef HEPTAKERNEL_REEXEC_REFUSE_SECOND
    rex_call 59, 0x600f10, 0x600f40, 0, -5
    rex_call 72, 0, 1, 0, 1
    rex_call 8, 6, 0, 1, 0
#endif
    rex_call 59, 0x600f10, 0x600f40, 0, 0
    jmp rex_bad
rex_final:
    rex_call 72, 0, 1, 0, -9
    rex_call 72, 6, 1, 0, 0
    rex_call 8, 4, 0, 1, 3
    rex_call 8, 6, 0, 1, 0
    rex_call 257, -100, 0x600f00, 1, -26
    rex_call 257, -100, 0x600f00, 512, -26
    rex_call 257, -100, 0x600f10, 1, 0
    movl $0x4c494154, 0x600800
    rex_call 1, 0, 0x600800, 4, 4
    rex_call 32, 6, 0, 0, 1
    rex_call 8, 6, 9, 0, 9
    rex_call 8, 1, 0, 1, 9
    rex_call 8, 4, 0, 1, 3
    rex_call 60, 0
    jmp rex_bad
    rex_helpers
rex_child:
    .incbin "build/guest-file-reexec-child.bin"
rex_child_end:
