/* SPDX-License-Identifier: GPL-2.0-only
 * beta checks old alpha write exclusion was released, then re-execs alpha.
 */
#include "guest_file_reexec_common.inc.S"
.global _start
.section .text,"ax",@progbits
_start:
    movq 8(%rsp), %rbx
    cmpl $0x61746562, (%rbx)
    jne rex_bad
    cmpb $0, 4(%rbx)
    jne rex_bad
    rex_start
    movl $0x656e6f64, 0x600f80
    movb $0, 0x600f84
    rex_call 72, 0, 1, 0, -9
    rex_call 72, 2, 1, 0, -9
    rex_call 8, 4, 0, 1, 3
    rex_call 8, 6, 0, 1, 0
    rex_call 257, -100, 0x600f10, 1, -26
    rex_call 257, -100, 0x600f10, 512, -26
    rex_call 257, -100, 0x600f00, 1, 0
    movb $0x21, 0x600800
    rex_call 18, 0, 0x600800, 1, 1
    rex_call 59, 0x600f00, 0x600f40, 0, -26
    rex_call 3, 0
    rex_call 59, 0x600f00, 0x600f40, 0, -8
    rex_call 257, -100, 0x600f00, 2, 0
    movb $0x7f, 0x600800
    rex_call 18, 0, 0x600800, 1, 1
    rex_call 3, 0
    rex_call 257, -100, 0x600f00, 524288, 0
#ifdef HEPTAKERNEL_REEXEC_REFUSE_THIRD
    rex_call 59, 0x600f00, 0x600f40, 0, -5
    rex_call 72, 0, 1, 0, 1
    rex_call 8, 4, 0, 1, 3
#endif
    rex_call 59, 0x600f00, 0x600f40, 0, 0
    jmp rex_bad
    rex_helpers
