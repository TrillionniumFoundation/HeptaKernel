/* SPDX-License-Identifier: GPL-2.0-only
 * beta observes range-CLOEXEC publication, then reuses a fd before alpha.
 */
#include "guest_file_reexec_close_range_common_v1.inc.S"
#include "fixtures/vfs_native_exec_entry_snapshot.inc.S"
.global _start
.section .text,"ax",@progbits
_start:
    native_exec_entry_snapshot
.global native_exec_after_snapshot
native_exec_after_snapshot:
    movq 8(%rsp), %rbx
    cmpl $0x61746562, (%rbx)
    jne rex_bad
    cmpb $0, 4(%rbx)
    jne rex_bad
    rex_start
    movl $0x656e6f64, 0x600f80
    movb $0, 0x600f84
    rex_call 72, 0, 1, 0, -9
    rex_call 72, 1, 1, 0, -9
    rex_call 8, 2, 0, 1, 5
    rex_call 257, -100, 0x600f00
    rex_call 72, 0, 1
    rex_call 32, 0, 0, 0, 1
    rex_call 436, 0, 0, 4
    rex_call 8, 0, 7, 0, 7
    rex_call 8, 1, 0, 1, 7
    rex_call 59, 0x600f00, 0x5fffff, 0, -14
    rex_call 72, 0, 1, 0, 1
    rex_call 72, 1, 1
#ifdef HEPTAKERNEL_REEXEC_REFUSE_THIRD
    rex_call 59, 0x600f00, 0x600f40, 0, -5
    rex_call 72, 0, 1, 0, 1
    rex_call 8, 1, 0, 1, 7
#endif
    rex_call 59, 0x600f00, 0x600f40
    jmp rex_bad
    rex_helpers
