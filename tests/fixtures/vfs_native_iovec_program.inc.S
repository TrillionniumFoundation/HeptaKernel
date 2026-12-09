/* SPDX-License-Identifier: GPL-2.0-only
 * Actual CPL3 vector workload. The identical ELF also executes on Linux.
 * 0x700000 is outside both mapped PT_LOAD segments, including stack601000.
 * Tables are copied from this immutable ELF before the first actual syscall;
 * later overlap tests deliberately overwrite one imported descriptor pair.
 */
    leaq native_iovec_tables(%rip), %rsi
    movl $0x600100, %edi
    movl $44, %ecx
    rep movsq
    movb $0x58, 0x600c00
    movw $0x4759, 0x600c10
    movb $0x4f, 0x600c20
    movb $0x21, 0x600c30
    movw $0x7978, 0x600c50

    exec_call 0, 19, 1, 0xffffffffffffffff, 1025, -9, 0
    exec_call 1, 20, 4, 0xffffffffffffffff, 1025, -9, 0
    exec_call 2, 19, 2, 0xffffffffffffffff, 1025, -22, 0
    exec_call 3, 19, 2, 0xffffffffffffffff, 0, 0, 0
    exec_call 4, 19, 2, 0x700000, 1, -14, 0
    exec_call 5, 19, 2, 0x600120, 2, -22, 0
    exec_call 6, 19, 2, 0x600140, 2, -14, 0

    exec_call 7, 19, 2, 0x600100, 2, 4, 0
    cmpw $0x5857, 0x600800
    jne exec_bad
    cmpw $0x5a59, 0x600a00
    jne exec_bad
    exec_call 8, 8, 2, 0, 1, 6, 0
    exec_call 9, 8, 4, 0, 1, 3, 0
    exec_call 10, 32, 2, 0, 0, 0, 0
    exec_call 11, 8, 0, 0, 0, 0, 0
    exec_call 12, 19, 0, 0x600160, 2, 4, 0
    cmpl $0x00585755, 0x600880
    jne exec_bad
    exec_call 13, 8, 2, 0, 1, 4, 0
    exec_call 14, 8, 0, 0, 0, 0, 0

    exec_call 15, 19, 6, 0x600240, 2, 20, 0
    cmpl $0x464c457f, 0x600250
    jne exec_bad
    cmpl $0x003e0002, 0x600a20
    jne exec_bad
    exec_call 16, 19, 0, 0x600180, 2, 3, 0
    cmpl $0x00575655, 0x600b00
    jne exec_bad
    exec_call 17, 8, 2, 0, 1, 3, 0
    exec_call 18, 19, 2, 0x6001a0, 2, -14, 0
    exec_call 19, 20, 2, 0x6001c0, 2, 3, 0
    exec_call 20, 20, 0, 0x6001e0, 2, 1, 0
    exec_call 21, 8, 2, 0, 1, 7, 0

    exec_call 22, 257, -100, 0x600f10, 1026, 1, 0
    exec_call 23, 20, 1, 0x600200, 2, 1, 0
    exec_call 24, 8, 1, 0, 1, 8, 0
    exec_call 25, 20, 1, 0xffffffffffffffff, 0, 0, 0
    exec_call 26, 8, 0, 0, 1, 7, 0
    exec_call 27, 18, 2, 0x600c50, 2, 2, 10
    exec_call 28, 19, 0, 0x600220, 2, 5, 0
    cmpw $0x0021, 0x600d00
    jne exec_bad
    cmpl $0x00797800, 0x600d20
    jne exec_bad
    exec_call 29, 8, 2, 0, 1, 12, 0
    exec_call 30, 19, 0, 0x6001a0, 2, 0, 0
    exec_call 31, 19, 2, 0x600140, 2, -14, 0
    exec_call 32, 19, 2, 0xffffffffffffffff, 0x100000000, 0, 0
    exec_call 33, 3, 0, 0, 0, 0, 0
exec_old_code_probe:
    nop
    exec_call 34, 60, 0, 0, 0, 0, 0
    jmp exec_bad

.balign 8
native_iovec_tables:
    .quad 0x600800, 2, 0x600a00, 2
    .quad 0x8000000000000000, 1, 0x600800, 0x8000000000000000
    .quad 0x600800, 2, 0x8000000000000000, 1
    .quad 0x600880, 2, 0x600881, 2
    .quad 0x600b00, 3, 0x700000, 2
    .quad 0x700000, 1, 0x600b20, 1
    .quad 0x600c00, 1, 0x600c10, 2
    .quad 0x600c20, 1, 0x700000, 2
    .quad 0x600c30, 1, 0x600c40, 0
    .quad 0x600d00, 2, 0x600d20, 3
    .quad 0x600250, 16, 0x600a20, 4
native_iovec_tables_end:
