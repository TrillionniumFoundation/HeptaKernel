/* SPDX-License-Identifier: GPL-2.0-only
 * Actual CPL3 positional-vector workload. Linux executes this identical ELF.
 * R10 carries the full explicit offset; nonzero preserved R8 is pos_h.
 * 0x700000 is outside both PT_LOAD ranges, including the stack at601000.
 */
    leaq native_preadv_tables(%rip), %rsi
    movl $0x600100, %edi
    movl $40, %ecx
    rep movsq
    movb $0x58, 0x600c00
    movw $0x4759, 0x600c10
    movb $0x4f, 0x600c20
    movb $0x21, 0x600c30

    exec_call 0, 295, 1, 0xffffffffffffffff, 1025, -22, -1
    exec_call 1, 296, 4, 0xffffffffffffffff, 1025, -22, -1
    exec_call 2, 295, 1, 0xffffffffffffffff, 1025, -9, 0
    exec_call 3, 296, 4, 0xffffffffffffffff, 1025, -9, 0
    exec_call 4, 295, 2, 0xffffffffffffffff, 1025, -22, 0
    exec_call 5, 295, 2, 0xffffffffffffffff, 0, 0, 0x7fffffffffffffff
    exec_call 6, 295, 2, 0x600100, 2, -22, 0x7ffffffffffffffe
    exec_call 7, 295, 2, 0x600100, 2, 4, 1
    cmpw $0x5756, 0x600800
    jne exec_bad
    cmpw $0x5958, 0x600a00
    jne exec_bad
    exec_call 8, 8, 2, 0, 1, 2, 0
    exec_call 9, 8, 4, 0, 1, 3, 0
    exec_call 10, 32, 2, 0, 0, 0, 0
    exec_call 11, 295, 0, 0x600140, 2, 4, 0
    cmpl $0x00585755, 0x600880
    jne exec_bad
    exec_call 12, 8, 0, 0, 1, 2, 0
    exec_call 13, 295, 6, 0x600220, 2, 20, 0
    cmpl $0x464c457f, 0x600230
    jne exec_bad
    exec_call 14, 295, 0, 0x600160, 2, 3, 0
    cmpl $0x00575655, 0x600b00
    jne exec_bad
    exec_call 15, 296, 2, 0x6001a0, 2, 3, 2
    exec_call 16, 296, 0, 0x6001c0, 2, 1, 5
    exec_call 17, 8, 2, 0, 1, 2, 0
    exec_call 18, 257, -100, 0x600f10, 1026, 1, 0
    exec_call 19, 296, 1, 0x6001e0, 2, 1, 0
    exec_call 20, 8, 1, 0, 1, 0, 0
    exec_call 21, 296, 1, 0x600100, 2, -22, 0x7ffffffffffffffe
    exec_call 22, 296, 1, 0xffffffffffffffff, 0, 0, 0x7fffffffffffffff
    exec_call 23, 295, 2, 0x600100, 2, 0, 0x100000001
    exec_call 24, 295, 2, 0x600180, 2, -14, 0
    exec_call 25, 295, 2, 0x600120, 2, -14, 0x7fffffffffffffff
    exec_call 26, 295, 2, 0x600100, 0x100000002, 4, 1
    exec_call 27, 296, 2, 0x6001a0, 2, 3, 10
    exec_call 28, 295, 0, 0x600200, 2, 5, 7
    cmpw $0, 0x600d00
    jne exec_bad
    cmpl $0x00595800, 0x600d20
    jne exec_bad
    exec_call 29, 8, 0, 0, 1, 2, 0
    exec_call 30, 19, 2, 0x600100, 2, 4, 0
    exec_call 31, 20, 0, 0x6001e0, 2, 1, 0
    exec_call 32, 295, 2, 0x600100, 2, 4, 1
    exec_call 33, 8, 2, 0, 1, 7, 0
exec_old_code_probe:
    nop
    exec_call 34, 60, 0, 0, 0, 0, 0
    jmp exec_bad

.balign 8
native_preadv_tables:
    .quad 0x600800, 2, 0x600a00, 2
    .quad 0x600800, 2, 0x8000000000000000, 1
    .quad 0x600880, 2, 0x600881, 2
    .quad 0x600b00, 3, 0x700000, 2
    .quad 0x700000, 1, 0x600b20, 1
    .quad 0x600c00, 1, 0x600c10, 2
    .quad 0x600c20, 1, 0x700000, 2
    .quad 0x600c30, 1, 0x600c40, 0
    .quad 0x600d00, 2, 0x600d20, 3
    .quad 0x600230, 16, 0x600a20, 4
native_preadv_tables_end:
