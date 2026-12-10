/* SPDX-License-Identifier: GPL-2.0-only
 * Real CPL3 positional-vector-v2 workload, also executed as identical Linux ELF.
 * R10 is the full offset; R8 is ignored pos_h; R9 is the full raw RWF word.
 * Table/payload faults use700000, outside both ELF PT_LOAD ranges.
 */
    leaq native_preadv2_tables(%rip), %rsi
    movl $0x600100, %edi
    movl $40, %ecx
    rep movsq
    movb $0x58, 0x600c00
    movw $0x4759, 0x600c10
    movb $0x4f, 0x600c20
    movb $0x21, 0x600c30

    exec_call 0, 327, 1, 0xffffffffffffffff, 1025, -22, -2, 512
    exec_call 1, 327, 1, 0xffffffffffffffff, 1025, -9, -1, 512
    exec_call 2, 327, 2, 0xffffffffffffffff, 1025, -22, -1, 512
    exec_call 3, 327, 2, 0xffffffffffffffff, 1, -14, 0, 512
    exec_call 4, 327, 2, 0xffffffffffffffff, 0, 0, 0x7fffffffffffffff, 48
    exec_call 5, 328, 2, 0x600100, 2, -22, 0x7ffffffffffffffe, 48
    exec_call 6, 327, 2, 0x600100, 2, 4, 1, 0x9341f20100000000
    cmpw $0x5756, 0x600800
    jne exec_bad
    cmpw $0x5958, 0x600a00
    jne exec_bad
    exec_call 7, 8, 2, 0, 1, 2, 0
    exec_call 8, 32, 2, 0, 0, 0, 0
    exec_call 9, 327, 0, 0x600140, 2, 4, -1, 0
    cmpl $0x005a5957, 0x600880
    jne exec_bad
    exec_call 10, 8, 2, 0, 1, 6, 0
    exec_call 11, 8, 4, 0, 1, 3, 0
    exec_call 12, 328, 0, 0x6001a0, 2, 3, 1, 0
    exec_call 13, 8, 2, 0, 1, 6, 0
    exec_call 14, 257, -100, 0x600f10, 1026, 1, 0
    exec_call 15, 328, 1, 0x6001e0, 2, 1, 1, 32
    exec_call 16, 8, 1, 0, 1, 0, 0
    exec_call 17, 328, 2, 0x6001e0, 2, 1, 0, 16
    exec_call 18, 8, 2, 0, 1, 6, 0
    exec_call 19, 328, 1, 0x6001a0, 2, 3, -1, 32
    exec_call 20, 8, 1, 0, 1, 3, 0
    exec_call 21, 327, 2, 0x600100, 2, 1, -1, 0
    cmpb $0x21, 0x600800
    jne exec_bad
    exec_call 22, 8, 0, 0, 1, 7, 0
    exec_call 23, 327, 2, 0x600180, 2, -95, 0, 512
    exec_call 24, 327, 2, 0x600120, 2, -14, 0, 512
    exec_call 25, 327, 2, 0x600100, 2, -22, 100, 48
    exec_call 26, 328, 2, 0x600100, 2, -95, 0, 8
    exec_call 27, 327, 2, 0x600100, 2, -95, 0, 64
    exec_call 28, 328, 2, 0x600100, 2, -95, 0, 128
    exec_call 29, 327, 2, 0x600100, 0x100000002, 4, 1, 263
    cmpw $0x4759, 0x600800
    jne exec_bad
    cmpw $0x5947, 0x600a00
    jne exec_bad
    exec_call 30, 295, 2, 0x600100, 2, 4, 0
    cmpw $0x5958, 0x600800
    jne exec_bad
    cmpw $0x4747, 0x600a00
    jne exec_bad
    exec_call 31, 296, 0, 0x6001e0, 2, 1, 10
    exec_call 32, 19, 2, 0x600160, 2, 3, 0
    cmpl $0, 0x600b00
    jne exec_bad
    exec_call 33, 8, 0, 0, 1, 10, 0
exec_old_code_probe:
    nop
    exec_call 34, 60, 0, 0, 0, 0, 0
    jmp exec_bad

.balign 8
native_preadv2_tables:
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
native_preadv2_tables_end:
