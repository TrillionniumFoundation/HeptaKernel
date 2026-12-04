/* SPDX-License-Identifier: GPL-2.0-only */
/* Actual positional syscalls carry the offset in R10; every preserved argument
 * and register is checked by the shared independent CPL3 call macro. */
.pushsection .data.boot,"aw",@progbits
.balign 8
gio_return_sites:
.popsection
gio_user_start:
    gio_fill
    gio_call 0, 17, 0, 0x600010, 7, 7, 5
    gio_bytes 0x600010, gpio_f, 7
    gio_same 0x600000, 16, 0x5a
    gio_same 0x600017, 4073, 0x5a
    gio_call 1, 8, 1, 0, 1, 0
    gio_fill
    movl $0x5a5a5958, 0x600000
    gio_call 2, 18, 1, 0x600000, 3, 3, 2
    gio_bytes 0x600000, gpio_xyz, 3
    gio_same 0x600003, 4093, 0x5a
    gio_call 3, 8, 0, 0, 1, 0
    gio_fill
    gio_call 4, 0, 0, 0x600000, 8, 8
    gio_bytes 0x600000, gpio_after_write, 8
    gio_same 0x600008, 4088, 0x5a
    gio_fill
    gio_call 5, 17, 1, 0x600100, 12, 12, 0
    gio_bytes 0x600100, gpio_after_write, 12
    gio_same 0x600000, 256, 0x5a
    gio_same 0x60010c, 3828, 0x5a
    gio_call 6, 8, 1, 0, 1, 8
    movl $0x45504950, 0x600000
    gio_call 7, 18, 0, 0x600000, 4, 4, 64
    gio_bytes 0x600000, gpio_pipe, 4
    gio_fill
    gio_call 8, 17, 1, 0x600040, 64, 38, 30
    gio_bytes 0x600040, gpio_gap_a, 38
    gio_same 0x600000, 64, 0x5a
    gio_same 0x600066, 3994, 0x5a
    gio_call 9, 8, 0, 0, 1, 8
    movw $0x7a7a, 0x600000
    gio_call 10, 1, 1, 0x600000, 2, 2
    gio_fill
    gio_call 11, 17, 0, 0x600010, 8, 8, 8
    gio_bytes 0x600010, gpio_middle, 8
    gio_same 0x600000, 16, 0x5a
    gio_same 0x600018, 4072, 0x5a
    gio_fill
    gio_call 12, 17, 2, 0x600000, 16, 6, 4090
    gio_bytes 0x600000, gpio_b_tail, 6
    gio_same 0x600006, 4090, 0x5a
    gio_call 13, 17, 2, 0, 0, 0, 0x7fffffffffffffff
    gio_call 14, 18, 0, 0, 0, 0, 0x7fffffffffffffff
    gio_call 15, 17, 0, 0, 0, -22, -1
    gio_call 16, 18, 4, 0x600000, 1, -22, -1
    gio_call 17, 17, 4, -1, 1, -9, 3
    gio_call 18, 18, 2, -1, 1, -9, 1
    gio_call 19, 17, 0, 0x600000, 1, -22, 0x7fffffffffffffff
    gio_call 20, 18, 0, 0x600000, 3, -22, 0x7ffffffffffffffe
    gio_call 21, 17, 0, 0x600000, 4097, -22, 0
    gio_call 22, 17, 0, 0x600fff, 2, -14, 0
    gio_call 23, 18, 0, 0x600fff, 2, -14, 0
    gio_fill
    gio_call 24, 17, 0, 0x600000, 8, 0, 4096
    gio_same 0x600000, 4096, 0x5a
    movabsq $0x8786858483828180, %rax
    movq %rax, 0x600000
    gio_call 25, 18, 3, 0x600000, 8, 2, 4094
    gio_bytes 0x600000, gpio_c_input, 8
    gio_same 0x600008, 4088, 0x5a
    gio_fill
    gio_call 26, 17, 3, 0x600100, 16, 8, 4088
    gio_bytes 0x600100, gpio_c_tail, 8
    gio_same 0x600000, 256, 0x5a
    gio_same 0x600108, 3832, 0x5a
    gio_call 27, 8, 3, 0, 1, 4090
    gio_fill
    gio_call 28, 0, 3, 0x600000, 6, 6
    gio_bytes 0x600000, gpio_c_read, 6
    gio_same 0x600006, 4090, 0x5a
    gio_call 29, 18, 3, 0x600000, 1, -28, 4096
    gio_call 30, 17, 0, -1, 0, -14, 0
    gio_call 31, 17, 0, 0x600000, 2, 0, 0x7ffffffffffffffd
    gio_fill 0x6b
    gio_call 32, 18, 0, 0x600000, 4096, 4096, 0
    gio_same 0x600000, 4096, 0x6b
    gio_call 33, 8, 1, 0, 1, 10
    gio_fill
    gio_call 34, 17, 0, 0x600000, 4096, 4096, 0
    gio_same 0x600000, 4096, 0x6b
    gio_fill
    gio_call 35, 0, 1, 0x600000, 3, 3
    gio_same 0x600000, 3, 0x6b
    gio_same 0x600003, 4093, 0x5a
    gio_fill
    gio_call 36, 17, 0, 0x600010, 4, 4, 7
    gio_same 0x600010, 4, 0x6b
    gio_same 0x600000, 16, 0x5a
    gio_same 0x600014, 4076, 0x5a
    gio_call 37, 8, 0, 0, 1, 13
    gio_call 38, 18, 0, 0, 0, 0, 4096
    gio_fill
    gio_call 39, 17, (GIO_HIGH|1), 0x600000, 1, 1, 0
    gio_same 0x600000, 1, 0x6b
    gio_same 0x600001, 4095, 0x5a
gio_user_ok:
    ud2
gio_user_bad:
    ud2
gpio_f: .ascii "fghijkl"
gpio_xyz: .ascii "XYZ"
gpio_after_write: .ascii "abXYZfghijkl"
gpio_pipe: .ascii "PIPE"
gpio_gap_a: .ascii "45"
            .zero 32
            .ascii "PIPE"
gpio_middle: .ascii "zzklmnop"
gpio_b_tail: .byte 0x9d, 0xae, 0xbf, 0xd0, 0xe1, 0xf2
gpio_c_input: .byte 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87
gpio_c_tail: .byte 0x63, 0x63
gpio_c_read: .zero 4
             .byte 0x80, 0x81
gio_user_end:
