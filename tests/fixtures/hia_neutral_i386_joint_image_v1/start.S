/* Independent neutral user-mode test harness, no operation other than calls and test exit. */
#ifndef E0
#define E0 0x10101010
#define E1 0x20202020
#define E2 0x30303030
#define E3 0x40404040
#define E4 0x50505050
#define E5 0x60606060
#define E6 0x70707070
#endif
.text
.globl _start
.type _start,@function
.macro test1 symbol, value, expected
    sub $12,%esp
    push $\value
    call \symbol
    add $16,%esp
    .byte 0x3d
    .long \expected
    jne fail
.endm
.macro test2 symbol, a, b, expected
    sub $8,%esp
    push $\b
    push $\a
    call \symbol
    add $16,%esp
    .byte 0x3d
    .long \expected
    jne fail
.endm
_start:
    test1 native_hia_neutral_i386_value_v1,7,E0
    test2 native_hia_neutral_i386_binary_v1,7,3,E1
    test1 native_hia_neutral_i386_chain_v1,7,E2
    test1 native_hia_neutral_i386_branch_v1,7,E3
    test2 native_hia_neutral_i386_loop_v1,7,3,E4
    test %edx,%edx
    jne fail
    test1 native_hia_neutral_i386_call_v1,7,E5
    test1 native_hia_neutral_i386_dataref_v1,255,E6
    test2 native_hia_neutral_i386_loop_v1,7,17,0
    cmp $1,%edx
    jne fail
    test1 native_hia_neutral_i386_dataref_v1,256,256
    xor %ebx,%ebx
    jmp finish
fail:
    mov $2,%ebx
finish:
    mov $1,%eax
    int $0x80
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
