/* Neutral freestanding test entry, only returns pass/fail via Linux user-mode exit. */
#ifndef EXPECT_CALL
#define EXPECT_CALL 0x11223344
#endif
#ifndef EXPECT_DATA
#define EXPECT_DATA 0x55667788
#endif
.text
.globl _start
.type _start,@function
_start:
    sub $12,%esp
    push $7
    call native_hia_neutral_i386_call_v1
    add $16,%esp
    .byte 0x3d
    .long EXPECT_CALL
    jne fail
    sub $12,%esp
    push $255
    call native_hia_neutral_i386_dataref_v1
    add $16,%esp
    .byte 0x3d
    .long EXPECT_DATA
    jne fail
    xor %ebx,%ebx
    jmp finish
fail:
    mov $2,%ebx
finish:
    mov $1,%eax
    int $0x80
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
