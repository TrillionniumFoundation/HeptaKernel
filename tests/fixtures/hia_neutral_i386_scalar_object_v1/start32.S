/* Local freestanding target harness; the syscall only returns the test exit code. */
.text
.globl _start
.type _start,@function
_start:
    call ordinary_consume
    mov %eax,%ebx
    mov $1,%eax
    int $0x80
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
