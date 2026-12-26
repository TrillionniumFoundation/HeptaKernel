/* Ordinary test shim: exact caller-owned 24-byte return buffer and copied 8 values. */
.text
.globl neutral_call_sret
.type neutral_call_sret,@function
neutral_call_sret:
    mov %rsi,%r11
    push 56(%r11)
    push 48(%r11)
    push 40(%r11)
    mov 0(%r11),%rsi
    mov 8(%r11),%rdx
    mov 16(%r11),%rcx
    mov 24(%r11),%r8
    mov 32(%r11),%r9
    call native_hia_neutral_sysv_sret_v1
    add $24,%rsp
    ret
.size neutral_call_sret,.-neutral_call_sret
.section .note.GNU-stack,"",@progbits
