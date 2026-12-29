/* Independent ordinary i386 direct call with external PC-relative relocation. */
.text
.globl native_hia_neutral_i386_call_v1
.type native_hia_neutral_i386_call_v1,@function
native_hia_neutral_i386_call_v1:
    sub $8,%esp
    push 12(%esp)
    call native_hia_neutral_i386_chain_v1
    add $12,%esp
    xor $0x12345678,%eax
    ret
.size native_hia_neutral_i386_call_v1,.-native_hia_neutral_i386_call_v1
.section .note.GNU-stack,"",@progbits
