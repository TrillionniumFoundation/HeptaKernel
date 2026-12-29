/* Independent ordinary neutral forwarding ABI. */
.text
.globl native_hia_neutral_tail_forward_v1
.type native_hia_neutral_tail_forward_v1,@function
native_hia_neutral_tail_forward_v1:
    jmp native_hia_neutral_tail_recv_v1
.size native_hia_neutral_tail_forward_v1,.-native_hia_neutral_tail_forward_v1
.section .note.GNU-stack,"",@progbits
