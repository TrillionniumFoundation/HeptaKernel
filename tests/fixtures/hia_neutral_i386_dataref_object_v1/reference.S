/* Independent bounded ordinary neutral read-only table lookup. */
.text
.globl native_hia_neutral_i386_dataref_v1
.type native_hia_neutral_i386_dataref_v1,@function
native_hia_neutral_i386_dataref_v1:
    mov 4(%esp),%eax
    cmp $255,%eax
    ja bad
    movzbl __ordinary_rodata(,%eax,1),%eax
    ret
bad:
    mov $256,%eax
    ret
.size native_hia_neutral_i386_dataref_v1,.-native_hia_neutral_i386_dataref_v1
.section .note.GNU-stack,"",@progbits
