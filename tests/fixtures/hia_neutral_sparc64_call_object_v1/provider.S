.text
.align 4
.global __ordinary_sparc_add
.type __ordinary_sparc_add,#function
__ordinary_sparc_add:
 retl
 add %o0, %o1, %o0
.size __ordinary_sparc_add, .-__ordinary_sparc_add
.global __ordinary_sparc_xor
.type __ordinary_sparc_xor,#function
__ordinary_sparc_xor:
 retl
 xor %o0, %o1, %o0
.size __ordinary_sparc_xor, .-__ordinary_sparc_xor
.section .note.GNU-stack,"",@progbits
