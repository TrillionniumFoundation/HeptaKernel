.text
.align 4
.global _start
.global __ordinary_sparc_call_add
.type _start,#function
_start:
 mov 7,%o0
.Lcall:
 .word 0x40000000
 .reloc .Lcall,R_SPARC_WDISP30,__ordinary_sparc_call_add
 mov 9,%o1
 mov 1,%g1
 ta 0x6d
 nop
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
