.text
.align 4
.global __ordinary_sparc_call_add
.global __ordinary_sparc_add
.type __ordinary_sparc_call_add,#function
__ordinary_sparc_call_add:
 save %sp, -176, %sp
 mov %i1, %o1
 .Lneutralcall:
 .word 0x40000000
 .reloc .Lneutralcall,R_SPARC_WDISP30,__ordinary_sparc_add
 mov %i0, %o0
 xor %o0, 90, %i0
 return %i7+8
 nop
.size __ordinary_sparc_call_add, .-__ordinary_sparc_call_add
.section .note.GNU-stack,"",@progbits
