/* SPDX-License-Identifier: GPL-2.0-only
 * Independent NON-HIA observations after completed native publication.
 * This cannot choose mappings or return a syscall failure after the CAS.
 */
gexec_reexec_observe_publication:
    movq gexec_reexec_count(%rip), %r8
    cmpq $3, %r8
    jae gopen_bad_state
    movq gopen_state+9000(%rip), %rax
    leaq 2(%r8), %rdx
    cmpq %rdx, %rax
    jne gopen_bad_state
    movq %rax, gexec_reexec_receipt(%rip)
    leaq gexec_reexec_banks(%rip), %rsi
    movq (%rsi,%r8,8), %r9
    leaq gexec_reexec_tables(%rip), %rsi
    movq (%rsi,%r8,8), %r10
    movq pdpt(%rip), %rax
    andq $-4096, %rax
    cmpq %r10, %rax
    jne gopen_bad_state
    movq 16(%rax), %rdx
    andq $-4096, %rdx
    movq (%rdx), %rax
    andq $-97, %rax
    leaq 5(%r9), %rcx
    cmpq %rcx, %rax
    jne gopen_bad_state
    movq %r9, gexec_reexec_receipt+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, gexec_reexec_receipt+16(%rip)
    movq gopen_state+9016(%rip), %rax
    movq %rax, gexec_reexec_receipt+24(%rip)
    incq gexec_reexec_count(%rip)
    leaq gexec_reexec_marker(%rip), %rsi
    call puts64
    movq gexec_reexec_receipt(%rip), %rax
    call hex64
    leaq gexec_reexec_space(%rip), %rsi
    call puts64
    movq gexec_reexec_receipt+8(%rip), %rax
    call hex64
    leaq gexec_reexec_space(%rip), %rsi
    call puts64
    movq gexec_reexec_receipt+16(%rip), %rax
    call hex64
    leaq gexec_reexec_space(%rip), %rsi
    call puts64
    movq gexec_reexec_receipt+24(%rip), %rax
    call hex64
    leaq gexec_reexec_newline(%rip), %rsi
    call puts64
    ret
.pushsection .data.boot,"aw",@progbits
.balign 8
gexec_reexec_count: .quad 0
gexec_reexec_receipt: .zero 32
gexec_reexec_banks: .quad 0x800000, 0x803000, 0x800000
gexec_reexec_tables: .quad gexec_tables_a, gexec_tables_b, gexec_tables_a
gexec_reexec_marker: .asciz "HIA FILE REEXEC OBSERVED BANK "
gexec_reexec_space: .asciz " "
gexec_reexec_newline: .asciz "\n"
.popsection
