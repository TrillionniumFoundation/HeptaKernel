/* SPDX-License-Identifier: GPL-2.0-only
 * Independent observation after the file-exec native publisher has succeeded.
 * These bytes supply no input or decision to the loader or return constructor.
 * Actual publication, full-frame construction and privilege return remain HIA.
 */
gopen_native_exec_observe:
    cmpq $59, gopen_saved(%rip)
    jne 9f
    cmpq $0, gopen_result(%rip)
    jne 9f
    subq $8, %rsp
    movq %cr3, %rax
    movq %rax, gopen_native_exec_context(%rip)
    movq pdpt(%rip), %rax
    movq %rax, gopen_native_exec_context+8(%rip)
    movq gexec_newpd(%rip), %rax
    movq %rax, gopen_native_exec_context+16(%rip)
    movq gexec_physical(%rip), %rdx
    movq %rdx, gopen_native_exec_context+24(%rip)
    movq 4096(%rax), %rdx
    movq %rdx, gopen_native_exec_context+32(%rip)
    movq 8192(%rax), %rdx
    movq %rdx, gopen_native_exec_context+40(%rip)
    movq 8200(%rax), %rdx
    movq %rdx, gopen_native_exec_context+48(%rip)
    movb $'X', %al
    leaq gopen_state(%rip), %rdi
    movl $9024, %esi
    call gopen_native_emit
    movb $'P', %al
    leaq gexec_reply(%rip), %rdi
    movl $9024, %esi
    call gopen_native_emit
    movb $'M', %al
    movq gexec_physical(%rip), %rdi
    movl $12288, %esi
    call gopen_native_emit
    movb $'T', %al
    leaq gopen_native_exec_context(%rip), %rdi
    movl $56, %esi
    call gopen_native_emit
    addq $8, %rsp
9:
    ret

.pushsection .data.boot,"aw",@progbits
.balign 8
gopen_native_exec_context: .zero 56
.popsection
