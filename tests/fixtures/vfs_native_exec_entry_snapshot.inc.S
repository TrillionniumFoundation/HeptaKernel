/* SPDX-License-Identifier: GPL-2.0-only
 * Independent CPL3 first-entry witness. It is data, never a return decision.
 * The complete 176-byte snapshot is below the admitted startup argv/auxv.
 */
.macro native_exec_entry_snapshot
    movq %r15, 0x601800
    movq %r14, 0x601808
    movq %r13, 0x601810
    movq %r12, 0x601818
    movq %r11, 0x601820
    movq %r10, 0x601828
    movq %r9, 0x601830
    movq %r8, 0x601838
    movq %rbp, 0x601840
    movq %rdi, 0x601848
    movq %rsi, 0x601850
    movq %rdx, 0x601858
    movq %rcx, 0x601860
    movq %rbx, 0x601868
    movq %rax, 0x601870
    leaq _start(%rip), %rax
    movq %rax, 0x601878
    movl $0, %eax
    movw %cs, %ax
    movq %rax, 0x601880
    pushfq
    popq %rax
    movq %rax, 0x601888
    movq %rsp, 0x601890
    movl $0, %eax
    movw %ss, %ax
    movq %rax, 0x601898
    movl $0, %eax
    movw %gs, %ax
    movq %rax, 0x6018a0
    movabsq $0x45584543534e4150, %rax
    movq %rax, 0x6018a8
    movq 0x601870, %rax
.endm
