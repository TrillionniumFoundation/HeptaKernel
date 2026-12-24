/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in original six-word PMM ABI bridge. HIA owns lock and allocator
 * semantics; this transport only preserves registers and maps admission
 * errors into a disjoint return space. Never used by default build.
 */
.section .text,"ax"
.code64
.global f0
.type f0,@function
.hidden default_pmm_serial_lock_f0
.hidden default_pmm_core_f0
f0:
    pushq %rbx
    subq $64,%rsp
    movq %rdi,0(%rsp)
    movq %rsi,8(%rsp)
    movq %rdx,16(%rsp)
    movq %rcx,24(%rsp)
    movq %r8,32(%rsp)
    movq %r9,40(%rsp)
    movl $1,%eax
    cpuid
    movl %ebx,%r9d
    shrl $24,%r9d
    leaq default_pmm_owner_descriptor(%rip),%rdi
    movq $24,%rsi
    movq 32(%rsp),%rdx
    movq 40(%rsp),%rcx
    xorq %r8,%r8
.global default_pmm_acquire_call,default_pmm_acquire_return
default_pmm_acquire_call:
    call default_pmm_serial_lock_f0
default_pmm_acquire_return:
    movq %rax,%r11
    shrq $52,%r11
    testq %r11,%r11
    jnz transport_error
    movq %rax,48(%rsp)
    movq 0(%rsp),%rdi
    movq 8(%rsp),%rsi
    movq 16(%rsp),%rdx
    movq 24(%rsp),%rcx
    movq 32(%rsp),%r8
    movq 40(%rsp),%r9
.global default_pmm_core_call,default_pmm_core_return
default_pmm_core_call:
    call default_pmm_core_f0
default_pmm_core_return:
    movl %eax,56(%rsp)
    leaq default_pmm_owner_descriptor(%rip),%rdi
    movq $24,%rsi
    movq 32(%rsp),%rdx
    movq 40(%rsp),%rcx
    movq $1,%r8
    movq 48(%rsp),%r9
.global default_pmm_release_call,default_pmm_release_return
default_pmm_release_call:
    call default_pmm_serial_lock_f0
default_pmm_release_return:
    movq %rax,%r11
    shrq $52,%r11
    testq %r11,%r11
    jnz transport_error
    movl 56(%rsp),%eax
    jmp finish
transport_error:
    movl %r11d,%eax
    orl $0x80000000,%eax
finish:
    addq $64,%rsp
    popq %rbx
    ret
.size f0,.-f0
/* Only the opt-in fixture exposes observation of its descriptor. */
.global default_pmm_owner_fixture_address
.type default_pmm_owner_fixture_address,@function
default_pmm_owner_fixture_address:
    leaq default_pmm_owner_descriptor(%rip),%rax
    ret
.size default_pmm_owner_fixture_address,.-default_pmm_owner_fixture_address
.section .data,"aw"
.balign 8
.hidden default_pmm_owner_descriptor
.global default_pmm_owner_descriptor
default_pmm_owner_guard_before:
    .quad 0xa55aa55a5aa55aa5
default_pmm_owner_descriptor:
    .quad 0,0,0
default_pmm_owner_guard_after:
    .quad 0xa55aa55a5aa55aa5
.section .note.GNU-stack,"",@progbits
