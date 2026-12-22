#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive fixed real callback-runtime observation from the retained wait4 guest."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'tests/fixtures/tls_taskpair_pit_wait_v4.S'
BASE_IRQ = ROOT / 'tests/fixtures/tls_taskpair_pit_wait_v4_irq.inc.S'
BOOT = ROOT / 'tests/fixtures/tls_taskpair_callback_return_v5.S'
IRQ = ROOT / 'tests/fixtures/tls_taskpair_callback_return_v5_irq.inc.S'
PINS = ('bb1949f014e1683faa2f50e02a75e5440157ef4cb1350378242093e51c2749b8',
        '97f5eb9492ebd0ee2fcdfcc56c40ed6d07a3d8a3a849abf804407ce5d99ed320')
sha = lambda raw: hashlib.sha256(raw).hexdigest()

PREFIX = '''#ifndef CB_DUPLICATE_CONTROL
#define CB_DUPLICATE_CONTROL 0
#endif
#ifndef CB_INITIAL_CONTROL
#define CB_INITIAL_CONTROL 0
#endif
#ifndef CB_IRQ_RETURN_CONTROL
#define CB_IRQ_RETURN_CONTROL 0
#endif
#ifndef CB_WRAP_COUNTER
#define CB_WRAP_COUNTER 0
#endif
.set CB_ALLOCATION,1280
.set CB_ROW,4096
.set CB_BEFORE,128
.set CB_OBSERVED,1408
.set CB_AFTER,2688
.set CB_IRQ_ROW,2688
'''

HELPERS = r'''
/* Fixed fixture transport binds each runtime and capture slot by task index.
 * All completion decisions and runtime stores execute the original HIA owners.
 */
.global callback_runtime_initialize,callback_runtime_enter,callback_runtime_return
.global callback_runtime_irq_before,callback_runtime_irq_after
callback_runtime_initialize:
    pushq %rbp
    movq %rsp,%rbp
    leaq callback_allocation(%rip),%rdi
    movl $CB_ALLOCATION,%ecx
    movl $0xa5,%eax
    rep stosb
    leaq callback_runtime0(%rip),%rdi
    movl $512,%ecx
    movl $0x61,%eax
    rep stosb
    leaq callback_runtime1(%rip),%rdi
    movl $512,%ecx
    movl $0x92,%eax
    rep stosb
    movq $0,callback_runtime0+16(%rip)
    movq $0,callback_runtime1+16(%rip)
#if CB_WRAP_COUNTER
    movq $-1,%rax
#else
    xorl %eax,%eax
#endif
    movq %rax,callback_runtime0+32(%rip)
    movq %rax,callback_runtime0+40(%rip)
    movq %rax,callback_runtime1+32(%rip)
    movq %rax,callback_runtime1+40(%rip)
    movq $0,callback_capture0(%rip)
    movq $0,callback_capture1(%rip)
    leave
    ret
callback_runtime_enter:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    movq %rbx,%rbx
    shlq $12,%rbx
    leaq callback_rows(%rip),%rax
    addq %rax,%rbx
    movq 0(%r15),%rax
    movq %rax,0(%rbx)
    movq 8(%r15),%rax
    movq %rax,8(%rbx)
    movq %r14,24(%rbx)
    movq 32(%r15),%rax
    movq %rax,32(%rbx)
    leaq callback_allocation(%rip),%rsi
    leaq CB_BEFORE(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    leaq callback_runtime0(%rip),%rdi
    leaq callback_capture0(%rip),%rdx
    cmpq $0,8(%rbx)
    je 1f
    cmpq $1,8(%rbx)
    jne callback_refused
    leaq callback_runtime1(%rip),%rdi
    leaq callback_capture1(%rip),%rdx
1:  movl $512,%esi
    movl $8,%ecx
    movq %r14,%r8
    movq 32(%r15),%r9
    call native_disk_init_callback_observe
    movq %rax,40(%rbx)
    testq %rax,%rax
    jne callback_refused
    leaq callback_allocation(%rip),%rsi
    leaq CB_OBSERVED(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_return:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    movq %rbx,%rbx
    shlq $12,%rbx
    leaq callback_rows(%rip),%rax
    addq %rax,%rbx
    movq 16(%r15),%rax
    movq %rax,16(%rbx)
    leaq callback_runtime0(%rip),%r13
    cmpq $0,%rax
    je 1f
    cmpq $1,%rax
    jne callback_refused
    leaq callback_runtime1(%rip),%r13
1:  movq %r13,72(%rbx)
    cmpq $0,16(%r13)
    je callback_runtime_initial
    movq $1,64(%rbx)
    call callback_runtime_complete
    movq %rax,56(%rbx)
#if CB_DUPLICATE_CONTROL
    cmpq $0,0(%rbx)
    jne 2f
    call callback_runtime_complete
    movq %rax,80(%rbx)
    movq $1,88(%rbx)
    cmpq $-5,%rax
    jne callback_refused
2:
#endif
    jmp callback_runtime_snapshot
callback_runtime_initial:
    cmpq $2,0(%rbx)
    jne callback_refused
    cmpq $1,16(%rbx)
    jne callback_refused
#if CB_INITIAL_CONTROL
    call callback_runtime_complete
    movq %rax,80(%rbx)
    movq $2,88(%rbx)
    cmpq $-5,%rax
    jne callback_refused
#endif
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    call native_default_task_selected_frame_tls_v2
    movq %rax,56(%rbx)
callback_runtime_snapshot:
    leaq callback_allocation(%rip),%rsi
    leaq CB_AFTER(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    movq 56(%rbx),%rax
    movq %rax,48(%rbx)
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_complete:
    pushq %rbp
    movq %rsp,%rbp
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    movq %r13,%r8
    movl $512,%r9d
    call native_default_task_callback_return_tls_v4
    leave
    ret
callback_runtime_irq_before:
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    pushq %r13
    imulq $CB_IRQ_ROW,%rbx,%rbx
    leaq callback_irq_rows(%rip),%rax
    addq %rax,%rbx
    movq 0(%r15),%rax
    movq %rax,0(%rbx)
    movq 8(%r15),%rax
    movq %rax,8(%rbx)
    movq %r14,24(%rbx)
    movq 32(%r15),%rax
    movq %rax,32(%rbx)
    leaq callback_allocation(%rip),%rsi
    leaq 128(%rbx),%rdi
    movl $CB_ALLOCATION,%ecx
    rep movsb
#if CB_IRQ_RETURN_CONTROL
    cmpq $0,0(%rbx)
    jne 1f
    leaq callback_runtime1(%rip),%r13
    call callback_runtime_complete
    movq %rax,40(%rbx)
    movq $3,48(%rbx)
    cmpq $-5,%rax
    jne callback_refused
1:
#endif
    popq %r13
    popq %rbx
    leave
    ret
callback_runtime_irq_after:
    pushq %rbp
    movq %rsp,%rbp
    imulq $CB_IRQ_ROW,%rbx,%rdi
    leaq callback_irq_rows+1408(%rip),%rax
    addq %rax,%rdi
    leaq callback_allocation(%rip),%rsi
    movl $CB_ALLOCATION,%ecx
    rep movsb
    leave
    ret
'''

ALLOCATION = r'''
.balign 16
.global callback_allocation,callback_runtime0,callback_runtime1,callback_capture0,callback_capture1,callback_allocation_end
callback_allocation:
    .skip 32
callback_runtime0: .skip 512
    .skip 64
callback_runtime1: .skip 512
    .skip 64
callback_capture0: .skip 8
callback_capture1: .skip 8
    .skip 80
callback_allocation_end:
.global callback_rows,callback_rows_end,callback_irq_rows,callback_irq_rows_end
callback_rows: .skip 16*CB_ROW
callback_rows_end:
callback_irq_rows: .skip (PIT_ROUNDS+1)*CB_IRQ_ROW
callback_irq_rows_end:
'''


def replace_once(text, old, new):
    assert text.count(old) == 1, old[:100]
    return text.replace(old, new)


def sources():
    originals = [BASE.read_bytes(), BASE_IRQ.read_bytes()]
    assert tuple(map(sha, originals)) == PINS, 'immutable wait4 guest sources'
    boot, irq = [raw.decode() for raw in originals]
    boot = PREFIX + boot
    boot = replace_once(boot, '    leaq subject_text_begin(%rip),%rsi\n    leaq subject_before(%rip),%rdi',
        '    call callback_runtime_initialize\n    leaq subject_text_begin(%rip),%rsi\n    leaq subject_before(%rip),%rdi')
    boot = replace_once(boot, '    leaq owner0(%rip),%r13\n    cmpq $0,8(%r15)',
        '    call callback_runtime_enter\n    leaq owner0(%rip),%r13\n    cmpq $0,8(%r15)')
    old = '''authority_selected_arguments:
    leaq authority(%rip),%rdi
    movl $1408,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
authority_selected_call:
    call native_default_task_selected_frame_tls_v2
authority_selected_return:
'''
    boot = replace_once(boot, old, '''authority_selected_arguments:
authority_selected_call:
    call callback_runtime_return
authority_selected_return:
''')
    boot = replace_once(boot, '    movl $0x10,%eax\n    outl %eax,$0xf4', '''    leaq callback_header(%rip),%rsi
    movl $64,%ecx
    call emit
    leaq callback_rows(%rip),%rsi
    movl $(16*CB_ROW),%ecx
    call emit
    leaq callback_irq_rows(%rip),%rsi
    movl $((PIT_ROUNDS+1)*CB_IRQ_ROW),%ecx
    call emit
    leaq callback_allocation(%rip),%rsi
    movl $CB_ALLOCATION,%ecx
    call emit
    movl $0x10,%eax
    outl %eax,$0xf4''')
    boot = replace_once(boot, '.global fixture_functions_end\nfixture_functions_end:',
        HELPERS + '\n.global fixture_functions_end\nfixture_functions_end:')
    boot = replace_once(boot, 'header:\n    .ascii "HTLWARM4"', '''callback_header:
    .ascii "HTLCBR05"
    .quad 5,16,CB_ROW,CB_ALLOCATION,PIT_ROUNDS+1,CB_IRQ_ROW,CB_WRAP_COUNTER
header:
    .ascii "HTLWARM4"''')
    boot = replace_once(boot, '.section .note.GNU-stack,"",@progbits', ALLOCATION + '\n.section .note.GNU-stack,"",@progbits')
    boot = replace_once(boot, '#include "tls_taskpair_pit_wait_v4_irq.inc.S"', '#include "tls_taskpair_callback_return_v5_irq.inc.S"')
    irq = replace_once(irq, '    leaq 128(%r15),%rsi\n    call irq_observe',
        '    call callback_runtime_irq_before\n    leaq 128(%r15),%rsi\n    call irq_observe')
    assert irq.count('    call save_after\n') == 2
    irq = irq.replace('    call save_after\n', '    call save_after\n    call callback_runtime_irq_after\n')
    return {BOOT: boot.encode(), IRQ: irq.encode()}


def check():
    values = sources()
    for path, raw in values.items():
        assert path.read_bytes() == raw, path
    return {str(path.relative_to(ROOT)): dict(bytes=len(raw), sha256=sha(raw)) for path, raw in values.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if args.check:
        result = check()
    else:
        for path, raw in sources().items():
            assert not path.exists(), path
            path.write_bytes(raw)
        result = check()
    print(json.dumps(dict(status='PASS',sources=result,new_guest_executions=0),sort_keys=True))


if __name__ == '__main__':
    main()
