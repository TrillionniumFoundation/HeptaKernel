#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a real wait4/retain-current PIT fixture from the frozen TLS guest."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'tests/fixtures/tls_taskpair_pit_v3.S'
IRQ_BASE=ROOT/'tests/fixtures/tls_taskpair_pit_v3_irq.inc.S'
TARGET=ROOT/'tests/fixtures/tls_taskpair_pit_wait_v4.S'
IRQ_TARGET=ROOT/'tests/fixtures/tls_taskpair_pit_wait_v4_irq.inc.S'
PINS={BASE:'21ae58f3002b61d380bdea9145c623e199d5fbe70d58790432b5ee6c1a519838',
      IRQ_BASE:'41709bd092d400c8f3b93435e0a5d87693e3a29bf4da99dbf9a5d179bbad8726'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def once(raw,old,new):
    assert raw.count(old)==1,old
    return raw.replace(old,new,1)

def sources():
    for path,digest in PINS.items():assert sha(path.read_bytes())==digest,path
    main=BASE.read_text()
    main=once(main,'#ifndef PIT_RETURN_ORIGINAL_FRAME\n#define PIT_RETURN_ORIGINAL_FRAME 0\n#endif\n',
        '#ifndef PIT_STAY_SKIP_SCHEDULE\n#define PIT_STAY_SKIP_SCHEDULE 0\n#endif\n'
        '#ifndef PIT_STAY_OBSERVE_CONTROL\n#define PIT_STAY_OBSERVE_CONTROL 0\n#endif\n')
    main=once(main,'    cmpq $24,40(%r15)\n    jne ordinary_dispatch\n',
        '    cmpq $24,40(%r15)\n    je transfer_before_dispatch\n'
        '    cmpq $61,40(%r15)\n    jne ordinary_dispatch\ntransfer_before_dispatch:\n')
    main=once(main,'    cmpq $24,40(%r15)\n    je switching\n',
        '    cmpq $24,40(%r15)\n    je switching\n    cmpq $61,40(%r15)\n    je switching\n')
    main=once(main,'    .quad 24,0,0,USER_FS+512,USER_GS+512,0\ncases1:',
        '    .quad 61,-1,USER_DATA+256,USER_FS+512,USER_GS+512,0\ncases1:')
    main=once(main,'user_syscall:\n    syscall\n',
        '    /* Real wait4 options=0 and rusage=NULL; every syscall restores flags. */\n'
        '    cmpq $61,%rax\n    jne 7f\n    movq $0,%rdx\n    movq $0,%r10\n'
        '7:  pushq $514\n    popfq\nuser_syscall:\n    syscall\n')
    main=once(main,'.ascii "HTLPWRM3"\n    .quad 3,16,',
        '.ascii "HTLWARM4"\n    .quad 4,16,')
    main=once(main,'#include "tls_taskpair_pit_v3_irq.inc.S"',
        '#include "tls_taskpair_pit_wait_v4_irq.inc.S"')
    irq=IRQ_BASE.read_text()
    irq=once(irq,'    movq %rax,8(%r15)\n',
        '    movq %rax,8(%r15)\n    movq %rax,16(%r15)\n')
    irq=once(irq,'    cmpq $2,232(%rdx,%rax)\n    jne irq_bad\n',
        '    /* Only a real wait4-created BLOCKED peer admits this fixture. */\n'
        '    cmpq $3,232(%rdx,%rax)\n    jne irq_bad\n')
    start=irq.index('    leaq 128(%r15),%rdi\n    call irq_transfer_witness\n')
    end=irq.index('    call irq_selected\n',start)
    original=irq[start:end]
    assert original.count('call native_default_task_pit_schedule_tls_v3')==1
    assert original.count('call native_tls_taskpair_restore_v2')==1
    assert original.count('call native_tls_pair_cr3_switch')==1
    replacement='''#if PIT_STAY_OBSERVE_CONTROL
    /* A deliberately pending transfer must prevent the selected-frame return. */
    leaq 128(%r15),%rdi
    call irq_transfer_witness
    leaq transfer_witness(%rip),%rdi
    movl $128,%esi
    leaq transfer_state(%rip),%rdx
    movl $3584,%ecx
    call native_tls_taskpair_observe_irq_v3
    movq %rax,48(%r15)
    testq %rax,%rax
    jne irq_failed
    leaq transfer_state(%rip),%rsi
    leaq OBSERVED(%r15),%rdi
    movl $448,%ecx
    rep movsq
#endif
#if !PIT_STAY_SKIP_SCHEDULE
    leaq authority(%rip),%rdi
    movl $1408,%esi
    call native_default_task_pit_schedule_tls_v3
    movq %rax,56(%r15)
    movq %rax,16(%r15)
    cmpq 8(%r15),%rax
    jne irq_failed
#endif
'''
    irq=irq[:start]+replacement+irq[end:]
    irq=once(irq,'#if PIT_RETURN_ORIGINAL_FRAME\n    movq %r14,%rax\n#else\n'
        '    movq 88(%r15),%rax\n#endif\n','    movq 88(%r15),%rax\n')
    irq=once(irq,'.ascii "HTLPITV3"','.ascii "HTLWIRQ4"')
    assert 'call native_tls_taskpair_restore_v2' not in irq
    assert 'call native_tls_pair_cr3_switch' not in irq
    assert 'call native_tls_taskpair_activate_irq_v3' not in irq
    assert irq.count('call native_default_task_pit_capture_tls_v3')==1
    assert irq.count('call native_default_task_pit_schedule_tls_v3')==1
    assert irq.count('call native_tls_taskpair_observe_irq_v3')==1
    return {TARGET:main.encode(),IRQ_TARGET:irq.encode()}

def check():
    result=sources()
    for path,raw in result.items():assert path.read_bytes()==raw,path
    return dict(status='PASS',sources={str(p.relative_to(ROOT)):sha(raw) for p,raw in result.items()},
        frozen_base={str(p.relative_to(ROOT)):digest for p,digest in PINS.items()},
        actual_wait4_arguments=[-1,0x40004100,0,0],
        ordinary_authority_bodies_changed=0,ordinary_transfer_bodies_changed=0,
        new_guest_executions=0,default_runtime_connected=False,full_linux_acceptance='HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');args=p.parse_args()
    if not __debug__:p.error('Assertions required')
    if not args.check:
        for path,raw in sources().items():path.write_bytes(raw)
    print(json.dumps(check(),sort_keys=True))

if __name__=='__main__':main()
