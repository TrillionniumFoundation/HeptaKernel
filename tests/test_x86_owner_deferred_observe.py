#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential execution of both original and candidate observer spans on Linux x86-64."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_deferred_observe as observer


def stub(source, label):
    begin, end = source.index(observer.START), source.index(observer.END)
    span = source[begin:end]
    for local in ('observe_next_irq', 'observe_selected0', 'enter_held', 'quarantine'):
        span = span.replace('owner_lease_' + local, label + '_lease_' + local)
    return f"""
.text
.globl {label}_observe
{label}_observe:
    pushq %rbp
    movq %rdi,%rbp
{span}
{label}_lease_enter_held:
    movl $1,%eax
    popq %rbp
    ret
{label}_lease_quarantine:
    xorl %eax,%eax
    popq %rbp
    ret
"""


def exercise(output):
    parent = observer.frozen_caller()
    candidate = (output / 'caller.S').read_text()
    observer.require(candidate == observer.replace_span(parent), 'caller mismatch')
    observer.checked(output / 'observe.bin', '87b1ab4a4ca4663e7dc541f5fd71b9d22ea2c6f5cd2d0e04c62d8e5b2711d67d')
    with observer.irq_archive() as archive:
        samples = b''.join(observer.member(archive, observer.PREFIX + f'{board}/{time}-bss.bin')
                           for board in ('pc', 'q35') for time in (0, 1))
        (output / 'baseline.elf').write_bytes(observer.member(archive, observer.PREFIX + 'guest.elf'))
    names = observer.symbols(output / 'baseline.elf')
    labels = ['pml4', 'task0_stack_top', 'task1_stack_top']
    for anchor, fields in observer.GROUPS.items():
        labels += [anchor, *fields]
    common = parent[parent.index('.section .bss,'):].replace('.section .bss,', '.section .owner_bss,')
    asm = common + '\n.globl ' + ','.join(labels) + '\n'
    asm += stub(parent, 'old') + stub(candidate, 'new')
    (output / 'host.S').write_text(asm)
    host = output / 'host'
    observer.run('cc', '-O2', '-Wall', '-Wextra', '-Werror', '-no-pie', '-fno-pie',
                 '-Wl,-z,noexecstack', f"-Wl,--section-start=.owner_bss={names['pml4']:#x}",
                 output / 'host.S', observer.ROOT / 'tests/fixtures/x86_owner_deferred_observe_host.c',
                 output / 'observe.o', '-o', host)
    live = observer.symbols(host)
    observer.require(all(live[key] == names[key] for key in labels), 'capture addresses moved')
    result = json.loads(observer.run(host, input=samples))
    observer.require(result == {'differential': 3342, 'accepted': 12, 'refused': 3330,
                                'geometry_refused': 11}, 'case totals differ')
    (output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    observer.build(args.compiler, args.output)
    print(exercise(args.output))
