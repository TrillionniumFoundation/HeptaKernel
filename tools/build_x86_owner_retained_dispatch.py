#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the retained-job decision, acquisition and accounting as local HIA calls."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_irq_gs as gs
from build_x86_owner_deferred_observe import ROOT, checked, require

SOURCE = ROOT / 'src/x86_owner_retained_dispatch_v1.hepta.in'
REUSE = ROOT / 'src/x86_owner_reuse_v1.hepta'
REUSE_SHA = '50a62e567f25c19682301cb9c8e4c097cb023d4e9b6c86a113e036f99b698b12'
NAMES = tuple(key for key in gs.dispatch.NAMES if key != 'reuse')
EXPORTS = {i: name for i, name in gs.EXPORTS.items() if i not in (29, 48)}
EXPORTS.update({57: 'hia_owner_retained_next', 58: 'hia_owner_retained_enter', 59: 'hia_owner_retained_ready'})


def compose():
    original = gs.compose().decode()
    exports = 'exports(f21,f23,f29,f32,f48,f51,f52)'
    require(original.count(exports) == 1, 'original GS exports')
    source = original.replace(exports, 'exports(f21,f23,f32,f51,f52,f57,f58,f59)')
    header, _, body = checked(REUSE, REUSE_SHA).decode().split('\n', 2)
    require(header == source.splitlines()[0] and re.findall(r'(?m)^fn f(\d+)\(', body) == list('0123'),
            'retained module shape')
    body = re.sub(r'(?m)(^fn f|"function":"f)(\d+)', lambda hit: hit[1] + str(53+int(hit[2])), body)
    normalized, _ = gs.dispatch.normalize(source + body.rstrip() + '\n' + SOURCE.read_text())
    return normalized.encode()

ADMITTED = '3ad7895b7bde10c6f98c16a95a00297f6ae9dab9dfd6dc38610127e3faeab01c'
RAW = '7420f8358b1959c2fda1ed35b5171d0b2a3dfdcdf3ddad904e582a844fecc99c'


FAULTS = {
    'epoch4': ('    movq $4,%rsi\nowner_reuse_acquire:', '    movq $6,%rsi\nowner_reuse_acquire:'),
    'epoch6': ('    movq %rax,%rsi\n    jmp owner_reuse_acquire',
               '    movq $4,%rsi\n    jmp owner_reuse_acquire'),
    'epoch8': ('    movq %rax,%rsi\n    jmp owner_reuse_acquire',
               '    movq %rax,%rsi\n    andq $6,%rsi\n    jmp owner_reuse_acquire'),
    'oldip': ('    leaq task_done(%rip),%rdx\n    leaq owner_reuse_job',
              '    leaq task_done+1(%rip),%rdx\n    leaq owner_reuse_job'),
    'job0': ('    call hia_owner_retained_enter', '    leaq 8(%rdx),%rdx\n    call hia_owner_retained_enter'),
    'job1': ('    call hia_owner_retained_enter', '    andq $5,%rsi\n    call hia_owner_retained_enter'),
}


def caller(mode='normal'):
    require(mode == 'normal' or mode in FAULTS, 'unknown retained mode')
    text = gs.caller()
    first = text.index('    movq $4,%r12\n', text.index('owner_reuse_stale:\n'))
    prepared = text.index('    leaq resume_frame(%rip),%rdi\n', first)
    job = text.index('owner_reuse_job:\n', prepared)
    accounted = text.index('owner_reuse_accounted:\n', job)
    closed = text.index('owner_reuse_closed:\n', accounted)
    halt = text.index('owner_terminal_halt:\n', closed)
    require(text[first:prepared].count('    call ') == 2 and text[job:accounted].count('    call ') == 3
            and text[closed:halt].count('    jmp ') == 2, 'retained bridge shape')
    bridge = text[:first] + """\
    movq $4,%rsi
owner_reuse_acquire:
    leaq task0_frame(%rip),%rdi
    leaq task_done(%rip),%rdx
    leaq owner_reuse_job(%rip),%rcx
    call hia_owner_retained_next
owner_reuse_prepared:
    cmpq $8,%rax
    je owner_terminal_halt
""" + text[prepared:job] + """\
owner_reuse_job:
    movq %rsi,%r12
    movq %rsp,%rdx
    call hia_owner_retained_enter
""" + text[accounted:closed] + """\
owner_reuse_closed:
    testq %rax,%rax
    jz owner_lease_quarantine
    movq %rax,%rsi
    jmp owner_reuse_acquire
""" + text[halt:]
    if mode in FAULTS:
        old, new = FAULTS[mode]
        require(bridge.count(old) == 1, 'retained refusal site')
        bridge = bridge.replace(old, new)
    return bridge


def layout(names):
    gs.layout(names)
    slots = names['task0_frame']
    offsets = {'task0_departures': 64, 'task1_departures': 72, 'owner_epoch': 320,
               'owner_lease_phase': 352, 'owner_lease_failure_phase': 360, 'owner_pmm_phase': 568,
               'owner_regs_phase': 728, 'owner_live_phase': 1088, 'stack64_top': -33112}
    require(all(names[key] - slots == offset for key, offset in offsets.items()), 'retained offsets')


def link(compiler, base, output, mode='normal'):
    return gs.dispatch.link_provider(compiler, base, output, mode, compose(), ADMITTED, RAW, EXPORTS,
                                     caller(mode), layout, page_rodata=True, modules=NAMES)


def build(compiler, core, output):
    return gs.dispatch.build(compiler, core, output, link_fn=link)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
