#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Construct the initial two task frames and publish boot ownership in HIA."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_boot_memory as discovery
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_boot_context_v1.hepta'
RAW = 'be38ee30f7b75309280cbf5276f88f5378824bc065afcccb86191a561c7390c3'
SETUP = """\
    leaq task0_frame(%rip),%rdi
    movq %rsp,%rsi
    leaq task0_loop(%rip),%rdx
    leaq task1_loop(%rip),%rcx
    leaq task_done(%rip),%r8
    leaq irq_dispatch(%rip),%r9
    call hia_owner_boot_prepare
owner_boot_prepared:
    leaq task0_stack_top-160(%rip),%rdx
    cmpq %rdx,%rax
    jne owner_lease_quarantine
"""
COMMIT = """\
    movq %rax,%rsi
    leaq task0_frame(%rip),%rdi
    call hia_owner_boot_commit
owner_boot_committed:
    leaq task0_stack_top-160(%rip),%rdi
    cmpq %rdi,%rax
    jne owner_lease_quarantine
"""


def caller():
    original = discovery.caller()
    start = '    movq $0x76543210,schedule_guard_lo(%rip)'
    register = '    leaq owner_registration(%rip),%rdi\n    leaq owner_epoch(%rip),%rsi'
    commit = '    call hia_owner_lease_initialize\n'
    restore = '    movq $0x5555,%r15\n    call hia_restore_frame'
    require(all(original.count(key) == 1 for key in (start, register, commit, restore)), 'setup boundaries')
    return (original[:original.index(start)] + SETUP +
            original[original.index(register):original.index(commit) + len(commit)] +
            COMMIT + original[original.index(restore):])


def layout(names, *, pages=1):
    discovery.layout(names, pages=pages)
    slots = names['task0_frame']
    for key, offset in {
        'stack64_top': -33112, 'task0_stack': -32968, 'task0_stack_top': -16584,
        'task1_stack': -16568, 'task1_stack_top': -184, 'resume_frame': -168,
        'resume_rsp': -8, 'schedule_guard_lo': 96, 'schedule_guard_hi': 112,
        'saved_gs_base': 120, 'irq_dispatch_slot': 128, 'captured_frames': 136,
    }.items():
        require(names[key] == slots+offset, 'initial context geometry: ' + key)
    require(names['task0_loop'] < names['task1_loop'] < names['task_done'] <
            names['irq_dispatch'] < names['stack64'], 'initial context entry labels')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'discovery'
    discovery.build(compiler, core, base)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'initial context compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    run('objcopy', '--redefine-sym', 'f0=hia_owner_boot_prepare',
        '--redefine-sym', 'f1=hia_owner_boot_commit', output / 'raw.o', output / 'bootctx.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', *discovery.CORE]
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'bootctx']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'initial context image text differs')
    report = {'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'stack_reclamation': False, 'fresh_guest_boots': 0}
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
