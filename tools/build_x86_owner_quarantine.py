#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build tagged fail-stop and six deliberately refused owner guests."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_irq_result as result_gate
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_quarantine_v1.hepta'
RAW = '7e772097fb6e304991daa2861ec15b605f83e5dff8f076fe00aa88fe77cf639b'
EXPORTS = ('hia_owner_refusal_record', 'hia_owner_quarantine')
QUARANTINE = """\
owner_lease_quarantine:
    cli
    leaq task0_frame(%rip),%rdi
    movq %rsp,%rsi
    call hia_owner_quarantine
owner_lease_quarantine_halt:
    hlt
owner_quarantine_after_halt:
    jmp owner_lease_quarantine_halt
"""
REFUSALS = {
    # Keep each negative path separate from the normal binary. Only the
    # designated input changes. There is no runtime test-mode switch.
    'selection': ('    call hia_owner_lease_select_mutate\n    movq %rax,%rdx\n',
                  '    call hia_owner_lease_select_mutate\n    xorq %rdx,%rdx\n'),
    'eoi': ('    call f4\n    movq %rax,%rdx\n', '    call f4\n    movq $9,%rdx\n'),
    'recapture': ('    movq %rbp,%rdx\n    leaq task0_stack_top-160(%rip),%rcx\n',
                  '    xorq %rdx,%rdx\n    leaq task0_stack_top-160(%rip),%rcx\n'),
    'release': ('owner_terminal_retired:\n    cmpq $1,%rax\n    jne owner_lease_quarantine\n'
                '    leaq owner_registration(%rip),%rdi\n    movq $3,%rsi\n',
                'owner_terminal_retired:\n    cmpq $1,%rax\n    jne owner_lease_quarantine\n'
                '    leaq owner_registration(%rip),%rdi\n    movq $1,%rsi\n'),
    'job0': ('    movq %rsi,%rcx\n    movq %rsp,%rsi\n',
             '    xorq %rcx,%rcx\n    movq %rsp,%rsi\n'),
    'job1': ('    movq %rsi,%rcx\n    movq %rsp,%rsi\n',
             '    movq %rsi,%rcx\n    andq $5,%rcx\n    movq %rsp,%rsi\n'),
}


def caller(mode='normal'):
    original = result_gate.caller()
    begin = original.index('owner_lease_quarantine:\n')
    end = original.index('frame_ud_handler:\n', begin)
    require(original[begin:end].count('    hlt\n') == 1, 'quarantine boundary')
    change = result_gate.contract.apic.idt.temporary.registers.rewrite
    edge = 'owner_eoi_completed: .skip 8\n'
    text = change(original[:begin] + QUARANTINE + original[end:], edge,
                  edge + 'owner_refusal_sp: .skip 8\nowner_refusal_source: .skip 8\n')
    if mode != 'normal':
        text = change(text, *REFUSALS[mode])
    return text


def layout(names):
    result_gate.layout(names)
    slots = names['task0_frame']
    require(names['owner_refusal_sp'] == slots+1168 and names['owner_refusal_source'] == slots+1176 and
            slots+1184 <= names['owner_pmm_reserved'] and slots-names['stack64_top'] == 33112,
            'refusal state or stack layout')


def variant(base, output, mode, provider):
    if mode != 'normal':
        output.mkdir(parents=True, exist_ok=False)
    (output / 'quarantine.hepta').write_bytes(SOURCE.read_bytes())
    path = output / 'quarantine-raw.o'
    path.write_bytes(provider)
    checked(path, RAW)
    options = [arg for i, name in enumerate(EXPORTS) for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, path, output / 'quarantine.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live', *result_gate.contract.apic.idt.sources(), *result_gate.contract.apic.sources(), 'contract', 'result']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller(mode))
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'contract/apic/idt/live/registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'quarantine']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'quarantine image text differs')
    report = {'mode': mode, 'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'original_stack_reclamation': False, 'fresh_guest_boots': 0}
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'result'
    result_gate.build(compiler, core, base)
    raw = run(compiler, input=SOURCE.read_bytes(), env={'PATH': ''})
    require(raw == run(compiler, input=SOURCE.read_bytes(), env={'PATH': ''}), 'repeat compilation differs')
    report = variant(base, output, 'normal', raw)
    for mode in REFUSALS:
        variant(base, output / mode, mode, raw)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
