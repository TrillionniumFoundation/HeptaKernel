#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publish raw selection and EOI results in native HIA on the owner IRQ path."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_frame_contract as contract
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_irq_result_v1.hepta'
RAW = '685ba6b644c3ae83a733b375aebfde2c4e502c1652671c6fb41e2f88942f76cb'
EXPORTS = ('hia_owner_record_selected', 'hia_owner_record_eoi')
SELECT = """\
    movq %rax,%rdx
    movq %rbp,%rsi
    leaq task0_frame(%rip),%rdi
    call hia_owner_record_selected
owner_result_selected:
    testq %rax,%rax
    jz owner_lease_quarantine
"""
EOI = """\
    movq %rax,%rdx
    movq %r13,%rsi
    leaq task0_frame(%rip),%rdi
    call hia_owner_record_eoi
owner_result_eoi:
"""


def caller():
    original = contract.caller()
    begin = original.index('    movq %rax,owner_lease_last_result(%rip)\n',
                           original.index('    call hia_owner_lease_select_mutate\n'))
    end = original.index('    movq %rax,%rdx\n', begin)
    require(original[begin:end].count('    movq %rax,owner_lease_selected_frame(%rip)\n') == 1,
            'selection result boundary')
    text = original[:begin] + SELECT + original[end:]
    change = contract.apic.idt.temporary.registers.rewrite
    text = change(text, '    call f4\n    movq %rax,eoi_status(%rip)\n', '    call f4\n' + EOI)
    edge = 'owner_idtr: .skip 16\n'
    return change(text, edge, edge + 'owner_eoi_completed: .skip 8\n')


def layout(names):
    contract.layout(names)
    slots = names['task0_frame']
    for key, offset in {'owner_eoi_completed': 1160, 'eoi_status': -33088,
                        'actual_switches': 80, 'native_owner_publications': 192}.items():
        require(names[key] == slots + offset, 'IRQ result layout: ' + key)
    require(names['owner_eoi_completed'] + 8 <= names['owner_pmm_reserved'], 'EOI counter overlap')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'contract'
    contract.build(compiler, core, base)
    source = SOURCE.read_bytes()
    (output / 'result.hepta').write_bytes(source)
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'repeat compilation differs')
    path = output / 'result-raw.o'
    path.write_bytes(raw)
    checked(path, RAW)
    options = [arg for i, name in enumerate(EXPORTS) for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, path, output / 'result.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live', *contract.apic.idt.sources(), *contract.apic.sources(), 'contract']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'apic/idt/live/registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'result']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'IRQ result image text differs')
    report = {'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'original_stack_reclamation': False, 'fresh_guest_boots': 0}
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
