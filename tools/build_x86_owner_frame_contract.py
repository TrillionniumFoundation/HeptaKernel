#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select exact stack and instruction contracts in HIA on IRQ and retained job entries."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_apic_prepare as apic
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_frame_contract_v1.hepta'
RAW = '79791ffd4524ddf1da1221d1622ea0c389cafec7d3aa666dae8d22340d732d78'
EXPORTS = ('hia_owner_irq_contract', 'hia_owner_job_contract')
READ = """\
    testq %rax,%rax
    jz owner_lease_quarantine
    movq 0(%rax),%rsi
    movq 8(%rax),%rdx
    movq 16(%rax),%rcx
    movq 24(%rax),%r8
"""
IRQ = """\
    movq %rax,%rcx
    leaq task0_frame(%rip),%rdi
    movq %rbp,%rsi
    leaq owner_frame_contracts(%rip),%rdx
    call hia_owner_irq_contract
owner_irq_contract_selected:
""" + READ
JOB = """\
    movq %rsi,%rcx
    movq %rsp,%rsi
    leaq owner_frame_contracts(%rip),%rdx
    call hia_owner_job_contract
owner_job_contract_selected:
""" + READ + '    movq %rsp,%rdi\n'
RECORDS = """\
owner_frame_contracts:
    .quad task0_stack_top,task0_loop,task0_end,0
    .quad task1_stack_top,task1_loop,task1_end,1
owner_frame_contracts_end:
"""


def caller():
    original = apic.caller()
    first = original.index('    /* Pass actual boot-owned label addresses')
    after = original.index('current_frame_check:\n', first)
    require(original[first:after].count('current_frame_task1:') == 1, 'IRQ contract boundary')
    text = original[:first] + IRQ + original[after:]
    first = text.index('    movq %rsp,%rdi\n    cmpq $5,%r12\n', text.index('owner_reuse_job:\n'))
    after = text.index('owner_reuse_check:\n', first)
    require(text[first:after].count('owner_reuse_check_one:') == 1, 'job contract boundary')
    text = text[:first] + JOB + text[after:]
    edge = 'owner_ud_request: .quad 6,frame_ud_handler,0,0,0\n'
    return apic.idt.temporary.registers.rewrite(text, edge, edge + RECORDS)


def layout(names):
    apic.layout(names)
    slots = names['task0_frame']
    table = names['owner_frame_contracts']
    require(slots - names['pml4'] == 65880 and names['pml4']-4096 <= table <= names['pml4']-64 and
            table % 8 == 0 and names['owner_frame_contracts_end'] == table+64, 'immutable frame contracts')
    require(names['task0_stack_top'] == slots-16584 and names['task1_stack_top'] == slots-184 and
            names['interrupt_count'] == slots-33104 and names['captured_frames'] == slots+136,
            'frame selection geometry')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'apic'
    apic.build(compiler, core, base)
    source = SOURCE.read_bytes()
    (output / 'contract.hepta').write_bytes(source)
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'repeat compilation differs')
    path = output / 'contract-raw.o'
    path.write_bytes(raw)
    checked(path, RAW)
    options = [arg for i, name in enumerate(EXPORTS) for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, path, output / 'contract.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live', *apic.idt.sources(), *apic.sources()]
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'idt/live/registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'contract']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'frame contract image text differs')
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
