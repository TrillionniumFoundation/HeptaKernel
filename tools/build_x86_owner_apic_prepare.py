#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native APIC and PIC setup before the existing PIT calibration."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_idt_publish as idt
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_apic_prepare_v1.hepta'
MASK = ROOT / 'src/x86_pic_mask_all.hepta'
MASK_PIN = 'c854490f0b0ea654e50718b0507ba34513c43a3499de0ea8a797b12388473998'
MASK_RAW = 'dbfbf84d69b28c157d01054c120b1a748973079b177f1d85f3f0991e061716b8'
RAW = 'ca25c585aca417fa6bdb36e77384f665d3f95c7ba0774755908ea8bc303428bb'
EXPORTS = ('hia_owner_apic_save', 'hia_owner_apic_snapshot', 'hia_owner_apic_prepare')
SETUP = """\
    leaq saved_apic_msr(%rip),%rdi
    call hia_owner_apic_snapshot
owner_apic_snapshotted:
    testq %rax,%rax
    jz abort
    cmpq saved_apic_msr(%rip),%rax
    jne abort
    call hia_owner_mask_pic
owner_apic_masked:
    movq %rax,%rsi
    leaq saved_apic_msr(%rip),%rdi
    call hia_owner_apic_prepare
owner_apic_prepared:
    movabsq $APIC,%r12
    cmpq %r12,%rax
    jne abort
"""


def sources():
    return {
        'picmask': (checked(MASK, MASK_PIN), MASK_RAW, ('hia_owner_mask_pic',)),
        'apic': (SOURCE.read_bytes(), RAW, EXPORTS),
    }


def caller():
    original = idt.caller()
    start = '    movl $27,%ecx\n    rdmsr\n'
    begin = original.index(start, original.index('long64:\n'))
    after = original.index(idt.SETUP, begin) + len(idt.SETUP)
    stop = '    /* Invalid combined window budget must reject before changing gate. */'
    end = original.index(stop, after)
    require(original[begin:after].count('    rdmsr\n') == 1 and
            original[after:end].count('    outb %al,$0x61\n') == 1, 'ambiguous pre-calibration boundaries')
    return original[:begin] + idt.SETUP + SETUP + original[end:]


def layout(names):
    idt.layout(names)
    state = names['saved_apic_msr']
    require(state % 4096 == 0 and state == names['stack64_top'], 'APIC state placement')
    for key, delta in {'old_svr': 32, 'old_tpr': 36, 'old_pic1': 40, 'old_pic2': 41,
                       'old_timer_lvt': 44, 'old_timer_div': 48, 'saved_port61': 52, 'short_native': 56,
                       'irq_dispatch_slot': 33240}.items():
        require(names[key] == state + delta, 'APIC state geometry: ' + key)


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'idt'
    idt.build(compiler, core, base)
    for key, (source, pin, aliases) in sources().items():
        provider = compiler
        (output / (key + '.hepta')).write_bytes(source)
        raw = run(provider, input=source, env={'PATH': ''})
        require(raw == run(provider, input=source, env={'PATH': ''}), 'repeat compilation differs')
        path = output / (key + '-raw.o')
        path.write_bytes(raw)
        checked(path, pin)
        options = [arg for i, name in enumerate(aliases) for arg in ('--redefine-sym', f'f{i}={name}')]
        run('objcopy', *options, path, output / (key + '.o'))
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live', *idt.sources()]
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'live/registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, *sources()]))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'APIC image text differs')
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
