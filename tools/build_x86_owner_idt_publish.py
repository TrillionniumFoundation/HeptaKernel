#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose HIA IDT gate encoding, full table checks, LIDT and GS publication."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_live_stack as temporary
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_idt_publish_v1.hepta'
GATE = ROOT / 'src/x86_idt_gate.hepta'
ACTIVATE = ROOT / 'src/x86_idt_activate.hepta'
GATE_PIN = '2a38f5e25f8e313227f96b0673fef44f4eedeb6376d66cf5cfc80528a783448a'
ACTIVATE_PIN = 'ccb63ef7fa13fd1425fa30f748ce4017b916543ad325ad314a7568f2c54ea3a1'
RAW = '83a6f4e3ebf9c0ab95134317446386f5ad41e273139ee28c0c0ef69d39492165'
GATE_RAW = '207b88e3b1a4dcd4662a6f6549a9ce2b42727eed0fda1bfb01d9cc89bb8308bf'
ACTIVATE_RAW = '050fc9629b6d3cc73d1637477456255f300a13cf068f71da819094a747de35ed'
EXPORTS = ('hia_owner_idt_check', 'hia_owner_idt_publish', 'hia_owner_idt_gs')
SETUP = """\
    leaq owner_irq_request(%rip),%rdi
    movq $40,%rsi
    leaq owner_irq_reply(%rip),%rdx
    movq $16,%rcx
    leaq idt(%rip),%r8
    movq $4096,%r9
    call hia_owner_idt_gate
owner_idt_irq:
    testl %eax,%eax
    jnz abort
    leaq owner_ud_request(%rip),%rdi
    movq $40,%rsi
    leaq owner_ud_reply(%rip),%rdx
    movq $16,%rcx
    leaq idt(%rip),%r8
    movq $4096,%r9
    call hia_owner_idt_gate
owner_idt_ud:
    testl %eax,%eax
    jnz abort
    leaq idt(%rip),%rdi
    leaq hia_irq_entry(%rip),%rsi
    leaq frame_ud_handler(%rip),%rdx
    leaq irq_dispatch(%rip),%rcx
    call hia_owner_idt_publish
owner_idt_published:
    leaq owner_idtr(%rip),%rdi
    cmpq %rdi,%rax
    jne abort
    call hia_owner_idt_load
owner_idt_loaded:
    movq %rax,%rdx
    leaq idt(%rip),%rdi
    leaq irq_dispatch(%rip),%rsi
    call hia_owner_idt_gs
owner_idt_dispatched:
    leaq irq_dispatch_slot(%rip),%rcx
    cmpq %rcx,%rax
    jne abort

"""


def gate_source():
    original = checked(GATE, GATE_PIN).decode()
    # The owner GDT places its 64-bit code selector at 0x18.
    return temporary.registers.rewrite(original, 'idt_selector:u64 = const() {"value":524288}',
                                       'idt_selector:u64 = const() {"value":1572864}').encode()


def sources():
    return {
        'idtgate': (gate_source(), GATE_RAW, ('hia_owner_idt_gate',)),
        'idtload': (checked(ACTIVATE, ACTIVATE_PIN), ACTIVATE_RAW, ('hia_owner_idt_load',)),
        'idtpub': (SOURCE.read_bytes(), RAW, EXPORTS),
    }


def caller():
    original = temporary.caller()
    start = '    leaq hia_irq_entry(%rip),%rax\n    leaq idt+VEC*16(%rip),%rdi\n'
    end = '    /* Preserve a genuinely stopped, masked original timer. */'
    require(original.count(start) == original.count(end) == 1, 'ambiguous IDT boundary')
    text = original[:original.index(start)] + SETUP + original[original.index(end):]
    log = 'owner_live_log: .skip 16\n'
    text = temporary.registers.rewrite(text, log, log + 'owner_irq_reply: .skip 16\n'
                                      'owner_ud_reply: .skip 16\nowner_idtr: .skip 16\n')
    edge = 'owner_regs_release: .quad 1,owner_regs_page,0,0\n'
    return temporary.registers.rewrite(text, edge, edge + 'owner_irq_request: .quad 81,hia_irq_entry,0,0,0\n'
                                      'owner_ud_request: .quad 6,frame_ud_handler,0,0,0\n')


def layout(names):
    temporary.layout(names)
    table = names['idt']
    require(table % 4096 == 0 and names['stack32'] == table+4096 and
            names['irq_dispatch'] < names['frame_ud_handler'] < names['hia_irq_entry'] < table, 'IDT geometry')
    for key, delta in {'saved_gs_base': 49616, 'irq_dispatch_slot': 49624, 'owner_irq_reply': 50608,
                       'owner_ud_reply': 50624, 'owner_idtr': 50640}.items():
        require(names[key] == table + delta, 'IDT layout: ' + key)
    require(names['owner_idtr'] % 16 == 0 and names['owner_idtr'] + 16 <= names['owner_pmm_reserved'],
            'IDTR overlaps reserved page')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'live'
    temporary.build(compiler, core, base)
    for key, (source, pin, aliases) in sources().items():
        provider = core if key == 'idtgate' else compiler
        (output / (key + '.hepta')).write_bytes(source)
        raw = run(provider, input=source, env={'PATH': ''})
        require(raw == run(provider, input=source, env={'PATH': ''}), 'repeat compilation differs')
        path = output / (key + '-raw.o')
        path.write_bytes(raw)
        checked(path, pin)
        options = [arg for i, name in enumerate(aliases) for arg in ('--redefine-sym', f'f{i}={name}')]
        run('objcopy', *options, path, output / (key + '.o'))
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, *sources()]))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'IDT image text differs')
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
