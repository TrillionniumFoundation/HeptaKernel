#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Move IRQ admission, capture, return and off-stack lease closure into HIA."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_reuse as reuse
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_lease_transition_v1.hepta'
RAW = 'e3e86d4f3f81ee93054024556cd015bf0904280b38de257de0434fcc03b510e8'
EXPORTS = ('hia_owner_irq_route', 'hia_owner_irq_enter', 'hia_owner_release_close',
           'hia_owner_capture_commit', 'hia_owner_irq_return')


def caller():
    text = reuse.caller()

    def replace(first, last, changed):
        nonlocal text
        require(text.count(first) == 1 and text.count(last) == 1, 'transition boundaries')
        start = text.index(first)
        end = text.index(last, start + len(first))
        text = text[:start] + changed + text[end:]

    replace('    /* Only this unchanged raw gate', 'owner_lease_initial_acquire:', """\
    leaq task0_frame(%rip),%rdi
    movq saved_apic_msr(%rip),%rsi
    call hia_owner_irq_route
owner_irq_routed:
    cmpq $1,%rax
    je owner_lease_initial_acquire
    cmpq $3,%rax
    jne owner_lease_quarantine
    jmp owner_lease_observe_next_irq

""")
    replace('    call hia_owner_lease_step\n', 'owner_lease_observe_next_irq:', """\
    call hia_owner_lease_step
    jmp owner_lease_enter_held

""")
    replace('owner_lease_enter_held:', '    /* Pass actual boot-owned', """\
owner_lease_enter_held:
    movq %rax,%rdx
    leaq task0_frame(%rip),%rdi
    leaq interrupt_count(%rip),%rsi
    call hia_owner_irq_enter
owner_irq_entered:
    testq %rax,%rax
    jz owner_lease_quarantine
""")
    replace('capture_checked:', '    leaq owner_registration(%rip),%rdi\n    movq owner_lease_prior', """\
capture_checked:
    movq %rax,%rsi
    leaq task0_frame(%rip),%rdi
    call hia_owner_capture_commit
owner_capture_committed:
    testq %rax,%rax
    jz owner_lease_quarantine
""")
    replace('    movq %rax,eoi_status(%rip)\n    testq %rax,%rax\n    jnz owner_lease_quarantine',
            '    popq %r13\n    popq %r12\n    popq %rbp\n    ret\nowner_lease_quarantine:', """\
    movq %rax,eoi_status(%rip)
    movq %rax,%rsi
    leaq task0_frame(%rip),%rdi
    movq saved_apic_msr(%rip),%rdx
    movq %r13,%rcx
    call hia_owner_irq_return
owner_irq_returned:
    testq %rax,%rax
    jz owner_lease_quarantine
""")
    replace('owner_terminal_released:', '    jmp owner_reuse_begin', """\
owner_terminal_released:
    movq %rax,%rdx
    leaq task0_frame(%rip),%rdi
    movq $3,%rsi
    call hia_owner_release_close
owner_terminal_closed:
    cmpq $4,%rax
    jne owner_lease_quarantine
""")
    replace('owner_reuse_released:', '    cmpq $6,%r12', """\
owner_reuse_released:
    movq %rax,%rdx
    leaq task0_frame(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_release_close
owner_reuse_closed:
    incq %r12
    cmpq %r12,%rax
    jne owner_lease_quarantine
""")
    return text


def layout(names):
    reuse.layout(names)
    slots = names['task0_frame']
    for key, offset in {'active_task': 16, 'captured_frames': 136, 'irq_dispatch_slot': 128,
                        'owner_registration_guard_lo': 216, 'owner_registration_guard_hi': 304,
                        'owner_epoch_guard_lo': 312, 'owner_epoch_guard_hi': 328,
                        'owner_lease_free_expected': 336, 'owner_lease_held': 344,
                        'owner_lease_phase': 352, 'owner_lease_failure_phase': 360,
                        'owner_lease_prior': 368, 'owner_lease_selected_cell': 376,
                        'owner_lease_selected_frame': 384, 'owner_lease_last_result': 392}.items():
        require(names[key] == slots + offset, 'transition field offset: ' + key)
    counter = names['interrupt_count']
    require(0 < counter < names['task0_stack'] and counter % 8 == 0, 'interrupt counter geometry')


def build(compiler, output):
    compiler = compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'fresh'
    reuse.build(compiler, base)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'transition compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    options = [arg for i, name in enumerate(EXPORTS)
               for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, output / 'raw.o', output / 'transition.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'transition']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'transition image text differs')
    report = {'source_sha256': hashlib.sha256(source).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'stack_reclamation': False, 'fresh_guest_boots': 0}
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), indent=2))
