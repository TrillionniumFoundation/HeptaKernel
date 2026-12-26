#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the HIA deferred observer with the HIA handoff publication gate."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_deferred_observe as parent
from build_x86_owner_deferred_observe import checked, require, run

SOURCE = parent.ROOT / 'src/x86_owner_handoff_publish_v1.hepta'
EXPORT = 'hia_owner_handoff_publish'
RAW = '6ebea21077a3391c165d5b6918fa2cc0f1daa287fff335e1e56ad4a0634dd1db'
TEXT = '6449724f9b56ecb69220b9efec92b0d8dc2771e3a7369c4dad2068860621ebce'
START = '    movq %rax,owner_lease_selected_frame(%rip)\n'
END = '    movq %r12,%rdi\n    movq saved_apic_msr(%rip),%rsi\n    call f4\n'
BRIDGE = """    /* Preserve the raw f26 diagnostics, including a zero after mutation.
     * The gate publishes two counters then PENDING. A failed CAS may
     * follow partial publication and must never be retried here. */
    movq %rax,%rdx
    leaq owner_registration_guard_lo(%rip),%rdi
    leaq task0_frame(%rip),%rsi
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r8
    call hia_owner_handoff_publish
    testq %rax,%rax
    jz owner_lease_quarantine
    movq %rax,%r13
"""


def caller():
    initial = parent.replace_span(parent.frozen_caller())
    require(initial.count(START) == 1 and initial.count(END) == 1, 'ambiguous handoff span')
    first = initial.index(START) + len(START)
    last = initial.index(END, first)
    return initial[:first] + BRIDGE + initial[last:]


def layout(names):
    parent.check_layout(names)
    record = names['owner_registration_guard_lo']
    slots = names['task0_frame']
    require(slots + 200 <= record and record + 184 <= 1 << 30, 'publication extents')
    for key, address in {'actual_switches': slots + 80, 'native_owner_publications': slots + 192,
                         'owner_lease_phase': record + 136, 'owner_lease_last_result': record + 176}.items():
        require(names[key] == address, 'publication layout changed: ' + key)


def build(compiler, output):
    compiler = compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'observer'
    parent.build(compiler, base)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'inconsistent publication compiler output')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    run('objcopy', '--redefine-sym', 'f0=' + EXPORT, output / 'raw.o', output / 'publish.o')
    run('objcopy', '-O', 'binary', '-j', '.text', output / 'publish.o', output / 'publish.bin')
    code = checked(output / 'publish.bin', TEXT)
    providers = ['schedule', 'restore', 'irq', 'owner', 'observe']
    for name in providers:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*providers, 'publish']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    names = parent.symbols(guest)
    layout(names)
    sections = []
    for elf in (guest, image):
        path = output / (elf.name + '.bin')
        run('objcopy', '-O', 'binary', '-j', '.text', elf, path)
        sections.append(path.read_bytes())
    require(sections[0] == sections[1] and sections[0].endswith(code), 'loaded publication bytes')
    calls = re.findall(r'\bcall\s+\w+ <([^>]+)>', run(
        'objdump', '-d', '--start-address=' + str(names['irq_dispatch']),
        '--stop-address=' + str(names['owner_lease_quarantine']), guest).decode())
    require(calls == ['hia_owner_lease_step', parent.EXPORT, 'hia_owner_current_frame',
                      'hia_owner_lease_select_mutate', EXPORT, 'f4'], 'unexpected callback chain')
    report = {
        'source_sha256': hashlib.sha256(source).hexdigest(), 'calls_in_address_order': calls,
        'publication_stack_from_call_bytes': 0x90 + 0xb20 + 0x2a0 + 3 * 16,
        'full_stack_requalified': False, 'fresh_guest_boots': 0,
        'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in sorted(output.iterdir()) if p.is_file()},
    }
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), indent=2))
