#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a finite one-BSP retirement fixture on the composed owner IRQ guest."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_handoff_publish as publish
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_terminal_retire_v1.hepta'
RAW = 'ffdf857bda2dca990b303d8235f69ad88cf1375e583185e5a87c36a68e4bcba5'
TASK_ZERO = """    cmpq $8,active_task(%rip)
    jb task0_loop
    movq $1,task0_departures(%rip)
owner_terminal_park:
    pause
    jmp owner_terminal_park
task0_end:"""
TASK_ONE = """    cmpq $1,task0_departures(%rip)
    jne task1_loop
    jmp owner_terminal_leave
owner_terminal_leave:
    cli
    leaq stack64_top(%rip),%rsp
    jmp owner_terminal_control
task1_end:

owner_terminal_control:
    /* No saved call chain on either task stack may run again. */
    movq $1,task1_departures(%rip)
    movabsq $APIC,%rdi
    movq saved_apic_msr(%rip),%rsi
    movl expected_count(%rip),%edx
    call f5
owner_terminal_stopped:
    testq %rax,%rax
    jnz owner_lease_quarantine
    movq saved_apic_msr(%rip),%rdi
    call hia_owner_terminal_quiet
owner_terminal_quiet:
    cmpq $1,%rax
    jne owner_lease_quarantine
    leaq task0_frame(%rip),%rdi
    leaq irq_dispatch(%rip),%rsi
    leaq task0_stack_top-160(%rip),%rdx
    leaq task1_stack_top-160(%rip),%rcx
    leaq owner_terminal_park(%rip),%r8
    leaq task0_end(%rip),%r9
    call hia_owner_terminal_retire
owner_terminal_retired:
    cmpq $1,%rax
    jne owner_lease_quarantine
    leaq owner_registration(%rip),%rdi
    movq $3,%rsi
    movq $1,%rdx
    call owner_terminal_release
owner_terminal_released:
    cmpq $4,%rax
    jne owner_lease_quarantine
    movq $0,owner_lease_held(%rip)
    movq $6,owner_lease_phase(%rip)
owner_terminal_halt:
    hlt
owner_terminal_after_halt:
    jmp owner_terminal_halt
owner_terminal_release:
    jmp hia_owner_lease_step
"""


def caller():
    initial = publish.caller()
    old0 = '    jmp task0_loop\ntask0_end:'
    old1 = '    jmp task1_loop\ntask1_end:'
    require(initial.count(old0) == initial.count(old1) == 1, 'unexpected task loop endings')
    return initial.replace(old0, TASK_ZERO).replace(old1, TASK_ONE)


def layout(names):
    publish.layout(names)
    anchor = names['task0_frame']
    for key, offset in {'owner_registration_guard_lo': 216, 'task0_departures': 64,
                        'task1_departures': 72, 'irq_dispatch_slot': 128, 'captured_frames': 136,
                        'owner_lease_failure_phase': 360, 'owner_lease_free_expected': 336}.items():
        require(names[key] == anchor + offset, 'terminal layout changed: ' + key)
    require(names['stack64_top'] - names['stack64'] == 8192 and
            names['stack64_top'] < names['task0_stack'] < names['task0_stack_top'] <
            names['task1_stack'] < names['task1_stack_top'] < anchor, 'stack overlap')


def build(compiler, output):
    compiler = compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'publication'
    publish.build(compiler, base)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'terminal compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    run('objcopy', '--redefine-sym', 'f0=hia_owner_terminal_retire',
        '--redefine-sym', 'f1=hia_owner_terminal_quiet', output / 'raw.o', output / 'terminal.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'terminal']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'terminal image text differs')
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
