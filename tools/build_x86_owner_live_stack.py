#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Activate an allocated owner stack for a native HIA IDT register check."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_pt_regs as registers
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_live_stack_v1.hepta'
RAW = '45978280f39a8cb4a608ccb56ce53df707ef5ab9531ae27dbe1c25927bd5aa15'
EXPORTS = ('hia_owner_live_arm', 'hia_owner_live_check', 'hia_owner_live_scrub')
SWITCH = """\
    movq %rax,%r8
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    movq %rsp,%rdx
owner_live_before:
    pushfq
    popq %rcx
    call hia_owner_live_arm
owner_live_armed:
    leaq owner_pmm_end(%rip),%rdx
    cmpq %rdx,%rax
    jne owner_lease_quarantine
    movq %rsp,%rbp
owner_live_switch:
    movq %rax,%rsp
owner_live_entered:
    leaq owner_regs_page(%rip),%rdi
    movq %rsp,%rsi
    movq %rbp,%rdx
owner_live_sample:
    pushfq
    popq %rcx
    call hia_owner_live_check
owner_live_checked:
    movq %rbp,%rsp
owner_live_returned:
    leaq owner_live_checked(%rip),%r9
    movq %rax,%r8
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    movq %rsp,%rdx
owner_live_after:
    pushfq
    popq %rcx
    call hia_owner_live_scrub
owner_live_scrubbed:
    leaq owner_regs_page(%rip),%rdx
    cmpq %rdx,%rax
    jne owner_lease_quarantine
"""


def caller():
    edge = 'owner_regs_built:\n    leaq owner_regs_page(%rip),%rdx\n    cmpq %rdx,%rax\n    jne owner_lease_quarantine\n'
    text = registers.rewrite(registers.caller(), edge, edge + SWITCH)
    log = 'owner_regs_log: .skip 352\n'
    return registers.rewrite(text, log, log + 'owner_live_phase: .skip 8\nowner_live_log: .skip 16\n')


def layout(names):
    registers.layout(names)
    state = names['owner_pmm_state']
    require(names['owner_live_phase'] == state + 680 and names['owner_live_log'] == state + 688 and
            names['owner_live_log'] + 16 <= names['owner_pmm_reserved'], 'temporary stack records')
    require(names['task0_stack_top'] - 160 == state - 17152 and names['task1_stack_top'] - 160 == state - 752
            and names['irq_dispatch_slot'] == state - 280, 'retained task geometry')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'registers'
    registers.build(compiler, core, base)
    source = SOURCE.read_bytes()
    (output / 'live.hepta').write_bytes(source)
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'repeat compilation differs')
    path = output / 'live-raw.o'
    path.write_bytes(raw)
    checked(path, RAW)
    options = [arg for i, name in enumerate(EXPORTS) for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, path, output / 'live.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx', 'regs']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'live']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'temporary stack image text differs')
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
