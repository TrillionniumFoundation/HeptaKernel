#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link the existing HIA PMM into the retained-stack owner guest."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_lease_transition as transition
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_pmm_job_v1.hepta'
ALLOCATOR = ROOT / 'src/pmm_multi_arena.hepta'
CORE = '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
SOURCE_PIN = 'd54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c'
ALLOCATOR_RAW = '1a13ec65a97bb767be372fe355fad299b40de480a9ac63cd7005440d6be6393a'
RAW = '4ffc584052b12751dd8e54a3d3564e43d642cd95ac6659d61f0a18d14cd7990b'
EXPORTS = ('hia_owner_pmm_begin', 'hia_owner_pmm_copy', 'hia_owner_pmm_consume',
           'hia_owner_pmm_finish')

JOB = """\
    movq %rax,%r14
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_pmm_begin
owner_pmm_begun:
    leaq owner_pmm_work(%rip),%r15
    cmpq %r15,%rax
    jne owner_lease_quarantine
    leaq owner_pmm_request(%rip),%rdi
    movq $32,%rsi
    leaq owner_pmm_alloc_reply(%rip),%rdx
    movq $24,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_pmm_page
owner_pmm_allocated:
    movq %rax,%r8
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    movq %r14,%rdx
    movq %rsp,%rcx
    call hia_owner_pmm_copy
owner_pmm_copied:
    cmpq %r15,%rax
    jne owner_lease_quarantine
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    movq %r14,%rdx
    movq %rsp,%rcx
    call hia_owner_pmm_consume
owner_pmm_consumed:
    testq %rax,%rax
    jz owner_lease_quarantine
    leaq owner_pmm_release(%rip),%rdi
    movq $32,%rsi
    leaq owner_pmm_free_reply(%rip),%rdx
    movq $24,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_pmm_page
owner_pmm_released:
    movq %rax,%rdx
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_pmm_finish
owner_pmm_finished:
    cmpq %r15,%rax
    jne owner_lease_quarantine
    movq %r14,%rax
"""

STORAGE = """
.balign 16
owner_pmm_state: .skip 112
owner_pmm_alloc_reply: .skip 24
owner_pmm_free_reply: .skip 24
owner_pmm_phase: .skip 8
owner_pmm_log: .skip 80
.balign 4096
owner_pmm_reserved: .skip 4096
owner_pmm_work: .skip 4096
owner_pmm_end:
.section .rodata,"a",@progbits
.balign 8
owner_pmm_request: .quad 0,1,0,0
owner_pmm_release: .quad 1,owner_pmm_work,0,0
"""


def caller():
    original = transition.caller()
    edge = '    leaq stack64_top(%rip),%rsp\n    jmp owner_reuse_control'
    require(original.count(edge) == 1 and original.rstrip().endswith('owner_lease_last_result: .skip 8'),
            'accounting work or BSS boundary')
    return original.replace(edge, JOB + edge) + STORAGE


def layout(names, *, pages=1):
    require(pages in (1, 2), 'unsupported PMM page count')
    transition.layout(names)
    state = names['owner_pmm_state']
    require(state == names['task0_frame'] + 408 and state % 4096 == 752,
            'extended BSS base')
    for key, delta in {'task0_stack_top': -16992, 'task1_stack_top': -592,
                       'owner_pmm_alloc_reply': 112, 'owner_pmm_free_reply': 136,
                       'owner_pmm_phase': 160, 'owner_pmm_log': 168,
                       'owner_pmm_reserved': 3344, 'owner_pmm_work': 7440,
                       'owner_pmm_end': 7440 + pages*4096}.items():
        require(names[key] == state + delta, 'PMM job geometry: ' + key)
    require(names['owner_pmm_end'] < 0x400000, 'PMM pool outside guest domain')


def build(compiler, core, output):
    compiler = compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'transitions'
    transition.build(compiler, base)
    core = core.resolve()
    checked(core, CORE)
    original = checked(ALLOCATOR, SOURCE_PIN)
    native = run(core, input=original, env={'PATH': ''})
    require(native == run(core, input=original, env={'PATH': ''}), 'allocator compilation differs')
    (output / 'allocator-raw.o').write_bytes(native)
    checked(output / 'allocator-raw.o', ALLOCATOR_RAW)
    run('objcopy', '--redefine-sym', 'f0=hia_owner_pmm_page',
        output / 'allocator-raw.o', output / 'allocator.o')
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'page job compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    options = [arg for i, name in enumerate(EXPORTS)
               for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, output / 'raw.o', output / 'pagejob.o')
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse', 'transition']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'allocator', 'pagejob']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'PMM image text differs')
    report = {'source_sha256': hashlib.sha256(source).hexdigest(),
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
