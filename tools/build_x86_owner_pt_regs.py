#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a two-page native owner guest with x86-64 IDT pt_regs conversion."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_boot_context as context
import build_x86_owner_boot_memory as memory
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_pt_regs_v1.hepta'
RAW = '1c968ebb1b3d90c4357964200ba6478711dfc1bf2edeb5b235e3858ffc30774b'
JOB = '34cb26411c1d57b8a2b6f2f1e5ea5103766d7280ebdd4b56ea6e6fd5925f09ba'
MAP = '63b52d7625baba1c203bebdc816687c245764b602c89f8dc4b785fa0fca67c49'
EXPORTS = ('hia_owner_regs_build', 'hia_owner_regs_consume', 'hia_owner_regs_finish')
PAIR = """\
    leaq owner_pmm_request(%rip),%rdi
    movq $32,%rsi
    leaq owner_regs_alloc(%rip),%rdx
    movq $24,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_pmm_page
owner_regs_allocated:
    testq %rax,%rax
    jnz owner_lease_quarantine
    movq %rax,%rbx
    leaq owner_pmm_request(%rip),%rdi
    movq $32,%rsi
    leaq owner_regs_full(%rip),%rdx
    movq $24,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_pmm_page
owner_regs_exhausted:
    movq %rax,%rcx
    movq %rbx,%rdx
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_regs_build
owner_regs_built:
    leaq owner_regs_page(%rip),%rdx
    cmpq %rdx,%rax
    jne owner_lease_quarantine
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_regs_consume
owner_regs_consumed:
    testq %rax,%rax
    jz owner_lease_quarantine
    leaq owner_regs_release(%rip),%rdi
    movq $32,%rsi
    leaq owner_regs_freed(%rip),%rdx
    movq $24,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_pmm_page
owner_regs_released:
    movq %rax,%rdx
    leaq owner_pmm_state(%rip),%rdi
    movq %r12,%rsi
    call hia_owner_regs_finish
owner_regs_finished:
    leaq owner_regs_page(%rip),%rdx
    cmpq %rdx,%rax
    jne owner_lease_quarantine
"""
RECORDS = """\
owner_regs_alloc: .skip 24
owner_regs_full: .skip 24
owner_regs_freed: .skip 24
owner_regs_phase: .skip 8
owner_regs_log: .skip 352
"""


def rewrite(source, old, new):
    require(source.count(old) == 1, 'ambiguous two-page source boundary')
    return source.replace(old, new)


def sources():
    job = memory.discovered_source().decode()
    job = rewrite(job, '  free:u64 = int.sub.wrap(one,held)',
                  '  total:u64 = const() {"value":2}\n  free:u64 = int.sub.wrap(total,held)')
    job = rewrite(job, 'expected7:u64 = const() {"value":1}', 'expected7:u64 = const() {"value":2}')
    job = rewrite(job, '1073730288', '1073726192')
    make = rewrite(memory.SOURCE.read_text(), '  expected:u64 = int.add.wrap(startpage,page)',
                   '  pair:u64 = const() {"value":8192}\n  expected:u64 = int.add.wrap(startpage,pair)')
    return job.encode(), make.encode()


def caller():
    original = context.caller()
    edge = 'owner_pmm_copied:\n    cmpq %r15,%rax\n    jne owner_lease_quarantine\n'
    text = rewrite(original, edge, edge + PAIR)
    text = rewrite(text, 'owner_pmm_log: .skip 80\n', 'owner_pmm_log: .skip 80\n' + RECORDS)
    text = rewrite(text, 'owner_pmm_end:', 'owner_regs_page: .skip 4096\nowner_pmm_end:')
    return rewrite(text, 'owner_pmm_release: .quad 1,owner_pmm_work,0,0',
                   'owner_pmm_release: .quad 1,owner_pmm_work,0,0\nowner_regs_release: .quad 1,owner_regs_page,0,0')


def layout(names):
    context.layout(names, pages=2)
    state = names['owner_pmm_state']
    for key, delta in {'owner_regs_alloc': 248, 'owner_regs_full': 272, 'owner_regs_freed': 296,
                       'owner_regs_phase': 320, 'owner_regs_log': 328, 'owner_regs_page': 11536}.items():
        require(names[key] == state + delta, 'pt_regs layout: ' + key)
    require(names['owner_regs_log'] + 352 <= names['owner_pmm_reserved'], 'record overlap')


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'context'
    context.build(compiler, core, base)
    source = SOURCE.read_bytes()
    job, prepare = sources()
    for key, provider, data, pin, aliases in (
        ('pagejob', compiler, job, JOB, memory.pmm.EXPORTS),
        ('bootmap', core, prepare, MAP, ('hia_owner_map_prepare',)),
        ('regs', compiler, source, RAW, EXPORTS),
    ):
        (output / (key + '.hepta')).write_bytes(data)
        raw = run(provider, input=data, env={'PATH': ''})
        require(raw == run(provider, input=data, env={'PATH': ''}), 'repeat compilation differs')
        path = output / (key + '-raw.o')
        path.write_bytes(raw)
        checked(path, pin)
        options = [arg for i, name in enumerate(aliases) for arg in ('--redefine-sym', f'f{i}={name}')]
        run('objcopy', *options, path, output / (key + '.o'))
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator', 'pagejob', 'bootmap', 'mmap', 'init', 'bootctx']
    for name in names:
        if name not in ('pagejob', 'bootmap'):
            (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'regs']))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'pt_regs image text differs')
    report = {'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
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
