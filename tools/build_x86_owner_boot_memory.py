#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Discover a work page from the real Multiboot memory map and explicit reservations."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_pmm_job as pmm
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_boot_memory_v1.hepta'
RAW = '3ab17a8e8cda4207b8200e96e7dc2418eaa1e77fdaf3fffdf998ce97551b0e56'
CORE = {
    'bootmap': (SOURCE, 'hia_owner_map_prepare',
                'a5e81b68a1709afde7408ffc8ae9dac495d323ff27d81a34bec6b1c74dd3aa8b'),
    'mmap': (ROOT / 'src/multiboot_mmap.hepta', 'hia_owner_map_decode',
             'd1928b8b320113966e2dcf8138d8dc8703d47f65ffae301254add304d7a19d52'),
    'init': (ROOT / 'src/pmm_multi_init.hepta', 'hia_owner_map_init',
             '48a5bc948d19cf74eac859be552d5b37888ffed3e1c9fbb6138970b520bd760e'),
}
DISCOVER = """\
    cmpq $5,%r12
    jne owner_page_ready
    leaq owner_pmm_work(%rip),%rax
    movq %rax,owner_boot_meta+8(%rip)
    leaq owner_pmm_end(%rip),%rax
    movq %rax,owner_boot_meta+16(%rip)
    leaq owner_boot_end(%rip),%rax
    movq %rax,owner_boot_meta+24(%rip)
    xorq %rdi,%rdi
    movq $1048576,%rsi
    leaq owner_boot_meta(%rip),%rdx
    movq $32,%rcx
    leaq owner_boot_root(%rip),%r8
    movq $8192,%r9
    call hia_owner_map_prepare
owner_map_prepared:
    testq %rax,%rax
    jz owner_lease_quarantine
    movq %rax,%rbx
    leaq owner_boot_root(%rip),%rdi
    leaq 32(%rbx),%rsi
    leaq owner_boot_map_reply(%rip),%rdx
    movq $24,%rcx
    leaq owner_boot_rows(%rip),%r8
    movq %rbx,%r9
    call hia_owner_map_decode
owner_map_decoded:
    testq %rax,%rax
    jnz owner_lease_quarantine
    leaq owner_boot_request(%rip),%rdi
    leaq 96(%rbx),%rsi
    leaq owner_boot_init_reply(%rip),%rdx
    movq $32,%rcx
    leaq owner_pmm_state(%rip),%r8
    movq $105,%r9
    call hia_owner_map_init
owner_map_initialized:
    testq %rax,%rax
    jnz owner_lease_quarantine
owner_page_ready:
"""
STORAGE = """
.section .bss,"aw",@nobits
owner_boot_meta: .skip 32
owner_boot_root: .skip 3104
owner_boot_map_reply: .skip 24
owner_boot_init_reply: .skip 32
.skip 8
owner_boot_request: .skip 64
owner_boot_rows: .skip 4960
owner_boot_end:
"""


def caller():
    original = pmm.caller()
    capture = '    leaq stack64_top(%rip),%rsp\n    movl $27,%ecx'
    job = '    movq %rax,%r14\n    leaq owner_pmm_state(%rip),%rdi'
    require(original.count(capture) == original.count(job) == 1, 'boot capture or job entry')
    # The frozen protected-mode and paging paths leave EBX unchanged.
    initial = original.replace(capture, capture.replace('    movl $27,%ecx',
                               '    movl %ebx,owner_boot_meta(%rip)\n    movl $27,%ecx'))
    return initial.replace(job, job.replace('    leaq owner_pmm_state', DISCOVER + '    leaq owner_pmm_state')) + STORAGE


def layout(names, *, pages=1):
    pmm.layout(names, pages=pages)
    root = names['owner_boot_root']
    for key, delta in {'owner_pmm_end': -32, 'owner_boot_meta': -32, 'owner_boot_map_reply': 3104,
                       'owner_boot_init_reply': 3128, 'owner_boot_request': 3168,
                       'owner_boot_rows': 3232, 'owner_boot_end': 8192}.items():
        require(names[key] == root + delta, 'discovery layout: ' + key)
    require(names['owner_boot_end'] < 0x400000, 'reservation ceiling')


def discovered_source():
    """Specialize the existing job for a one-page arena built by pmm_multi_init."""
    source = checked(pmm.SOURCE, 'e500fe3992a7b6bc3208d9619a8cd9fc29b3735a349d5349c88f1f077b30cb92').decode()
    # Eliminate both the seeding branch and its private provider.
    first = source.index('  first:bool = compare.eq(token,five)')
    ready = source.index('block ready(')
    source = source[:first] + ('  ok:bool = compare.ne(page,zero)\n'
                               '  branch ok ready(state,token,page) reject()\n') + source[ready:]
    source = source[:source.index('fn f12(')]
    # A reserved page is absent from the discovered arena. The remaining
    # page is indexed at zero and its only bitmap bit follows the lease.
    for old, new in (
        ('  pool:u64 = int.sub.wrap(page,stride)\n', ''),
        ('  doubled:u64 = int.add.wrap(held,held)\n', ''),
        ('  bitmap:u64 = int.add.wrap(one,doubled)\n', ''),
        ('  expected7:u64 = const() {"value":2}', '  expected7:u64 = const() {"value":1}'),
        ('int.sub.wrap(read8,pool)', 'int.sub.wrap(read8,page)'),
        ('  expected9:u64 = const() {"value":1}', '  expected9:u64 = const() {"value":0}'),
        ('int.sub.wrap(read14,bitmap)', 'int.sub.wrap(read14,held)'),
    ):
        require(source.count(old) == 1, 'unexpected job specialization span')
        source = source.replace(old, new)
    require('"f12"' not in source and 'seed' not in source, 'seeding survived discovery')
    return source.encode()


def build(compiler, core, output):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'seeded'
    pmm.build(compiler, core, base)
    checked(ROOT / 'src/multiboot_mmap.hepta', 'a7f58754212d17f76c3f6c41708c8faf16d3051721783519013f98a0ec9a3ed9')
    checked(ROOT / 'src/pmm_multi_init.hepta', '9fc9c1271b68aa35f2a634dd7cfc366e22475cb78b4cbede5b85ae71b2538a8d')
    source = discovered_source()
    (output / 'discovered.hepta').write_bytes(source)
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'job compilation differs')
    (output / 'raw.o').write_bytes(raw)
    checked(output / 'raw.o', RAW)
    options = [arg for i, name in enumerate(pmm.EXPORTS) for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, output / 'raw.o', output / 'pagejob.o')
    for key, (path, symbol, pin) in CORE.items():
        content = path.read_bytes()
        obj = run(core, input=content, env={'PATH': ''})
        require(obj == run(core, input=content, env={'PATH': ''}), 'discovery compilation differs')
        file = output / (key + '-raw.o')
        file.write_bytes(obj)
        checked(file, pin)
        run('objcopy', '--redefine-sym', 'f0=' + symbol, file, output / (key + '.o'))
    names = ['schedule', 'restore', 'irq', 'owner', 'observe', 'publish', 'terminal', 'reuse',
             'transition', 'allocator']
    for name in names:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(caller())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', base / 'transitions/fresh/retired/publication/observer/guest.ld', '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in [*names, 'pagejob', *CORE]))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'discovery image text differs')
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
