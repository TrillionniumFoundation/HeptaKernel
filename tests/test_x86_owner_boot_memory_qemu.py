#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native PMM discovery to actual Multiboot memory and both owner jobs."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_boot_memory as discovery
import test_x86_owner_pmm_job_qemu as seeded
from test_x86_owner_pmm_job_qemu import fresh, retired, stack, transition, pmm
from runtime103_qmp_binding import require, strict_json

TEXT = '10031d16498319ffcd6e8981523215f61450535c0a5d729c52ec07d5455f48ad'
EARLY = ('hia_owner_map_prepare', 'owner_map_prepared', 'hia_owner_map_decode',
         'owner_map_decoded', 'hia_owner_map_init', 'owner_map_initialized')


def bind(output):
    binding = partial(seeded.image_binding, profile='discovery', text=TEXT, providers=stack.DISCOVERY_PROVIDERS,
                      bss_size=86048, bss_end='owner_boot_end', layout=discovery.layout)
    return transition.bind(output, extra=('allocator', 'pagejob', *discovery.CORE), text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = seeded.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in EARLY)
    return args


def verify_map(names, read, *, pages=1):
    low = read('low', 1 << 20)
    meta = read('owner_boot_meta', 32)
    boot, page, after, end = struct.unpack('<4Q', meta)
    require((page, after, end) == (names['owner_pmm_work'], names['owner_pmm_end'], names['owner_boot_end'])
            and pages in (1, 2) and after-page == pages*4096 and 4096 <= boot <= len(low)-116, 'linked reservation geometry')
    flags, = struct.unpack_from('<I', low, boot)
    modules, = struct.unpack_from('<I', low, boot+20)
    size, address = struct.unpack_from('<II', low, boot+44)
    require(flags & 64 and (not flags & 8 or modules == 0) and 24 <= size <= 3072 and size % 24 == 0 and
            4096 <= address <= len(low)-size and (address+size <= boot or boot+116 <= address),
            'Multiboot memory-map header')
    raw = low[address:address+size]
    rows = []
    for length, base, span, kind in struct.iter_unpack('<IQQI', raw):
        require(length == 20 and 0 < span < (1 << 64) - base, 'invalid Multiboot memory range')
        rows.append((base, span, kind))
    intersecting = [(base, base+span, kind) for base, span, kind in rows
                    if base < after and base+span > page]
    require(any(lo <= page and after <= hi for lo, hi, _ in intersecting) and
            all(kind == 1 for _, _, kind in intersecting), 'work page is outside usable RAM')
    expected = bytearray(8192)
    struct.pack_into('<4Q', expected, 0, 1, 1, size, 0)
    expected[32:32+size] = raw
    struct.pack_into('<3Q', expected, 3104, 0, size, len(rows))
    struct.pack_into('<4Q', expected, 3128, 0, 105, 1, pages)
    struct.pack_into('<8Q', expected, 3168, 1, 1, 0, 1 << 22, len(rows), 2, 0, 0)
    for index, (base, length, kind) in enumerate(rows):
        struct.pack_into('<QQII', expected, 3232 + index*24, base, length, kind, 1)
    struct.pack_into('<4Q', expected, 3232+size, 0, page, after, (1 << 22)-after)
    require(read('owner_boot_root', 8192) == bytes(expected), 'native map, requests or reply differ')
    return size


def check_work(states, names, token, sp, word, read, *, pages=1):
    if token == 5:
        size = verify_map(names, read, pages=pages)
        root = names['owner_boot_root']
        expected = (
            ((0, 1 << 20, names['owner_boot_meta'], 32, root, 8192), size),
            ((root, size+32, names['owner_boot_map_reply'], 24, names['owner_boot_rows'], size), 0),
            ((names['owner_boot_request'], size+96, names['owner_boot_init_reply'], 32,
              names['owner_pmm_state'], 105), 0),
        )
        for i, (arguments, value) in enumerate(expected):
            before, after = states[2*i:2*i+2]
            fresh.check_arguments(before, arguments)
            require((before['rsp'], after['rsp'], after['rax']) == (sp-8, sp, value),
                    'discovery stack or native result')
            require(before['r12'] == token and before['r14'] == word('task0_progress') and
                    all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                    'discovery callee-save or retained owner')
        states = states[len(EARLY):]
    seeded.check_work(states, names, token, sp, word, read)


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    trace = transition.jobs(driver, built, raw, n, cpu, msr, ticks, word, read,
                            work=(seeded.WORK, check_work, EARLY))
    names = built['binding']['symbols']
    page = names['owner_pmm_work']
    state = struct.pack('<14Q', 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
                        1, page, 0, 1, 0, 0, 0, 0)
    require(read('owner_pmm_state', 112) == state and word('owner_pmm_phase') == 8,
            'discovered PMM state or stage')
    require(read('owner_pmm_alloc_reply', 48) == struct.pack('<3Q', 0, page, 0)*2,
            'PMM allocate/release replies')
    require(read('owner_pmm_reserved', 8192) == bytes(8192), 'reserved or returned page is dirty')
    return trace


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        discovery.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'raw.o', discovery.RAW)
    for key, (_, _, pin) in discovery.CORE.items():
        pmm.checked(output / (key + '-raw.o'), pin)
    require((output / 'discovered.hepta').read_bytes() == discovery.discovered_source(), 'job source differs')
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == discovery.caller(), 'discovery caller')
    driver, built = bind(output)
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs)
        observed.update(irq_transitions=4*observed['irq_publications'], lease_closures=3,
                        successful_page_allocations=2, successful_page_releases=2, unique_work_pages=1)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=1)
        result['boards'].append(observed)
    path = output / 'discovery-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved PMM summary differs')
    else:
        driver.write_json(path, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.core, options.verify), indent=2))
