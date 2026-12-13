#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native late paging publication over complete guarded resident roots.

The host suite checks architectural table bytes, not privileged TLB effects.
Use --runtime-report to execute the owner from the actual kernel boot graph;
--compiler-dir provides a separately identified development qualification.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native paging qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import bootstrap_hia_link_views as views
import disk_init_runtime_support as runtime_observer

SOURCE = ROOT / 'src/disk_init_user_paging.hepta'
ABI = ROOT / 'compatibility/disk-init-user-paging-abi.json'
POOL_START, POOL_END = 0xc01000, 0x4000000
CLAIM_MAGIC = int.from_bytes(b'HKUSR001', 'little')
SYMBOL = 'native_disk_init_user_paging'
MASK = (1 << 64) - 1
NX = 1 << 63
SIZES = (24576, 8192, 4096, 4096, 4096, 4096, 4096, 4096)
PUBLISHED = (513, 1027, 1536, 1537, 1552, 1553, 1554, 1555, 1556, 2047, 2048, 2560, 2562, 2564, 2565, 2566, 2567)
sha, identity = runtime.sha, runtime.identity


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def claim_receipt(physical_pages, *, used=None, arena_count=6, arena_indices=None, before=None):
    """Author an independent six-page receipt; native output is never used."""
    assert len(physical_pages) == 6
    if arena_indices is None:
        arena_indices = [0] * 6 if arena_count == 1 else list(range(6))
    assert len(arena_indices) == 6 and all(0 <= i < arena_count for i in arena_indices)
    if before is None:
        before = max(6, arena_count)
    if used is None:
        # One arena containing six pages, or one page in each of >=6 arenas.
        assert arena_count == 1 or before == arena_count
        used = 104 + (before + 7) // 8 if arena_count == 1 else 32 + 73 * arena_count
    return words(CLAIM_MAGIC, 1, 6, 4096, used, arena_count, before, before - 6,
                 1, 2, POOL_START, POOL_END, 0x40002000, 0x40000000, 0x40004000,
                 0x610000, *physical_pages, *arena_indices, 0, 0, 0, 0)


def request_for(layout, **claim_options):
    tables, copy, *physical_pages = layout
    return (words(3, 0x100000, 0x5df000, tables, 0, 0, 0, copy)
            + claim_receipt(physical_pages, **claim_options))


def unpack_request(request):
    assert len(request) == 320
    version, first, last, tables, code_zero, data_zero, stack_zero, copy = struct.unpack_from('<8Q', request)
    assert code_zero == data_zero == stack_zero == 0
    physical_pages = struct.unpack_from('<6Q', request, 192)
    return version, first, last, tables, copy, physical_pages


class Buffer:
    def __init__(self, payload):
        self.before = b'\x6d' * 32 + payload + b'\xb7' * 32
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32

    def observed(self):
        raw = self.owner.raw
        assert raw[:32] == self.before[:32] and raw[-32:] == self.before[-32:]
        return raw[32:-32]


def bootstrap(base, mode=0, rng=None):
    """Independent architecture skeleton required to enter long mode."""
    entries = [0] * 3072
    entries[0], entries[256], entries[512] = base + 4096 | 7, base + 4096 | 3, base + 8192 | 7
    for index in range(512):
        bits = rng.choice((0, 0x20, 0x40, 0x60)) if rng else mode
        entries[1024 + index] = index * (2 << 20) | 0x83 | bits
    for index in (0, 256, 512):
        entries[index] |= rng.choice((0, 0x20)) if rng else mode & 0x20
    return words(*entries)


def published(request, before):
    _, _, _, base, copy, physical_pages = unpack_request(request)
    stack, code, *data = physical_pages
    entries = list(struct.unpack('<3072Q', before))
    changes = {
        513: base + 16384 | 7,
        1027: base + 12288 | 7,
        1536: copy | NX | 7,
        1537: copy + 4096 | NX | 7,
        **{1552 + i: physical | NX | 3 for i, physical in enumerate(physical_pages[1:])},
        2047: 0x7ff000 | NX | 3,
        2048: base + 20480 | 7,
        2560: code | 5,
        2562: stack | NX | 7,
        **{2564 + i: physical | NX | 7 for i, physical in enumerate(data)},
    }
    assert sorted(changes) == list(PUBLISHED)
    for index, value in changes.items():
        entries[index] = value
    return words(*entries), words(1, base, 17, 1)


def assert_translations(request, tables):
    """Walk final x86 page tables separately from the byte publication oracle."""
    _, _, _, root, copy, physical_pages = unpack_request(request)
    stack, code, *data = physical_pages
    entries = struct.unpack('<3072Q', tables)
    physical_mask = 0x000ffffffffff000

    def translate(address):
        physical, user, writable, nx = root, True, True, False
        for level, shift in enumerate((39, 30, 21, 12)):
            page = (physical - root) // 4096
            assert 0 <= page < 6 and physical % 4096 == 0
            entry = entries[page * 512 + ((address >> shift) & 511)]
            if not entry & 1:
                return None
            user = user and bool(entry & 4)
            writable = writable and bool(entry & 2)
            nx = nx or bool(entry & NX)
            if level == 2 and entry & 128:
                return (entry & 0x000fffffffe00000) + (address & 0x1fffff), user, writable, not nx
            physical = entry & physical_mask
        return physical + (address & 4095), user, writable, not nx

    for virtual, physical, write, execute in (
            (0x40000000, code, False, True),
            (0x40002000, stack, True, False),
            *((0x40004000 + i * 4096, physical, True, False) for i, physical in enumerate(data)),
            (0x600000, copy, True, False),
            (0x601000, copy + 4096, True, False)):
        assert translate(virtual) == (physical, True, write, execute)
        assert translate(virtual + 4095) == (physical + 4095, True, write, execute)
    for address in (0x40001000, 0x40003000, 0x40008000, 0x602000, 0x60f000, 0x615000, 0x7fe000):
        assert translate(address) is None
    for index, physical in enumerate(physical_pages[1:]):
        virtual = 0x610000 + index * 4096
        for delta in (0, 4095):
            assert translate(virtual + delta) == (physical + delta, False, True, False)
            assert translate(0xffff800000000000 + virtual + delta) == (physical + delta, False, True, False)
    assert translate(0x7ff000) == (0x7ff000, False, True, False)
    for address in (0, 0x100000, root, *physical_pages, copy, 0x800000, 0x3fffffff):
        assert translate(address) == (address, False, True, True)
        assert translate(0xffff800000000000 + address) == (address, False, True, True)


def observer_controls():
    """Require the live observer to reject mutations hidden by broad A/D masks."""
    base, copy = 0x200000, 0x20e000
    physical_pages = [POOL_START + i * 8192 for i in range(6)]
    symbols = dict(__kernel_start=0x100000, __kernel_end=0x210000,
                   user_first=copy, user_second=copy + 4096,
                   native_syscall_capture=0x101000)
    symbols.update({name: base + i * 4096 for i, name in
                    enumerate(('pml4', 'pdpt', 'kernel_pd', 'copy_pt', 'user_pd', 'user_pt'))})
    binding = dict(ownership_reservations=[dict(start=0x100000, end=0x110000),
                                            dict(start=base, end=0x210000)])
    header = words(3, symbols['__kernel_start'], symbols['__kernel_end'], base, 0, 0, 0, copy)
    claim = claim_receipt(physical_pages)
    initial = bootstrap(base)
    final, receipt = published(header + claim, initial)
    results = dict(accepted_calls=0, refusal_calls=0, accepted=[], refused=[])

    def observe(buffers, cr3=base):
        def get(name, size):
            value = buffers[name]
            assert len(value) == size
            return value
        return runtime_observer.observe_paging(get, symbols, binding, admitted, dict(cr3=cr3),
            physical_pages=physical_pages if admitted else None,
            claim_receipt=claim if admitted else None)

    def refuse(label, buffers, cr3=base):
        try:
            observe(buffers, cr3)
        except AssertionError as error:
            results['refusal_calls'] += 1
            results['refused'].append(dict(label=label, reason=str(error),
                                           table_sha256=sha(buffers['pml4'])))
        else:
            raise AssertionError(('observer accepted forbidden mutation', label))

    for admitted in (False, True):
        prefix = 'published' if admitted else 'memory-refused'
        request = header + (claim if admitted else bytes(256))
        entries = list(struct.unpack('<3072Q', final if admitted else initial))
        nonleaves = (0, 256, 512, 513, 1027, 2048) if admitted else (0, 256, 512)
        leaves = list(range(1024, 1536))
        if admitted:
            leaves.remove(1027)
            leaves += [1536, 1537, 1552, 1553, 1554, 1555, 1556, 2047, 2560, 2562, 2564, 2565, 2566, 2567]
        for index in nonleaves:
            entries[index] |= 0x20
        for index in leaves:
            entries[index] |= 0x60
        diagnostic = [0] * 32; diagnostic[30] = int(admitted)
        buffers = dict(paging_request=request, paging_receipt=receipt if admitted else bytes(32),
                       runtime_state=words(*diagnostic), pml4=words(*entries))
        mapping, observed = observe(buffers)
        assert mapping['hardware_ad_masks'] == dict(present_nonleaf=0x20, present_huge_or_pte_leaf=0x60, absent=0)
        assert mapping['observed_accessed_entries'] == sorted([*nonleaves, *leaves])
        assert mapping['observed_dirty_leaf_entries'] == sorted(leaves)
        assert mapping['observed_nonleaf_accessed_entries'] == list(nonleaves)
        assert observed['native_calls'] == int(admitted) and observed['actual_cr3'] == base
        results['accepted_calls'] += 1
        results['accepted'].append(dict(label=prefix, paging=observed,
                                        observed_accessed_entries=mapping['observed_accessed_entries'],
                                        observed_dirty_leaf_entries=mapping['observed_dirty_leaf_entries'],
                                        observed_nonleaf_accessed_entries=mapping['observed_nonleaf_accessed_entries'],
                                        table_sha256=sha(buffers['pml4'])))
        for index in nonleaves:
            changed = list(entries); changed[index] |= 0x40
            refuse(f'{prefix}-nonleaf-dirty-{index}', dict(buffers, pml4=words(*changed)))
        # Include unused slots in each table and positions that differ between
        # the bootstrap-only and published layouts, including both user guards.
        for index in (1, 255, 257, 511, 513, 514, 1023, 1536, 1537, 1538, 1551, 1552, 1556, 1557, 2047,
                      2048, 2049, 2559, 2560, 2561, 2562, 2563, 2564, 2567, 2568, 3071):
            if entries[index]:
                continue
            for bit in (0x20, 0x40):
                changed = list(entries); changed[index] = bit
                refuse(f'{prefix}-absent-ad-{index}-{bit}', dict(buffers, pml4=words(*changed)))
        refuse(f'{prefix}-wrong-aligned-cr3', buffers, base + 4096)
        refuse(f'{prefix}-cr3-extra-low-bit', buffers, base | 1)
        for index in range(40):
            changed = bytearray(request); changed[index * 8] ^= 1
            refuse(f'{prefix}-request-word-{index}', dict(buffers, paging_request=bytes(changed)))
        for index in range(4):
            changed = bytearray(buffers['paging_receipt']); changed[index * 8] ^= 1
            refuse(f'{prefix}-receipt-word-{index}', dict(buffers, paging_receipt=bytes(changed)))
        for index in (30, 31):
            changed = list(diagnostic); changed[index] ^= 1
            refuse(f'{prefix}-diagnostic-{index}', dict(buffers, runtime_state=words(*changed)))
        refuse(f'{prefix}-opposite-publication-state', dict(buffers, pml4=initial if admitted else final))
    assert results['accepted_calls'] == 2 and results['refusal_calls'] > 80
    results.update(absent_accessed_dirty_rejected=True, present_nonleaf_dirty_rejected=True,
                   correct_leaf_accessed_dirty_accepted=True, exact_cr3_request_receipt_required=True)
    return results


def build_development(compiler_dir, output):
    receipt = views.validate_compiler(compiler_dir)
    compiler = compiler_dir / 'compiler-rebuilt-2'
    objects = output / 'native'
    objects.mkdir()
    row = runtime.native.unified.strict.compile_twice(compiler, objects, 'user-paging', SOURCE.read_bytes())
    library = objects / 'user-paging.so'
    argv = ['ld', '-shared', '-z', 'noexecstack', '-o', str(library), row['path']]
    result = subprocess.run(argv, capture_output=True, timeout=30)
    (objects / 'link.stdout').write_bytes(result.stdout)
    (objects / 'link.stderr').write_bytes(result.stderr)
    assert result.returncode == 0, result.stderr
    return library, dict(native=row, compiler_receipt=receipt,
                         compiler=identity(compiler), linked=identity(library),
                         link_command=argv, actual_runtime_graph=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--runtime-report', type=Path)
    mode.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-user-paging-host.v3', status='FAIL',
                  full_linux_acceptance='HOLD', actual_guest_executions=0,
                  hardware_tlb_qualified=False, host_physical_provenance_claimed=False,
                  native_calls=0, accepted_calls=0, refusal_calls=0,
                  complete_root_bytes_compared=0, cases=[])
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        inputs = {str(path.relative_to(ROOT)): identity(path)
                  for path in (SOURCE, ABI, Path(__file__).resolve(), Path(runtime_observer.__file__).resolve())}
        for name, row in inputs.items():
            destination = output / 'inputs' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            assert sha(destination.read_bytes()) == row['sha256']
        report['source_inputs'] = inputs
        report['observer_controls'] = observer_controls()
        if args.runtime_report:
            built = runtime.verify_runtime(args.runtime_report.resolve())
            graph = built['native']['boot_graph']
            library_path = Path(graph['linked']['path'])
            report.update(runtime_report=identity(args.runtime_report.resolve()),
                          native_graph=graph, actual_runtime_graph=True)
        else:
            library_path, native = build_development(args.compiler_dir.resolve(), output)
            report['development_build'] = native
            report['actual_runtime_graph'] = False
        library = C.CDLL(str(library_path))
        function = getattr(library, SYMBOL)
        function.argtypes = [C.c_void_p, C.c_size_t] * 3
        function.restype = C.c_uint32
        parsed = runtime.elf(library_path.read_bytes())
        load = C.cast(function, C.c_void_p).value - parsed['symbols'][SYMBOL]['value']
        text = parsed['sections']['.text']
        assert C.string_at(load + text['address'], text['size']) == text['data']
        rng = random.Random(0x4849415041474531)
        report['random_seed'] = 0x4849415041474531

        with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
            def execute(label, request, tables, receipt=bytes(32), status=0, lengths=None):
                before = (request, tables, receipt)
                roots = [Buffer(payload) for payload in before]
                ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.before)) for root in roots)
                assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
                sizes = list(map(len, before)) if lengths is None else lengths
                actual = int(function(*[v for root, size in zip(roots, sizes) for v in (root.pointer, size)]))
                assert actual == status, (label, actual, status)
                after = tuple(root.observed() for root in roots)
                expected = (request, *published(request, tables)) if status == 0 else before
                assert after == expected, label
                if status == 0:
                    assert_translations(request, after[1])
                    changed = [i for i, (a, b) in enumerate(zip(struct.unpack('<3072Q', tables), struct.unpack('<3072Q', after[1]))) if a != b]
                    assert changed == list(PUBLISHED)
                row = dict(label=label, status=actual, root_lengths=sizes,
                           inputs_sha256=[sha(value) for value in before], outputs_sha256=[sha(value) for value in after])
                trace.write(json.dumps(dict(row, before_hex=[v.hex() for v in before], after_hex=[v.hex() for v in after],
                                            allocation_ranges=ranges), sort_keys=True) + '\n')
                report['cases'].append(row)
                report['native_calls'] += 1
                report['accepted_calls' if status == 0 else 'refusal_calls'] += 1
                report['complete_root_bytes_compared'] += sum(map(len, after))
                return after

            layouts = [
                [0x200000, 0x208000, *[POOL_START + 8192 * i for i in range(6)]],
                [0x100000, 0x106000, *[POOL_START + 0x11000 + 12288 * i for i in range(6)]],
                [0x3f9000, 0x100000, *[POOL_END - (11 - 2 * i) * 4096 for i in range(6)]],
                [0x400000, 0x420000, *[POOL_START + 8192 * i for i in range(6)]],
                [0x5d9000, 0x4e0000, *[POOL_START + 12288 * i for i in range(6)]],
            ]
            for _ in range(16):
                order = [0, 1]; rng.shuffle(order)
                positions = [0] * 8
                base = 0x100000 + rng.randrange(0, 128) * 4096
                for i in order:
                    positions[i] = base
                    base += SIZES[i] + rng.randrange(0, 4) * 4096
                while True:
                    selected = sorted(rng.sample(range((POOL_END - POOL_START) // 4096), 6))
                    if all(right > left + 1 for left, right in zip(selected, selected[1:])):
                        break
                positions[2:] = [POOL_START + index * 4096 for index in selected]
                layouts.append(positions)
            for ordinal, layout in enumerate(layouts):
                request = request_for(layout)
                for mode in (0, 0x20, 0x40, 0x60):
                    execute(f'layout-{ordinal}-ad-{mode}', request, bootstrap(layout[0], mode))
                execute(f'layout-{ordinal}-independent-ad', request, bootstrap(layout[0], rng=rng))
            one_arena = [*layouts[0][:2], *[POOL_START + i * 4096 for i in range(6)]]
            execute('one-arena-six-pages-minimum-metadata', request_for(one_arena, arena_count=1), bootstrap(one_arena[0]))
            execute('maximum-arena-count', request_for(layouts[0], arena_count=32), bootstrap(layouts[0][0]))
            request = request_for(layouts[0])
            tables = bootstrap(layouts[0][0], rng=rng)
            for root, values in enumerate(((0, 63, 64, 191, 192, 255, 256, 319, 321), (0, 24575, 24577), (0, 31, 33))):
                for length in values:
                    sizes = [320, 24576, 32]; sizes[root] = length
                    execute(f'shape-{root}-{length}', request, tables, status=1, lengths=sizes)
            for offset, values in ((0, (0, 1, 2, 4, MASK)), (8, (0, 0x101000, MASK)),
                                   (16, (0, 0x100000, 0x5df001, 0x5e0000, MASK))):
                for value in values:
                    changed = bytearray(request); struct.pack_into('<Q', changed, offset, value)
                    execute(f'request-{offset}-{value}', bytes(changed), tables, status=2)
            for index, offset in ((0, 24), (1, 56)):
                size = SIZES[index]
                original = layouts[0][index]
                for value in (0, 0xff000, original + 1, 0x5df000, 0x5df000 - size + 4096,
                              MASK - 4095, MASK):
                    changed = bytearray(request); struct.pack_into('<Q', changed, offset, value)
                    execute(f'extent-{index}-{value}', bytes(changed), tables, status=2)
            for delta in (0, SIZES[0] - 4096):
                changed = bytearray(request); struct.pack_into('<Q', changed, 56, layouts[0][0] + delta)
                execute(f'overlap-tables-copy-{delta}', bytes(changed), tables, status=2)
            for offset in (32, 40, 48):
                for value in (1, POOL_START, POOL_END, MASK):
                    changed = bytearray(request); struct.pack_into('<Q', changed, offset, value)
                    execute(f'reserved-backing-slot-{offset}-{value}', bytes(changed), tables, status=2)
            execute('unpublished-user-memory-claim', request[:64] + bytes(256), tables, status=2)
            claim_bad = {
                0: (0, CLAIM_MAGIC ^ 1, MASK),
                1: (0, 2, MASK),
                2: (0, 1, 5, 7, MASK),
                3: (0, 4095, 4097, MASK),
                4: (0, 104, 4097, MASK),
                5: (0, 5, 33, MASK),
                6: (0, 5, 7, 13312, MASK),
                7: (1, 6, MASK),
                8: (0, 2, MASK),
                9: (0, 1, 3, MASK),
                10: (0, POOL_START - 4096, POOL_START + 4096, MASK),
                11: (0, POOL_END - 4096, POOL_END + 4096, MASK),
                12: (0, 0x40001000, 0x40003000, MASK),
                13: (0, 0x40001000, 0x40002000, MASK),
                14: (0, 0x40003000, 0x40005000, MASK),
                15: (0, 0x600000, 0x60f000, 0x611000, MASK),
                **{i: (0, 0x200000, POOL_START - 4096, POOL_START + 1, POOL_END,
                       POOL_END + 4096, MASK - 4095, MASK) for i in range(16, 22)},
                **{i: (6, 32, MASK) for i in range(22, 28)},
                **{i: (1, MASK) for i in range(28, 32)},
            }
            assert sorted(claim_bad) == list(range(32))
            for index, values in claim_bad.items():
                for value in values:
                    changed = bytearray(request)
                    struct.pack_into('<Q', changed, 64 + index * 8, value)
                    execute(f'claim-word-{index}-{value}', bytes(changed), tables, status=2)
            for left in range(6):
                for right in range(left + 1, 6):
                    changed = bytearray(request)
                    struct.pack_into('<Q', changed, 192 + right * 8, layouts[0][2 + left])
                    execute(f'duplicate-physical-pages-{left}-{right}', bytes(changed), tables, status=2)
            for index in range(32):
                receipt = bytearray(32); receipt[index] = 1
                execute(f'receipt-byte-{index}', request, tables, bytes(receipt), status=4)
            # Every existing slot is checked, including all unpopulated paths.
            for index in range(3072):
                changed = bytearray(tables); changed[index * 8] ^= 1
                execute(f'table-slot-{index}', request, bytes(changed), status=3)
            for index in (0, 256, 512, 513, 1024, 1027, 1535, 1536, 1552, 1556, 2048, 2560, 3071):
                for bit in (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 21, 51, 52, 63):
                    allowed = bit == 5 and index in (0, 256, 512) or bit in (5, 6) and 1024 <= index < 1536
                    if allowed:
                        continue
                    changed = bytearray(tables)
                    value = struct.unpack_from('<Q', changed, index * 8)[0] ^ (1 << bit)
                    struct.pack_into('<Q', changed, index * 8, value)
                    execute(f'table-bit-{index}-{bit}', request, bytes(changed), status=3)
            _, after_tables, after_receipt = execute('publish-for-replay', request, tables)
            execute('receipt-replay', request, after_tables, after_receipt, status=4)
            execute('table-replay-with-cleared-receipt', request, after_tables, status=3)
        assert report['accepted_calls'] == 108  # 21 layouts x 5 A/D variants + 3 controls
        assert C.string_at(load + text['address'], text['size']) == text['data']
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        if args.runtime_report:
            runtime.verify_runtime(args.runtime_report.resolve())
        report.update(status='PASS', all3072_table_slots_controlled=True,
                      only17_entry_words_published=True, all_unpublished_bytes_preserved=True,
                      physical_pages_only_from_adjacent_claim=True, fixed_backing_header_slots_zero=True,
                      all15_duplicate_page_pairs_controlled=True, noncontiguous_physical_pages_exercised=True,
                      loader_aliases_supervisor_writable_nonexecutable=True,
                      claim_request_bytes=320, all32_claim_words_controlled=True,
                      complete_roots_and_canaries_compared=True, loaded_native_text_unchanged=True,
                      trace=identity(output / 'calls.jsonl.gz'))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ('status', 'native_calls', 'accepted_calls',
                                                     'refusal_calls', 'complete_root_bytes_compared')}))


if __name__ == '__main__':
    main()
