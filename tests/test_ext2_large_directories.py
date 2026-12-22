#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native HIA directory lookup beyond the single-indirect boundary.

The independently authored raw-format fixtures use distinct allocated data
and pointer blocks. They are selected-structure tests, not Linux execution or
e2fsprogs/fsck evidence. The e2fsprogs campaign remains a separate gate.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
import time

import ext2_fixture_support as fixtures
import test_ext2_readonly as native

ROOT = Path(__file__).resolve().parents[1]
U32 = struct.Struct('<I')
U16 = struct.Struct('<H')
PAYLOAD = b'Independent ext2 directory target\n'


@dataclass
class DirectoryFixture:
    image: bytes
    block_size: int
    directory_blocks: tuple[int, ...]
    pointer_blocks: tuple[int, ...]
    root_inode: int
    target_inode_bitmap_byte: int
    target_inode_bitmap_mask: int
    block_bitmaps: tuple[int, ...]
    entries: dict[str, int]
    selected_pointer_sites: dict[str, int]
    target_stat: bytes
    tier: str

    def manifest(self) -> dict:
        return dict(schema='heptakernel.ext2-large-directory-fixture.v1',
                    fixture_kind='synthetic-raw-format-selected-structures',
                    image_sha256=fixtures.sha(self.image), image_bytes=len(self.image),
                    block_size=self.block_size, tier=self.tier,
                    directory_logical_blocks=len(self.directory_blocks),
                    directory_bytes=len(self.directory_blocks) * self.block_size,
                    unique_directory_physical_blocks=len(set(self.directory_blocks)),
                    unique_pointer_physical_blocks=len(set(self.pointer_blocks)),
                    entries=self.entries, pointer_sites=self.selected_pointer_sites,
                    expected_stat_hex=self.target_stat.hex(),
                    expected_payload_hex=PAYLOAD.hex(), physical_aliases=False,
                    filesystem_mounts=0, fsck_verified=False, linux_execution=False)


def record_block(block_size: int, entries: list[tuple[int, bytes, int]]) -> bytes:
    """Encode authored directory records directly from the ext2 record layout."""
    result = bytearray(block_size)
    if not entries:
        U16.pack_into(result, 4, block_size)
        return bytes(result)
    cursor = 0
    for index, (inode, name, kind) in enumerate(entries):
        if not name or len(name) > 255 or b'/' in name or b'\0' in name:
            raise ValueError('Invalid fixture name')
        minimum = (8 + len(name) + 3) & ~3
        length = block_size - cursor if index == len(entries) - 1 else minimum
        if length < minimum:
            raise ValueError('Fixture records exceed one block')
        struct.pack_into('<IHBB', result, cursor, inode, length, len(name), kind)
        result[cursor + 8:cursor + 8 + len(name)] = name
        cursor += length
    assert cursor == block_size
    return bytes(result)


def make_fixture(block_size: int, tier: str) -> DirectoryFixture:
    """Build unique physical mappings from format constants, never HIA output."""
    if block_size not in (1024, 2048, 4096) or tier not in ('double', 'triple'):
        raise ValueError('Unsupported fixture geometry')
    if tier == 'triple' and block_size != 1024:
        raise ValueError('Only the bounded 1 KiB triple fixture is selected')
    n = block_size // 4
    double_start = 12 + n
    triple_start = double_start + n * n
    count = (triple_start if tier == 'triple' else double_start) + 2
    # Fixed 1024-block groups keep all three double fixtures small. Reserve
    # descriptor/bitmap/inode-table space and every pointer-tree block.
    inode_table_blocks = (32 * 128 + block_size - 1) // block_size
    estimated = count + (count + n - 1) // n + 16
    per_group = 1024 - 2 - inode_table_blocks
    groups = (estimated + per_group - 1) // per_group + 1
    first = 1 if block_size == 1024 else 0
    total_blocks = first + groups * 1024
    raw = bytearray(total_blocks * block_size)
    log = {1024: 0, 2048: 1, 4096: 2}[block_size]
    for offset, value in {0: groups * 32, 4: total_blocks, 20: first,
                          24: log, 28: log, 32: 1024, 36: 1024,
                          40: 32, 72: 0, 76: 1, 84: 11,
                          92: 0, 96: 2, 100: 1}.items():
        U32.pack_into(raw, 1024 + offset, value)
    for offset, value in {56: 0xEF53, 58: 1, 88: 128}.items():
        U16.pack_into(raw, 1024 + offset, value)
    gdt = (first + 1) * block_size
    gdt_blocks = (groups * 32 + block_size - 1) // block_size
    occupied = set(range(first + 1 + gdt_blocks))
    bitmaps, inode_bitmaps, tables = [], [], []
    for group in range(groups):
        base = first + group * 1024
        start = first + 1 + gdt_blocks if group == 0 else base
        bitmap, inode_bitmap, table = start, start + 1, start + 2
        bitmaps.append(bitmap)
        inode_bitmaps.append(inode_bitmap)
        tables.append(table)
        struct.pack_into('<III', raw, gdt + group * 32, bitmap, inode_bitmap, table)
        occupied.update(range(start, table + inode_table_blocks))
    cursor = first

    def allocate() -> int:
        nonlocal cursor
        while cursor in occupied:
            cursor += 1
        if cursor >= total_blocks:
            raise AssertionError('Fixture allocator exhausted')
        value = cursor
        occupied.add(value)
        cursor += 1
        return value

    free_record = record_block(block_size, [])
    data = []
    for _ in range(count):
        block = allocate()
        raw[block * block_size:(block + 1) * block_size] = free_record
        data.append(block)
    pointers = []

    def pointer_block(values: list[int]) -> int:
        assert 0 < len(values) <= n
        block = allocate()
        pointers.append(block)
        struct.pack_into('<' + 'I' * len(values), raw, block * block_size, *values)
        return block

    roots = list(data[:12])
    roots.append(pointer_block(data[12:min(count, double_start)]))
    double_leaves = [pointer_block(data[ix:min(ix + n, count)])
                     for ix in range(double_start, min(count, triple_start), n)]
    double_root = pointer_block(double_leaves)
    roots.append(double_root)
    triple_root = triple_middle = triple_leaf = 0
    if tier == 'triple':
        triple_leaf = pointer_block(data[triple_start:])
        triple_middle = pointer_block([triple_leaf])
        triple_root = pointer_block([triple_middle])
    roots.append(triple_root)
    payload_block = allocate()
    raw[payload_block * block_size:payload_block * block_size + len(PAYLOAD)] = PAYLOAD
    root_at, target_at = tables[0] * block_size + 128, tables[0] * block_size + 10 * 128
    for at, mode, size, links, sectors in [
            (root_at, 0o40755, count * block_size, 2,
             (len(data) + len(pointers)) * (block_size // 512)),
            (target_at, 0o100640, len(PAYLOAD), 1, block_size // 512)]:
        U16.pack_into(raw, at, mode)
        U32.pack_into(raw, at + 4, size)
        U16.pack_into(raw, at + 26, links)
        U32.pack_into(raw, at + 28, sectors)
    struct.pack_into('<15I', raw, root_at + 40, *roots)
    U32.pack_into(raw, target_at + 40, payload_block)
    entries = {'first': 0, 'direct-tail': 11, 'single-head': 12,
               'single-tail': double_start - 1, 'double-head': double_start,
               'last': count - 1}
    if tier == 'triple':
        entries.update({'double-tail': triple_start - 1, 'triple-head': triple_start})
    for name, logical in entries.items():
        records = ([(2, b'.', 2), (2, b'..', 2)] if logical == 0 else [])
        records.append((11, name.encode('ascii'), 1))
        at = data[logical] * block_size
        raw[at:at + block_size] = record_block(block_size, records)
    for block in occupied:
        if block < first:
            continue
        group, bit = divmod(block - first, 1024)
        raw[bitmaps[group] * block_size + bit // 8] |= 1 << (bit % 8)
    for inode in range(1, 12):
        bit = inode - 1
        raw[inode_bitmaps[0] * block_size + bit // 8] |= 1 << (bit % 8)
    sites = {'double-root': root_at + 92,
             'double-leaf': double_root * block_size,
             'double-data': double_leaves[0] * block_size}
    if tier == 'triple':
        sites.update({'triple-root': root_at + 96,
                      'triple-middle': triple_root * block_size,
                      'triple-leaf': triple_middle * block_size,
                      'triple-data': triple_leaf * block_size})
    assert len(set(data + pointers + [payload_block])) == len(data) + len(pointers) + 1
    assert len(raw) <= 1 << 30
    target_stat = native.STAT.pack(11, 0o100640, len(PAYLOAD), block_size,
                                  block_size // 512, 1)
    return DirectoryFixture(bytes(raw), block_size, tuple(data), tuple(pointers),
                            root_at, inode_bitmaps[0] * block_size + 1, 1 << 2,
                            tuple(bitmaps), entries, sites, target_stat, tier)


@dataclass
class VolumeAliasFixture:
    image: bytes
    block_size: int
    declared_volume_bytes: int
    directory_bytes: int
    root_inode: int
    target_stat: bytes
    alias_data_block: int
    alias_pointer_block: int
    original_image_sha256: str

    def directory_stat(self, image: bytes | None = None) -> bytes:
        raw = self.image if image is None else image
        at = self.root_inode
        return native.STAT.pack(2, U16.unpack_from(raw, at)[0],
                                U32.unpack_from(raw, at + 4)[0], self.block_size,
                                U32.unpack_from(raw, at + 28)[0],
                                U16.unpack_from(raw, at + 26)[0])

    def with_word(self, offset: int, value: int) -> bytes:
        raw = bytearray(self.image)
        U32.pack_into(raw, offset, value)
        return bytes(raw)

    def manifest(self) -> dict:
        return dict(schema='heptakernel.ext2-directory-volume-alias-fixture.v1',
                    fixture_kind='intentionally-corrupt-physical-alias-negative',
                    image_sha256=fixtures.sha(self.image), image_bytes=len(self.image),
                    original_image_sha256=self.original_image_sha256,
                    block_size=self.block_size,
                    declared_volume_bytes=self.declared_volume_bytes,
                    directory_bytes=self.directory_bytes,
                    directory_logical_blocks=self.directory_bytes // self.block_size,
                    oversized_by_bytes=self.directory_bytes - self.declared_volume_bytes,
                    alias_data_block=self.alias_data_block,
                    alias_pointer_block=self.alias_pointer_block,
                    expected_target_stat_hex=self.target_stat.hex(),
                    expected_terminal_directory_stat_hex=self.directory_stat().hex(),
                    expected_payload_hex=PAYLOAD.hex(),
                    physical_aliases=True, global_filesystem_consistent=False,
                    fsck_verified=False, filesystem_mounts=0, linux_execution=False)


def make_volume_alias_fixture() -> VolumeAliasFixture:
    """Use a small selected image; claim only one block beyond its volume.

    Existing free directory data block 2 is reused as an all-alias pointer
    block. Its old logical data position is redirected to free data block1.
    Neither target inode nor payload is changed, and all pointer values still
    name blocks whose allocation bits were set by the independent author.
    """
    original = make_fixture(1024, 'double')
    raw = bytearray(original.image)
    bs, n = original.block_size, original.block_size // 4
    volume = U32.unpack_from(raw, 1028)[0] * bs
    assert volume == len(raw) and volume < 3 * 1024 * 1024
    size = volume + bs
    assert size // bs < 12 + n + n * n
    data, table = original.directory_blocks[1:3]
    empty = record_block(bs, [])
    assert raw[data * bs:(data + 1) * bs] == empty
    assert raw[table * bs:(table + 1) * bs] == empty
    U32.pack_into(raw, original.root_inode + 40 + 2 * 4, data)
    struct.pack_into('<' + 'I' * n, raw, table * bs, *([data] * n))
    leaf = original.selected_pointer_sites['double-data']
    for index in range(2, n):
        U32.pack_into(raw, leaf + 4 * index, data)
    double_root = original.selected_pointer_sites['double-leaf']
    for index in range(1, n):
        U32.pack_into(raw, double_root + 4 * index, table)
    U32.pack_into(raw, original.root_inode + 4, size)
    return VolumeAliasFixture(bytes(raw), bs, volume, size, original.root_inode,
                              original.target_stat, data, table,
                              fixtures.sha(original.image))


def volume_bound_campaign(function, fixture: VolumeAliasFixture,
                          observations: list) -> dict:
    """Require the volume bound, while preserving prior admission order."""
    prefix = 'volume-alias:'
    calls = compared = successes = 0

    def check(raw: bytes, cases: list):
        nonlocal calls, compared, successes
        h = native.Harness(function, raw, observations)
        for label, req, capacity, expected, errno in cases:
            h.call(prefix + label, req, capacity, expected=expected, errno=errno)
            successes += expected is not None
        calls += h.calls
        compared += h.bytes_compared

    check(fixture.image, [
        ('oversize-stat', native.request('/first'), 67, None, 5),
        ('oversize-pread', native.request('/first', 1, 0, len(PAYLOAD)),
         len(PAYLOAD) + 17, None, 5),
        ('oversize-missing', native.request('/not-present'), 67, None, 5),
        ('oversize-zero-read', native.request('/first', 1, 0, 0), 17, None, 5),
        ('terminal-directory-stat', native.request('/'), 67,
         fixture.directory_stat(), None),
        ('terminal-directory-pread', native.request('/', 1, 0, 8), 19, None, 21),
        ('short-output-precedes-volume', native.request('/first'), 47, None, 22),
        ('request-shape-precedes-volume', native.request('/first', 0, 1, 0),
         67, None, 22),
    ])
    padded = fixture.image + bytes(2 * fixture.block_size)
    check(padded, [
        ('padding-does-not-enlarge-volume-stat', native.request('/first'), 67, None, 5),
        ('padding-does-not-enlarge-volume-pread',
         native.request('/first', 1, 0, len(PAYLOAD)), len(PAYLOAD) + 17, None, 5),
    ])
    exact = fixture.with_word(fixture.root_inode + 4, fixture.declared_volume_bytes)
    check(exact, [
        ('exact-volume-stat', native.request('/first'), 67, fixture.target_stat, None),
        ('exact-volume-pread', native.request('/first', 1, 0, len(PAYLOAD)),
         len(PAYLOAD) + 17, PAYLOAD, None),
        ('exact-volume-missing', native.request('/not-present'), 67, None, 2),
    ])
    high = fixture.with_word(fixture.root_inode + 108, 1)
    check(high, [
        ('high-word-before-stat-volume', native.request('/first'), 67, None, 95),
        ('high-word-before-pread-volume', native.request('/first', 1, 0, len(PAYLOAD)),
         len(PAYLOAD) + 17, None, 95),
        ('high-word-terminal-stat', native.request('/'), 67, None, 95),
        ('high-word-terminal-pread', native.request('/', 1, 0, 8), 19, None, 95),
    ])
    for label, offset, value, errno in (
        ('unsupported-super-before-volume', 1120, 0x40, 95),
        ('unsupported-inode-before-volume', fixture.root_inode + 32, 0x80000, 95),
        ('zero-directory-size', fixture.root_inode + 4, 0, 5),
        ('unaligned-directory-size', fixture.root_inode + 4, fixture.directory_bytes - 1, 5),
    ):
        check(fixture.with_word(offset, value), [
            (label, native.request('/first'), 67, None, errno),
        ])
    assert calls == 21 and successes == 3
    return dict(native_calls=calls, preserving_refusals=calls - successes,
                successful_output_bytes_compared=compared,
                image_bytes=len(fixture.image), block_size=fixture.block_size,
                directory_bytes=fixture.directory_bytes,
                declared_volume_bytes=fixture.declared_volume_bytes,
                physical_aliases=True, global_filesystem_consistent=False,
                exact_volume_boundary_admitted=True,
                image_padding_does_not_enlarge_declared_volume=True,
                terminal_directory_behavior_preserved=True,
                prior_request_superblock_inode_checks_preserved=True)


def campaign(function, fixture: DirectoryFixture, observations: list) -> dict:
    h = native.Harness(function, fixture.image, observations)
    prefix = 'b' + str(fixture.block_size) + '-' + fixture.tier + ':'
    for name, logical in fixture.entries.items():
        h.call(prefix + 'stat:' + name + '@' + str(logical), native.request('/' + name),
               67, expected=fixture.target_stat)
    h.call(prefix + 'pread:last', native.request('/last', 1, 0, len(PAYLOAD)),
           len(PAYLOAD) + 17, expected=PAYLOAD)
    h.call(prefix + 'missing', native.request('/not-present'), 67, errno=2)
    calls, compared = h.calls, h.bytes_compared
    del h

    def changed(label: str, offset: int, content: bytes, *, path='/first', errno=5):
        nonlocal calls
        image = bytearray(fixture.image)
        image[offset:offset + len(content)] = content
        current = native.Harness(function, bytes(image), observations)
        del image
        current.call(prefix + label, native.request(path), 67, errno=errno)
        calls += current.calls

    last = fixture.directory_blocks[-1] * fixture.block_size
    changed('late-zero-record-after-match', last + 4, U16.pack(0))
    changed('late-unaligned-record-after-match', last + 4, U16.pack(11))
    changed('late-duplicate-after-match', last,
            record_block(fixture.block_size, [(11, b'first', 1)]))
    changed('late-nul-name-after-match', last + 8, b'\0')
    changed('misaligned-directory-size', fixture.root_inode + 4,
            U32.pack(len(fixture.directory_blocks) * fixture.block_size - 1))
    changed('zero-directory-size', fixture.root_inode + 4, U32.pack(0))
    changed('nonzero-directory-high-size', fixture.root_inode + 108, U32.pack(1), errno=95)
    for name, site in fixture.selected_pointer_sites.items():
        changed(name + '-hole-after-match', site, U32.pack(0))
        changed(name + '-out-of-range-after-match', site,
                U32.pack(len(fixture.image) // fixture.block_size))
        block = U32.unpack_from(fixture.image, site)[0]
        first = 1 if fixture.block_size == 1024 else 0
        group, index = divmod(block - first, 1024)
        offset = fixture.block_bitmaps[group] * fixture.block_size + index // 8
        mask = 1 << (index % 8)
        changed(name + '-unallocated-after-match', offset,
                bytes([fixture.image[offset] & ~mask]))
    changed('selected-inode-unallocated', fixture.target_inode_bitmap_byte,
            bytes([fixture.image[fixture.target_inode_bitmap_byte] &
                   ~fixture.target_inode_bitmap_mask]), path='/last')
    return dict(native_calls=calls, successful_output_bytes_compared=compared,
                image_bytes=len(fixture.image), block_size=fixture.block_size,
                tier=fixture.tier, directory_logical_blocks=len(fixture.directory_blocks),
                preserving_refusals=calls - len(fixture.entries) - 1)


def main() -> int:
    if sys.flags.optimize:
        raise SystemExit('Native qualification requires Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.ext2-large-directory-host.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_boots=0, filesystem_mounts=0,
                  linux_reference=False, fsck_validation=False)
    observations = []
    tracked = [Path(__file__).resolve(), Path(native.__file__).resolve(),
               Path(fixtures.__file__).resolve(), native.SOURCE,
               ROOT / 'compatibility/ext2-readonly-abi.json',
               ROOT / 'tools/bootstrap_hia_link_views.py',
               ROOT / 'compatibility/hia-link-views-toolchain-lock.json']
    snapshots = {str(p.relative_to(ROOT)): p.read_bytes() for p in tracked}
    for relative, data in snapshots.items():
        target = output / 'source-inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    started = time.monotonic_ns()
    try:
        shared, receipt = native.native_build(output / 'native', args.compiler_dir.resolve())
        function = native.bind(shared)
        report['build'] = receipt
        results = []
        for size, tier in [(1024, 'double'), (2048, 'double'),
                           (4096, 'double'), (1024, 'triple')]:
            fixture = make_fixture(size, tier)
            label = 'b' + str(size) + '-' + tier
            fixture_dir = output / label
            fixture_dir.mkdir()
            (fixture_dir / 'image.img').write_bytes(fixture.image)
            (fixture_dir / 'fixture.json').write_text(json.dumps(fixture.manifest(), indent=2) + '\n')
            result = campaign(function, fixture, observations)
            results.append(result)
            del fixture
        alias = make_volume_alias_fixture()
        alias_dir = output / 'directory-volume-alias'
        alias_dir.mkdir()
        (alias_dir / 'image.img').write_bytes(alias.image)
        (alias_dir / 'fixture.json').write_text(json.dumps(alias.manifest(), indent=2) + '\n')
        results.append(volume_bound_campaign(function, alias, observations))
        del alias
        for relative, before in snapshots.items():
            assert (ROOT / relative).read_bytes() == before, ('Source changed', relative)
        assert fixtures.sha(shared.read_bytes()) == receipt['shared_sha256']
        report.update(status='PASS', native_calls=sum(x['native_calls'] for x in results),
                      preserving_refusals=sum(x['preserving_refusals'] for x in results),
                      successful_output_bytes_compared=sum(x['successful_output_bytes_compared'] for x in results),
                      campaigns=results, source_identities={p: fixtures.sha(b) for p, b in snapshots.items()},
                      input_and_canary_preservation=True, negative_output_preservation=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        report['elapsed_ns'] = time.monotonic_ns() - started
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        (output / 'observations.json').write_text(json.dumps(observations, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls',
                     'preserving_refusals', 'full_linux_acceptance')}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
