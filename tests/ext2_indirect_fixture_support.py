#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Valid sparse ext2 files authored through ordinary e2fsprogs block allocation."""
import hashlib
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import ext2_fixture_support as base

LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
LINUX_EXT2_SUPER_SHA256 = '66ded1d137bf973474bc4dec4d4014c18615bda9e3fa10e62a97df36e27ffdce'
LINUX_MAX_FILE_BYTES = {1024: 17247252480, 2048: 275415851008, 4096: 2196873666560}

def layout(block_size):
    """Pure geometry for pre-image request plans; raw trees and Linux policy differ."""
    if block_size not in (1024, 2048, 4096):
        raise ValueError('Supported block sizes are 1024, 2048, and 4096')
    n = block_size // 4
    double, triple = 12 + n, 12 + n + n * n
    capacity = triple + n ** 3
    selected = sorted({0, 11, 12, double - 1, double, double + 1,
                       double + n - 1, double + n, triple - 1,
                       triple, triple + 1, triple + n - 1, triple + n,
                       triple + n * n - 1, triple + n * n, capacity - 1,
                       (1 << 32) // block_size, (1 << 32) // block_size + 1})
    return dict(block_size=block_size, entries_per_block=n,
                double_first_logical_block=double, triple_first_logical_block=triple,
                mapping_capacity_blocks=capacity, maximum_mapping_bytes=capacity * block_size,
                selected_blocks=selected,
                file_sizes={'/wide.bin': capacity * block_size - 73,
                            '/root-hole.bin': capacity * block_size - 19},
                structural_tree_capacity_only=True, linux_max_file_size_equivalence=False,
                pinned_linux_max_file_bytes=LINUX_MAX_FILE_BYTES[block_size],
                pinned_linux_source=dict(commit=LINUX_COMMIT, path='fs/ext2/super.c',
                                         sha256=LINUX_EXT2_SUPER_SHA256))

def generate(output, block_size, frozen_monotonic_ns):
    output = Path(output)
    manifest = base.generate_image(output, block_size, 256, 1,
                 frozen_monotonic_ns=frozen_monotonic_ns,
                 block_count=4194304 // block_size, compact=True)
    image = Path(manifest['image'])
    records = manifest['commands']
    tools = {name: Path(row['path']) for name, row in manifest['tools'].items()}
    env = {**os.environ, 'LC_ALL': 'C', 'MKE2FS_CONFIG': '/dev/null'}
    shape = layout(block_size)
    n, double, triple, capacity = (shape[key] for key in ('entries_per_block',
        'double_first_logical_block', 'triple_first_logical_block', 'mapping_capacity_blocks'))
    selected = shape['selected_blocks']
    size, hole_size = shape['file_sizes']['/wide.bin'], shape['file_sizes']['/root-hole.bin']
    empty = output / 'empty-source.bin'
    empty.write_bytes(b'')
    setup = output / 'indirect-setup.debugfs'
    setup.write_text('write ' + base._quote(empty) + ' /wide.bin\n' +
                     'write ' + base._quote(empty) + ' /root-hole.bin\n' +
                     'set_inode_field /wide.bin size ' + str(size) + '\n' +
                     'set_inode_field /root-hole.bin size ' + str(hole_size) + '\n')
    base.command(output, 'indirect-setup', [tools['debugfs'], '-w', '-f', setup, image], records, env=env)
    seed = (output / 'payload-seed.bin').read_bytes()
    authored = {}
    for index, logical in enumerate(selected):
        raw = base.command(output, 'allocate-' + str(index),
              [tools['debugfs'], '-w', '-R', 'bmap -a /wide.bin ' + str(logical), image],
              records, env=env)
        physical = int(raw.strip())
        assert 0 < physical < manifest['block_count']
        payload = hashlib.shake_256(seed + b'indirect-block:' + str(logical).encode()).digest(block_size)
        path = output / ('authored-block-' + str(logical) + '.bin')
        path.write_bytes(payload)
        # bmap allocates and validates ordinary filesystem metadata; only the
        # newly allocated file-data block receives independently authored bytes.
        with image.open('r+b') as handle:
            handle.seek(physical * block_size)
            assert handle.write(payload) == block_size
        authored[str(logical)] = dict(physical_block=physical, payload_path=str(path), sha256=base.sha(payload))
    base.command(output, 'indirect-e2fsck', [tools['e2fsck'], '-fn', image], records, env=env)
    metadata = {}
    for index, path in enumerate(('/wide.bin', '/root-hole.bin')):
        raw = base.command(output, 'indirect-stat-' + str(index),
              [tools['debugfs'], '-R', 'stat ' + path, image], records, env=env)
        metadata[path] = base.debugfs_metadata(raw.decode(), block_size)
    assert metadata['/wide.bin'][2] == size and metadata['/root-hole.bin'][2] == hole_size
    assert metadata['/wide.bin'][4] > len(selected) * (block_size // 512)
    assert metadata['/root-hole.bin'][4] == 0
    raw = image.read_bytes()
    result = dict(schema='heptakernel.ext2-indirect-fixture.v1',
                  image=str(image), image_sha256=base.sha(raw), image_bytes=len(raw),
                  block_size=block_size, entries_per_block=n,
                  double_first_logical_block=double, triple_first_logical_block=triple,
                  mapping_capacity_blocks=capacity, maximum_mapping_bytes=capacity * block_size,
                  authored=authored, metadata=metadata, tools=manifest['tools'], commands=records,
                  created_monotonic_ns=manifest['created_monotonic_ns'],
                  finalized_monotonic_ns=time.monotonic_ns(), frozen_monotonic_ns=frozen_monotonic_ns,
                  e2fsck_clean=True, host_mounts=0, physical_image_bytes=4194304,
                  structural_tree_capacity_only=True, linux_max_file_size_equivalence=False,
                  pinned_linux_max_file_bytes=shape['pinned_linux_max_file_bytes'],
                  pinned_linux_source=shape['pinned_linux_source'])
    (output / 'indirect-manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    return result

def expected(manifest, path, offset, count):
    size = manifest['metadata'][path][2]
    amount = min(count, max(0, size - offset))
    result = bytearray(amount)
    if path == '/root-hole.bin':
        return bytes(result)
    assert path == '/wide.bin'
    bs = manifest['block_size']
    completed = 0
    while completed < amount:
        logical, in_block = divmod(offset + completed, bs)
        chunk = min(bs - in_block, amount - completed)
        row = manifest['authored'].get(str(logical))
        if row:
            payload = Path(row['payload_path']).read_bytes()
            assert base.sha(payload) == row['sha256']
            result[completed:completed + chunk] = payload[in_block:in_block + chunk]
        completed += chunk
    return bytes(result)


def windows(block_size):
    """Return deterministic (label,path,offset,count) spans before any disk exists."""
    shape = layout(block_size)
    bs, n = block_size, shape['entries_per_block']
    double, triple = 12 + n, 12 + n + n * n
    capacity = shape['mapping_capacity_blocks']
    result = []
    def add(label, logical, inside, count, path='/wide.bin'):
        result.append((label, path, logical * bs + inside, count))
    for logical in shape['selected_blocks']:
        add('complete-block-' + str(logical), logical, 0, bs)
        add('unaligned-block-' + str(logical), logical, 13, 37)
    for boundary in (12, double, triple, triple + n, triple + n * n, capacity - 1):
        add('cross-boundary-' + str(boundary), boundary, -31, 73)
    for name, logical in [('direct-hole', 1), ('single-hole', 13),
                          ('double-leaf-hole', double + 2), ('double-subtree-hole', double + 2 * n + 3),
                          ('triple-leaf-hole', triple + 2), ('triple-middle-hole', triple + 2 * n + 3),
                          ('triple-top-hole', triple + 2 * n * n + 3)]:
        add(name, logical, 7, bs + 31)
    for logical in (0, 12, double, triple, capacity - 1):
        add('zero-root-' + str(logical), logical, 0, bs, '/root-hole.bin')
    add('maximum-count-across-triple-start', triple, -37, 1048576)
    result.append(('cross-4GiB', '/wide.bin', (1 << 32) - 17, 65))
    for path in ('/wide.bin', '/root-hole.bin'):
        size = shape['file_sizes'][path]
        for label, offset, count in [('partial-eof', size - 13, 73), ('eof', size, 31),
                                     ('past-eof', size + 8192, 31), ('zero-read', size - 3, 0)]:
            result.append((path + ':' + label, path, offset, count))
    return result
