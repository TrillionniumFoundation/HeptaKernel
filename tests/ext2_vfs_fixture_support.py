#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh independently checked ext2 files for bounded native VFS integration."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import time

import ext2_fixture_support as base


def generate_image(output: Path, block_size: int, inode_size: int, revision: int,
                   *, frozen_monotonic_ns: int, block_count: int = 4096) -> dict:
    """Keep test-file authoring and expected reads outside the HIA implementation.

    The shared fixture supplies an independently checked ordinary ext2 image,
    directories, a symlink, and an oversized file. This adds files that exercise
    the existing VFS owner's complete 4096-byte inline inode capacity. Every
    expected byte is authored after the native build and independently dumped
    by debugfs; the HIA parser is never used to construct an expectation.
    """
    manifest = base.generate_image(output, block_size, inode_size, revision,
                                   frozen_monotonic_ns=frozen_monotonic_ns,
                                   block_count=block_count,
                                   compact=True)
    output = Path(output).resolve()
    image = Path(manifest['image'])
    records = manifest['commands']
    tools = {name: Path(row['path']) for name, row in manifest['tools'].items()}
    env = {**os.environ, 'LC_ALL': 'C', 'MKE2FS_CONFIG': '/dev/null'}
    seed = (output / 'payload-seed.bin').read_bytes()
    authored_ns = time.monotonic_ns()
    assert authored_ns > frozen_monotonic_ns
    originals = {
        '/vfs/alpha.bin': hashlib.shake_256(seed + b'vfs-alpha').digest(4096),
        '/vfs/beta.bin': hashlib.shake_256(seed + b'vfs-beta').digest(3073),
        '/vfs/empty': b'',
        '/vfs/oversize.bin': hashlib.shake_256(seed + b'vfs-oversize').digest(4097),
        '/vfs/sparse.bin': hashlib.shake_256(seed + b'vfs-sparse').digest(4096),
    }
    operations = ['mkdir /vfs']
    for index, (path, data) in enumerate(originals.items()):
        authored = output / ('vfs-authored-' + str(index) + '.bin')
        authored.write_bytes(data)
        operations.append('write ' + base._quote(authored) + ' ' + base._quote(path))
        manifest['files'][path] = {'authored_path': str(authored)}
    # Ordinary sparse reads at the VFS's maximum file size, for every geometry.
    hole_block = 1 if block_size < 4096 else 0
    operations.append('punch /vfs/sparse.bin ' + str(hole_block) + ' ' + str(hole_block))
    sparse = bytearray(originals['/vfs/sparse.bin'])
    sparse[hole_block * block_size:(hole_block + 1) * block_size] = bytes(block_size)
    originals['/vfs/sparse.bin'] = bytes(sparse)
    operations.append('symlink /vfs/link /vfs/alpha.bin')
    script = output / 'populate-vfs.debugfs'
    script.write_text('\n'.join(operations) + '\n')
    base.command(output, 'populate-vfs', [tools['debugfs'], '-w', '-f', script, image],
                 records, env=env)
    base.command(output, 'e2fsck-vfs', [tools['e2fsck'], '-fn', image], records, env=env)
    paths = list(dict.fromkeys([*manifest['metadata'], '/vfs', *originals, '/vfs/link']))
    for index, path in enumerate(paths):
        raw = base.command(output, 'vfs-stat-' + str(index),
                           [tools['debugfs'], '-R', 'stat ' + base._quote(path), image],
                           records, env=env)
        manifest['metadata'][path] = base.debugfs_metadata(raw.decode(), block_size)
    for index, (path, expected) in enumerate(originals.items()):
        dumped = output / ('vfs-dump-' + str(index) + '.bin')
        base.command(output, 'vfs-dump-' + str(index),
                     [tools['debugfs'], '-R', 'dump ' + base._quote(path) + ' ' + base._quote(dumped), image],
                     records, env=env)
        observed = dumped.read_bytes()
        assert observed == expected, ('independent VFS debugfs bytes', path)
        manifest['files'][path].update(payload_path=str(dumped), size=len(observed),
                                       sha256=base.sha(observed), metadata=manifest['metadata'][path])
    raw = image.read_bytes()
    manifest.update(schema='heptakernel.ext2-vfs-fixture.v1',
                    image_sha256=base.sha(raw), image_bytes=len(raw),
                    vfs_files=list(originals), vfs_authored_monotonic_ns=authored_ns,
                    vfs_capacity_bytes=4096, independent_dump_verified=True)
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest
