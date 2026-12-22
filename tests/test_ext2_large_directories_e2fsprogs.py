#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA lookup in fsck-clean e2fsprogs double-indirect directories.

Each ordinary disposable ext2 image is made with mke2fs, populated through
libext2fs/debugfs, expanded through debugfs expand_dir, and checked read-only
by e2fsck. One existing directory entry is moved to the final double-indirect
data block without changing its inode reference count. Independent debugfs
stat, dump and bmap results are resolved before native HIA executes.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

import ext2_fixture_support as base
import test_ext2_readonly as native

ROOT = Path(__file__).resolve().parents[1]
U32, U16 = struct.Struct('<I'), struct.Struct('<H')


def directory_blocks(raw: bytes, bs: int, inode: int, count: int) -> list[int]:
    """Decode the conventional pointer layout independently of the HIA owner."""
    n = bs // 4
    pointers = struct.unpack_from('<15I', raw, inode + 40)
    if not (12 + n < count <= 12 + n + n * n):
        raise ValueError('This fixture requires the double-indirect tier')
    result = list(pointers[:12])
    result.extend(struct.unpack_from('<' + 'I' * n, raw, pointers[12] * bs))
    remaining = count - len(result)
    leaves = struct.unpack_from('<' + 'I' * n, raw, pointers[13] * bs)
    for leaf in leaves:
        if remaining == 0:
            break
        take = min(remaining, n)
        if leaf == 0:
            raise AssertionError('Unexpected hole in expanded directory metadata')
        result.extend(struct.unpack_from('<' + 'I' * take, raw, leaf * bs))
        remaining -= take
    assert len(result) == count and all(0 < block < len(raw) // bs for block in result)
    assert len(set(result)) == count, 'Fixture directory has aliased physical blocks'
    return result


def generate(output: Path, block_size: int, frozen_monotonic_ns: int) -> dict:
    output.mkdir()
    baseline = base.generate_image(output / 'base', block_size=block_size,
                                   inode_size=128 if block_size == 1024 else 256,
                                   revision=1, block_count=2048,
                                   frozen_monotonic_ns=frozen_monotonic_ns, compact=True)
    source_image = Path(baseline['image'])
    image = output / 'expanded.img'
    shutil.copyfile(source_image, image)
    tools = {name: base.executable(name) for name in ('debugfs', 'e2fsck')}
    records = []
    env = {**os.environ, 'LC_ALL': 'C'}
    help_text = base.command(output, 'debugfs-help', [tools['debugfs'], '-R', 'help'], records, env=env)
    assert re.search(rb'\bexpand_dir\b', help_text), 'debugfs lacks expand_dir'
    target_blocks = 12 + block_size // 4 + 2
    old_size = baseline['metadata']['/'][2]
    assert old_size and old_size % block_size == 0
    growth = target_blocks - old_size // block_size
    assert growth > 0
    script = output / 'expand.debugfs'
    script.write_text('expand_dir /\n' * growth)
    base.command(output, 'expand', [tools['debugfs'], '-w', '-f', script, image], records, env=env)
    root_stat = base.command(output, 'root-stat-expanded', [tools['debugfs'], '-R', 'stat /', image], records, env=env)
    root_metadata = base.debugfs_metadata(root_stat.decode(), block_size)
    assert root_metadata[2] == target_blocks * block_size, root_metadata
    before_move = image.read_bytes()
    first = U32.unpack_from(before_move, 1024 + 20)[0]
    ipg = U32.unpack_from(before_move, 1024 + 40)[0]
    inode_bytes = U16.unpack_from(before_move, 1024 + 88)[0]
    group, index = divmod(2 - 1, ipg)
    table = U32.unpack_from(before_move, (first + 1) * block_size + group * 32 + 8)[0]
    root_inode = table * block_size + index * inode_bytes
    assert U32.unpack_from(before_move, root_inode + 4)[0] == target_blocks * block_size
    blocks = directory_blocks(before_move, block_size, root_inode, target_blocks)
    matches = []
    for logical, block in enumerate(blocks):
        position, limit = block * block_size, (block + 1) * block_size
        while position < limit:
            ino, extent, name_size, kind = struct.unpack_from('<IHBB', before_move, position)
            assert extent >= 8 and extent % 4 == 0 and position + extent <= limit
            assert name_size <= extent - 8
            name = before_move[position + 8:position + 8 + name_size]
            if ino and name == b'tiny.txt':
                matches.append((logical, position, ino, extent, kind))
            position += extent
        assert position == limit
    assert len(matches) == 1
    logical, old_at, ino, old_extent, kind = matches[0]
    assert logical < 12 + block_size // 4 and ino == baseline['metadata']['/tiny.txt'][0]
    target_block = blocks[-1]
    target_at = target_block * block_size
    assert struct.unpack_from('<IHBB', before_move, target_at) == (0, block_size, 0, 0)
    after_move = bytearray(before_move)
    # A deleted directory entry keeps its valid extent and loses its inode/name.
    after_move[old_at:old_at + old_extent] = bytes(old_extent)
    U16.pack_into(after_move, old_at + 4, old_extent)
    after_move[target_at:target_at + block_size] = bytes(block_size)
    struct.pack_into('<IHBB', after_move, target_at, ino, block_size, 8, kind)
    after_move[target_at + 8:target_at + 16] = b'tiny.txt'
    image.write_bytes(after_move)
    moved = bytes(after_move)
    del after_move
    # Do not run a repair pass: a failure here is a failed fixture, not evidence.
    base.command(output, 'e2fsck-clean', [tools['e2fsck'], '-fn', image], records, env=env)
    assert image.read_bytes() == moved, 'Read-only fsck changed fixture bytes'
    independent_mapping = base.command(output, 'bmap-last',
            [tools['debugfs'], '-R', 'bmap / ' + str(target_blocks - 1), image], records, env=env)
    assert int(independent_mapping.strip()) == target_block
    metadata_text = base.command(output, 'target-stat',
            [tools['debugfs'], '-R', 'stat /tiny.txt', image], records, env=env)
    metadata = base.debugfs_metadata(metadata_text.decode(), block_size)
    assert metadata == baseline['metadata']['/tiny.txt']
    payload = output / 'target.dump'
    base.command(output, 'target-dump',
            [tools['debugfs'], '-R', 'dump /tiny.txt ' + base._quote(payload), image], records, env=env)
    expected = Path(baseline['files']['/tiny.txt']['payload_path']).read_bytes()
    assert payload.read_bytes() == expected
    assert image.read_bytes() == moved
    assert base.sha(source_image.read_bytes()) == baseline['image_sha256']
    manifest = dict(schema='heptakernel.ext2-large-directory-e2fsprogs-fixture.v1',
                    block_size=block_size, image=str(image), image_bytes=len(moved),
                    image_sha256=base.sha(moved), baseline_manifest=str(source_image.parent / 'manifest.json'),
                    baseline_image_sha256=baseline['image_sha256'], baseline_image_unchanged=True,
                    root_inode=root_inode, root_metadata=root_metadata,
                    directory_logical_blocks=target_blocks, double_start_block=12 + block_size // 4,
                    target_logical_block=target_blocks - 1, target_physical_block=target_block,
                    old_target_logical_block=logical, old_target_record_offset=old_at,
                    target_metadata=metadata, target_payload=str(payload), target_payload_sha256=base.sha(expected),
                    target_inode_references_before_and_after=1,
                    expansion_operations=growth, source_image_before_move_sha256=base.sha(before_move),
                    fsck_exit_code=0, fsck_verified=True, filesystem_mounts=0,
                    independent_debugfs_bmap_verified=True, independent_debugfs_stat_verified=True,
                    independent_debugfs_dump_verified=True, native_parser_used_for_fixture=False,
                    commands=records)
    (output / 'fixture.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def campaign(function, manifest: dict, observations: list) -> dict:
    image = Path(manifest['image']).read_bytes()
    assert base.sha(image) == manifest['image_sha256']
    expected = Path(manifest['target_payload']).read_bytes()
    h = native.Harness(function, image, observations)
    prefix = 'e2fsprogs-b' + str(manifest['block_size']) + ':'
    h.call(prefix + 'double-target-stat', native.request('/tiny.txt'), 64,
           expected=native.STAT.pack(*manifest['target_metadata']))
    h.call(prefix + 'double-target-pread', native.request('/tiny.txt', 1, 0, len(expected) + 17),
           len(expected) + 31, expected=expected)
    h.call(prefix + 'double-target-eof', native.request('/tiny.txt', 1, len(expected), 32),
           64, expected=b'')
    h.call(prefix + 'missing-after-complete-scan', native.request('/no-such-entry'), 64, errno=2)
    assert Path(manifest['image']).read_bytes() == image
    return dict(native_calls=h.calls, preserving_refusals=1,
                successful_output_bytes_compared=h.bytes_compared,
                image_sha256=manifest['image_sha256'], image_unchanged=True,
                complete_input_output_and_canary_checks=True)


def main() -> int:
    if sys.flags.optimize:
        raise SystemExit('Native qualification requires Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    observations = []
    paths = [Path(__file__).resolve(), Path(native.__file__).resolve(), Path(base.__file__).resolve(),
             native.SOURCE, ROOT / 'tools/bootstrap_hia_link_views.py',
             ROOT / 'compatibility/hia-link-views-toolchain-lock.json',
             ROOT / 'compatibility/ext2-readonly-abi.json']
    sources = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
    for name, data in sources.items():
        saved = output / 'source-inputs' / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(data)
    report = dict(schema='heptakernel.ext2-large-directory-e2fsprogs-native.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_boots=0, filesystem_mounts=0,
                  linux_execution=False, triple_indirect_coverage=False, campaigns=[])
    report_path = output / 'report.json'
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    start = time.monotonic_ns()
    try:
        shared, build = native.native_build(output / 'native', args.compiler_dir.resolve())
        function = native.bind(shared)
        report['native_build'] = build
        for size in (1024, 2048, 4096):
            fixture = generate(output / ('b' + str(size)), size, build['frozen_monotonic_ns'])
            result = campaign(function, fixture, observations)
            report['campaigns'].append(dict(block_size=size, fixture=fixture, result=result))
        for name, data in sources.items():
            assert (ROOT / name).read_bytes() == data, ('Source changed', name)
        assert base.sha(shared.read_bytes()) == build['shared_sha256']
        report.update(status='PASS', native_calls=sum(c['result']['native_calls'] for c in report['campaigns']),
                      preserving_refusals=sum(c['result']['preserving_refusals'] for c in report['campaigns']),
                      fsck_clean_images=len(report['campaigns']),
                      source_identities={p:base.sha(b) for p,b in sources.items()},
                      sources_and_shared_reread_unchanged=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        report['elapsed_ns'] = time.monotonic_ns() - start
        report_path.write_text(json.dumps(report, indent=2) + '\n')
        (output / 'observations.json').write_text(json.dumps(observations, indent=2) + '\n')
    print(json.dumps({key:report[key] for key in ('status','native_calls','fsck_clean_images','full_linux_acceptance')}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
