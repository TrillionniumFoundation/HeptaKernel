#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the unchanged default disk-init consumer with a large root directory.

e2fsprogs authors an ordinary filesystem. Existing bin/vfs root entries move
to distinct double-indirect blocks, preserving all inode references and three
required payloads. Fixture-only mode neither compiles HIA nor boots a guest.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import disk_init_runtime_support as support
import test_disk_init_runtime as original
import ext2_fixture_support as base
import test_ext2_large_directories_e2fsprogs as directory_fixture
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT, sha = support.ROOT, support.sha
BLOCK_SIZE = 1024
DOUBLE_START = 12 + BLOCK_SIZE // 4
ROOT_BLOCKS = DOUBLE_START + 2
REQUIRED_FILES = ('/bin/init', '/vfs/alpha.bin', '/vfs/beta.bin')
U32, U16 = struct.Struct('<I'), struct.Struct('<H')


def directory_records(raw, blocks):
    records = []
    for logical, block in enumerate(blocks):
        position, limit = block * BLOCK_SIZE, (block + 1) * BLOCK_SIZE
        while position < limit:
            ino, extent, length, kind = struct.unpack_from('<IHBB', raw, position)
            assert extent >= 8 and extent % 4 == 0 and position + extent <= limit
            assert length <= extent - 8
            name = raw[position + 8:position + 8 + length]
            if ino:
                assert name and b'\0' not in name and b'/' not in name
            records.append(dict(logical=logical, position=position, inode=ino,
                                extent=extent, name=name, kind=kind))
            position += extent
        assert position == limit
    return records


def active_entries(records):
    return Counter((row['inode'], row['name'], row['kind']) for row in records if row['inode'])


def make_large_directory(output, program, frozen):
    """Move two existing root records without changing their inode references."""
    output = Path(output)
    output.mkdir()
    baseline = support.make_disk(output / 'base', program, BLOCK_SIZE, frozen)
    base_image = Path(baseline['image'])
    original_bytes = base_image.read_bytes()
    assert sha(original_bytes) == baseline['image_sha256']
    assert len(original_bytes) == support.IMAGE_BYTES
    image = output / 'large-directory.img'
    shutil.copyfile(base_image, image)
    tools = {name: base.executable(name) for name in ('debugfs', 'e2fsck')}
    commands, env = [], {**os.environ, 'LC_ALL': 'C'}
    help_text = base.command(output, 'debugfs-help', [tools['debugfs'], '-R', 'help'], commands, env=env)
    assert re.search(rb'\bexpand_dir\b', help_text), 'debugfs lacks expand_dir'
    old_root = baseline['metadata']['/']
    assert old_root[2] and old_root[2] % BLOCK_SIZE == 0
    growth = ROOT_BLOCKS - old_root[2] // BLOCK_SIZE
    assert growth > 0
    script = output / 'expand.debugfs'
    script.write_text('expand_dir /\n' * growth)
    base.command(output, 'expand', [tools['debugfs'], '-w', '-f', script, image], commands, env=env)
    text = base.command(output, 'root-stat-expanded',
                        [tools['debugfs'], '-R', 'stat /', image], commands, env=env)
    root_metadata = base.debugfs_metadata(text.decode(), BLOCK_SIZE)
    assert root_metadata[2] == ROOT_BLOCKS * BLOCK_SIZE
    directory_metadata = {}
    for name in ('bin', 'vfs'):
        text = base.command(output, 'directory-stat-' + name,
                            [tools['debugfs'], '-R', 'stat /' + name, image], commands, env=env)
        directory_metadata[name] = base.debugfs_metadata(text.decode(), BLOCK_SIZE)
        assert directory_metadata[name][1] & 0o170000 == 0o040000
    before_move = image.read_bytes()
    first = U32.unpack_from(before_move, 1044)[0]
    ipg = U32.unpack_from(before_move, 1064)[0]
    inode_bytes = U16.unpack_from(before_move, 1112)[0]
    group, index = divmod(1, ipg)
    table = U32.unpack_from(before_move, (first + 1) * BLOCK_SIZE + group * 32 + 8)[0]
    inode = table * BLOCK_SIZE + index * inode_bytes
    assert U32.unpack_from(before_move, inode + 4)[0] == ROOT_BLOCKS * BLOCK_SIZE
    assert U32.unpack_from(before_move, inode + 108)[0] == 0
    blocks = directory_fixture.directory_blocks(before_move, BLOCK_SIZE, inode, ROOT_BLOCKS)
    records = directory_records(before_move, blocks)
    changed, movements = bytearray(before_move), []
    for offset, name in enumerate((b'bin', b'vfs')):
        matches = [row for row in records if row['inode'] and row['name'] == name]
        assert len(matches) == 1
        row = matches[0]
        assert row['logical'] < DOUBLE_START and row['kind'] == 2
        assert row['inode'] == directory_metadata[name.decode()][0]
        logical = DOUBLE_START + offset
        target = blocks[logical] * BLOCK_SIZE
        assert struct.unpack_from('<IHBB', before_move, target) == (0, BLOCK_SIZE, 0, 0)
        at, extent = row['position'], row['extent']
        changed[at:at + extent] = bytes(extent)
        U16.pack_into(changed, at + 4, extent)
        changed[target:target + BLOCK_SIZE] = bytes(BLOCK_SIZE)
        struct.pack_into('<IHBB', changed, target, row['inode'], BLOCK_SIZE, len(name), row['kind'])
        changed[target + 8:target + 8 + len(name)] = name
        movements.append(dict(name=name.decode(), inode=row['inode'], old_logical_block=row['logical'],
            old_record_offset=at, target_logical_block=logical, target_physical_block=blocks[logical]))
    final = bytes(changed)
    after_records = directory_records(final, blocks)
    assert active_entries(after_records) == active_entries(records)
    for movement in movements:
        found = [row for row in after_records if row['inode'] and row['name'] == movement['name'].encode()]
        assert len(found) == 1 and found[0]['logical'] == movement['target_logical_block']
    image.write_bytes(final)
    # A repair pass must never turn a bad fixture into a successful one.
    base.command(output, 'e2fsck-large-directory', [tools['e2fsck'], '-fn', image], commands, env=env)
    assert image.read_bytes() == final
    for movement in movements:
        observed = base.command(output, 'root-bmap-' + movement['name'],
            [tools['debugfs'], '-R', 'bmap / ' + str(movement['target_logical_block']), image], commands, env=env)
        assert int(observed.strip()) == movement['target_physical_block']
    checks = []
    for index, name in enumerate(REQUIRED_FILES):
        observed = base.command(output, 'payload-stat-' + str(index),
            [tools['debugfs'], '-R', 'stat ' + name, image], commands, env=env)
        metadata = base.debugfs_metadata(observed.decode(), BLOCK_SIZE)
        assert metadata == baseline['metadata'][name]
        dumped = output / ('payload-' + str(index) + '.bin')
        base.command(output, 'payload-dump-' + str(index),
            [tools['debugfs'], '-R', 'dump ' + name + ' ' + base._quote(dumped), image], commands, env=env)
        expected = Path(baseline['files'][name]['payload_path']).read_bytes()
        assert dumped.read_bytes() == expected
        checks.append(dict(path=name, metadata=metadata, bytes=len(expected), sha256=sha(expected),
                           independent_dump=str(dumped)))
    assert image.read_bytes() == final and base_image.read_bytes() == original_bytes
    proof = dict(schema='heptakernel.disk-init-large-directory-fixture.v1', block_size=BLOCK_SIZE,
        root_inode_offset=inode, directory_logical_blocks=ROOT_BLOCKS, double_start_block=DOUBLE_START,
        directory_blocks_unique=True, active_root_entries_preserved=True,
        active_root_entry_count=sum(active_entries(records).values()), moved_entries=movements,
        all_target_inode_reference_counts_preserved=True, expansion_operations=growth,
        fsck_exit_code=0, fsck_clean=True, independent_bmap_verified=True,
        independent_three_payloads_verified=checks, original_image=str(base_image),
        original_image_sha256=sha(original_bytes), original_image_unchanged=True,
        before_move_sha256=sha(before_move), image_sha256=sha(final), image_bytes=len(final),
        native_parser_used_for_fixture=False, host_mounts=0, commands=commands)
    fixture = copy.deepcopy(baseline)
    fixture.update(image=str(image), image_sha256=sha(final), image_bytes=len(final), large_directory=proof,
        final_manifest_authority='large-directory-fixture.json; base manifests retain their original image identities')
    fixture['metadata']['/'] = root_metadata
    for name, metadata in directory_metadata.items():
        fixture['metadata']['/' + name] = metadata
    support.write_json(output / 'large-directory-fixture.json', fixture)
    return fixture


def source_paths():
    return sorted(set(original.source_paths()) | {Path(__file__).resolve(), Path(directory_fixture.__file__).resolve()})


def verify_sources_and_tools(report):
    for name, row in report['source_inputs'].items():
        assert support.identity(ROOT / name) == row
        assert sha((Path(report['output']) / 'inputs' / name).read_bytes()) == row['sha256']
    for row in report['tools'].values():
        assert support.identity(row['path']) == row


def run_case(output, board, args, built, frozen):
    output.mkdir()
    report = dict(board=board, status='FAIL', guest_boots=0)
    try:
        program = support.user_program(output / 'program', frozen, 'a')
        assert program['actual_syscall_goal'] == 66 and program['created_monotonic_ns'] > frozen
        fixture = make_large_directory(output / 'disk', program, frozen)
        initial = Path(fixture['image']).read_bytes()
        report.update(program=program, fixture=fixture, fixture_only=args.fixture_only,
                      disk_before_sha256=sha(initial))
        support.write_json(output / 'report.json', report)
        if not args.fixture_only:
            machine = support.run_machine(output, board, 64, args.qemu, built, fixture)
            report.update(machine=machine, guest_boots=1)
            support.write_json(output / 'report.json', report)
            observation = support.observe(output, built, fixture, machine, 'positive')
            assert observation['actual_syscalls'] == observation['completed_returns'] == 66
            report['observations'] = observation
        assert Path(fixture['image']).read_bytes() == initial
        assert sha(Path(program['path']).read_bytes()) == program['sha256']
        report.update(status='PASS', disk_unchanged=True, backing_disk_bytes_compared=len(initial),
                      disk_after_sha256=sha(initial))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        support.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--runtime-report', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--fixture-only', action='store_true', help='Validate one fresh filesystem without any guest execution')
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    built = None
    if not args.fixture_only:
        if any(getattr(args, name) is None for name in ('runtime_report', 'qemu', 'qemu_binary')):
            parser.error('--runtime-report, --qemu and --qemu-binary are required for guest execution')
        built = support.runtime.verify_runtime(args.runtime_report)
        assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
        assert built['native_linked_object_count'] == built['native']['linked_object_count'] == 101
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-large-directory-qualification.v1', status='FAIL',
        output=str(output), fixture_only=args.fixture_only, results=[], guest_boots=0,
        actual_syscalls=0, completed_returns=0, native_fixture_calls=0,
        default_large_directory_qualified=False, runtime_qualified=False, full_default_runtime_matrix=False,
        full_linux_acceptance='HOLD', fsck_clean=False, filesystem_mounts=0,
        original_user_program_and_runner_and_observer=True, one_runtime_image_for_all_boards=True,
        default_kernel_replacement=False, per_read_ext2_backend=False, triple_indirect_guest_qualified=False)
    try:
        sources = {str(path.relative_to(ROOT)): support.identity(path) for path in source_paths()}
        for name, row in sources.items():
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        tools = {name: support.identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools['python'] = support.identity(Path(sys.executable).resolve())
        tools.update({name: support.identity(base.executable(name)) for name in ('mke2fs', 'debugfs', 'e2fsck')})
        commands = []
        if built is not None:
            tools.update(qemu=support.identity(args.qemu), qemu_binary=support.identity(args.qemu_binary))
            assert tools['qemu_binary']['sha256'] == QEMU_SHA256
            version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
            assert '10.0.13' in version
            report.update(runtime_report=support.identity(args.runtime_report),
                runtime_image=built['executable']['image'], native_object_count=built['native_linked_object_count'])
            support.write_json(output / 'runtime-build-reference.json', dict(
                report=report['runtime_report'], image=report['runtime_image'], manifest=built['artifact_manifest'],
                external_native_artifacts_must_accompany_capsule=True))
        frozen = time.monotonic_ns()
        if built is not None:
            assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        support.write_json(output / 'report.json', report)
        for board in (('fixture',) if args.fixture_only else ('pc', 'q35')):
            result = run_case(output / board, board, args, built, frozen)
            report['results'].append(result)
            support.write_json(output / 'report.json', report)
        verify_sources_and_tools(report)
        if built is not None:
            original.verify_inputs(report)
        report.update(status='PASS', fsck_clean=True, guest_boots=sum(row['guest_boots'] for row in report['results']),
            actual_syscalls=sum(row.get('observations', {}).get('actual_syscalls', 0) for row in report['results']),
            completed_returns=sum(row.get('observations', {}).get('completed_returns', 0) for row in report['results']),
            default_large_directory_qualified=not args.fixture_only,
            all_sources_tools_runtime_and_disks_reread=True, artifact_manifest=artifact_manifest(output))
        assert report['guest_boots'] == (0 if args.fixture_only else 2)
        assert report['actual_syscalls'] == report['completed_returns'] == (0 if args.fixture_only else 132)
        verify_sources_and_tools(report)
        if built is not None:
            original.verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL', default_large_directory_qualified=False,
                      all_sources_tools_runtime_and_disks_reread=False, error=repr(error))
        raise
    finally:
        support.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'fixture_only', 'guest_boots', 'actual_syscalls',
        'default_large_directory_qualified', 'full_default_runtime_matrix', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
