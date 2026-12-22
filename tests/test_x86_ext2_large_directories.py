#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native double-indirect ext2 directory lookup on actual PC/Q35 guests.

The original four-MiB snapshot, native call sites, register checks and complete
byte observer are retained. Seven pathname literals select either the default
independently authored raw-format directory or, with --e2fsprogs, a fresh
fsck-clean directory whose target is independently read by debugfs. Neither
mode executes Linux or the default kernel; both select double-indirect lookup.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

import ext2_virtio_support as support
import test_ext2_large_directories as directory
import test_x86_ext2_readonly as original
from test_x86_virtio_blk_legacy import (
    QEMU_SHA256, artifact_manifest, command, executable,
)

ROOT = support.ROOT
sha = support.sha
PATH_REPLACEMENTS = (
    ('path_stat', '/nested/deeper/payload.bin', '/double-head'),
    ('path_all', '/nested/deeper/payload.bin', '/last'),
    ('path_cross', '/nested/deeper/payload.bin', '/single-tail'),
    ('path_tail', '/nested/deeper/payload.bin', '/double-head'),
    ('path_eof', '/nested/deeper/payload.bin', '/last'),
    ('path_sparse', '/sparse.bin', '/first'),
    ('path_missing', '/nested/no-such-entry', '/no-such-entry'),
)
E2FSPROGS_PATH_REPLACEMENTS = tuple(
    (label, old, '/no-such-entry' if label == 'path_missing' else '/tiny.txt')
    for label, old, _ in PATH_REPLACEMENTS
)


def derive_observer(before: bytes, *, e2fsprogs: bool = False) -> tuple[bytes, dict]:
    """Change exact pathname data only; retain every other source byte."""
    replacements = E2FSPROGS_PATH_REPLACEMENTS if e2fsprogs else PATH_REPLACEMENTS
    after = before
    for label, old, new in replacements:
        source = (label + ': .ascii "' + old + '"\n').encode()
        target = (label + ': .ascii "' + new + '"\n').encode()
        assert after.count(source) == 1, label
        after = after.replace(source, target, 1)
    stripped_before, stripped_after = before, after
    for label, old, new in replacements:
        marker = (label + ': .ascii "<PATH>"\n').encode()
        stripped_before = stripped_before.replace(
            (label + ': .ascii "' + old + '"\n').encode(), marker, 1)
        stripped_after = stripped_after.replace(
            (label + ': .ascii "' + new + '"\n').encode(), marker, 1)
    assert stripped_before == stripped_after
    for line in (b'.set IMAGE_BYTES, 4194304\n',
                 b'.set OUTPUT_BYTES, 131072\n', b'.set REQUEST_COUNT, 8\n'):
        assert before.count(line) == after.count(line) == 1
    return after, dict(original_sha256=sha(before), derived_sha256=sha(after),
                       pathname_literals_changed=len(replacements),
                       replacements=[dict(label=a, before=b, after=c)
                                     for a, b, c in replacements],
                       all_other_source_bytes_identical=True,
                       original_guest_windows_unchanged=True,
                       original_instruction_source_unchanged=True)


def expected_requests(fixture: directory.DirectoryFixture) -> list[dict]:
    """Construct every expected byte from authored inputs, never native output."""
    payload = directory.PAYLOAD
    assert fixture.block_size == 1024 and fixture.tier == 'double'
    assert len(payload) >= 31
    cross = 12 * fixture.block_size - 7
    root = struct.pack('<6Q', 2, 0o40755,
                       len(fixture.directory_blocks) * fixture.block_size,
                       fixture.block_size,
                       (len(fixture.directory_blocks) + len(fixture.pointer_blocks)) *
                       (fixture.block_size // 512), 2)
    rows = (
        (support.request(0, 0, 0, '/double-head'), fixture.target_stat, None),
        (support.request(1, 0, support.OUTPUT_BYTES, '/last'), payload, None),
        (support.request(1, cross, 8192, '/single-tail'), payload[cross:cross + 8192], None),
        (support.request(1, len(payload) - 31, 64, '/double-head'), payload[-31:], None),
        (support.request(1, len(payload) + 13, 128, '/last'), b'', None),
        (support.request(1, 0, support.OUTPUT_BYTES, '/first'), payload, None),
        (support.request(1, 0, 4096, '/no-such-entry'), b'', (1 << 64) - 2),
        (support.request(0, 0, 0, '/'), root, None),
    )
    return [dict(request=request, result=len(data) if error is None else error,
                 payload=data, output=data + b'\xa5' * (support.OUTPUT_BYTES - len(data)))
            for request, data, error in rows]


def expected_e2fsprogs_requests(manifest: dict) -> list[dict]:
    """Use the fsck-checked image's independent debugfs stat/dump metadata."""
    assert manifest['block_size'] == 1024
    assert manifest['fsck_verified'] and manifest['fsck_exit_code'] == 0
    assert manifest['independent_debugfs_bmap_verified']
    assert manifest['independent_debugfs_stat_verified']
    assert manifest['independent_debugfs_dump_verified']
    assert not manifest['native_parser_used_for_fixture']
    n = manifest['block_size'] // 4
    assert 12 + n <= manifest['target_logical_block'] < 12 + n + n * n
    image = Path(manifest['image']).read_bytes()
    payload = Path(manifest['target_payload']).read_bytes()
    assert len(image) == manifest['image_bytes']
    assert sha(image) == manifest['image_sha256']
    assert sha(payload) == manifest['target_payload_sha256']
    assert len(payload) == manifest['target_metadata'][2] >= 31
    assert manifest['target_metadata'][3] == manifest['root_metadata'][3] == 1024
    assert manifest['root_metadata'][2] == manifest['directory_logical_blocks'] * 1024
    cross = 12 * manifest['block_size'] - 7
    stat = struct.pack('<6Q', *manifest['target_metadata'])
    root = struct.pack('<6Q', *manifest['root_metadata'])
    rows = (
        (support.request(0, 0, 0, '/tiny.txt'), stat, None),
        (support.request(1, 0, support.OUTPUT_BYTES, '/tiny.txt'), payload, None),
        (support.request(1, cross, 8192, '/tiny.txt'), payload[cross:cross + 8192], None),
        (support.request(1, len(payload) - 31, 64, '/tiny.txt'), payload[-31:], None),
        (support.request(1, len(payload) + 13, 128, '/tiny.txt'), b'', None),
        (support.request(1, 0, support.OUTPUT_BYTES, '/tiny.txt'), payload, None),
        (support.request(1, 0, 4096, '/no-such-entry'), b'', (1 << 64) - 2),
        (support.request(0, 0, 0, '/'), root, None),
    )
    assert all(len(data) <= support.OUTPUT_BYTES for _, data, _ in rows)
    return [dict(request=request, result=len(data) if error is None else error,
                 payload=data, output=data + b'\xa5' * (support.OUTPUT_BYTES - len(data)))
            for request, data, error in rows]


def e2fsprogs_fixture_module():
    # The default synthetic mode retains its original dependency set.
    import test_ext2_large_directories_e2fsprogs
    return test_ext2_large_directories_e2fsprogs


def observe(trace: bytes, disk: bytes, expected: list[dict], binding: dict) -> dict:
    """Check the retained eight-result transport with this independent plan."""
    assert len(disk) == support.IMAGE_BYTES and len(expected) == 8
    cursor, compared, results = 0, 0, []
    parser, snapshot = binding['native']['parser'], binding['native']['snapshot']
    for ordinal, wanted in enumerate(expected):
        assert cursor + 128 <= len(trace)
        header = trace[cursor:cursor + 128]
        words = struct.unpack('<16Q', header)
        assert header[:8] == b'HEX2R001'
        assert words[1:6] == (1, 128 + len(wanted['request']) + support.OUTPUT_BYTES,
                              ordinal, len(wanted['request']), support.OUTPUT_BYTES)
        assert words[6:12] == (wanted['result'], ordinal + 1, ordinal + 1,
                               1, 1, support.SECTORS)
        assert words[12:] == (parser['call_site'], parser['return_site'], 0, 0)
        cursor += 128
        actual_request = trace[cursor:cursor + words[4]]
        assert actual_request == wanted['request'], ('request bytes', ordinal)
        cursor += words[4]
        actual_output = trace[cursor:cursor + support.OUTPUT_BYTES]
        assert actual_output == wanted['output'], ('complete output bytes', ordinal)
        cursor += support.OUTPUT_BYTES
        compared += len(wanted['payload'])
        results.append(dict(ordinal=ordinal, result=words[6],
                            request_sha256=sha(actual_request),
                            output_sha256=sha(actual_output),
                            returned_bytes=len(wanted['payload']),
                            complete_output_bytes_compared=support.OUTPUT_BYTES))
    assert cursor + 128 + 256 + support.IMAGE_BYTES == len(trace)
    header = trace[cursor:cursor + 128]
    words = struct.unpack('<16Q', header)
    assert header[:8] == b'HEX2END1'
    assert words[1:9] == (1, 128 + 256 + support.IMAGE_BYTES, support.IMAGE_BYTES,
                         support.SECTORS, support.SECTORS, support.SECTORS, 1, 1)
    assert words[9] >= support.SECTORS
    assert words[10:] == (8, 8, 0, support.IMAGE_BASE, support.OUTPUT_BASE,
                          snapshot['call_site'])
    cursor += 128
    context = dict(zip(support.block.CONTEXT_FIELDS,
                       struct.unpack('<32Q', trace[cursor:cursor + 256])))
    controlled = dict(magic=int.from_bytes(b'VBLK0003', 'little'), phase=1,
                      pci_target=0x80002000, guest_features=0, queue_size=1024,
                      queue_pfn=0x400000 >> 12, capacity_sectors=support.SECTORS,
                      avail_idx=support.SECTORS, last_used_idx=support.SECTORS,
                      request_sector=support.SECTORS - 1, request_op=1,
                      submissions=support.SECTORS, completions=support.SECTORS,
                      polls=words[9], last_used_head=0, last_used_len=513,
                      last_status_byte=0, last_result=1, device_status=7,
                      pci_identity=0x10011AF4, failure_code=0)
    assert {key: context[key] for key in controlled} == controlled
    assert context['last_isr'] in (0, 1)
    cursor += 256
    assert trace[cursor:] == disk, 'complete native disk snapshot and input preservation'
    return dict(parser_calls=8, snapshot_calls=1, native_sector_reads=support.SECTORS,
                native_polls=words[9], queue_position_wraps=support.SECTORS // 1024,
                full_ram_snapshot_bytes_compared=support.IMAGE_BYTES,
                full_result_bytes_compared=8 * support.OUTPUT_BYTES,
                returned_file_and_stat_bytes_compared=compared,
                requests_unchanged=True, refusal_output_unchanged=True,
                final_snapshot_unchanged=True, faults=0, context=context,
                controlled_context_fields=sorted(controlled), results=results)


def source_paths(*, e2fsprogs: bool = False) -> set[Path]:
    paths = original.source_paths() | {
        Path(__file__).resolve(), Path(directory.__file__).resolve(),
        Path(directory.native.__file__).resolve(),
    }
    if e2fsprogs:
        paths.add(Path(e2fsprogs_fixture_module().__file__).resolve())
    return paths


def run_board(output: Path, board: str, qemu: Path, built: dict, *,
              e2fsprogs: bool = False, fixture_tools: dict | None = None) -> dict:
    output.mkdir()
    report = dict(board=board, block_size=1024, directory_tier='double', status='FAIL',
                  image_sha256=built['image']['sha256'], guest_launch_attempted=False,
                  linux_execution=False, fsck_validation=False, fsck_clean=False,
                  fixture_mode='e2fsprogs' if e2fsprogs else 'synthetic')

    def save():
        support.write_json(output / 'board-report.json', report)

    try:
        original.verify_build(built)
        if e2fsprogs:
            manifest = e2fsprogs_fixture_module().generate(
                output / 'clean-fixture', 1024, built['image_frozen_monotonic_ns'])
            original_disk = Path(manifest['image']).read_bytes()
            assert len(original_disk) == 2 * 1024 * 1024
            expected = expected_e2fsprogs_requests(manifest)
            baseline = json.loads(Path(manifest['baseline_manifest']).read_bytes())
            assert fixture_tools is not None
            for name in ('mke2fs', 'debugfs', 'e2fsck'):
                assert baseline['tools'][name] == {
                    key: fixture_tools[name][key] for key in ('path', 'sha256')}
            assert baseline['created_monotonic_ns'] > built['image_frozen_monotonic_ns']
            report.update(fsck_validation=True, fsck_clean=True,
                          e2fsprogs_tools=fixture_tools,
                          fixture_created_monotonic_ns=baseline['created_monotonic_ns'])
        else:
            fixture = directory.make_fixture(1024, 'double')
            original_disk = fixture.image
            expected = expected_requests(fixture)
            manifest = fixture.manifest()
        assert len(original_disk) < support.IMAGE_BYTES
        padding = bytes(support.IMAGE_BYTES - len(original_disk))
        initial = original_disk + padding
        disk = output / 'disk.img'
        disk.write_bytes(initial)
        assert disk.read_bytes()[:len(original_disk)] == original_disk
        assert disk.read_bytes()[len(original_disk):] == padding
        support.write_json(output / 'fixture.json', manifest)
        support.write_json(output / 'expected-requests.json', dict(requests=[
            dict(request_hex=row['request'].hex(), result=row['result'],
                 payload_hex=row['payload'].hex(), output_sha256=sha(row['output']))
            for row in expected]))
        debug, trace = output / 'debug.log', output / 'trace.bin'
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
                '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
                '-display', 'none', '-serial', 'none', '-monitor', 'none',
                '-no-reboot', '-kernel', built['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk),
                                             **{'node-name': 'ext2-file'})),
                '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
                                             **{'node-name': 'ext2'})),
                '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,'
                           'queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
                '-chardev', 'file,id=debug,path=' + str(debug),
                '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path=' + str(trace),
                '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        assert all(',' not in str(path) for path in (debug, trace))
        report.update(fixture=manifest, initial_disk_sha256=sha(initial),
                      original_disk_bytes=len(original_disk),
                      original_disk_sha256=sha(original_disk),
                      zero_padding_bytes=len(padding), zero_padding_sha256=sha(padding),
                      padded_disk_bytes=len(initial), command=argv, timeout_seconds=180,
                      guest_started_monotonic_ns=time.monotonic_ns(),
                      guest_launch_attempted=True)
        assert report['guest_started_monotonic_ns'] > built['image_frozen_monotonic_ns']
        save()
        stdout, stderr = b'', b''
        try:
            result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
            stdout, stderr = result.stdout, result.stderr
            report['returncode'] = result.returncode
        except subprocess.TimeoutExpired as error:
            stdout, stderr = error.stdout or b'', error.stderr or b''
            report.update(timed_out=True, returncode=None)
            raise
        finally:
            (output / 'qemu.stdout').write_bytes(stdout)
            (output / 'qemu.stderr').write_bytes(stderr)
            report['guest_finished_monotonic_ns'] = time.monotonic_ns()
            report['final_disk_sha256'] = sha(disk.read_bytes())
            report['disk_unchanged'] = disk.read_bytes() == initial
            report['debug'] = debug.read_text(errors='replace') if debug.exists() else None
        assert result.returncode == 33, ('guest did not complete', report)
        assert debug.read_bytes() == b'EXT2_PASS\n', debug.read_bytes()
        observation = observe(trace.read_bytes(), initial, expected, built['executable_binding'])
        assert disk.read_bytes() == initial
        if e2fsprogs:
            assert Path(manifest['image']).read_bytes() == original_disk
            assert sha(Path(manifest['target_payload']).read_bytes()) == manifest['target_payload_sha256']
            assert expected_e2fsprogs_requests(manifest) == expected
        original.verify_build(built)
        report.update(status='PASS', observation=observation,
                      final_disk_bytes_compared=len(initial), trace=support.identity(trace),
                      debug_sha256=sha(debug.read_bytes()))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main() -> int:
    if sys.flags.optimize:
        raise SystemExit('Native qualification requires Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--views-compiler-dir', type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--e2fsprogs', action='store_true',
                        help='Generate a fresh fsck-clean e2fsprogs directory for each board')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.ext2-large-directory-guest.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualified=False,
                  component_guest_qualified=False, guest_results=[],
                  boards=['pc', 'q35'], block_sizes=[1024], directory_tiers=['double'],
                  triple_indirect_guest_qualified=False, filesystem_writes=False,
                  fixture_mode='e2fsprogs' if args.e2fsprogs else 'synthetic',
                  fsck_validation=False, fsck_clean=False,
                  linux_execution=False, default_boot_integrated=False,
                  assembly_role='Original Multiboot, requests, ABI checks and byte observer; pathname data changed',
                  native_hia_role='PCI virtio initialization, sector snapshot and ext2 lookup/stat/pread')
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        kernel_dir, views_dir = args.compiler_dir.resolve(), args.views_compiler_dir.resolve()
        qualifications = dict(snapshot=original.bootstrap.validate_compiler(kernel_dir),
                              parser=original.views_bootstrap.validate_compiler(views_dir))
        compilers = dict(snapshot=kernel_dir / 'compiler-rebuilt-2',
                         parser=views_dir / 'compiler-rebuilt-2')
        qemu, qemu_binary = executable(args.qemu), executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes()) == QEMU_SHA256
        paths = source_paths(e2fsprogs=args.e2fsprogs)
        sources = {str(path.relative_to(ROOT)): path.read_bytes() for path in paths}
        for name, data in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        observer_path = str(support.FIXTURE.relative_to(ROOT))
        observer, transformation = derive_observer(sources[observer_path], e2fsprogs=args.e2fsprogs)
        candidate = output / 'candidate'
        # Original build() deliberately reads its observer and linker from the
        # copied input tree beside its build directory. The preserved input
        # tree above retains the predecessor; this tree records the derivative.
        for relative, data in ((observer_path, observer),
                               (str(support.LINKER.relative_to(ROOT)),
                                sources[str(support.LINKER.relative_to(ROOT))])):
            target = candidate / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        tools = dict(python=Path(sys.executable).resolve(), qemu_launcher=qemu,
                     qemu_binary=qemu_binary, kernel_compiler=compilers['snapshot'],
                     views_compiler=compilers['parser'])
        tools.update({name: executable(name) for name in ('as', 'ld', 'objcopy', 'objdump')})
        if args.e2fsprogs:
            fixture_module = e2fsprogs_fixture_module()
            tools.update({name: fixture_module.base.executable(name)
                          for name in ('mke2fs', 'debugfs', 'e2fsck')})
        identities = {name: support.identity(path) for name, path in tools.items()}
        fixture_tools = ({name: identities[name] for name in ('mke2fs', 'debugfs', 'e2fsck')}
                         if args.e2fsprogs else None)
        report.update(compiler_qualifications=qualifications, tools=identities,
                      source_inputs={name: sha(data) for name, data in sources.items()},
                      observer_transformation=transformation)
        support.write_json(output / 'report.json', report)
        metadata_commands = []
        version = command(output, 'qemu-version', [qemu, '--version'], metadata_commands)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = original.build(candidate / 'build', compilers, tools, sources)
        report.update(build=built, qemu_version=version.decode().strip(),
                      metadata_commands=metadata_commands)
        support.write_json(output / 'report.json', report)
        for board in ('pc', 'q35'):
            case = output / board
            try:
                run_board(case, board, qemu, built, e2fsprogs=args.e2fsprogs,
                          fixture_tools=fixture_tools)
            finally:
                receipt = case / 'board-report.json'
                if receipt.is_file():
                    report['guest_results'].append(json.loads(receipt.read_bytes()))
                support.write_json(output / 'report.json', report)
            print(board, 'double directory PASS', flush=True)
        assert len(report['guest_results']) == 2
        assert all(row['status'] == 'PASS' for row in report['guest_results'])
        if args.e2fsprogs:
            assert all(row['fsck_clean'] and row['fixture']['fsck_exit_code'] == 0
                       for row in report['guest_results'])
        original.verify_build(built)
        assert {name: support.identity(path) for name, path in tools.items()} == identities
        assert {str(path.relative_to(ROOT)): path.read_bytes() for path in paths} == sources
        assert qualifications['snapshot'] == original.bootstrap.validate_compiler(kernel_dir)
        assert qualifications['parser'] == original.views_bootstrap.validate_compiler(views_dir)
        assert all((output / 'inputs' / name).read_bytes() == data for name, data in sources.items())
        assert (candidate / 'inputs' / observer_path).read_bytes() == observer
        assert derive_observer(support.FIXTURE.read_bytes(), e2fsprogs=args.e2fsprogs) == (observer, transformation)
        report.update(status='PASS', component_guest_qualified=True,
                      fsck_validation=args.e2fsprogs, fsck_clean=args.e2fsprogs,
                      fsck_clean_images=2 if args.e2fsprogs else 0,
                      successful_guests=2, parser_calls=16, native_snapshot_calls=2,
                      native_sector_reads=2 * support.SECTORS,
                      whole_disk_bytes_compared=2 * support.IMAGE_BYTES,
                      whole_native_snapshot_bytes_compared=2 * support.IMAGE_BYTES,
                      full_result_bytes_compared=16 * support.OUTPUT_BYTES,
                      all_sources_reread=True, all_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], successful_guests=2,
                         parser_calls=16, full_linux_acceptance='HOLD')), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
