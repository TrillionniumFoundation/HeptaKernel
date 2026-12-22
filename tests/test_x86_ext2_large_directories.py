#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native double-indirect ext2 directory lookup on actual PC/Q35 guests.

The original four-MiB snapshot, native call sites, register checks and complete
byte observer are retained. Seven pathname literals select the independently
authored raw-format directory fixture. This is neither fsck/Linux execution nor
the default kernel, and triple-indirect guest execution is not claimed.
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


def derive_observer(before: bytes) -> tuple[bytes, dict]:
    """Change exact pathname data only; retain every other source byte."""
    after = before
    for label, old, new in PATH_REPLACEMENTS:
        source = (label + ': .ascii "' + old + '"\n').encode()
        target = (label + ': .ascii "' + new + '"\n').encode()
        assert after.count(source) == 1, label
        after = after.replace(source, target, 1)
    stripped_before, stripped_after = before, after
    for label, old, new in PATH_REPLACEMENTS:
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
                       pathname_literals_changed=len(PATH_REPLACEMENTS),
                       replacements=[dict(label=a, before=b, after=c)
                                     for a, b, c in PATH_REPLACEMENTS],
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


def source_paths() -> set[Path]:
    return original.source_paths() | {
        Path(__file__).resolve(), Path(directory.__file__).resolve(),
        Path(directory.native.__file__).resolve(),
    }


def run_board(output: Path, board: str, qemu: Path, built: dict) -> dict:
    output.mkdir()
    report = dict(board=board, block_size=1024, directory_tier='double', status='FAIL',
                  image_sha256=built['image']['sha256'], guest_launch_attempted=False,
                  linux_execution=False, fsck_validation=False)

    def save():
        support.write_json(output / 'board-report.json', report)

    try:
        original.verify_build(built)
        fixture = directory.make_fixture(1024, 'double')
        assert len(fixture.image) < support.IMAGE_BYTES
        initial = fixture.image + bytes(support.IMAGE_BYTES - len(fixture.image))
        disk = output / 'disk.img'
        disk.write_bytes(initial)
        expected = expected_requests(fixture)
        support.write_json(output / 'fixture.json', fixture.manifest())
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
        report.update(fixture=fixture.manifest(), initial_disk_sha256=sha(initial),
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
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.ext2-large-directory-guest.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualified=False,
                  component_guest_qualified=False, guest_results=[],
                  boards=['pc', 'q35'], block_sizes=[1024], directory_tiers=['double'],
                  triple_indirect_guest_qualified=False, filesystem_writes=False,
                  fsck_validation=False, linux_execution=False, default_boot_integrated=False,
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
        paths = source_paths()
        sources = {str(path.relative_to(ROOT)): path.read_bytes() for path in paths}
        for name, data in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        observer_path = str(support.FIXTURE.relative_to(ROOT))
        observer, transformation = derive_observer(sources[observer_path])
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
        identities = {name: support.identity(path) for name, path in tools.items()}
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
                run_board(case, board, qemu, built)
            finally:
                receipt = case / 'board-report.json'
                if receipt.is_file():
                    report['guest_results'].append(json.loads(receipt.read_bytes()))
                support.write_json(output / 'report.json', report)
            print(board, 'double directory PASS', flush=True)
        assert len(report['guest_results']) == 2
        assert all(row['status'] == 'PASS' for row in report['guest_results'])
        original.verify_build(built)
        assert {name: support.identity(path) for name, path in tools.items()} == identities
        assert {str(path.relative_to(ROOT)): path.read_bytes() for path in paths} == sources
        assert qualifications['snapshot'] == original.bootstrap.validate_compiler(kernel_dir)
        assert qualifications['parser'] == original.views_bootstrap.validate_compiler(views_dir)
        assert all((output / 'inputs' / name).read_bytes() == data for name, data in sources.items())
        assert (candidate / 'inputs' / observer_path).read_bytes() == observer
        assert derive_observer(support.FIXTURE.read_bytes()) == (observer, transformation)
        report.update(status='PASS', component_guest_qualified=True,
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
