#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify normal native FLUSH completion and clean VM reopen on PC and Q35."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import time

import virtio_blk_flush_support as support
import test_x86_virtio_blk_legacy as baseline_runner

ROOT, sha = support.ROOT, support.sha
bootstrap = baseline_runner.bootstrap
command = baseline_runner.command


def source_paths(source, abi, build_only):
    paths = {source, abi, support.FIXTURE, support.LINKER,
             Path(support.__file__).resolve(), Path(__file__).resolve(),
             Path(support.baseline.__file__).resolve(), Path(baseline_runner.__file__).resolve(),
             Path(bootstrap.__file__).resolve(), bootstrap.LOCK,
             support.baseline.SOURCE, support.baseline.ABI, ROOT / 'Makefile'}
    for name in ('tools/virtio_blk_flush.mk', '.github/workflows/native-virtio-blk-flush.yml'):
        path = ROOT / name
        if not build_only:
            assert path.is_file(), path
        if path.is_file():
            paths.add(path)
    return paths


def build_images(output, source_path, compiler, tools, snapshots, abi):
    output.mkdir()
    commands = []
    source = snapshots[str(source_path.relative_to(ROOT))]
    source_bound = support.source_binding(source, abi)
    (output / 'compiler-input.hepta').write_bytes(source)
    raw = [command(output, 'compile-' + str(index), [compiler], commands,
                   input_=source, env={'PATH': ''}) for index in range(2)]
    assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
    native, named = output / 'native.o', output / 'native-named.o'
    native.write_bytes(raw[0])
    command(output, 'rename', [tools['objcopy'], '--redefine-sym', 'f0=native_virtio_blk',
                              native, named], commands)
    images = {}
    for mode, role in enumerate(('writer', 'reader')):
        destination = output / role
        destination.mkdir()
        calls = []
        observer, linked, image = (destination / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
        command(destination, 'assemble', [tools['as'], '--64', '--defsym', 'READER_MODE=' + str(mode),
                                          '-o', observer, support.FIXTURE], calls)
        fixture = support.elf(observer.read_bytes())
        disassembly = command(destination, 'observer-disassembly',
                              [tools['objdump'], '-d', '-w',
                               '--start-address=' + str(fixture['symbols']['long_entry']['value']),
                               '--stop-address=' + str(fixture['sections']['.text.boot']['size']), observer], calls)
        io_bound = baseline_runner.observer_io_binding(observer.read_bytes(), disassembly)
        command(destination, 'link', [tools['ld'], '-nostdlib', '-z', 'noexecstack',
                                     '-z', 'max-page-size=0x1000', '-T', support.LINKER,
                                     '-o', linked, observer, named], calls)
        command(destination, 'convert', [tools['objcopy'], '-O', 'elf32-i386', linked, image], calls)
        bound = support.executable_binding(native.read_bytes(), named.read_bytes(),
                                           linked.read_bytes(), image.read_bytes())
        images[role] = dict(role=role, assembly_mode=mode, commands=calls,
                            executable_binding=bound, observer_io_binding=io_bound,
                            native=support.identity(native), named_native=support.identity(named),
                            observer=support.identity(observer), linked=support.identity(linked),
                            image=support.identity(image))
    assert images['writer']['image']['sha256'] != images['reader']['image']['sha256']
    assert source_path.read_bytes() == (output / 'compiler-input.hepta').read_bytes() == source
    assert native.read_bytes() == raw[0]
    result = dict(source_binding=source_bound, compiler_outputs_identical=True,
                  empty_path_compiles=2, commands=commands, images=images,
                  both_images_frozen_monotonic_ns=time.monotonic_ns())
    verify_images(result)
    return result


def verify_images(build):
    assert set(build['images']) == {'writer', 'reader'}
    for role, image in build['images'].items():
        assert image['role'] == role
        baseline_runner.verify_build(image)


def disk_identity(path):
    assert not path.is_symlink()
    info = path.stat()
    assert stat.S_ISREG(info.st_mode) and info.st_size == support.DISK_BYTES
    assert info.st_nlink == 1
    return dict(path=str(path.resolve()), st_dev=info.st_dev, st_ino=info.st_ino,
                bytes=info.st_size, sha256=sha(path.read_bytes()), regular_file=True)


def stable_disk_identity(before, after):
    assert {key: before[key] for key in ('path', 'st_dev', 'st_ino', 'bytes', 'regular_file')} == {
        key: after[key] for key in ('path', 'st_dev', 'st_ino', 'bytes', 'regular_file')}


def guest_command(qemu, board, image, disk, debug, trace):
    cache = {'direct': False, 'no-flush': False}
    file_node = dict(driver='file', filename=str(disk), aio='threads', cache=dict(cache),
                     **{'node-name': 'scratch-file', 'read-only': False, 'auto-read-only': False})
    raw_node = dict(driver='raw', file='scratch-file', cache=dict(cache),
                    **{'node-name': 'scratch', 'read-only': False, 'auto-read-only': False})
    bus = 'pci.0' if board == 'pc' else 'pcie.0'
    assert all(',' not in str(path) for path in (debug, trace))
    argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
            '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
            '-display', 'none', '-serial', 'none', '-monitor', 'none',
            '-no-reboot', '-kernel', image['image']['path'],
            '-blockdev', json.dumps(file_node, sort_keys=True),
            '-blockdev', json.dumps(raw_node, sort_keys=True),
            '-device', 'virtio-blk-pci-transitional,drive=scratch,num-queues=1,queue-size=1024,vectors=0,write-cache=on,bus=' + bus + ',addr=4',
            '-chardev', 'file,id=debug,path=' + str(debug),
            '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
            '-chardev', 'file,id=trace,path=' + str(trace),
            '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
    backend = dict(cache_mode='writeback', write_cache=True, aio='threads',
                   direct=False, no_flush=False, file_node=file_node, raw_node=raw_node,
                   backend_is_regular_raw_file=True)
    return argv, backend


def run_guest(output, board, role, qemu, build, abi, disk, requests, expected_disk):
    output.mkdir()
    image = build['images'][role]
    row = dict(board=board, role=role, status='FAIL', requests=len(requests),
               trace_records_expected=len(requests) + 1, image_sha256=image['image']['sha256'],
               fresh_emulator_process=True)
    report_path = output / 'guest-report.json'
    def save():
        report_path.write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
    try:
        verify_images(build)
        before = disk_identity(disk)
        debug, trace = output / 'debug.log', output / 'trace.bin'
        argv, backend = guest_command(qemu, board, image, disk, debug, trace)
        row.update(command=argv, backend=backend, disk_before=before,
                   guest_started_monotonic_ns=time.monotonic_ns(),
                   timeout_seconds=45, timeout_is_failure=True, guest_launch_attempted=True)
        save()
        stdout, stderr = b'', b''
        try:
            result = subprocess.run(argv, capture_output=True, cwd=ROOT, timeout=45)
            stdout, stderr = result.stdout, result.stderr
            row['returncode'] = result.returncode
        except subprocess.TimeoutExpired as error:
            stdout, stderr = error.stdout or b'', error.stderr or b''
            row.update(timed_out=True, returncode=None)
            raise
        finally:
            (output / 'qemu.stdout').write_bytes(stdout)
            (output / 'qemu.stderr').write_bytes(stderr)
            row['guest_finished_monotonic_ns'] = time.monotonic_ns()
        if result.returncode != 33:
            row['failure_observation'] = support.failure_observation(trace.read_bytes() if trace.is_file() else b'')
        assert result.returncode == 33, ('QEMU did not report completion', result.returncode, stderr.decode(errors='replace'))
        assert debug.read_bytes() == b'VFLU_PASS\n', debug.read_bytes()
        observed = support.observe(trace.read_bytes(), requests, expected_disk,
                                   image['executable_binding'], abi, role)
        after = disk_identity(disk)
        stable_disk_identity(before, after)
        support.equal_bytes(disk.read_bytes(), expected_disk, 'all 65536 disk bytes after ' + role)
        verify_images(build)
        if role == 'reader':
            assert before == after
        row.update(status='PASS', observation=observed, disk_after=after,
                   full_disk_bytes_compared=support.DISK_BYTES,
                   entire_disk_equals_independent_oracle=True,
                   reader_performed_no_writes=role == 'reader',
                   source_images_unchanged=True, debug_sha256=sha(debug.read_bytes()),
                   stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))
    except BaseException as error:
        row['error'] = repr(error)
        raise
    finally:
        save()
    return row


def run_board(output, board, qemu, build, abi):
    output.mkdir()
    row = dict(board=board, status='FAIL', guest_results=[],
               guest_launch_attempts=0, guest_executions=0, successful_guest_executions=0)
    report_path = output / 'board-report.json'
    def save():
        report_path.write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
    try:
        verify_images(build)
        seed_started = time.monotonic_ns()
        assert seed_started > build['both_images_frozen_monotonic_ns']
        seed = secrets.token_bytes(support.DISK_BYTES)
        seed_path, disk, expected_path = (output / name for name in
                                        ('initial-disk.bin', 'scratch.raw', 'expected-final.bin'))
        for path in (seed_path, disk):
            with path.open('xb') as stream:
                stream.write(seed)
        seed_path.chmod(0o444)
        writer, reader, expected_disk = support.expected_requests(seed)
        expected_path.write_bytes(expected_disk)
        for role, requests in (('writer', writer), ('reader', reader)):
            (output / ('expected-' + role + '-requests.json')).write_text(
                json.dumps(support.public_requests(requests), indent=2, sort_keys=True) + '\n')
        first_disk = disk_identity(disk)
        assert seed_path.read_bytes() == disk.read_bytes() == seed
        row.update(seed_created_monotonic_ns=seed_started, both_images_frozen_before_seed=True,
                   disk_created_exclusive=True, initial_disk=first_disk,
                   retained_seed=support.identity(seed_path), expected_final=support.identity(expected_path),
                   expected_writer_and_reader_payloads_derived_before_first_guest=True,
                   python_harness_disk_writes_after_seed=0,
                   python_harness_disk_copy_or_replacement=False,
                   python_harness_disk_fsync=False)
        save()
        writer_final, writer_finished = None, None
        for role, requests in (('writer', writer), ('reader', reader)):
            if role == 'reader':
                before_reader = disk_identity(disk)
                assert before_reader == writer_final
                assert disk.read_bytes() == expected_disk
                row['before_reader'] = before_reader
            try:
                result = run_guest(output / role, board, role, qemu, build, abi,
                                   disk, requests, expected_disk)
            finally:
                guest_report = output / role / 'guest-report.json'
                if guest_report.is_file():
                    result = json.loads(guest_report.read_bytes())
                    row['guest_results'].append(result)
                    row['guest_launch_attempts'] += int(result.get('guest_launch_attempted', False))
                    row['guest_executions'] += int(result.get('returncode') is not None or result.get('timed_out', False))
                    row['successful_guest_executions'] += int(result['status'] == 'PASS')
                    save()
            stable_disk_identity(first_disk, result['disk_after'])
            if role == 'writer':
                writer_final = result['disk_after']
                writer_finished = result['guest_finished_monotonic_ns']
                row['writer_final'] = writer_final
            else:
                assert result['guest_started_monotonic_ns'] > writer_finished
                assert result['disk_before'] == result['disk_after'] == writer_final
                row['reader_final'] = result['disk_after']
            assert seed_path.read_bytes() == seed and expected_path.read_bytes() == expected_disk
            save()
        final = disk.read_bytes()
        assert final == expected_disk
        touched = set(support.DESTINATION_SECTORS)
        assert all(final[i * 512:(i + 1) * 512] == seed[i * 512:(i + 1) * 512]
                   for i in range(128) if i not in touched)
        row.update(status='PASS', same_regular_file_reopened_without_host_mutation=True,
                   unchanged_sectors_compared=128 - len(touched),
                   full_disk_bytes_compared_after_each_guest=2 * support.DISK_BYTES,
                   completed_requests=27, read_requests=15, write_requests=6, flush_requests=6,
                   final_disk=disk_identity(disk))
    except BaseException as error:
        row['error'] = repr(error)
        raise
    finally:
        save()
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', required=True, type=Path)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--source', type=Path, default=support.CANONICAL_SOURCE)
    parser.add_argument('--abi', type=Path, default=support.CANONICAL_ABI)
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    compiler_dir, output = args.compiler_dir.resolve(), args.output.resolve()
    source, abi_path = args.source.resolve(), args.abi.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-virtio-blk-flush.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualification=False,
                  build_only=args.build_only, guest_launch_attempts=0, guest_executions=0,
                  successful_guest_executions=0, boards=['pc', 'q35'], roles=['writer', 'reader'],
                  case_filter_supported=False, compiler_changed=False,
                  ordinary_request_only=True, fault_injection=False, control_variants=0,
                  abrupt_stop_or_power_loss_exercised=False, physical_durability_qualified=False,
                  flush_causality_or_crash_consistency_qualified=False,
                  default_boot_integrated=False, general_dma_authority_proved=False,
                  smp_or_interrupt_delivery_qualified=False, queue_size_required=1024,
                  qualification='completed guest FLUSH plus clean emulator restart readback',
                  assembly_role='boot, payload stimulus, native call and independent observation',
                  native_hia_role='PCI/legacy feature negotiation, read/write/FLUSH submit and poll/reclaim')
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        canonical = (source == support.CANONICAL_SOURCE and abi_path == support.CANONICAL_ABI
                     and support.FIXTURE == ROOT / 'tests/fixtures/x86_virtio_blk_flush.S'
                     and Path(support.__file__).resolve() == ROOT / 'tests/virtio_blk_flush_support.py'
                     and Path(__file__).resolve() == ROOT / 'tests/test_x86_virtio_blk_flush.py')
        report['canonical_integrated_inputs'] = canonical
        assert args.build_only or canonical, 'Runtime requires the integrated canonical source inputs'
        abi = support.load_abi(abi_path)
        qualification = bootstrap.validate_compiler(compiler_dir)
        compiler = compiler_dir / 'compiler-rebuilt-2'
        qemu, qemu_binary = (baseline_runner.executable(value) for value in (args.qemu, args.qemu_binary))
        assert qemu_binary.read_bytes()[:4] == b'\x7fELF'
        assert sha(qemu_binary.read_bytes()) == baseline_runner.QEMU_SHA256
        assert sha(compiler.read_bytes()) == abi['compiler_sha256']
        paths = source_paths(source, abi_path, args.build_only)
        frozen = baseline_runner.identities(paths)
        snapshots = {str(path.relative_to(ROOT)): path.read_bytes() for path in paths}
        assert {name: sha(raw) for name, raw in snapshots.items()} == frozen
        for name, raw in snapshots.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        tool_paths = dict(python=Path(sys.executable).resolve(), compiler=compiler,
                          qemu_launcher=qemu, qemu_binary=qemu_binary)
        tool_paths.update({name: baseline_runner.executable(name) for name in ('as', 'ld', 'objcopy', 'objdump')})
        tools = {name: support.identity(path) for name, path in tool_paths.items()}
        report.update(source_inputs=frozen, tools=tools, compiler_qualification=qualification,
                      abi_sha256=sha(abi_path.read_bytes()), board_results=[],
                      immutable_baseline_helpers_used=[
                          'elf', 'executable_binding', 'source_binding', 'call_record',
                          'context', 'context_bytes', 'equal_bytes', 'expected_requests',
                          'dma_expected for init/read/write', 'failure_observation',
                          'command', 'observer_io_binding', 'verify_build', 'artifact_manifest'])
        report_path = output / 'report.json'
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        metadata_commands = []
        version = command(output, 'qemu-version', [qemu, '--version'], metadata_commands)
        report['qemu_version'] = version.decode().strip()
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = build_images(output / 'build', source, compiler, tool_paths, snapshots, abi)
        report.update(build=built, metadata_commands=metadata_commands)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        if not args.build_only:
            for board in ('pc', 'q35'):
                try:
                    row = run_board(output / board, board, qemu, built, abi)
                finally:
                    board_report = output / board / 'board-report.json'
                    if board_report.is_file():
                        row = json.loads(board_report.read_bytes())
                        report['board_results'].append(row)
                        for key in ('guest_launch_attempts', 'guest_executions', 'successful_guest_executions'):
                            report[key] += row[key]
                assert frozen == baseline_runner.identities(paths)
                assert tools == {name: support.identity(path) for name, path in tool_paths.items()}
                report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
                print(board, 'writer and fresh reader PASS', flush=True)
            guests = [guest for board in report['board_results'] for guest in board['guest_results']]
            assert len(guests) == report['successful_guest_executions'] == 4
            for role in ('writer', 'reader'):
                assert {row['image_sha256'] for row in guests if row['role'] == role} == {
                    built['images'][role]['image']['sha256']}
            counts = {key: sum(row['observation'][key] for row in guests)
                      for key in ('completed_requests', 'read_requests', 'write_requests',
                                  'flush_requests', 'read_payload_bytes_checked',
                                  'native_call_attempts', 'native_call_returns')}
            assert [counts[key] for key in ('completed_requests', 'read_requests', 'write_requests', 'flush_requests')] == [54, 30, 12, 12]
            trace_records = sum(len(row['observation']['records']) for row in guests)
            assert trace_records == 58
            report.update(counts, runtime_qualification=True, trace_records=trace_records,
                          complete_disk_bytes_compared=sum(row['full_disk_bytes_compared'] for row in guests),
                          clean_restart_reader_guests=2, same_disk_identity_and_bytes_across_restart=True,
                          ring_position_wrap_events_per_guest=0, u16_index_rollover_exercised=False)
        verify_images(built)
        assert frozen == baseline_runner.identities(paths)
        assert tools == {name: support.identity(path) for name, path in tool_paths.items()}
        assert qualification == bootstrap.validate_compiler(compiler_dir)
        assert all((output / 'inputs' / name).read_bytes() == raw for name, raw in snapshots.items())
        report.update(artifact_manifest=baseline_runner.artifact_manifest(output),
                      all_source_inputs_reread=True, all_tool_inputs_reread=True,
                      all_source_copies_reread=True, status='PASS')
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], runtime_qualification=report['runtime_qualification'],
                         guest_executions=report['guest_executions'])), flush=True)


if __name__ == '__main__':
    main()
