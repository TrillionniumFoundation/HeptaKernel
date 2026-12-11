#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify one native image against writable and read-only PC/Q35 block devices."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

import virtio_blk_access_support as support

ROOT = support.ROOT
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as bootstrap

QEMU_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
sha = support.sha


def executable(value):
    name = str(value)
    path = Path(name) if '/' in name else Path(shutil.which(name) or name)
    path = path.resolve()
    assert path.is_file(), path
    return path


def source_paths():
    return {support.SOURCE, support.ABI, support.FIXTURE, support.LINKER,
            Path(support.__file__).resolve(), Path(__file__).resolve(),
            Path(bootstrap.__file__).resolve(), bootstrap.LOCK,
            Path(support.baseline.__file__).resolve(), support.baseline.SOURCE,
            support.baseline.ABI, ROOT / 'tools/virtio_blk_access.mk',
            ROOT / '.github/workflows/native-virtio-blk-access.yml'}


def identities(paths):
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def command(output, name, argv, commands, *, input_=None, env=None, timeout=90):
    argv = list(map(str, argv))
    result = subprocess.run(argv, input=input_, env=env, cwd=ROOT, capture_output=True, timeout=timeout)
    stdout, stderr = output / (name + '.stdout'), output / (name + '.stderr')
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    row = dict(argv=argv, cwd=str(ROOT), environment=env, exit=result.returncode,
               input_sha256=sha(input_) if input_ is not None else None,
               stdout=str(stdout), stdout_sha256=sha(result.stdout),
               stderr=str(stderr), stderr_sha256=sha(result.stderr))
    commands.append(row)
    (output / 'commands.json').write_text(json.dumps(commands, indent=2, sort_keys=True) + '\n')
    assert result.returncode == 0, row
    return result.stdout


def observer_io_binding(raw, disassembly):
    parsed = support.elf(raw)
    section = parsed['sections']['.text.boot']
    start, stop = parsed['symbols']['long_entry']['value'], section['size']
    rows, cursor = [], start
    for line in disassembly.decode().splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
        if not match:
            continue
        offset, octets, operation = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
        if not start <= offset < stop:
            continue
        assert offset == cursor and section['data'][offset:offset + len(octets)] == octets
        cursor += len(octets)
        rows.append((offset, octets, operation))
    assert cursor == stop
    dynamic, immediate = [], []
    for index, (offset, octets, operation) in enumerate(rows):
        if not re.match(r'^out[bwl]?\s', operation):
            continue
        if '%dx' in operation:
            assert octets == b'\xef' and index and rows[index - 1][1] == bytes.fromhex('66baf80c')
            dynamic.append(dict(offset=offset, instruction_hex=octets.hex(), selector_port=0xCF8))
        else:
            assert len(octets) == 2 and octets[0] in (0xE6, 0xE7)
            assert octets[1] in (0x21, 0xA1, 0xE9, 0xEA, 0xF4)
            immediate.append(dict(offset=offset, instruction_hex=octets.hex(), port=octets[1]))
    assert len(dynamic) == 2
    return dict(dynamic_outputs=dynamic, immediate_outputs=immediate,
                observer_device_configuration_data_writes=0, observer_virtio_register_writes=0,
                selector_only_dynamic_outputs=True, decoded_64bit_bytes=stop - start)


def build(output, compiler, tool_paths, snapshots, abi):
    output.mkdir()
    commands = []
    source = snapshots[str(support.SOURCE.relative_to(ROOT))]
    binding = support.source_binding(source, abi)
    (output / 'compiler-input.hepta').write_bytes(source)
    raw = [command(output, 'compile-' + str(index), [compiler], commands,
                   input_=source, env={'PATH': ''}) for index in range(2)]
    assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
    native, renamed, observer, linked, image = (output / name for name in
        ('native.o', 'native-named.o', 'observer.o', 'guest.elf', 'guest32.elf'))
    native.write_bytes(raw[0])
    command(output, 'rename', [tool_paths['objcopy'], '--redefine-sym', 'f0=native_virtio_blk',
                              native, renamed], commands)
    command(output, 'assemble', [tool_paths['as'], '--64', '-o', observer, support.FIXTURE], commands)
    fixture = support.elf(observer.read_bytes())
    disassembly = command(output, 'observer-disassembly',
                          [tool_paths['objdump'], '-d', '-w',
                           '--start-address=' + str(fixture['symbols']['long_entry']['value']),
                           '--stop-address=' + str(fixture['sections']['.text.boot']['size']), observer],
                          commands)
    io = observer_io_binding(observer.read_bytes(), disassembly)
    command(output, 'link', [tool_paths['ld'], '-nostdlib', '-z', 'noexecstack',
                            '-z', 'max-page-size=0x1000', '-T', support.LINKER,
                            '-o', linked, observer, renamed], commands)
    command(output, 'convert', [tool_paths['objcopy'], '-O', 'elf32-i386', linked, image], commands)
    bound = support.executable_binding(native.read_bytes(), renamed.read_bytes(),
                                       linked.read_bytes(), image.read_bytes())
    assert (output / 'compiler-input.hepta').read_bytes() == source == support.SOURCE.read_bytes()
    assert native.read_bytes() == raw[0]
    return dict(source_binding=binding, executable_binding=bound, observer_io_binding=io,
                compiler_outputs_identical=True, empty_path_compiles=2, commands=commands,
                native=support.identity(native), named_native=support.identity(renamed),
                observer=support.identity(observer), linked=support.identity(linked),
                image=support.identity(image), image_frozen_monotonic_ns=time.monotonic_ns())


def verify_build(build):
    for name in ('native', 'named_native', 'observer', 'linked', 'image'):
        assert support.identity(build[name]['path']) == build[name]
    bound = support.executable_binding(*(Path(build[name]['path']).read_bytes()
                                       for name in ('native', 'named_native', 'linked', 'image')))
    assert bound == build['executable_binding']


def artifact_manifest(output):
    records = {}
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink(), path
        if not path.is_file() or path.name in ('report.json', 'artifact-manifest.json'):
            continue
        raw = path.read_bytes()
        records[str(path.relative_to(output))] = dict(bytes=len(raw), sha256=sha(raw))
    path = output / 'artifact-manifest.json'
    path.write_text(json.dumps(records, indent=2, sort_keys=True) + '\n')
    for name, row in records.items():
        raw = (output / name).read_bytes()
        assert row == dict(bytes=len(raw), sha256=sha(raw))
    return dict(path=str(path), sha256=sha(path.read_bytes()), files=len(records),
                all_artifacts_reread=True)


def run_board(output, board, readonly, qemu, built, abi):
    output.mkdir()
    row = dict(board=board, readonly=readonly, status='FAIL', attempted_requests=18, trace_records_expected=19,
               image_sha256=built['image']['sha256'], scratch_disk_bytes=support.DISK_BYTES)
    report_path = output / 'board-report.json'
    def save():
        report_path.write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
    try:
        verify_build(built)
        seed_started = time.monotonic_ns()
        assert seed_started > built['image_frozen_monotonic_ns']
        seed = secrets.token_bytes(support.DISK_BYTES)
        seed_path, disk, expected_path = (output / name for name in
                                        ('initial-disk.bin', 'scratch.raw', 'expected-final.bin'))
        for path in (seed_path, disk):
            with path.open('xb') as stream:
                stream.write(seed)
        seed_path.chmod(0o444)
        requests, expected_disk = support.expected_requests(seed, readonly)
        expected_path.write_bytes(expected_disk)
        (output / 'expected-requests.json').write_text(
            json.dumps(support.public_requests(requests), indent=2, sort_keys=True) + '\n')
        assert seed_path.read_bytes() == disk.read_bytes() == seed
        row.update(seed_created_monotonic_ns=seed_started, seed_created_after_image_frozen=True,
                   disk_created_exclusive=True, initial_disk=support.identity(seed_path),
                   expected_final=support.identity(expected_path),
                   expected_payloads_derived_before_guest=True)
        debug, trace = output / 'debug.log', output / 'trace.bin'
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
                '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
                '-display', 'none', '-serial', 'none', '-monitor', 'none',
                '-no-reboot', '-kernel', built['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk), **{'node-name': 'scratch-file', 'read-only': readonly, 'auto-read-only': False})),
                '-blockdev', json.dumps(dict(driver='raw', file='scratch-file', **{'node-name': 'scratch', 'read-only': readonly, 'auto-read-only': False})),
                '-device', 'virtio-blk-pci-transitional,drive=scratch,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
                '-chardev', 'file,id=debug,path=' + str(debug),
                '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path=' + str(trace),
                '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        assert all(',' not in str(path) for path in (debug, trace))
        row.update(command=argv, root_bus=bus, guest_started_monotonic_ns=time.monotonic_ns(),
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
            row.update(failure_observation=support.failure_observation(trace.read_bytes()),
                       final_disk=support.identity(disk),
                       failed_guest_disk_unchanged=disk.read_bytes() == seed)
        assert result.returncode == 33, ('QEMU did not report completion', result.returncode, stderr.decode(errors='replace'))
        assert debug.read_bytes() == b'VACC_PASS\n', debug.read_bytes()
        observed = support.observe(trace.read_bytes(), seed, built['executable_binding'], abi, readonly)
        final = disk.read_bytes()
        support.equal_bytes(final, expected_disk, 'all 65536 final disk bytes')
        assert seed_path.read_bytes() == seed and expected_path.read_bytes() == expected_disk
        verify_build(built)
        touched = [] if readonly else sorted(set(support.DESTINATION_SECTORS))
        assert all(final[i * 512:(i + 1) * 512] == seed[i * 512:(i + 1) * 512]
                   for i in range(128) if i not in touched)
        row.update(status='PASS', observation=observed, final_disk=support.identity(disk),
                   final_disk_bytes_compared=len(final), unchanged_sectors_compared=128 - len(touched),
                   rewritten_sectors=touched, entire_disk_equals_independent_oracle=True,
                   source_image_unchanged=True, debug_sha256=sha(debug.read_bytes()),
                   stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))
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
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    if sys.flags.optimize:
        raise SystemExit('Qualification requires active Python assertions')
    compiler_dir, output = args.compiler_dir.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-virtio-blk-access.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualification=False,
                  build_only=args.build_only, guest_executions=0, boards=['pc', 'q35'], media_modes=['readonly', 'writable'],
                  guest_launch_attempts=0, successful_guest_executions=0,
                  case_filter_supported=False, compiler_changed=False,
                  ordinary_request_only=True, fault_injection=False, control_variants=0,
                  default_boot_integrated=False, general_dma_authority_proved=False,
                  durability_or_flush_qualified=False, smp_or_interrupt_delivery_qualified=False,
                  disk_backend='new exclusive ordinary raw scratch file',
                  assembly_role='boot, payload stimulus, native call and independent observation',
                  native_hia_role='PCI discovery/configuration, legacy transport, queue submit/poll/reclaim')
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        abi = support.load_abi()
        qualification = bootstrap.validate_compiler(compiler_dir)
        compiler = compiler_dir / 'compiler-rebuilt-2'
        qemu, qemu_binary = executable(args.qemu), executable(args.qemu_binary)
        assert qemu_binary.read_bytes()[:4] == b'\x7fELF'
        assert sha(qemu_binary.read_bytes()) == QEMU_SHA256
        assert sha(compiler.read_bytes()) == abi['compiler_sha256']
        paths = source_paths()
        frozen = identities(paths)
        snapshots = {str(path.relative_to(ROOT)): path.read_bytes() for path in paths}
        assert {name: sha(raw) for name, raw in snapshots.items()} == frozen
        for name, raw in snapshots.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        tool_paths = dict(python=Path(sys.executable).resolve(), compiler=compiler,
                          qemu_launcher=qemu, qemu_binary=qemu_binary)
        tool_paths.update({name: executable(name) for name in ('as', 'ld', 'objcopy', 'objdump')})
        tools = {name: support.identity(path) for name, path in tool_paths.items()}
        report.update(source_inputs=frozen, tools=tools, compiler_qualification=qualification,
                      abi_sha256=sha(support.ABI.read_bytes()))
        report_path = output / 'report.json'
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        metadata_commands = []
        version = command(output, 'qemu-version', [qemu, '--version'], metadata_commands)
        report['qemu_version'] = version.decode().strip()
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = build(output / 'build', compiler, tool_paths, snapshots, abi)
        report.update(build=built, metadata_commands=metadata_commands, guest_results=[])
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        if not args.build_only:
            for board, readonly in ((board, mode) for board in ('pc', 'q35') for mode in (True, False)):
                name = board + ('-readonly' if readonly else '-writable')
                try:
                    row = run_board(output / name, board, readonly, qemu, built, abi)
                finally:
                    board_report = output / name / 'board-report.json'
                    if board_report.is_file():
                        row = json.loads(board_report.read_bytes())
                        report['guest_results'].append(row)
                        report['guest_launch_attempts'] += int(row.get('guest_launch_attempted', False))
                        report['guest_executions'] += int(row.get('returncode') is not None or row.get('timed_out', False))
                        report['successful_guest_executions'] += int(row['status'] == 'PASS')
                assert frozen == identities(paths)
                assert tools == {name: support.identity(path) for name, path in tool_paths.items()}
                report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
                print(name, 'PASS', flush=True)
            assert len({row['image_sha256'] for row in report['guest_results']}) == 1
            report.update(runtime_qualification=True, completed_requests=60, read_requests=48,
                          write_requests=12, refused_writes=12,
                          full_disk_bytes_compared=4 * support.DISK_BYTES,
                          complete_read_payload_bytes_compared=48 * support.SECTOR_BYTES,
                          ring_position_wrap_events_per_board=0, u16_index_rollover_exercised=False,
                          native_call_attempts=sum(row['observation']['native_call_attempts']
                                                  for row in report['guest_results']),
                          native_call_returns=sum(row['observation']['native_call_returns']
                                                 for row in report['guest_results']))
        verify_build(built)
        assert frozen == identities(paths)
        assert tools == {name: support.identity(path) for name, path in tool_paths.items()}
        assert qualification == bootstrap.validate_compiler(compiler_dir)
        assert all((output / 'inputs' / name).read_bytes() == raw for name, raw in snapshots.items())
        report.update(artifact_manifest=artifact_manifest(output), all_source_inputs_reread=True,
                      all_tool_inputs_reread=True, all_source_copies_reread=True, status='PASS')
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], runtime_qualification=report['runtime_qualification'],
                          guest_executions=report['guest_executions'])), flush=True)


if __name__ == '__main__':
    main()
