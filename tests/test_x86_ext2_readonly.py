#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify HIA-owned virtio snapshots and ext2 reads on actual PC/Q35 guests."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import ext2_fixture_support as fixtures
import ext2_virtio_support as support
from test_x86_virtio_blk_legacy import (QEMU_SHA256, artifact_manifest, command, executable)
ROOT = support.ROOT
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as bootstrap
import bootstrap_hia_link_views as views_bootstrap
import build_hia_virtio_snapshot as snapshot
sha = support.sha

def build(output, compilers, tool_paths, sources):
    output.mkdir()
    commands, objects = [], {}
    definitions = (
        ('snapshot', snapshot.compose_source(sources['src/x86_virtio_blk_snapshot.hepta'],
                                            sources['src/x86_virtio_blk_legacy_access.hepta']),
         'native_ext2_snapshot', 'snapshot_call_site', 'snapshot_return_site'),
        ('parser', sources['src/ext2_readonly.hepta'],
         'native_ext2_readonly', 'ext2_call_site', 'ext2_return_site'),
    )
    for name, source, export, call_site, return_site in definitions:
        (output / (name + '.hepta')).write_bytes(source)
        raw = [command(output, name + '-compile-' + str(i), [compilers[name]], commands,
                       input_=source, env={'PATH': ''}, timeout=120) for i in range(2)]
        assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
        native, renamed = output / (name + '.o'), output / (name + '-named.o')
        native.write_bytes(raw[0])
        command(output, name + '-rename', [tool_paths['objcopy'], '--redefine-sym',
                'f0=' + export, native, renamed], commands)
        bound = support.native_binding(raw[0], renamed.read_bytes(), export)
        objects[name] = dict(object=support.identity(native), named=support.identity(renamed),
                             export=export, call_site=call_site, return_site=return_site,
                             source_sha256=sha(source), binding=bound,
                             compiler_outputs_identical=True, empty_path_compiles=2)
    observer, linked, image = (output / n for n in ('observer.o', 'guest.elf', 'guest32.elf'))
    command(output, 'assemble', [tool_paths['as'], '--64', '-o', observer,
            output.parent / 'inputs/tests/fixtures/x86_ext2_readonly.S'], commands)
    parsed = support.elf(observer.read_bytes())
    disassembly = command(output, 'observer-disassembly', [tool_paths['objdump'], '-d', '-w',
            '--start-address=' + str(parsed['symbols']['long_entry']['value']),
            '--stop-address=' + str(parsed['sections']['.text.boot']['size']), observer], commands)
    io = support.observer_io_binding(observer.read_bytes(), disassembly)
    command(output, 'link', [tool_paths['ld'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T',
            output.parent / 'inputs/tests/fixtures/x86_virtio_blk_legacy.ld',
            '-o', linked, observer, *(objects[n]['named']['path'] for n in ('snapshot', 'parser'))], commands)
    command(output, 'convert', [tool_paths['objcopy'], '-O', 'elf32-i386', linked, image], commands)
    bound = support.executable_binding(objects, linked.read_bytes(), image.read_bytes())
    return dict(objects=objects, executable_binding=bound, observer_io_binding=io,
                observer=support.identity(observer), linked=support.identity(linked),
                image=support.identity(image), commands=commands,
                image_frozen_monotonic_ns=time.monotonic_ns())

def verify_build(built):
    for name in ('observer', 'linked', 'image'):
        assert support.identity(built[name]['path']) == built[name]
    for row in built['objects'].values():
        for name in ('object', 'named'):
            assert support.identity(row[name]['path']) == row[name]
        assert support.native_binding(Path(row['object']['path']).read_bytes(),
                    Path(row['named']['path']).read_bytes(), row['export']) == row['binding']
    assert support.executable_binding(built['objects'], Path(built['linked']['path']).read_bytes(),
                    Path(built['image']['path']).read_bytes()) == built['executable_binding']

def source_paths():
    return {Path(__file__).resolve(), Path(support.__file__).resolve(),
            Path(fixtures.__file__).resolve(), support.FIXTURE, support.LINKER,
            support.PARSER_SOURCE, snapshot.SOURCE, snapshot.DRIVER,
            Path(snapshot.__file__).resolve(), Path(bootstrap.__file__).resolve(),
            Path(views_bootstrap.__file__).resolve(), bootstrap.LOCK,
            views_bootstrap.LOCK_PATH,
            ROOT / 'tests/virtio_blk_legacy_support.py',
            ROOT / 'tests/test_x86_virtio_blk_legacy.py',
            ROOT / 'compatibility/ext2-readonly-abi.json',
            ROOT / 'compatibility/x86-virtio-blk-legacy-access-abi.json'}

def run_board(output, board, block_size, qemu, built):
    output.mkdir()
    report = dict(board=board, block_size=block_size, status='FAIL',
                  image_sha256=built['image']['sha256'], guest_launch_attempted=False)
    def save():
        support.write_json(output / 'board-report.json', report)
    try:
        verify_build(built)
        fixture = fixtures.generate_image(output / 'disk', block_size=block_size,
                    inode_size=128 if block_size == 1024 else 256,
                    block_count=support.IMAGE_BYTES // block_size,
                    frozen_monotonic_ns=built['image_frozen_monotonic_ns'], compact=True)
        disk = Path(fixture['image'])
        initial = disk.read_bytes()
        assert len(initial) == support.IMAGE_BYTES
        assert sha(initial) == fixture['image_sha256']
        # Resolve all expected data before the guest; this never invokes the HIA parser.
        expected = support.expected_requests(fixture)
        support.write_json(output / 'expected-requests.json', {'requests': [
            dict(request_hex=r['request'].hex(), result=r['result'],
                 output_sha256=sha(r['output'])) for r in expected]})
        debug, trace = output / 'debug.log', output / 'trace.bin'
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
                '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
                '-display', 'none', '-serial', 'none', '-monitor', 'none',
                '-no-reboot', '-kernel', built['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk), **{'node-name': 'ext2-file'})),
                '-blockdev', json.dumps(dict(driver='raw', file='ext2-file', **{'node-name': 'ext2'})),
                '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
                '-chardev', 'file,id=debug,path=' + str(debug),
                '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path=' + str(trace),
                '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        assert all(',' not in str(p) for p in (debug, trace))
        report.update(fixture=fixture, initial_disk_sha256=sha(initial), command=argv,
                      timeout_seconds=180, guest_started_monotonic_ns=time.monotonic_ns(),
                      guest_launch_attempted=True)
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
        observed = support.observe(trace.read_bytes(), initial, fixture, built['executable_binding'])
        assert disk.read_bytes() == initial
        verify_build(built)
        report.update(status='PASS', observation=observed, final_disk_bytes_compared=len(initial),
                      trace=support.identity(trace), debug_sha256=sha(debug.read_bytes()))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report

def main():
    if sys.flags.optimize:
        raise SystemExit("Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--views-compiler-dir', type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-virtio.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualified=False,
                  build_only=args.build_only, boards=['pc', 'q35'], block_sizes=[1024, 2048, 4096],
                  guest_results=[], vfs_integrated=False, default_boot_integrated=False,
                  snapshot_transport_is_native=True, filesystem_writes=False,
                  asynchronous_or_smp_io=False, crash_consistency_qualified=False,
                  assembly_role='Multiboot, fixed requests, ABI checks, and byte observations',
                  native_hia_role='PCI virtio initialization, bounded sector snapshot, ext2 stat and pread')
    try:
        assert not any(n.startswith('HEPTA_HIA_') for n in os.environ)
        kernel_dir, views_dir = args.compiler_dir.resolve(), args.views_compiler_dir.resolve()
        qualifications = dict(snapshot=bootstrap.validate_compiler(kernel_dir),
                              parser=views_bootstrap.validate_compiler(views_dir))
        compilers = dict(snapshot=kernel_dir / 'compiler-rebuilt-2',
                         parser=views_dir / 'compiler-rebuilt-2')
        qemu, qemu_binary = executable(args.qemu), executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes()) == QEMU_SHA256
        paths = source_paths()
        sources = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
        for name, data in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        tools = dict(python=Path(sys.executable).resolve(), qemu_launcher=qemu,
                     qemu_binary=qemu_binary, kernel_compiler=compilers['snapshot'],
                     views_compiler=compilers['parser'])
        tools.update({n: executable(n) for n in ('as', 'ld', 'objcopy', 'objdump')})
        tools.update({n: fixtures.executable(n) for n in ('mke2fs', 'debugfs', 'e2fsck')})
        identities = {name: support.identity(path) for name, path in tools.items()}
        report.update(compiler_qualifications=qualifications, tools=identities,
                      source_inputs={n: sha(data) for n, data in sources.items()})
        support.write_json(output / 'report.json', report)
        metadata_commands = []
        version = command(output, 'qemu-version', [qemu, '--version'], metadata_commands)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = build(output / 'build', compilers, tools, sources)
        report.update(build=built, qemu_version=version.decode().strip(),
                      metadata_commands=metadata_commands)
        support.write_json(output / 'report.json', report)
        if not args.build_only:
            for block_size in (1024, 2048, 4096):
                for board in ('pc', 'q35'):
                    case = output / (board + '-' + str(block_size))
                    try:
                        run_board(case, board, block_size, qemu, built)
                    finally:
                        receipt = case / 'board-report.json'
                        if receipt.is_file():
                            report['guest_results'].append(json.loads(receipt.read_bytes()))
                        support.write_json(output / 'report.json', report)
                    print(board, block_size, 'PASS', flush=True)
            assert len(report['guest_results']) == 6
            assert all(r['status'] == 'PASS' for r in report['guest_results'])
            report.update(runtime_qualified=True, successful_guests=6, parser_calls=48,
                          native_snapshot_calls=6, native_sector_reads=6 * support.SECTORS,
                          whole_disk_bytes_compared=6 * support.IMAGE_BYTES,
                          whole_native_snapshot_bytes_compared=6 * support.IMAGE_BYTES)
        verify_build(built)
        assert {n: support.identity(p) for n, p in tools.items()} == identities
        assert {str(p.relative_to(ROOT)): p.read_bytes() for p in paths} == sources
        assert qualifications['snapshot'] == bootstrap.validate_compiler(kernel_dir)
        assert qualifications['parser'] == views_bootstrap.validate_compiler(views_dir)
        assert all((output / 'inputs' / n).read_bytes() == data for n, data in sources.items())
        report.update(status='PASS', all_sources_reread=True, all_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], runtime_qualified=report['runtime_qualified'],
                         successful_guests=report.get('successful_guests', 0))), flush=True)

if __name__ == '__main__':
    main()
