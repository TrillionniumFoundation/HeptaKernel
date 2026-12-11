#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify actual virtio ext2 import followed by unchanged native VFS owners."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import ext2_vfs_fixture_support as fixtures
import ext2_fixture_support as base_fixture
import ext2_vfs_guest_support as support
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT = support.ROOT
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import build_hia_virtio_snapshot as snapshot
sha = support.sha
PROVIDERS = {
    'open': 'src/x86_vfs_open_syscalls.hepta',
    'read': 'src/x86_vfs_io_syscalls.hepta',
    'scalar': 'src/x86_vfs_scalar_syscalls.hepta',
    'lifecycle': 'src/x86_vfs_lifecycle_syscalls.hepta',
}


def adapted_source(raw, importer=False):
    """Exact profile/export and public-definition adaptation; retain all bodies."""
    if importer:
        header = b'hia-asm.v1 hepta.hia.program.subviews.v1 selfhost_elf\nexports(ext2_vfs_import)\n'
        assert raw.startswith(header)
        body, name = raw[len(header):], b'ext2_vfs_import'
        new_header = b'hia-asm.v1 hepta.hia.program.subviews.v1 selfhost_elf\nexports(f0)\n'
    else:
        header, body = raw.split(b'\n', 1)
        assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
        name = re.match(rb'fn (\w+)\(', body).group(1)
        new_header = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(f0)\n'
    assert body.count(b'fn ' + name + b'(') == 1
    assert b'"function":"' + name + b'"' not in body
    adapted = new_header + body.replace(b'fn ' + name + b'(', b'fn f0(', 1)
    restored = adapted[len(new_header):].replace(b'fn f0(', b'fn ' + name + b'(', 1)
    assert restored == body
    return adapted, dict(original_entry=name.decode(), original_source_sha256=sha(raw),
                         compiler_input_sha256=sha(adapted), every_other_body_byte_unchanged=True,
                         transform='replace profile/export header and rename public definition only')


def build(output, compilers, tool_paths, sources):
    output.mkdir()
    commands, objects, variants = [], {}, {}
    original_parser = sources['src/ext2_readonly.hepta']
    importer = sources['src/ext2_vfs_import.hepta']
    suffix = original_parser.split(b'\n', 2)[2].replace(b'fn f0(', b'fn ext2_import_probe(', 1)
    assert importer.endswith(suffix), 'existing ext2 parser body mismatch'
    native_snapshot = snapshot.compose_source(sources['src/x86_virtio_blk_snapshot.hepta'], sources['src/x86_virtio_blk_legacy_access.hepta'])
    definitions = [('snapshot', native_snapshot, 'native_vfs_snapshot', 'kernel', {'composition':'unchanged snapshot builder'})]
    code, proof = adapted_source(importer, True)
    definitions.append(('import', code, 'native_ext2_vfs_import', 'subviews', proof))
    for kind, source_path in PROVIDERS.items():
        code, proof = adapted_source(sources[source_path])
        definitions.append((kind, code, 'native_vfs_' + kind, 'views', proof))
    for name, source, export, profile, proof in definitions:
        (output / (name + '.hepta')).write_bytes(source)
        raw = [command(output, name + '-compile-' + str(i), [compilers[profile]], commands,
                       input_=source, env={'PATH':''}, timeout=120) for i in range(2)]
        assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
        native, renamed = output / (name + '.o'), output / (name + '-named.o')
        native.write_bytes(raw[0])
        command(output, name + '-rename', [tool_paths['objcopy'], '--redefine-sym', 'f0=' + export, native, renamed], commands)
        binding = support.common.native_binding(raw[0], renamed.read_bytes(), export)
        objects[name] = dict(object=support.identity(native), named=support.identity(renamed),
            export=export, call_site=name+'_call_site', return_site=name+'_return_site', binding=binding,
            source_sha256=sha(source), compiler_outputs_identical=True, empty_path_compiles=2,
            original_body_adaptation=proof)
    for refusal in (False, True):
        name = 'refusal' if refusal else 'normal'
        target = output / name
        target.mkdir()
        request_source = support.assembly_requests(refusal)
        (target / 'request-data.inc').write_bytes(request_source)
        observer, linked, image = (target / n for n in ('observer.o','guest.elf','guest32.elf'))
        variant_commands = []
        command(target, 'assemble', [tool_paths['as'], '--64', '--defsym', 'REFUSAL='+str(int(refusal)),
                '-I', target, '-o', observer, output.parent / 'inputs/tests/fixtures/x86_ext2_vfs.S'], variant_commands)
        p = support.elf(observer.read_bytes())
        disassembly = command(target, 'disassembly', [tool_paths['objdump'], '-d', '-w',
            '--start-address='+str(p['symbols']['long_entry']['value']),
            '--stop-address='+str(p['sections']['.text.boot']['size']), observer], variant_commands)
        io = support.common.observer_io_binding(observer.read_bytes(), disassembly)
        command(target, 'link', [tool_paths['ld'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                '-T', output.parent / 'inputs/tests/fixtures/x86_virtio_blk_legacy.ld', '-o', linked, observer,
                *(row['named']['path'] for row in objects.values())], variant_commands)
        command(target, 'convert', [tool_paths['objcopy'], '-O', 'elf32-i386', linked, image], variant_commands)
        binding = support.common.executable_binding(objects, linked.read_bytes(), image.read_bytes())
        physical = support.physical_binding(linked.read_bytes())
        assert physical == support.physical_binding(image.read_bytes())
        variants[name] = dict(objects=objects, observer=support.identity(observer), linked=support.identity(linked),
            image=support.identity(image), executable_binding=binding, physical_binding=physical,
            observer_io_binding=io, commands=variant_commands,
            request_source=support.identity(target / 'request-data.inc'), refusal=refusal)
    frozen = time.monotonic_ns()
    for row in variants.values():
        row['image_frozen_monotonic_ns'] = frozen
    return dict(objects=objects, variants=variants, commands=commands, original_parser_body_unchanged=True,
                image_frozen_monotonic_ns=frozen)


def verify_build(built):
    for row in built['objects'].values():
        for key in ('object', 'named'):
            assert support.identity(row[key]['path']) == row[key]
        assert support.common.native_binding(Path(row['object']['path']).read_bytes(),
            Path(row['named']['path']).read_bytes(), row['export']) == row['binding']
    for row in built['variants'].values():
        for key in ('observer', 'linked', 'image', 'request_source'):
            assert support.identity(row[key]['path']) == row[key]
        assert support.common.executable_binding(built['objects'], Path(row['linked']['path']).read_bytes(),
            Path(row['image']['path']).read_bytes()) == row['executable_binding']
        assert support.physical_binding(Path(row['linked']['path']).read_bytes()) == row['physical_binding']
        assert Path(row['request_source']['path']).read_bytes() == support.assembly_requests(row['refusal'])


def source_paths():
    selected = {Path(__file__).resolve(), support.FIXTURE, support.LINKER,
        ROOT/'src/ext2_vfs_import.hepta', ROOT/'src/ext2_readonly.hepta', snapshot.SOURCE, snapshot.DRIVER,
        ROOT/'compatibility/ext2-vfs-import-abi.json', ROOT/'compatibility/ext2-readonly-abi.json',
        kernel.LOCK, views.LOCK_PATH, subviews.LOCK_PATH,
        ROOT/'compatibility/x86-virtio-blk-legacy-abi.json', *(ROOT/p for p in PROVIDERS.values())}
    for module in tuple(sys.modules.values()):
        path = getattr(module, '__file__', None)
        if path:
            path = Path(path).resolve()
            if ROOT in path.parents and path.is_file():
                selected.add(path)
    return selected


def run_board(output, board, block_size, refusal, qemu, built):
    output.mkdir()
    variant = built['variants']['refusal' if refusal else 'normal']
    report = dict(board=board, block_size=block_size, refusal=refusal, status='FAIL',
                  image_sha256=variant['image']['sha256'], guest_launch_attempted=False)
    def save():
        support.write_json(output / 'board-report.json', report)
    try:
        verify_build(built)
        fixture = fixtures.generate_image(output / 'disk', block_size, 128 if block_size == 1024 else 256, 1,
                    frozen_monotonic_ns=built['image_frozen_monotonic_ns'],
                    block_count=support.IMAGE_BYTES // block_size)
        disk = Path(fixture['image'])
        initial = disk.read_bytes()
        assert len(initial) == support.IMAGE_BYTES and sha(initial) == fixture['image_sha256']
        expected = support.expected_calls(fixture, refusal)
        support.write_json(output / 'expected-calls.json', {'calls': [
            {key: (value.hex() if isinstance(value, bytes) else value) for key,value in row.items()} for row in expected]})
        debug, trace = output / 'debug.log', output / 'trace.bin'
        assert all(',' not in str(path) for path in (debug, trace))
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1', '-m', '32M',
                '-nodefaults', '-no-user-config', '-display', 'none', '-serial', 'none', '-monitor', 'none',
                '-no-reboot', '-kernel', variant['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk), **{'node-name':'ext2-file'})),
                '-blockdev', json.dumps(dict(driver='raw', file='ext2-file', **{'node-name':'ext2'})),
                '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
                '-chardev', 'file,id=debug,path='+str(debug), '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path='+str(trace), '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        report.update(fixture=fixture, initial_disk_sha256=sha(initial), command=argv,
                      timeout_seconds=180, guest_started_monotonic_ns=time.monotonic_ns(), guest_launch_attempted=True)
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
        assert result.returncode == 33, ('guest completion', report)
        assert debug.read_bytes() == (b'VFS_REJECT\n' if refusal else b'VFS_PASS\n')
        observed = support.observe(trace.read_bytes(), initial, fixture, variant, refusal)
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
    parser.add_argument('--subviews-compiler-dir', type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-vfs-guest.v1', status='FAIL', runtime_qualified=False,
                  full_linux_acceptance='HOLD', build_only=args.build_only, guest_results=[],
                  direct_native_cpl0_calls=True, real_syscall_entry=False, cpl3_qualified=False,
                  ext2_mount=False, per_read_disk_backend=False, private_resident_vfs=True,
                  default_kernel_integrated=False, persistent_writes=False,
                  assembly_role='boot, operation stimulus, ABI/result transport and complete byte observation',
                  native_hia_role='virtio snapshot, ext2 materialization and unchanged VFS open/read/seek/dup/close owners')
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        directories = {'kernel':args.compiler_dir.resolve(), 'views':args.views_compiler_dir.resolve(),
                       'subviews':args.subviews_compiler_dir.resolve()}
        profiles = {'kernel':kernel, 'views':views, 'subviews':subviews}
        qualifications = {name: profiles[name].validate_compiler(path) for name,path in directories.items()}
        compilers = {name: path / 'compiler-rebuilt-2' for name,path in directories.items()}
        qemu, qemu_binary = executable(args.qemu), executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes()) == QEMU_SHA256
        paths = source_paths()
        sources = {str(path.relative_to(ROOT)):path.read_bytes() for path in paths}
        for name,data in sources.items():
            saved = output / 'inputs' / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes(data)
        tools = dict(python=Path(sys.executable).resolve(), qemu_launcher=qemu, qemu_binary=qemu_binary,
                     **{name+'_compiler':path for name,path in compilers.items()})
        tools.update({name:executable(name) for name in ('as','ld','objcopy','objdump')})
        tools.update({name:base_fixture.executable(name) for name in ('mke2fs','debugfs','e2fsck')})
        identities = {name:support.identity(path) for name,path in tools.items()}
        report.update(compiler_qualifications=qualifications, tools=identities,
                      source_inputs={name:sha(data) for name,data in sources.items()})
        support.write_json(output / 'report.json', report)
        metadata_commands = []
        version = command(output, 'qemu-version', [qemu,'--version'], metadata_commands)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = build(output / 'build', compilers, tools, sources)
        report.update(build=built, qemu_version=version.decode().strip(), metadata_commands=metadata_commands)
        support.write_json(output / 'report.json', report)
        if not args.build_only:
            cases = [(board, size, False) for size in (1024,4096) for board in ('pc','q35')]
            cases += [(board,1024,True) for board in ('pc','q35')]
            for board,size,refusal in cases:
                case = output / (board+'-'+str(size)+('-refusal' if refusal else ''))
                try:
                    run_board(case, board, size, refusal, qemu, built)
                finally:
                    receipt = case / 'board-report.json'
                    if receipt.is_file():
                        report['guest_results'].append(json.loads(receipt.read_bytes()))
                    support.write_json(output / 'report.json', report)
                print(board, size, 'refusal' if refusal else 'normal', 'PASS', flush=True)
            assert len(report['guest_results']) == 6 and all(r['status']=='PASS' for r in report['guest_results'])
            observations = [r['observation'] for r in report['guest_results']]
            totals = {key:sum(r[key] for r in observations) for key in (
                'native_calls','native_snapshot_calls','native_sector_reads','native_polls',
                'canonical_state_bytes_compared','user_bytes_compared','reply_bytes_compared',
                'request_storage_bytes_compared','full_native_snapshot_bytes_compared')}
            report.update(runtime_qualified=True, successful_guests=6, positive_guests=4,
                          second_file_refusal_guests=2, totals=totals,
                          backing_disk_bytes_compared=6*support.IMAGE_BYTES,
                          calls_by_kind={kind:sum(r['calls_by_kind'][kind] for r in observations) for kind in support.KINDS})
        verify_build(built)
        assert {name:support.identity(path) for name,path in tools.items()} == identities
        assert {str(path.relative_to(ROOT)):path.read_bytes() for path in paths} == sources
        assert qualifications == {name:profiles[name].validate_compiler(path) for name,path in directories.items()}
        assert all((output/'inputs'/name).read_bytes()==data for name,data in sources.items())
        report.update(status='PASS', all_sources_reread=True, all_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], runtime_qualified=report['runtime_qualified'],
                         successful_guests=report.get('successful_guests',0))), flush=True)


if __name__ == '__main__':
    main()
