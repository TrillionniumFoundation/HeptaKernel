#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Load independent ext2 ELF files through native HIA and execute actual CPL3."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import ext2_exec_support as support
import ext2_fixture_support as fixtures
import ext2_virtio_support as transport
import test_x86_ext2_readonly as read_support
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable
ROOT = support.ROOT
bootstrap, views_bootstrap, snapshot = read_support.bootstrap, read_support.views_bootstrap, read_support.snapshot
sha = support.sha

def source_paths():
    return {Path(__file__).resolve(), Path(support.__file__).resolve(),
            Path(fixtures.__file__).resolve(), Path(transport.__file__).resolve(),
            Path(read_support.__file__).resolve(), Path(support.elf_oracle.__file__).resolve(),
            support.FIXTURE, support.LINKER, transport.PARSER_SOURCE,
            snapshot.SOURCE, snapshot.DRIVER, Path(snapshot.__file__).resolve(),
            ROOT / 'src/x86_iret_user.hepta',
            *(ROOT / 'src' / (name + '.hepta') for name in support.HELPERS.values()),
            Path(bootstrap.__file__).resolve(), Path(views_bootstrap.__file__).resolve(),
            bootstrap.LOCK, views_bootstrap.LOCK_PATH,
            ROOT / 'tests/virtio_blk_legacy_support.py', ROOT / 'tests/test_x86_virtio_blk_legacy.py',
            ROOT / 'compatibility/ext2-readonly-abi.json',
            ROOT / 'compatibility/x86-virtio-blk-legacy-access-abi.json'}

def build(output, compilers, tools, sources):
    output.mkdir()
    commands, objects = [], {}
    definitions = [
        ('snapshot', snapshot.compose_source(sources['src/x86_virtio_blk_snapshot.hepta'],
                    sources['src/x86_virtio_blk_legacy_access.hepta']), 'kernel'),
        ('parser', sources['src/ext2_readonly.hepta'], 'views'),
        *((name, support.adapt_core_source(sources['src/' + source + '.hepta']), 'views')
          for name, source in support.HELPERS.items()),
        ('iret', sources['src/x86_iret_user.hepta'], 'kernel'),
    ]
    for name, source, profile in definitions:
        export = 'native_exec_' + name
        (output / (name + '.hepta')).write_bytes(source)
        raw = [command(output, name + '-compile-' + str(i), [compilers[profile]], commands,
                       input_=source, env={'PATH': ''}, timeout=120) for i in range(2)]
        assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
        native, renamed = output / (name + '.o'), output / (name + '-named.o')
        native.write_bytes(raw[0])
        command(output, name + '-rename', [tools['objcopy'], '--redefine-sym',
                'f0=' + export, native, renamed], commands)
        bound = transport.native_binding(raw[0], renamed.read_bytes(), export)
        objects[name] = dict(object=support.identity(native), named=support.identity(renamed),
                             export=export, call_site=name + '_call_site',
                             return_site=name + '_return_site', profile=profile,
                             source_sha256=sha(source), binding=bound,
                             compiler_outputs_identical=True, empty_path_compiles=2)
    variants = {}
    for name, reject in (('execute', 0), ('refuse', 1)):
        directory = output / name
        directory.mkdir()
        observer, linked, image = (directory / n for n in ('observer.o', 'guest.elf', 'guest32.elf'))
        command(directory, 'assemble', [tools['as'], '--64', '--defsym', 'EXPECT_REJECT=' + str(reject),
                '-o', observer, output.parent / 'inputs/tests/fixtures/x86_ext2_exec.S'], commands)
        parsed = transport.elf(observer.read_bytes())
        disassembly = command(directory, 'observer-disassembly', [tools['objdump'], '-d', '-w',
                '--start-address=' + str(parsed['symbols']['long_entry']['value']),
                '--stop-address=' + str(parsed['sections']['.text.boot']['size']), observer], commands)
        io = transport.observer_io_binding(observer.read_bytes(), disassembly)
        # Privilege entry is an actual call into the independently compiled HIA owner.
        assert b'iretq' not in disassembly
        command(directory, 'link', [tools['ld'], '-nostdlib', '-z', 'noexecstack',
                '-z', 'max-page-size=0x1000', '-T',
                output.parent / 'inputs/tests/fixtures/x86_virtio_blk_legacy.ld',
                '-o', linked, observer, *(r['named']['path'] for r in objects.values())], commands)
        command(directory, 'convert', [tools['objcopy'], '-O', 'elf32-i386', linked, image], commands)
        bound = transport.executable_binding(objects, linked.read_bytes(), image.read_bytes())
        symbols = transport.elf(linked.read_bytes())['symbols']
        variants[name] = dict(objects=objects, executable_binding=bound, observer_io_binding=io,
                observer=support.identity(observer), linked=support.identity(linked),
                image=support.identity(image), symbols={n: symbols[n]['value']
                    for n in ('pml4', 'pdpt', 'pd_low', 'user_pt', 'stack_top')})
    frozen = time.monotonic_ns()
    for row in variants.values():
        row['image_frozen_monotonic_ns'] = frozen
    return dict(objects=objects, variants=variants, commands=commands,
                image_frozen_monotonic_ns=frozen,
                helper_adaptation='unchanged Core body; replace profile header and first exported function definition only')

def verify_build(built):
    for row in built['variants'].values():
        read_support.verify_build(row)

def run_case(output, board, block_size, bad_magic, qemu, built):
    output.mkdir()
    variant = built['variants']['refuse' if bad_magic else 'execute']
    report = dict(board=board, block_size=block_size, bad_magic=bad_magic, status='FAIL',
                  image_sha256=variant['image']['sha256'], guest_launch_attempted=False)
    def save():
        support.write_json(output / 'case-report.json', report)
    try:
        verify_build(built)
        program = support.user_program(output / 'program', built['image_frozen_monotonic_ns'],
                     bad_magic=bad_magic, entry_offset=0x100 if block_size == 1024 else 0x180)
        fixture = support.executable_disk(output / 'disk', program, block_size,
                                          built['image_frozen_monotonic_ns'])
        disk = Path(fixture['image'])
        initial = disk.read_bytes()
        assert len(initial) == support.DISK_BYTES and sha(initial) == fixture['image_sha256']
        debug, trace = output / 'debug.log', output / 'trace.bin'
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
                '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
                '-display', 'none', '-serial', 'none', '-monitor', 'none',
                '-no-reboot', '-kernel', variant['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk), **{'node-name': 'exec-file'})),
                '-blockdev', json.dumps(dict(driver='raw', file='exec-file', **{'node-name': 'exec'})),
                '-device', 'virtio-blk-pci-transitional,drive=exec,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
                '-chardev', 'file,id=debug,path=' + str(debug),
                '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path=' + str(trace),
                '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        assert all(',' not in str(p) for p in (debug, trace))
        report.update(fixture=fixture, program=program, initial_disk_sha256=sha(initial), command=argv,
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
        assert result.returncode == 33, ('guest did not complete', result.returncode, report['debug'])
        assert debug.read_bytes() == (b'EXEC_REJECT\n' if bad_magic else b'EXEC_PASS\n')
        observed = support.observe(trace.read_bytes(), initial, fixture, variant)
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
    report = dict(schema='heptakernel.native-ext2-exec.v1', status='FAIL',
                  full_linux_acceptance='HOLD', runtime_qualified=False,
                  build_only=args.build_only, boards=['pc', 'q35'], cases=[],
                  vfs_syscall_execve=False, default_boot_integrated=False,
                  layout='two fixed PT_LOAD pages, exclusive resident snapshot, one initial stack',
                  native_roles=['virtio snapshot', 'ext2 stat/pread', 'ELF admission',
                    'ELF page planning', 'ELF page copy/BSS zero', 'initial stack', 'CPL3 IRET'],
                  assembly_roles=['Multiboot', 'bounded placement policy', 'page-table/TSS bridge',
                    'int80 observation gate', 'independent byte observations'])
    try:
        assert not any(n.startswith('HEPTA_HIA_') for n in os.environ)
        kernel_dir, views_dir = args.compiler_dir.resolve(), args.views_compiler_dir.resolve()
        qualifications = dict(kernel=bootstrap.validate_compiler(kernel_dir),
                              views=views_bootstrap.validate_compiler(views_dir))
        compilers = dict(kernel=kernel_dir / 'compiler-rebuilt-2',
                         views=views_dir / 'compiler-rebuilt-2')
        qemu, qemu_binary = executable(args.qemu), executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes()) == QEMU_SHA256
        paths = source_paths()
        sources = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
        for name, data in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        tools = dict(python=Path(sys.executable).resolve(), qemu_launcher=qemu,
                     qemu_binary=qemu_binary, kernel_compiler=compilers['kernel'],
                     views_compiler=compilers['views'])
        tools.update({n: executable(n) for n in ('as', 'ld', 'objcopy', 'objdump')})
        tools.update({n: fixtures.executable(n) for n in ('mke2fs', 'debugfs', 'e2fsck')})
        identities = {n: support.identity(p) for n, p in tools.items()}
        report.update(compiler_qualifications=qualifications, tools=identities,
                      source_inputs={n: sha(data) for n, data in sources.items()})
        support.write_json(output / 'report.json', report)
        built = build(output / 'build', compilers, tools, sources)
        report['build'] = built
        support.write_json(output / 'report.json', report)
        if not args.build_only:
            configurations = [(b, s, False) for s in (1024, 4096) for b in ('pc', 'q35')]
            configurations += [(b, 1024, True) for b in ('pc', 'q35')]
            for board, block_size, bad in configurations:
                case = output / (board + '-' + str(block_size) + ('-bad-magic' if bad else '-execute'))
                try:
                    run_case(case, board, block_size, bad, qemu, built)
                finally:
                    receipt = case / 'case-report.json'
                    if receipt.is_file():
                        report['cases'].append(json.loads(receipt.read_bytes()))
                    support.write_json(output / 'report.json', report)
                print(board, block_size, 'refusal' if bad else 'CPL3', 'PASS', flush=True)
            assert len(report['cases']) == 6 and all(r['status'] == 'PASS' for r in report['cases'])
            assert len({r['program']['sha256'] for r in report['cases']}) == 6
            report.update(runtime_qualified=True, successful_guests=6, actual_cpl3_executions=4,
                          exact_native_elf_refusals=2, native_objects_bound=7,
                          native_sector_reads=6 * support.DISK_BYTES // 512,
                          whole_disk_bytes_compared=6 * support.DISK_BYTES,
                          whole_native_snapshot_bytes_compared=6 * support.DISK_BYTES,
                          independent_disk_elf_identities=6)
        verify_build(built)
        assert {n: support.identity(p) for n, p in tools.items()} == identities
        assert {str(p.relative_to(ROOT)): p.read_bytes() for p in paths} == sources
        assert qualifications['kernel'] == bootstrap.validate_compiler(kernel_dir)
        assert qualifications['views'] == views_bootstrap.validate_compiler(views_dir)
        assert all((output / 'inputs' / n).read_bytes() == data for n, data in sources.items())
        report.update(status='PASS', all_sources_reread=True, all_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], runtime_qualified=report['runtime_qualified'],
                         actual_cpl3_executions=report.get('actual_cpl3_executions', 0))), flush=True)

if __name__ == '__main__':
    main()
