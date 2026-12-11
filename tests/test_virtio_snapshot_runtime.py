#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native snapshot offset, maximum extent, capacity refusal and canaries."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time
import ext2_virtio_support as binding
import virtio_blk_legacy_support as block
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as bootstrap
import build_hia_virtio_snapshot as builder
FIXTURE = ROOT / 'tests/fixtures/x86_virtio_snapshot_control.S'
LINKER = ROOT / 'tests/fixtures/x86_virtio_blk_legacy.ld'
CASES = (
    dict(name='subrange', case_id=1, first=5, count=17, capacity=64, result=0),
    dict(name='maximum', case_id=2, first=0, count=16384, capacity=16387, result=0),
    dict(name='capacity', case_id=3, first=63, count=2, capacity=64, result=-22),
)
sha, identity = block.sha, block.identity

def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')

def source_paths():
    return {Path(__file__).resolve(), FIXTURE, LINKER, builder.SOURCE, builder.DRIVER,
            Path(builder.__file__).resolve(), Path(bootstrap.__file__).resolve(), bootstrap.LOCK,
            Path(binding.__file__).resolve(), Path(block.__file__).resolve(),
            ROOT / 'tests/test_x86_virtio_blk_legacy.py',
            ROOT / 'compatibility/x86-virtio-blk-legacy-access-abi.json'}

def build(output, compiler, tools, sources):
    output.mkdir()
    commands = []
    source = builder.compose_source(sources['src/x86_virtio_blk_snapshot.hepta'],
                                    sources['src/x86_virtio_blk_legacy_access.hepta'])
    (output / 'compiler-input.hepta').write_bytes(source)
    raw = [command(output, 'compile-' + str(i), [compiler], commands, input_=source,
                   env={'PATH': ''}, timeout=120) for i in range(2)]
    assert raw[0] == raw[1] and raw[0].startswith(b'\x7fELF')
    original, named = output / 'native.o', output / 'native-named.o'
    original.write_bytes(raw[0])
    command(output, 'rename', [tools['objcopy'], '--redefine-sym',
                'f0=native_snapshot_control', original, named], commands)
    native = dict(object=identity(original), named=identity(named), export='native_snapshot_control',
                  call_site='snapshot_call_site', return_site='snapshot_return_site',
                  binding=binding.native_binding(raw[0], named.read_bytes(), 'native_snapshot_control'))
    images = {}
    for case in CASES:
        dest = output / case['name']
        dest.mkdir()
        definitions = dict(CASE_ID=case['case_id'], FIRST_SECTOR=case['first'],
                           SECTOR_COUNT=case['count'], CAPACITY=case['capacity'],
                           EXPECT_RESULT=case['result'])
        observer, linked, image = (dest / n for n in ('observer.o', 'guest.elf', 'guest32.elf'))
        args = [tools['as'], '--64']
        for key, value in definitions.items():
            args += ['--defsym', key + '=' + str(value)]
        args += ['-o', observer, output.parent / 'inputs/tests/fixtures/x86_virtio_snapshot_control.S']
        command(dest, 'assemble', args, commands)
        parsed = binding.elf(observer.read_bytes())
        for key, value in definitions.items():
            assert parsed['symbols'][key]['value'] == value % (1 << 64)
        disassembly = command(dest, 'observer-disassembly', [tools['objdump'], '-d', '-w',
                '--start-address=' + str(parsed['symbols']['long_entry']['value']),
                '--stop-address=' + str(parsed['sections']['.text.boot']['size']), observer], commands)
        observed_io = binding.observer_io_binding(observer.read_bytes(), disassembly)
        command(dest, 'link', [tools['ld'], '-nostdlib', '-z', 'noexecstack',
                '-z', 'max-page-size=0x1000', '-T',
                output.parent / 'inputs/tests/fixtures/x86_virtio_blk_legacy.ld',
                '-o', linked, observer, named], commands)
        command(dest, 'convert', [tools['objcopy'], '-O', 'elf32-i386', linked, image], commands)
        code = binding.executable_binding({'snapshot': native}, linked.read_bytes(), image.read_bytes())
        images[case['name']] = dict(case=case, definitions=definitions,
                observer=identity(observer), linked=identity(linked), image=identity(image),
                executable_binding=code, observer_io_binding=observed_io)
    return dict(native=native, compiler_input_sha256=sha(source),
                identical_empty_path_compiles=2, images=images, commands=commands,
                frozen_monotonic_ns=time.monotonic_ns())

def verify_build(built):
    native = built['native']
    for key in ('object', 'named'):
        assert identity(native[key]['path']) == native[key]
    assert binding.native_binding(Path(native['object']['path']).read_bytes(),
            Path(native['named']['path']).read_bytes(), native['export']) == native['binding']
    for item in built['images'].values():
        for key in ('observer', 'linked', 'image'):
            assert identity(item[key]['path']) == item[key]
        observed = binding.executable_binding({'snapshot': native},
                Path(item['linked']['path']).read_bytes(), Path(item['image']['path']).read_bytes())
        assert observed == item['executable_binding']

def observe(trace, initial, case, built, readonly=False):
    size = case['count'] * 512
    assert len(initial) == case['capacity'] * 512
    assert len(trace) == 256 + 256 + 36864 + 64 + size + 64
    words = struct.unpack_from('<32Q', trace)
    native = built['executable_binding']['native']['snapshot']
    expect = case['result'] % (1 << 64)
    assert trace[:8] == b'VBSCTL01'
    assert words[1:10] == (1, len(trace), case['case_id'], case['first'], case['count'],
                          size, case['capacity'], 1000000, expect)
    assert words[10:20] == (1, 1, 0, native['call_site'], native['return_site'],
                           0x800000, 0x800000 - 64, 0x800000 + size, 64, 64)
    assert words[20] == words[21] and words[20] % 16 == 0
    assert words[22:26] == (1, expect, 0x500000, 0x400000)
    assert words[26:] == (0,) * 6
    context = dict(zip(block.CONTEXT_FIELDS, struct.unpack_from('<32Q', trace, 256)))
    completed = case['count'] if case['result'] == 0 else 0
    controlled = dict(magic=int.from_bytes(b'VBLK0003', 'little'), phase=1,
                      capacity_sectors=case['capacity'], queue_size=1024,
                      queue_pfn=0x400000 >> 12, guest_features=32 if readonly else 0,
                      avail_idx=completed, last_used_idx=completed,
                      submissions=completed, completions=completed, failure_code=0,
                      device_status=7, last_result=1 if completed else 0)
    assert {key: context[key] for key in controlled} == controlled
    assert bool(context['host_features'] & 32) == readonly
    dma = trace[512:512 + 36864]
    assert struct.unpack_from('<H', dma, 0x4002)[0] == completed
    assert struct.unpack_from('<H', dma, 0x5002)[0] == completed
    assert dma[0x4004:0x4804] == bytes(2048), 'all available ring heads remain head zero'
    if completed:
        last = case['first'] + case['count'] - 1
        assert context['request_sector'] == last and context['request_op'] == 1
        assert context['polls'] >= completed
        assert struct.unpack_from('<IIQ', dma, 0x8000) == (0, 0, last)
        assert dma[0x8200:0x8400] == initial[last * 512:(last + 1) * 512]
        assert dma[0x8400] == 0
        expected = initial[case['first'] * 512:(case['first'] + case['count']) * 512]
    else:
        assert context['polls'] == 0
        assert context['request_sector'] == context['request_op'] == 0
        expected = b'\xa5' * size
    at = 512 + 36864
    assert trace[at:at + 64] == b'\xa6' * 64, 'prefix canary'
    assert trace[at + 64:at + 64 + size] == expected, 'complete selected snapshot'
    assert trace[-64:] == b'\x5a' * 64, 'suffix canary'
    return dict(snapshot_calls=1, completed_reads=completed, snapshot_bytes_compared=size,
                canary_bytes_compared=128, prefix_canary_preserved=True, suffix_canary_preserved=True,
                initial_output_preserved=not completed, result=expect, context=context,
                controlled_context_fields=sorted(controlled), dma_sha256=sha(dma),
                queue_position_wraps=completed // 1024, device_queue_indices_checked=True,
                actual_faults=0, timeout_recovery_qualified=False)

def run_case(output, board, case, qemu, built, readonly=False):
    output.mkdir()
    receipt = dict(status='FAIL', board=board, readonly=readonly, case=case, guest_launch_attempted=False)
    try:
        verify_build(built)
        created = time.monotonic_ns()
        assert created > built['frozen_monotonic_ns']
        seed = secrets.token_bytes(32)
        initial = hashlib.shake_256(seed + board.encode() + case['name'].encode()).digest(case['capacity'] * 512)
        (output / 'seed.bin').write_bytes(seed)
        (output / 'initial.bin').write_bytes(initial)
        disk = output / 'disk.raw'
        disk.write_bytes(initial)
        image = built['images'][case['name']]
        trace, debug = output / 'trace.bin', output / 'debug.log'
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
                '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
                '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot',
                '-kernel', image['image']['path'],
                '-blockdev', json.dumps(dict(driver='file', filename=str(disk), **{'node-name': 'file', 'read-only': readonly, 'auto-read-only': False})),
                '-blockdev', json.dumps(dict(driver='raw', file='file', **{'node-name': 'disk', 'read-only': readonly, 'auto-read-only': False})),
                '-device', 'virtio-blk-pci-transitional,drive=disk,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
                '-chardev', 'file,id=debug,path=' + str(debug),
                '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
                '-chardev', 'file,id=trace,path=' + str(trace),
                '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
        assert all(',' not in str(p) for p in (debug, trace))
        receipt.update(initial_disk_sha256=sha(initial), disk_bytes=len(initial),
                disk=str(disk), trace=str(trace), image_sha256=image['image']['sha256'],
                disk_created_monotonic_ns=created, frozen_monotonic_ns=built['frozen_monotonic_ns'],
                command=argv, timeout_seconds=240, guest_launch_attempted=True)
        save(output / 'case-report.json', receipt)
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        (output / 'qemu.stdout').write_bytes(result.stdout)
        (output / 'qemu.stderr').write_bytes(result.stderr)
        receipt.update(returncode=result.returncode, final_disk_sha256=sha(disk.read_bytes()),
                       disk_unchanged=disk.read_bytes() == initial,
                       debug=debug.read_text(errors='replace') if debug.exists() else None)
        assert result.returncode == 33, receipt
        assert debug.read_bytes() == b'SNAPSHOT_PASS\n', receipt
        observed = observe(trace.read_bytes(), initial, case, image, readonly)
        assert disk.read_bytes() == initial
        verify_build(built)
        receipt.update(status='PASS', observation=observed, trace_sha256=sha(trace.read_bytes()),
                       complete_disk_bytes_compared=len(initial))
    except BaseException as error:
        receipt['error'] = repr(error)
        raise
    finally:
        save(output / 'case-report.json', receipt)
    return receipt

def main():
    if sys.flags.optimize:
        raise SystemExit("Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler-dir', type=Path, required=True)
    p.add_argument('--qemu', required=True)
    p.add_argument('--qemu-binary', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--readonly-media', action='store_true')
    args = p.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.virtio-snapshot-runtime.v1', status='FAIL', cases=[],
                  runtime_qualified=False, full_linux_acceptance='HOLD',
                  timeout_behavior_qualified=False, reset_recovery_qualified=False,
                  readonly_media=args.readonly_media,
                  disk_contract='exclusive legacy device in selected RO/RW mode; read requests only; full disk preservation checked')
    try:
        assert not any(n.startswith('HEPTA_HIA_') for n in os.environ)
        compiler_dir = args.compiler_dir.resolve()
        qualification = bootstrap.validate_compiler(compiler_dir)
        compiler = compiler_dir / 'compiler-rebuilt-2'
        qemu, binary = executable(args.qemu), executable(args.qemu_binary)
        assert sha(binary.read_bytes()) == QEMU_SHA256
        tools = dict(python=Path(sys.executable).resolve(), compiler=compiler,
                     qemu_launcher=qemu, qemu_binary=binary)
        tools.update({n: executable(n) for n in ('as', 'ld', 'objcopy', 'objdump')})
        identities = {k: identity(v) for k, v in tools.items()}
        paths = source_paths()
        sources = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
        for relative, data in sources.items():
            dest = output / 'inputs' / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        metadata = []
        version = command(output, 'qemu-version', [qemu, '--version'], metadata)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        report.update(compiler_qualification=qualification, tools=identities,
                      source_inputs={k: sha(v) for k, v in sources.items()}, metadata_commands=metadata)
        save(output / 'report.json', report)
        built = build(output / 'build', compiler, tools, sources)
        report['build'] = built
        save(output / 'report.json', report)
        for case in CASES:
            for board in ('pc', 'q35'):
                dest = output / (case['name'] + '-' + board)
                try:
                    run_case(dest, board, case, qemu, built, args.readonly_media)
                finally:
                    receipt = dest / 'case-report.json'
                    if receipt.is_file():
                        report['cases'].append(json.loads(receipt.read_bytes()))
                    save(output / 'report.json', report)
                print(case['name'], board, 'PASS', flush=True)
        assert len(report['cases']) == 6 and all(r['status'] == 'PASS' for r in report['cases'])
        verify_build(built)
        assert {k: identity(v) for k, v in tools.items()} == identities
        assert bootstrap.validate_compiler(compiler_dir) == qualification
        assert {str(p.relative_to(ROOT)): p.read_bytes() for p in paths} == sources
        assert all((output / 'inputs' / n).read_bytes() == data for n, data in sources.items())
        report.update(status='PASS', runtime_qualified=True, successful_guests=6,
                native_snapshot_calls=6, completed_native_reads=2 * (17 + 16384),
                snapshot_bytes_compared=2 * (17 + 16384 + 2) * 512,
                canary_bytes_compared=6 * 128,
                all_sources_reread=True, all_tools_reread=True,
                artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save(output / 'report.json', report)
    print(json.dumps({k: report[k] for k in ('status', 'successful_guests', 'completed_native_reads')}))

if __name__ == '__main__':
    main()
