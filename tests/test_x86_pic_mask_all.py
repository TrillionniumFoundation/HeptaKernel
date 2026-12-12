#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe native HIA PIC masking on two real QEMU machine configurations.

The non-HIA fixture transports complete captured results. Expected masks,
idempotence, IF refusal and compiled-control detection belong to this external
oracle. Privileged target code is never executed in the host process.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('PIC qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import LOCK, validate_compiler
from test_x86_virtio_blk_legacy import QEMU_SHA256

SOURCE = ROOT / 'src/x86_pic_mask_all.hepta'
ABI = ROOT / 'compatibility/x86-pic-mask-all-abi.json'
BOOT = ROOT / 'tests/fixtures/x86_pic_mask_all.S'
LINKER = ROOT / 'tests/fixtures/x86_pic_mask_all.ld'
SEEDS = ((0, 0), (0x55, 0xaa), (0xaa, 0x55), (0xfe, 0xfd), (0x7f, 0xbf),
         (0xff, 0xff), (0x80, 1), (1, 0x80), (0xff, 0), (0, 0xff))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def load_segments(raw):
    assert raw[:4] == b'\x7fELF' and raw[5] == 1
    if raw[4] == 2:
        offset, size, count = struct.unpack_from('<Q', raw, 32)[0], *struct.unpack_from('<HH', raw, 54)
        def decode(at):
            kind, flags, pos, va, pa, file_size, memory_size, align = struct.unpack_from('<IIQQQQQQ', raw, at)
            return kind, pos, va, pa, file_size, memory_size, flags, align
    else:
        assert raw[4] == 1
        offset, size, count = struct.unpack_from('<I', raw, 28)[0], *struct.unpack_from('<HH', raw, 42)
        def decode(at):
            return struct.unpack_from('<IIIIIIII', raw, at)
    result = []
    for ordinal in range(count):
        kind, pos, va, pa, file_size, memory_size, flags, align = decode(offset + ordinal * size)
        if kind == 1:
            assert file_size <= memory_size and pos + file_size <= len(raw)
            result.append((va, pa, memory_size, flags, align, raw[pos:pos + file_size]))
    assert result
    return result


def observations(raw):
    assert len(raw) == 40 + 21 * 64, ('complete observed record stream', len(raw))
    assert raw[:8] == b'HPICMSK1'
    version, count, original, restored = struct.unpack_from('<4Q', raw, 8)
    assert (version, count) == (1, 21)
    assert original <= 0xffff and restored == original, ('restore observed PIC masks', original, restored)
    rows = []
    keys = ('seed', 'repeat', 'requested_if', 'flags_before', 'result', 'flags_after',
            'masks_before', 'masks_after')
    for index in range(count):
        row = dict(zip(keys, struct.unpack_from('<8Q', raw, 40 + index * 64), strict=True))
        assert row['masks_before'] <= 0xffff and row['masks_after'] <= 0xffff
        rows.append(row)
    return dict(original_masks=original, restored_masks=restored, calls=rows)


def compare(observed):
    """The oracle describes hardware policy, without repeating HIA branches."""
    differences = []
    for ordinal, row in enumerate(observed['calls']):
        if ordinal < 20:
            seed, repeat = divmod(ordinal, 2)
            before = SEEDS[seed][0] | (SEEDS[seed][1] << 8) if repeat == 0 else 0xffff
            expected = dict(seed=seed, repeat=repeat, requested_if=0, result=0,
                            masks_before=before, masks_after=0xffff)
            expected_if = 0
        else:
            expected = dict(seed=10, repeat=0, requested_if=1, result=16,
                            masks_before=0xffff, masks_after=0xffff)
            expected_if = 1
        for key, wanted in expected.items():
            if row[key] != wanted:
                differences.append(dict(call=ordinal, field=key, expected=wanted, actual=row[key]))
        for key in ('flags_before', 'flags_after'):
            actual_if = (row[key] >> 9) & 1
            if actual_if != expected_if:
                differences.append(dict(call=ordinal, field=key + '.IF', expected=expected_if, actual=actual_if))
    return differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-elf', type=Path,
                        help='Actual emulator ELF identity when --qemu is a local loader wrapper')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'commands').mkdir()
    report = dict(schema='heptakernel.x86-pic-mask-all-qualification.v1', status='FAIL',
                  full_linux_acceptance='HOLD', privileged_host_execution=False,
                  production_runtime_integrated=False, commands=[], subjects={}, cases=[])

    def run(command, *, payload=None, env=None, expected=0, timeout=30):
        ordinal = len(report['commands'])
        stem = output / 'commands' / f'{ordinal:04d}'
        row = dict(argv=list(map(str, command)), input_sha256=None if payload is None else sha(payload),
                   expected_returncode=expected)
        report['commands'].append(row)
        completed = subprocess.run(row['argv'], input=payload, capture_output=True, timeout=timeout,
                                   env=dict(os.environ, LC_ALL='C') if env is None else env)
        stdout, stderr = stem.with_suffix('.stdout'), stem.with_suffix('.stderr')
        stdout.write_bytes(completed.stdout)
        stderr.write_bytes(completed.stderr)
        row.update(returncode=completed.returncode, stdout=identity(stdout), stderr=identity(stderr))
        assert completed.returncode == expected, (row, completed.stderr[-2000:])
        return completed.stdout

    try:
        compiler_dir = args.compiler_dir.resolve()
        compiler = compiler_dir / 'compiler-rebuilt-2'
        report['compiler_qualification'] = validate_compiler(compiler_dir)
        report['compiler'] = identity(compiler)
        tools = {name: Path(shutil.which(name)).resolve()
                 for name in ('cc', 'ld', 'objcopy', 'nm', 'readelf', 'objdump')}
        qemu = Path(shutil.which(args.qemu) or args.qemu).resolve()
        qemu_elf = args.qemu_elf.resolve() if args.qemu_elf else qemu
        assert qemu_elf.read_bytes().startswith(b'\x7fELF'), 'Use --qemu-elf with a script invoker'
        report['tools'] = {name: identity(path) for name, path in tools.items()}
        report['qemu'] = dict(invoker=identity(qemu), elf=identity(qemu_elf),
                              version=run([qemu, '--version']).decode())
        assert report['qemu']['elf']['sha256'] == QEMU_SHA256
        assert '10.0.13' in report['qemu']['version']
        sources = [SOURCE, ABI, BOOT, LINKER, Path(__file__).resolve(), LOCK,
                   ROOT / 'tools/bootstrap_hia_kernel.py', ROOT / 'tests/test_x86_virtio_blk_legacy.py']
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in sources}
        for path in sources:
            retained = output / 'inputs' / path.relative_to(ROOT)
            retained.parent.mkdir(parents=True, exist_ok=True)
            retained.write_bytes(path.read_bytes())
        abi = json.loads(ABI.read_bytes())
        assert abi['schema'] == 'heptakernel.x86-pic-mask-all-abi.v1'
        assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
        assert abi['export'] == 'f0' and abi['arguments'] == [] and abi['result'] == 'u64'
        assert abi['effects'] == ['privilege'] and abi['required_if'] == 0
        assert abi['ports'] == dict(master_imr=33, slave_imr=161) and abi['mask_value'] == 255
        assert abi['status'] == dict(success=0, readback_mismatch=9, interrupts_enabled=16)
        source = SOURCE.read_bytes()
        assert source.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n')
        malformed = {
            'missing-privilege': source.replace(b'effects(privilege)', b'effects()'),
            'wrong-port-width': source.replace(b'master_data:u16', b'master_data:u64'),
            'wrong-output-width': source.replace(b'disabled:u8', b'disabled:u64'),
        }
        for name, candidate in malformed.items():
            assert candidate != source
            retained = output / 'inputs' / ('refused-' + name + '.hepta')
            retained.write_bytes(candidate)
            raw = run([compiler], payload=candidate, env={'PATH': ''}, expected=2)
            assert not raw and report['commands'][-1]['stderr']['bytes'] == 0
        report['typed_profile_refusals'] = list(malformed)

        def extract(path, destination):
            before = path.read_bytes()
            run([tools['objcopy'], '-O', 'binary', '--only-section=.text', path, destination])
            assert path.read_bytes() == before
            return destination.read_bytes()

        def symbol(path, name):
            rows = [line.split() for line in run([tools['nm'], '-n', path]).decode().splitlines()
                    if line.split()[-1:] == [name]]
            assert len(rows) == 1, (path, name)
            return int(rows[0][0], 16)

        candidates = {'native': source}
        for port in ('master_data', 'slave_data'):
            instruction = f'  _ = x86.io.out8({port},disabled)\n'.encode()
            assert source.count(instruction) == 1
            candidates['omitted-' + port] = source.replace(instruction, b'')
        for name, candidate in candidates.items():
            directory = output / 'subjects' / name
            directory.mkdir(parents=True)
            retained_source = directory / 'source.hepta'
            retained_source.write_bytes(candidate)
            native = run([compiler], payload=candidate, env={'PATH': ''})
            assert native.startswith(b'\x7fELF')
            assert native == run([compiler], payload=candidate, env={'PATH': ''})
            obj = directory / 'native.o'
            obj.write_bytes(native)
            assert not run([tools['nm'], '-u', obj]).strip()
            relocs = run([tools['readelf'], '-Wr', obj])
            assert b'R_X86_64_' not in relocs and b'There are no relocations' in relocs
            machine = extract(obj, directory / 'native.text')
            observer, guest, image = (directory / value for value in ('observer.o', 'guest.elf', 'guest32.elf'))
            run([tools['cc'], '-m64', '-c', '-nostdlib', '-fno-pie', BOOT, '-o', observer])
            run([tools['ld'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                 '-T', LINKER, '-o', guest, observer, obj])
            run([tools['objcopy'], '-O', 'elf32-i386', guest, image])
            text64 = extract(guest, directory / 'guest64.text')
            text32 = extract(image, directory / 'guest32.text')
            assert text64 == text32
            sections = [line.split() for line in run([tools['objdump'], '-h', guest]).decode().splitlines()
                        if len(line.split()) >= 6 and line.split()[1] == '.text']
            assert len(sections) == 1
            base = int(sections[0][3], 16)
            native_export = symbol(obj, 'f0')
            export = symbol(guest, 'f0')
            native_at = export - native_export - base
            assert native_at >= 0 and text64[native_at:native_at + len(machine)] == machine
            call = symbol(guest, 'pic_call_site')
            returned = symbol(guest, 'pic_call_return')
            expected_call = b'\xe8' + struct.pack('<i', export - (call + 5))
            assert returned == call + 5 and text64[call - base:returned - base] == expected_call
            loads = load_segments(guest.read_bytes())
            assert loads == load_segments(image.read_bytes()), 'complete ELF64/ELF32 load-byte identity'
            subject = dict(source=identity(retained_source), object=identity(obj), text_sha256=sha(machine),
                           text_bytes=len(machine), empty_path_compiles=2,
                           no_external_relocations=True, guest=identity(guest), multiboot=identity(image),
                           complete_native_text_bound=True, native_text_at=native_at,
                           native_export=export, call_site=call, call_return=returned,
                           call_bytes_hex=expected_call.hex(), complete_load_bytes_equal=True,
                           load_segments=[dict(virtual=va, physical=pa, memory_bytes=mem, flags=flags,
                                               alignment=align, file_bytes=len(data), sha256=sha(data))
                                          for va, pa, mem, flags, align, data in loads])
            report['subjects'][name] = subject
            for board in ('pc', 'q35'):
                command = [qemu, '-machine', board, '-cpu', 'qemu64', '-smp', '1', '-m', '64M',
                           '-accel', 'tcg', '-display', 'none', '-serial', 'none', '-monitor', 'none',
                           '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
                           '-debugcon', 'stdio', '-global', 'isa-debugcon.iobase=0xe9', '-kernel', image]
                row = dict(subject=name, machine=board, status='RUNNING', command=list(map(str, command)))
                report['cases'].append(row)
                raw = run(command, expected=33, timeout=20)
                capture = directory / (board + '-observations.bin')
                capture.write_bytes(raw)
                actual = observations(raw)
                differences = compare(actual)
                row.update(capture=identity(capture), observations=actual, differences=differences,
                           actual_native_calls=len(actual['calls']))
                if name == 'native':
                    assert not differences, differences
                    row['status'] = 'PASS'
                else:
                    assert differences and any(d['field'] == 'masks_after' for d in differences), differences
                    assert any(d['field'] == 'result' for d in differences), differences
                    assert not any(d['field'].endswith('.IF') for d in differences)
                    row['status'] = 'EXPECTED_MISMATCH_DETECTED'

        assert len(report['cases']) == 6
        assert validate_compiler(compiler_dir) == report['compiler_qualification']
        assert identity(compiler) == report['compiler']
        assert {name: identity(path) for name, path in tools.items()} == report['tools']
        assert identity(qemu) == report['qemu']['invoker'] and identity(qemu_elf) == report['qemu']['elf']
        assert {str(path.relative_to(ROOT)): identity(path) for path in sources} == report['source_inputs']
        report.update(status='PASS', actual_guest_executions=6, production_guest_executions=2,
                      compiled_control_guest_executions=4, actual_native_calls=126,
                      production_native_calls=42, production_mask_publications=40,
                      production_enabled_if_refusals=2, compiled_controls_detected=2,
                      all_source_inputs_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        report['artifacts'] = {str(path.relative_to(output)): identity(path)
                               for path in sorted(output.rglob('*')) if path.is_file()}
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({name: report[name] for name in ('status', 'actual_guest_executions',
          'production_native_calls', 'compiled_controls_detected', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
