#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the exact coordinator on PC/Q35 with independent MSR observations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start hardware qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_syscall_start_build_support as support
from virtio_blk_legacy_support import elf

FIXTURE = ROOT / 'tests/fixtures/disk_init_syscall_start_guest.S'
LINKER = ROOT / 'tests/fixtures/disk_init_syscall_start_guest.ld'
QEMU_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
CASE_NAMES = ['success', 'gs-callback-refusal', 'setup-gdt-refusal',
              'setup-star-refusal', 'setup-target-refusal', 'gs-stale-refusal']


def run(arguments):
    result = subprocess.run(list(map(str, arguments)), capture_output=True, timeout=30)
    assert result.returncode == 0, (arguments, result.returncode, result.stderr)
    return result.stdout


def bind_image(linked, image, subject):
    original = support.elf(Path(subject['path']).read_bytes())
    native = original['sections']['.text']['data']
    entry_offset = original['symbols'][support.EXPORT]['value']
    rows = []
    for path in (linked, image):
        parsed = elf(Path(path).read_bytes())
        symbols = {name: value['value'] for name, value in parsed['symbols'].items()}
        text = parsed['sections']['.text']
        start = symbols[support.EXPORT] - entry_offset
        at = start - text['address']
        assert at >= 0 and text['data'][at:at + len(native)] == native
        assert symbols['coordinator_return'] == symbols['coordinator_call'] + 5
        call_at = symbols['coordinator_call'] - text['address']
        instruction = text['data'][call_at:call_at + 5]
        assert instruction[0] == 0xe8
        target = symbols['coordinator_return'] + int.from_bytes(instruction[1:], 'little', signed=True)
        assert target == symbols[support.EXPORT]
        assert symbols['boot_top'] - symbols['boot_stack'] == 65536
        assert symbols['syscall_top'] - symbols['syscall_stack'] == 262144
        assert symbols['user_code'] % 4096 == symbols['user_stack'] % 4096 == 0
        assert symbols['syscall_top'] < 0x5df000 and symbols['syscall_top'] >= 0x140000
        rows.append(dict(bits=parsed['bits'], text_sha256=support.sha(text['data']),
            native_start=start, native_bytes=len(native),
            native_text_sha256=support.sha(native), symbols=symbols))
    assert rows[0]['bits'] == 64 and rows[1]['bits'] == 32
    assert rows[0]['text_sha256'] == rows[1]['text_sha256']
    assert rows[0]['symbols'] == rows[1]['symbols']
    return rows


def build_image(output, case, subject):
    output.mkdir(parents=True, exist_ok=False)
    boot, linked, image = (output / name for name in ('boot.o', 'fixture.elf', 'fixture-multiboot.elf'))
    run(['cc', '-c', '-m64', '-nostdlib', '-fno-pie', f'-DCASE={case}', '-o', boot, FIXTURE])
    run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
         '-T', LINKER, '-o', linked, boot, subject['path']])
    assert not run(['nm', '-u', linked]).strip()
    run(['objcopy', '-O', 'elf32-i386', linked, image])
    binding = bind_image(linked, image, subject)
    return dict(case=case, name=CASE_NAMES[case], boot=support.identity(boot),
        linked=support.identity(linked), image=support.identity(image), binding=binding)


def expected_observation(case, symbols):
    descriptor = symbols['gs_descriptor']
    if case == 0:
        return [0, 0, descriptor, 0x0030000800000000, 0x47700,
                symbols['syscall_target'] + 0xffff800000000000, 0xd01]
    status = 9 if case in (3, 5) else 6
    kernel_gs = 0 if case == 1 else (0x333 if case == 5 else descriptor)
    return [status, 0, kernel_gs, 1 if case == 3 else 0, 0, 0, 0xd00]


def observe(case, symbols, stdout):
    lines = stdout.decode().splitlines()
    rows = [line for line in lines if re.fullmatch(r'HIA SYSCALL START (?:[0-9a-f]{16} ){8}', line)]
    assert len(rows) == 1, lines
    values = [int(word, 16) for word in rows[0].split()[3:]]
    assert values == [case, *expected_observation(case, symbols)], (case, values)
    assert 'HIA SYSCALL START FIXTURE FAIL' not in lines
    if case == 0:
        assert lines == [rows[0], 'HIA SYSCALL START CPL3 RETURNS 0000000000000002']
    else:
        assert lines == [rows[0], 'HIA SYSCALL START REFUSAL RETURN']
    return dict(fields=['status', 'GS_BASE', 'KERNEL_GS_BASE', 'STAR', 'FMASK', 'LSTAR', 'EFER'],
        values=values[1:], expected=expected_observation(case, symbols),
        actual_syscalls=2 if case == 0 else 0,
        actual_sysret_returns=1 if case == 0 else 0,
        refusal_before_user_entry=case != 0)


def verify_saved(path):
    report = json.loads(Path(path).read_bytes())
    assert report['schema'] == 'heptakernel.disk-init-syscall-start-guest.v1'
    assert report['status'] == 'PASS'
    component = support.verify(report['component_report']['path'])
    assert support.identity(report['component_report']['path']) == report['component_report']
    for source, expected in report['source_inputs'].items():
        assert support.identity(source) == expected
    for name, expected in report['tools'].items():
        assert support.identity(expected['path']) == expected
    assert report['tools']['qemu_binary']['sha256'] == QEMU_SHA256
    assert len(report['images']) == 6 and len(report['runs']) == 12
    for row in report['images']:
        assert support.identity(row['linked']['path']) == row['linked']
        assert support.identity(row['image']['path']) == row['image']
        assert bind_image(row['linked']['path'], row['image']['path'], component['caller']) == row['binding']
    for row in report['runs']:
        image = report['images'][row['case']]
        assert support.identity(row['stdout']['path']) == row['stdout']
        assert support.identity(row['stderr']['path']) == row['stderr']
        assert row['exit_code'] == 33 and row['machine'] in ('pc', 'q35')
        observed = observe(row['case'], image['binding'][0]['symbols'], Path(row['stdout']['path']).read_bytes())
        assert observed == row['observed']
    assert {(row['case'], row['machine']) for row in report['runs']} == {
        (case, machine) for case in range(6) for machine in ('pc', 'q35')}
    assert report['guest_boots'] == 12
    assert report['actual_syscalls'] == 4 and report['actual_sysret_returns'] == 2
    assert report['production_default_runtime_qualified'] is False
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-report', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = verify_saved(args.verify_only)
        print(json.dumps(dict(status='PASS', saved_guest_boots=12, new_guest_boots=0)))
        return
    if not all((args.component_report, args.qemu, args.qemu_binary, args.output)):
        parser.error('fresh run needs component, emulator, emulator binary and output')
    component = support.verify(args.component_report)
    assert support.identity(args.qemu_binary)['sha256'] == QEMU_SHA256
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inputs = {*support.source_paths(), Path(__file__).resolve(), FIXTURE, LINKER,
              ROOT / 'tests/virtio_blk_legacy_support.py'}
    report = dict(schema='heptakernel.disk-init-syscall-start-guest.v1', status='RUNNING',
        component_report=support.identity(args.component_report),
        source_inputs={str(path): support.identity(path) for path in sorted(inputs)},
        tools={name: support.identity(shutil.which(name)) for name in ('cc', 'ld', 'nm', 'objcopy')},
        images=[], runs=[], production_privileged_host_entries=0,
        production_default_runtime_qualified=False, full_linux_acceptance='HOLD')
    report['tools'].update(qemu=support.identity(args.qemu), qemu_binary=support.identity(args.qemu_binary))
    try:
        for case in range(6):
            image = build_image(output / CASE_NAMES[case], case, component['caller'])
            report['images'].append(image)
            for machine in ('pc', 'q35'):
                command = [str(args.qemu), '-accel', 'tcg', '-machine', machine, '-cpu', 'qemu64',
                    '-m', '64', '-nodefaults', '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
                    '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
                    '-kernel', image['image']['path']]
                result = subprocess.run(command, capture_output=True, timeout=20)
                stdout = output / CASE_NAMES[case] / (machine + '.stdout')
                stderr = output / CASE_NAMES[case] / (machine + '.stderr')
                stdout.write_bytes(result.stdout)
                stderr.write_bytes(result.stderr)
                row = dict(case=case, machine=machine, command=command, exit_code=result.returncode,
                    stdout=support.identity(stdout), stderr=support.identity(stderr))
                report['runs'].append(row)
                support.write_json(output / 'report.json', report)
                assert result.returncode == 33, (case, machine, result.returncode, result.stdout, result.stderr)
                row['observed'] = observe(case, image['binding'][0]['symbols'], result.stdout)
                assert bind_image(image['linked']['path'], image['image']['path'], component['caller']) == image['binding']
        report.update(status='PASS', guest_boots=12, actual_syscalls=4, actual_sysret_returns=2)
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        support.write_json(output / 'report.json', report)
    verify_saved(output / 'report.json')
    print(json.dumps(dict(status='PASS', guest_boots=12, actual_syscalls=4,
                          actual_sysret_returns=2, hardware_refusal_boots=10)))


if __name__ == '__main__':
    main()
