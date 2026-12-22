#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the native contiguous PMM on real E820-admitted PC/Q35 guest pages.

--link-only builds and checks the exact images without claiming guest execution.
The assembly fixture transports calls and observes complete roots and physical
memory; the unchanged HIA object owns allocation and release decisions.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Contiguous PMM guest qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_pmm_contiguous as model

SOURCE = ROOT / 'src/pmm_contiguous.hepta'
ADMISSION = ROOT / 'src/e820_region.hepta'
FIXTURE = ROOT / 'tests/fixtures/pmm_contiguous.S'
LINKER = ROOT / 'arch/x86_64/linker.ld'
BASE, PAGES, PREFIX = 0x601000, 129, 3
digest = model.digest


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def make_cases(invalid_state=False):
    initial = model.state_for([True] * PREFIX + [False] * (PAGES - PREFIX), PREFIX, BASE)
    if invalid_state:
        changed = bytearray(initial)
        changed[64 + (PAGES - 1) // 8] |= 0x80
        initial = bytes(changed)
    state = initial
    records, observations = [], []
    statuses = Counter()
    written, read = 0, 0

    def add(req, expected=None):
        nonlocal state, written, read
        before = state
        status, reply, state = model.oracle(req, bytes([0xA5]) * 24, state)
        if expected is not None:
            assert status == expected, (req.hex(), status, expected)
        code, address, count = struct.unpack('<3Q', reply)
        assert code == status
        op = struct.unpack_from('<Q', req)[0]
        action = (1 if op == 0 else 2) if status == 0 else 0
        if action == 1:
            written += count
        if action == 2:
            read += count
        records.append(req + reply + struct.pack('<Q', action) + state)
        observations.append(dict(index=len(records) - 1, request=req.hex(), reply=reply.hex(),
            physical_action=action, before_sha256=digest(before), after_sha256=digest(state)))
        statuses[str(status)] += 1
        return status, address, count

    if invalid_state:
        for req in (model.request(0, 2, 1), model.request(0, 17, 8),
                    model.request(1, BASE + PREFIX * model.PAGE, 1)):
            add(req, 5)
        assert state == initial
    else:
        # In-bounds reserved pages and partially free release ranges must both
        # refuse without changing any byte of the state or its trailing data.
        add(model.request(1, BASE, 1), 7)
        add(model.request(2, 0, 0), 3)
        add(model.request(0, 0, 1), 4)
        add(model.request(0, 2, 3), 4)
        add(model.request(0, 2, 1, 1), 4)
        live = {}
        for count, alignment in ((2, 4), (7, 8), (13, 16), (1, 1)):
            _, address, count = add(model.request(0, count, alignment), 0)
            assert address % (alignment * model.PAGE) == 0
            live[address] = count
        first = min(live)
        add(model.request(1, first, 4), 7)
        singles = []
        while True:
            status, address, count = add(model.request(0, 1, 1))
            if status:
                assert status == 6
                break
            assert address not in live and count == 1
            live[address] = count
            singles.append(address)
        assert struct.unpack_from('<Q', state, 32)[0] == 0
        for address in singles[::2]:
            add(model.request(1, address, 1), 0)
            del live[address]
        assert struct.unpack_from('<Q', state, 32)[0] > 2
        add(model.request(0, 2, 1), 6)  # Enough free pages, no contiguous run.
        _, address, count = add(model.request(0, 1, 1), 0)
        assert address == singles[0] and address not in live
        live[address] = count
        for address, count in sorted(live.items(), reverse=True):
            add(model.request(1, address, count), 0)
        assert state == initial
        _, address, count = add(model.request(0, PAGES - PREFIX, 1), 0)
        add(model.request(1, address, count), 0)
        add(model.request(1, address, count), 7)
        assert state == initial and written == read
    count = len(records)
    return initial, b''.join(records), dict(case_count=count, statuses=dict(statuses),
        physical_pages_written=written, physical_pages_verified=read,
        full_root_bytes=count * (32 + 24 + len(initial)), guard_bytes=count * 48,
        initial_state_sha256=digest(initial), observations=observations)


class Commands:
    def __init__(self, output):
        self.output = output / 'commands'
        self.output.mkdir()
        self.count = 0

    def run(self, argv, *, timeout=60, data=None, environment=None, allowed=(0,)):
        argv = [str(value) for value in argv]
        name = f'{self.count:04d}'
        self.count += 1
        row = dict(argv=argv, timeout=timeout, status='FAIL')
        save(self.output / (name + '.command.json'), row)
        try:
            result = subprocess.run(argv, input=data, capture_output=True,
                                    timeout=timeout, env=environment, check=False)
            stdout, stderr = self.output / (name + '.stdout'), self.output / (name + '.stderr')
            stdout.write_bytes(result.stdout)
            stderr.write_bytes(result.stderr)
            row.update(returncode=result.returncode, stdout=identity(stdout), stderr=identity(stderr))
            assert result.returncode in allowed, (argv, result.returncode,
                                                  result.stderr.decode(errors='replace'))
            row['status'] = 'PASS'
            return result
        except BaseException as error:
            row['error'] = repr(error)
            raise
        finally:
            save(self.output / (name + '.status.json'), row)


def text_bytes(path, output, runner):
    result = output / (Path(path).name + '.text.bin')
    runner.run(['objcopy', '--only-section=.text', '-O', 'binary', path, result])
    raw = result.read_bytes()
    assert raw
    return raw


def symbol(path, name, runner):
    output = runner.run(['nm', '-n', path]).stdout.decode()
    found = [int(fields[0], 16) for line in output.splitlines()
             if len(fields := line.split()) == 3 and fields[2] == name]
    assert len(found) == 1, (path, name, found)
    return found[0]


def compile_twice(compiler, source, name, output, runner):
    inputs = output / (name + '.hepta')
    inputs.write_bytes(source)
    objects = []
    for generation in (1, 2):
        result = runner.run([compiler], data=source, environment={'PATH': ''})
        assert result.stdout.startswith(b'\x7fELF') and not result.stderr
        path = output / f'{name}-{generation}.o'
        path.write_bytes(result.stdout)
        objects.append(path)
    assert objects[0].read_bytes() == objects[1].read_bytes()
    assert not runner.run(['nm', '-u', objects[0]]).stdout.strip()
    return objects[0]


def link_case(output, name, allocator, admission, runner, *, invalid=False,
              corrupt=False, stale_reply=False):
    directory = output / name
    directory.mkdir()
    initial, cases, stats = make_cases(invalid)
    initial_path, cases_path = directory / 'initial.bin', directory / 'cases.bin'
    initial_path.write_bytes(initial)
    cases_path.write_bytes(cases)
    save(directory / 'cases.json', stats)
    observer, guest, image = (directory / value for value in ('observer.o', 'guest.elf', 'guest32.elf'))
    renamed, e820 = directory / 'pmm.o', directory / 'e820.o'
    runner.run(['objcopy', '--redefine-sym', 'f0=pmm_f0', allocator, renamed])
    runner.run(['objcopy', '--redefine-sym', 'f0=e820_f0', admission, e820])
    command = ['cc', '-m64', '-c', '-nostdlib', '-fno-pie',
        f'-DSTATE_BYTES={len(initial)}', f'-DCASE_COUNT={stats["case_count"]}',
        f'-DCASE_BYTES={64 + len(initial)}', f'-DINITIAL_PATH="{initial_path}"',
        f'-DCASES_PATH="{cases_path}"']
    if invalid:
        command.append('-DINVALID_STATE')
    if corrupt:
        command.append('-DCORRUPT_PHYSICAL')
    if stale_reply:
        command.append('-DSTALE_REPLY')
        # This injected skipped call must be distinguishable from a preceding
        # identical refusal. Check the actual packed records before compiling.
        width = 64 + len(initial)
        before = cases[3 * width:4 * width]
        skipped = cases[4 * width:5 * width]
        assert before[32:56] == skipped[32:56] == struct.pack('<3Q', 4, model.U64, 0)
        assert skipped[:32] == model.request(0, 2, 1, 1)
        assert skipped[64:] == before[64:]
        assert skipped[32:56] != bytes([0xA5]) * 24
    runner.run([*command, FIXTURE, '-o', observer])
    runner.run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                '-T', LINKER, '-o', guest, observer, renamed, e820])
    assert not runner.run(['nm', '-u', guest]).stdout.strip()
    runner.run(['objcopy', '-O', 'elf32-i386', guest, image])
    text = text_bytes(guest, directory, runner)
    assert text == text_bytes(image, directory, runner)
    sections = runner.run(['objdump', '-h', guest]).stdout.decode()
    header = [fields for line in sections.splitlines()
              if len(fields := line.split()) >= 6 and fields[1] == '.text']
    assert len(header) == 1
    vma = int(header[0][3], 16)
    ranges, bindings = [], {}
    for label, original, renamed_obj, entry in (
            ('allocator', allocator, renamed, 'pmm_f0'),
            ('e820', admission, e820, 'e820_f0')):
        native = text_bytes(original, directory, runner)
        assert native == text_bytes(renamed_obj, directory, runner)
        start = symbol(guest, entry, runner) - vma - symbol(original, 'f0', runner)
        assert start >= 0 and text[start:start + len(native)] == native
        ranges.append((start, start + len(native)))
        bindings[label] = dict(object=identity(original), text_bytes=len(native),
                               text_sha256=digest(native), linked_text_offset=start)
    ranges.sort()
    assert ranges[0][1] <= ranges[1][0]
    return image, dict(image=identity(image), linked=identity(guest), objects=bindings,
        fixture=identity(FIXTURE), initial=identity(initial_path), cases=identity(cases_path),
        **{key: value for key, value in stats.items() if key != 'observations'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--link-only', action='store_true')
    args = parser.parse_args()
    output, compiler = args.output.resolve(), args.compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    sources = (SOURCE, ADMISSION, FIXTURE, LINKER, model.LOCK,
               Path(model.__file__).resolve(), Path(__file__).resolve())
    inputs = {str(path.relative_to(ROOT)): identity(path) for path in sources}
    for path in sources:
        destination = output / 'inputs' / path.relative_to(ROOT)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
    report = dict(schema='heptakernel.pmm-contiguous-qemu.v1', status='FAIL',
        compiler=identity(compiler), source_inputs=inputs, cases=[], guest_boots=0,
        guest_executions=False, full_linux_acceptance='HOLD',
        requires_exclusive_pmm_lock=True, default_kernel_installed=False,
        physical_arena=dict(base=BASE, pages=PAGES, reserved_prefix=PREFIX))
    runner = Commands(output)
    try:
        lock = json.loads(model.LOCK.read_bytes())
        assert report['compiler']['sha256'] == lock['compiler_sha256']
        qemu = shutil.which(args.qemu) if not args.link_only else None
        if not args.link_only:
            assert qemu is not None, 'QEMU executable is required; use --link-only only for non-guest checks'
            report['qemu'] = identity(qemu)
            report['qemu_version'] = runner.run([qemu, '--version']).stdout.decode()
        raw = SOURCE.read_bytes()
        allocator = compile_twice(compiler, raw, 'pmm-contiguous', output, runner)
        admission = compile_twice(compiler, ADMISSION.read_bytes(), 'e820-region', output, runner)
        variants = [('native', allocator, False, False, 33, b'EC'),
                    ('invalid-state-refused', allocator, True, False, 33, b'ER')]
        for name, before, after in (
            ('inverted-bitmap-detected', b'select(cb_alloc,cb_set,cb_cleared)',
                                       b'select(cb_alloc,cb_cleared,cb_set)'),
            ('relative-alignment-detected', b'bit.and(eframe,e_mask)', b'bit.and(e_i,e_mask)'),
            ('reserved-release-detected', b'compare.ge(ustart,u_prefix)',
                                          b'compare.ge(u_pages,u_prefix)')):
            assert raw.count(before) == 1
            mutant = compile_twice(compiler, raw.replace(before, after), name, output, runner)
            assert mutant.read_bytes() != allocator.read_bytes()
            variants.append((name, mutant, False, False, 35, b'EF'))
        variants.append(('physical-corruption-detected', allocator, False, True, 35, b'EF'))
        variants.append(('stale-reply-detected', allocator, False, False, 35, b'EF'))
        for name, obj, invalid, corrupt, code, expected in variants:
            image, bindings = link_case(output, name, obj, admission, runner,
                                        invalid=invalid, corrupt=corrupt,
                                        stale_reply=name == 'stale-reply-detected')
            row = dict(case=name, status='LINKED', expected_exit=code,
                       expected_output=expected.decode(), bindings=bindings, machines=[])
            report['cases'].append(row)
            if args.link_only:
                continue
            for machine, memory in (('pc', '32M'), ('q35', '64M')):
                command = [qemu, '-machine', machine, '-cpu', 'qemu64', '-smp', '1',
                    '-m', memory, '-accel', 'tcg', '-display', 'none', '-serial', 'none',
                    '-monitor', 'none', '-no-reboot',
                    '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
                    '-debugcon', 'stdio', '-global', 'isa-debugcon.iobase=0xe9',
                    '-kernel', str(image)]
                observed = dict(machine=machine, memory=memory, command=command, status='FAIL')
                row['machines'].append(observed)
                result = runner.run(command, timeout=30, allowed=(code,))
                report['guest_boots'] += 1
                report['guest_executions'] = True
                observed.update(returncode=result.returncode, output=result.stdout.decode(errors='replace'),
                                stderr=result.stderr.decode(errors='replace'))
                assert result.stdout == expected, observed
                observed['status'] = 'PASS'
            row['status'] = 'PASS'
        assert all(identity(ROOT / name) == row for name, row in inputs.items())
        assert identity(compiler) == report['compiler']
        report['status'] = 'LINKED' if args.link_only else 'PASS'
        if not args.link_only:
            positive = [row for row in report['cases'] if row['expected_exit'] == 33]
            report['completed_positive_allocator_calls'] = sum(
                row['bindings']['case_count'] * len(row['machines']) for row in positive)
            report['positive_physical_page_writes'] = sum(
                row['bindings']['physical_pages_written'] * len(row['machines']) for row in positive)
            report['positive_physical_page_verifications'] = sum(
                row['bindings']['physical_pages_verified'] * len(row['machines']) for row in positive)
            report['negative_control_boots'] = sum(
                len(row['machines']) for row in report['cases'] if row['expected_exit'] == 35)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        report['retained_command_count'] = runner.count
        save(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], guest_boots=report['guest_boots'],
                         guest_executions=report['guest_executions'], report=str(output / 'report.json'))))


if __name__ == '__main__':
    main()
