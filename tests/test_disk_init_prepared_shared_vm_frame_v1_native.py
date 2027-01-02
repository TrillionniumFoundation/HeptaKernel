#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the complete prepared VM frame on host-safe paths with real providers.

The original publisher/zero objects stay linked, byte intact and nonexecutable
in each child. Any accidental terminal entry kills the child before its first
instruction. This campaign grants no guest or physical VM execution credit.
"""
from __future__ import annotations

import argparse
import ast
import collections
import ctypes as C
import fcntl
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared frame native qualification requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_prepared_shared_vm_frame_v1_host_reference as reference
from hia_link_scalar_support import elf
from hia_object_snapshot import ADD_SEALS, ALL_SEALS, GET_SEALS

SCHEMA = 'heptakernel.prepared-shared-vm-frame-host.v1'
EXPORT = 'native_disk_init_vm_frame'
TERMINALS = {'publish': 'native_disk_init_anon_publish', 'zero': 'native_disk_init_anon_zero'}
GUARD_CASES = ('stopped/12/79280', 'capture/9/rcx/0', 'configuration/11',
               'ownership/12/8736', 'mmap-empty', 'mprotect-empty',
               'munmap-unmapped', 'brk-query', 'brk-policy-refusal', 'VFS-open')
CHILD_MODES = ('probe-publish', 'probe-zero', 'ordinary', 'guard-start', 'guard-end')
CHILD_TIMEOUT = 180


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    assert path.is_file() and not path.is_symlink()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def save(path, row):
    Path(path).write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')


def graph_report(path):
    # Retained policy receipts include the legacy builder's import-time module
    # inventory. Run its unchanged complete verifier in its canonical CLI
    # process so importing this new oracle cannot enlarge that old inventory.
    before = Path(path).read_bytes()
    command = [sys.executable, '-B', str(ROOT / 'tools/check_disk_init_prepared_shared_vm_frame_stack_v1.py'),
               '--verify-report', str(path)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=CHILD_TIMEOUT)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert Path(path).read_bytes() == before
    report = json.loads(before)
    assert json.loads(result.stdout)['status'] == 'PASS'
    assert report['schema'] == 'heptakernel.prepared-shared-vm-frame-component-stack.v1'
    assert report['native_object_count'] == 49
    assert EXPORT in report['entries']
    return report


def mapping_permissions(begin, end):
    """Read actual kernel mapping permissions for the entire guarded interval."""
    found = []
    for line in Path('/proc/self/maps').read_text().splitlines():
        interval, flags, *_ = line.split()
        lo, hi = (int(part, 16) for part in interval.split('-'))
        if lo < end and begin < hi:
            found.append((max(lo, begin), min(hi, end), flags))
    assert found and found[0][0] == begin and found[-1][1] == end
    assert all(left[1] == right[0] for left, right in zip(found, found[1:]))
    assert all(flags[0] == 'r' and flags[1:3] == '--' for _, _, flags in found)
    return [dict(start=lo - begin, bytes=hi - lo, permissions=flags) for lo, hi, flags in found]


class Subject:
    def __init__(self, report):
        self.report = report
        linked = Path(report['linked']['path']).read_bytes()
        assert len(linked) == report['linked']['bytes'] and sha(linked) == report['linked']['sha256']
        parsed = elf(linked)
        # The loader consumes the same immutable bytes that were just bound;
        # a pathname replacement cannot substitute a different shared object.
        self.descriptor = os.memfd_create('prepared-frame-host', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        written = 0
        while written < len(linked):
            count = os.write(self.descriptor, linked[written:]); assert count > 0; written += count
        fcntl.fcntl(self.descriptor, ADD_SEALS, ALL_SEALS)
        self.seal_mask = fcntl.fcntl(self.descriptor, GET_SEALS)
        assert self.seal_mask == 15 and os.pread(self.descriptor, len(linked), 0) == linked
        self.library = C.CDLL(f'/proc/self/fd/{self.descriptor}')
        self.function = getattr(self.library, EXPORT)
        self.function.argtypes = [C.c_void_p, C.c_uint64] * 3
        self.function.restype = C.c_uint32
        self.text = parsed['sections']['.text']
        self.base = C.cast(self.function, C.c_void_p).value - parsed['symbols'][EXPORT]['value']
        self.loaded_text()
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int
        assert mmap.PAGESIZE == 4096
        self.guards = []
        rows = report['binding']['objects']
        for name in TERMINALS.values():
            selected = [row for row in rows if name in row['exports']]
            assert len(selected) == 1
            row = selected[0]
            begin, size = row['guard_start'], row['guard_bytes']
            assert begin % 4096 == size % 4096 == 0 and size > 0
            assert begin <= row['base'] < row['base'] + row['text_bytes'] <= begin + size
            assert all(other is row or other['base'] + other['text_bytes'] <= begin or
                       other['base'] >= begin + size for other in rows)
            assert self.libc.mprotect(self.base + begin, size, mmap.PROT_READ) == 0, C.get_errno()
            self.guards.append(dict(export=name, relative_start=begin, bytes=size,
                permissions=mapping_permissions(self.base + begin, self.base + begin + size),
                original_object_sha256=row['object_sha256']))
        assert len(self.guards) == 2
        self.loaded_text()

    def loaded_text(self):
        actual = C.string_at(self.base + self.text['address'], self.text['size'])
        assert actual == self.text['data'], 'complete mapped native text differs'
        return dict(bytes=len(actual), sha256=sha(actual), complete_text_unchanged=True)

    def verify_guards(self):
        for row in self.guards:
            assert mapping_permissions(self.base + row['relative_start'],
                                       self.base + row['relative_start'] + row['bytes']) == row['permissions']
        return self.guards

    def invoke(self, buffers, lengths):
        return int(self.function(*[part for block, size in zip(buffers, lengths, strict=True)
                                   for part in (block.address, size)]))


class Guarded:
    """Exact start/end bounds plus readonly protection for unchanged roots."""
    def __init__(self, raw, *, start, readonly=False, inaccessible=False):
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
        self.libc.mmap.restype = C.c_void_p
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int
        self.libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
        self.libc.munmap.restype = C.c_int
        self.length, self.inaccessible = len(raw), inaccessible
        self.active = ((len(raw) + 4095) // 4096 or 1) * 4096
        self.total = self.active + 8192
        self.base = self.libc.mmap(None, self.total, 0, 0x22, -1, 0)
        assert self.base not in (None, C.c_void_p(-1).value), C.get_errno()
        self.address = self.base + 4096 + (0 if start else self.active - self.length)
        if not inaccessible:
            assert self.libc.mprotect(self.base + 4096, self.active, 3) == 0
            C.memmove(self.address, raw, len(raw))
            if readonly:
                assert self.libc.mprotect(self.base + 4096, self.active, 1) == 0

    def read(self):
        assert not self.inaccessible
        return C.string_at(self.address, self.length)

    def close(self):
        assert self.libc.munmap(self.base, self.total) == 0


def trace_row(kind, label, before, lengths, status, after, route, **extra):
    return dict(kind=kind, id=label, before=[v.hex() for v in before],
                lengths=list(lengths), status=status, after=[v.hex() for v in after],
                oracle_route=route, complete_root_bytes_compared=sum(map(len, after)), **extra)


def readonly_roots(status, route):
    # A mutbuf may legally be written with its old bytes. In particular the
    # resident VFS bridge copies its user arena out even for an unchanged open.
    # Protect only roots that these selected control-flow paths do not write.
    return [status != 0, route != 'VFS-resident-dispatch',
            route in ('shape-refusal', 'stopped-process')]


def worker(stack_path, mode, output):
    output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cases = reference.cases()  # The independent safe-path check precedes loading.
    built = graph_report(stack_path)
    subject = Subject(built)
    header = dict(mode=mode, stack_report=identity(stack_path), linked=identity(built['linked']['path']),
                  terminal_guards=subject.verify_guards(), loaded_text=subject.loaded_text(),
                  subject_calls=0, privileged_instructions_executed=0,
                  real_privileged_objects_retained=True, load_seal_mask=subject.seal_mask,
                  loaded_from_same_sealed_linked_bytes=True)
    if mode.startswith('probe-'):
        name = TERMINALS[mode.removeprefix('probe-')]
        header['attempted_export'] = name
        save(output / 'prepared.json', header)
        fn = getattr(subject.library, name)
        fn.argtypes = [C.c_void_p, C.c_uint64] * 3
        fn.restype = C.c_uint64
        fn(None, 0, None, 0, None, 0)
        raise AssertionError('NX terminal entry returned')
    count = 0
    routes = collections.Counter()
    with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
        def record(row):
            nonlocal count
            trace.write(json.dumps(row, sort_keys=True) + '\n')
            count += 1; routes[row['oracle_route']] += 1
        if mode == 'ordinary':
            for row in cases:
                before, lengths = row['before'], row['lengths']
                expected_status, expected, route = row['expected']
                buffers = [reference.shared.Buffer(raw, 0x91 + index * 19)
                           for index, raw in enumerate(before)]
                status = subject.invoke(buffers, lengths)
                after = tuple(block.read() for block in buffers)
                assert (status, after) == (expected_status, expected), row['id']
                record(trace_row('case', row['id'], before, lengths, status, after, route,
                                 complete_canaries_unchanged=True))
            buffers = [reference.shared.Buffer(raw, 0x93 + index * 19)
                       for index, raw in enumerate(reference.fixture(heap=True))]
            addresses = [block.address for block in buffers]
            model = reference.vfs_model()
            for index, (label, nr, args) in enumerate(reference.history()):
                preceding = tuple(block.read() for block in buffers)
                captured = reference.raw_frame(nr, args, seed=41 + index)
                C.memmove(buffers[0].address, captured, len(captured))
                before = tuple(block.read() for block in buffers)
                assert before == (captured, *preceding[1:])
                expected_status, expected, route = reference.predict(before, model=model)
                status = subject.invoke(buffers, reference.SIZES)
                after = tuple(block.read() for block in buffers)
                assert (status, after) == (expected_status, expected), ('retained', label)
                assert [block.address for block in buffers] == addresses
                record(trace_row('retained', label, before, reference.SIZES, status, after, route,
                    index=index, payload_addresses=addresses, caller_replaced_raw_frame=True,
                    preceding_sha256=[sha(v) for v in preceding], complete_canaries_unchanged=True))
        else:
            assert mode in ('guard-start', 'guard-end')
            by_id = {row['id']: row for row in cases}
            for name in GUARD_CASES:
                row = by_id[name]
                expected_status, expected, route = row['expected']
                before = row['before']
                readonly = readonly_roots(expected_status, route)
                assert all(not frozen or left == right for frozen, left, right in
                           zip(readonly, before, expected, strict=True))
                blocks = [Guarded(raw, start=mode == 'guard-start', readonly=frozen)
                          for raw, frozen in zip(before, readonly, strict=True)]
                try:
                    status = subject.invoke(blocks, row['lengths'])
                    after = tuple(block.read() for block in blocks)
                    assert (status, after) == (expected_status, expected), (mode, name)
                    record(trace_row(mode, name, before, row['lengths'], status, after, route,
                                     readonly_roots=readonly, inaccessible_boundary=True))
                finally:
                    for block in blocks: block.close()
            for root, size in enumerate(reference.SIZES):
                lengths = list(reference.SIZES); lengths[root] = (1 << 32) + size
                blocks = [Guarded(b'\0', start=True, inaccessible=True) for _ in range(3)]
                try:
                    status = subject.invoke(blocks, lengths)
                    assert status == 1
                    record(dict(kind='inaccessible', id=f'shape/{root}', lengths=lengths,
                                status=status, oracle_route='shape-refusal',
                                all_roots_inaccessible=True, complete_root_bytes_compared=0))
                finally:
                    for block in blocks: block.close()
    assert subject.loaded_text() == header['loaded_text']
    assert subject.verify_guards() == header['terminal_guards']
    header.update(status='PASS', subject_calls=count, oracle_route_counts=dict(routes),
                  trace=identity(output / 'calls.jsonl.gz'), all_terminal_pages_remained_NX=True)
    save(output / 'report.json', header)
    return header


def source_paths():
    pending = [Path(__file__).resolve(), ROOT / 'tools/check_disk_init_prepared_shared_vm_frame_stack_v1.py']
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import): names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file(): pending.append(candidate)
    return sorted(seen)


def spawn(stack_path, mode, output):
    argv = [sys.executable, '-B', str(Path(__file__).resolve()), '--child', mode,
            '--stack-report', str(stack_path), '--output', str(output)]
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
        raise AssertionError(('native child timed out', mode, stdout, stderr))
    stdout_path, stderr_path = output.with_suffix('.stdout'), output.with_suffix('.stderr')
    stdout_path.write_bytes(stdout); stderr_path.write_bytes(stderr)
    row = dict(mode=mode, argv=argv, timeout_seconds=CHILD_TIMEOUT, exit_code=process.returncode,
               stdout=identity(stdout_path), stderr=identity(stderr_path))
    expected = -signal.SIGSEGV if mode.startswith('probe-') else 0
    assert process.returncode == expected, (mode, process.returncode, stderr.decode(errors='replace'))
    row['report'] = identity(output / ('prepared.json' if mode.startswith('probe-') else 'report.json'))
    return row


def validate_trace(mode, rows):
    """Pure saved replay: regenerate exact cases and the retained history."""
    counts = collections.Counter()
    total = 0
    cases = reference.cases()
    expected_cases = cases if mode == 'ordinary' else [
        next(row for row in cases if row['id'] == name) for name in GUARD_CASES]
    expected_count = len(expected_cases) + (len(reference.history()) if mode == 'ordinary' else 3)
    assert len(rows) == expected_count
    for index, case in enumerate(expected_cases):
        row = rows[index]
        status, expected, route = case['expected']
        assert row['kind'] == ('case' if mode == 'ordinary' else mode)
        assert row['id'] == case['id'] and row['lengths'] == list(case['lengths'])
        assert row['before'] == [v.hex() for v in case['before']]
        assert row['after'] == [v.hex() for v in expected] and row['status'] == status
        assert row['oracle_route'] == route
        if mode == 'ordinary': assert row['complete_canaries_unchanged'] is True
        else:
            assert row['readonly_roots'] == readonly_roots(status, route)
            assert row['inaccessible_boundary'] is True
    remaining = rows[len(expected_cases):]
    if mode == 'ordinary':
        previous = reference.fixture(heap=True); model = reference.vfs_model(); addresses = None
        for index, ((label, nr, args), row) in enumerate(zip(reference.history(), remaining, strict=True)):
            assert row['kind'] == 'retained' and row['id'] == label and row['index'] == index
            assert row['preceding_sha256'] == [sha(v) for v in previous]
            before = (reference.raw_frame(nr, args, seed=41 + index), *previous[1:])
            status, after, route = reference.predict(before, model=model)
            assert row['lengths'] == list(reference.SIZES) and row['before'] == [v.hex() for v in before]
            assert row['after'] == [v.hex() for v in after] and row['status'] == status
            assert row['oracle_route'] == route and row['caller_replaced_raw_frame'] is True
            assert row['complete_canaries_unchanged'] is True
            if addresses is None: addresses = row['payload_addresses']
            assert row['payload_addresses'] == addresses and len(set(addresses)) == 3
            assert all(type(a) is int and a > 0 for a in addresses)
            previous = after
    else:
        for root, row in enumerate(remaining):
            lengths = list(reference.SIZES); lengths[root] += 1 << 32
            assert row == dict(kind='inaccessible', id=f'shape/{root}', lengths=lengths,
                status=1, oracle_route='shape-refusal', all_roots_inaccessible=True,
                complete_root_bytes_compared=0)
    for row in rows:
        expected_bytes = 0 if row['kind'] == 'inaccessible' else sum(reference.SIZES)
        assert row['complete_root_bytes_compared'] == expected_bytes
        counts[row['oracle_route']] += 1; total += expected_bytes
    return len(rows), dict(counts), total


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    stack_path = Path(report['stack_report']['path'])
    assert identity(stack_path) == report['stack_report']
    built = graph_report(stack_path)
    assert report['linked'] == identity(built['linked']['path'])
    expected_sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    assert report['source_inputs'] == expected_sources
    output = Path(report['output'])
    for name, value in expected_sources.items():
        assert sha((output / 'inputs' / name).read_bytes()) == value['sha256']
    assert [row['mode'] for row in report['children']] == list(CHILD_MODES)
    calls = total = 0; routes = collections.Counter()
    for child in report['children']:
        mode = child['mode']
        assert child['timeout_seconds'] == CHILD_TIMEOUT
        assert child['argv'] == [sys.executable, '-B', str(Path(__file__).resolve()), '--child', mode,
                                '--stack-report', str(stack_path), '--output', str(output / mode)]
        for key in ('stdout', 'stderr', 'report'):
            assert identity(child[key]['path']) == child[key]
        record = json.loads(Path(child['report']['path']).read_bytes())
        assert record['stack_report'] == report['stack_report'] and record['linked'] == report['linked']
        assert record['mode'] == mode and record['real_privileged_objects_retained'] is True
        assert record['load_seal_mask'] == 15 and record['loaded_from_same_sealed_linked_bytes'] is True
        assert record['privileged_instructions_executed'] == 0
        parsed = elf(Path(built['linked']['path']).read_bytes())['sections']['.text']
        assert record['loaded_text'] == dict(bytes=parsed['size'], sha256=sha(parsed['data']), complete_text_unchanged=True)
        assert {g['export'] for g in record['terminal_guards']} == set(TERMINALS.values())
        for guard in record['terminal_guards']:
            original = next(row for row in built['binding']['objects'] if guard['export'] in row['exports'])
            assert (guard['relative_start'], guard['bytes'], guard['original_object_sha256']) == (
                original['guard_start'], original['guard_bytes'], original['object_sha256'])
            permissions = guard['permissions']
            assert permissions and permissions[0]['start'] == 0
            end = 0
            for interval in permissions:
                assert interval['start'] == end and interval['bytes'] > 0
                assert interval['permissions'][:3] == 'r--'
                end += interval['bytes']
            assert end == guard['bytes']
        if mode.startswith('probe-'):
            assert child['exit_code'] == -signal.SIGSEGV and record['subject_calls'] == 0
            assert record['attempted_export'] == TERMINALS[mode.removeprefix('probe-')]
        else:
            assert child['exit_code'] == 0 and record['status'] == 'PASS'
            assert record['all_terminal_pages_remained_NX'] is True
            assert identity(record['trace']['path']) == record['trace']
            with gzip.open(record['trace']['path'], 'rt', encoding='utf-8') as trace:
                rows = [json.loads(line) for line in trace]
            count, observed, compared = validate_trace(mode, rows)
            assert record['subject_calls'] == count and record['oracle_route_counts'] == observed
            calls += count; total += compared; routes.update(observed)
    assert report['native_frame_calls'] == calls
    assert report['complete_root_bytes_compared'] == total
    assert report['oracle_route_counts'] == dict(routes)
    assert report['retained_native_calls'] == len(reference.history())
    assert report['native_object_count'] == 49 and report['blocked_terminal_entry_probes'] == 2
    assert report['privileged_subject_libraries_loaded'] == len(CHILD_MODES)
    assert report['fixture_libraries_loaded'] == report['privileged_instructions_executed'] == 0
    assert report['guest_executions'] == report['physical_memory_operations'] == 0
    assert report['actual_runtime_graph'] is report['default_runtime_adopted'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    return report


def campaign(stack_path, output):
    built = graph_report(stack_path)
    reference.cases()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        stack_report=identity(stack_path), linked=identity(built['linked']['path']),
        native_object_count=49, children=[], native_frame_calls=0, retained_native_calls=0,
        complete_root_bytes_compared=0, oracle_route_counts={}, blocked_terminal_entry_probes=0,
        privileged_subject_libraries_loaded=0, fixture_libraries_loaded=0,
        privileged_instructions_executed=0, guest_executions=0, physical_memory_operations=0,
        actual_runtime_graph=False, default_runtime_adopted=False, full_linux_acceptance='HOLD')
    try:
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, value in report['source_inputs'].items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == value['sha256']; target.write_bytes(raw)
        for mode in CHILD_MODES:
            save(output / 'report.json', report)
            child = spawn(stack_path, mode, output / mode)
            report['children'].append(child)
            print(json.dumps(dict(child=mode, exit_code=child['exit_code'])), flush=True)
        total = calls = 0; routes = collections.Counter()
        for child in report['children'][2:]:
            record = json.loads(Path(child['report']['path']).read_bytes())
            with gzip.open(record['trace']['path'], 'rt', encoding='utf-8') as trace:
                count, observed, compared = validate_trace(child['mode'], [json.loads(line) for line in trace])
            calls += count; total += compared; routes.update(observed)
        report.update(status='PASS', native_frame_calls=calls, retained_native_calls=len(reference.history()),
            complete_root_bytes_compared=total, oracle_route_counts=dict(routes),
            blocked_terminal_entry_probes=2, privileged_subject_libraries_loaded=len(CHILD_MODES))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        save(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stack-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--child', choices=CHILD_MODES)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args()
    if args.verify_report:
        report = verify(json.loads(args.verify_report.read_bytes()))
    elif args.child:
        assert args.stack_report and args.output
        worker(args.stack_report.resolve(), args.child, args.output.resolve()); return
    else:
        assert args.stack_report and args.output
        report = campaign(args.stack_report.resolve(), args.output.resolve())
    print(json.dumps({key: report[key] for key in ('status', 'native_frame_calls',
        'retained_native_calls', 'blocked_terminal_entry_probes', 'complete_root_bytes_compared',
        'privileged_instructions_executed', 'guest_executions', 'full_linux_acceptance')}))


if __name__ == '__main__':
    main()
