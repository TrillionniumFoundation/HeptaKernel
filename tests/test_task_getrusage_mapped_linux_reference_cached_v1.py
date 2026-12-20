#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Generated cached-observers.v1; predecessor: tests/test_task_getrusage_mapped_linux_reference.py
"""Compare mapped HIA copyout with actual x86-64 host Linux getrusage.

Linux supplies each complete reference record. HIA receives the corresponding
supplied values; this does not connect HIA to a live scheduler. Every host and
native pointer names an ordinary live allocation. Saved verification adds no
native entries or Linux syscalls.
"""
from __future__ import annotations
import argparse
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Linux comparison requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import task_getrusage_mapped_copyout_build_support_cached_v1 as native
import test_task_getrusage_mapped_copyout_cached_v1 as host

MASK, PAGE, BASE, GUARD = (1 << 64) - 1, 4096, 0x600000, 32
OFFSETS = (0, 1, 127, 2048, PAGE - 144)
UPPERS = (0, 0x76543210, 0xFFFFFFFF)
SELECTORS, INVALID = (0, 0xFFFFFFFF, 1), (2, 0xFFFFFFFE, 0x80000000)
SCHEMA = 'heptakernel.task-getrusage-mapped-linux-reference.cached-observers.v1'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


class Allocation:
    def __init__(self, payload, label):
        self.size = len(payload)
        self.prefix = hashlib.sha256((label + ':prefix').encode()).digest()
        self.suffix = hashlib.sha256((label + ':suffix').encode()).digest()
        self.initial = self.prefix + payload + self.suffix
        self.buffer = C.create_string_buffer(self.initial, len(self.initial))
        self.address = C.addressof(self.buffer) + GUARD

    def snapshot(self):
        raw = bytes(self.buffer)
        assert raw[:GUARD] == self.prefix and raw[-GUARD:] == self.suffix
        return raw

    def payload(self):
        return self.snapshot()[GUARD:-GUARD]

    def record(self):
        return dict(before_hex=self.initial.hex(), after_hex=self.snapshot().hex())


def record_from_linux(raw):
    """Invert the documented raw88 projection of a captured Linux record."""
    w = struct.unpack('<18q', raw)
    assert all(w[i] == 0 for i in (5, 6, 7, 10, 13, 14, 15))
    assert 0 <= w[1] < 1_000_000 and 0 <= w[3] < 1_000_000
    assert w[4] >= 0 and w[4] % 4 == 0
    values = (w[0] * 1_000_000_000 + w[1] * 1000,
              w[2] * 1_000_000_000 + w[3] * 1000,
              w[4] // 4, w[8], w[9], w[11], w[12], w[16], w[17])
    assert all(0 <= value < (1 << 63) for value in values)
    return struct.pack('<11Q', 1, 12, *values)


def payloads(row, length):
    before, after = (bytes.fromhex(row[key]) for key in ('before_hex', 'after_hex'))
    assert len(before) == len(after) == length + 2 * GUARD
    assert before[:GUARD] == after[:GUARD] and before[-GUARD:] == after[-GUARD:]
    return before[GUARD:-GUARD], after[GUARD:-GUARD]


def verify_rows(report, observations, references):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert len(references) == report['host_linux_getrusage_calls'] == 21
    assert len(observations) == report['native_subject_entry_calls'] == 54
    assert report['successful_copyouts'] == 45 and report['invalid_selector_refusals'] == 9
    assert report['guest_executions'] == report['real_scheduler_samples_acquired_by_hia'] == 0
    assert report['default_syscall_integration_qualified'] is False
    assert report['pinned_linux_execution_qualified'] is False
    for index, row in enumerate(references):
        assert row['index'] == index
        before, after = payloads(row['allocation'], 144)
        if row['raw_selector'] & 0xFFFFFFFF in SELECTORS:
            assert row['result'] == row['errno'] == 0
            assert len(record_from_linux(after)) == 88
        else:
            assert row['result'] == -1 and row['errno'] == errno.EINVAL and before == after
    for index, row in enumerate(observations):
        assert row['index'] == index
        reference = references[row['reference_index']]
        request, request_after = payloads(row['roots'][0], 296)
        assert request == request_after
        payloads(row['roots'][1], 288)
        before, after = payloads(row['roots'][2], PAGE)
        version, selector, destination, base = struct.unpack_from('<4Q', request)
        assert (version, base) == (1, BASE) and selector == reference['raw_selector']
        if selector & 0xFFFFFFFF in SELECTORS:
            offset = destination - base
            assert offset in OFFSETS and row['return_code'] == 0
            expected = payloads(reference['allocation'], 144)[1]
            selected = SELECTORS.index(selector & 0xFFFFFFFF)
            assert request[32 + selected * 88:32 + (selected + 1) * 88] == record_from_linux(expected)
            assert after == before[:offset] + expected + before[offset + 144:]
        else:
            assert row['return_code'] == (MASK + 1 - errno.EINVAL) and after == before
    return dict(status='PASS_SAVED_READBACK', native_entries_added=0,
                host_linux_syscalls_added=0, observations=len(observations), references=len(references))


def run(native_report, output):
    assert platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64')
    assert C.sizeof(C.c_long) == C.sizeof(C.c_void_p) == 8
    assert sys.byteorder == 'little' and os.sysconf('SC_PAGE_SIZE') == PAGE
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report_path = Path(native_report).resolve()
    built = json.loads(report_path.read_bytes())
    native.verify(built)
    assert built.get('control') is None
    inputs = {str(path): sha(path.read_bytes()) for path in
              (Path(__file__).resolve(), report_path, Path(built['shared_library']['path']))}
    library, function, loaded, text = host.load_library(built['shared_library']['path'])
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype, libc.syscall.argtypes = C.c_long, [C.c_long]
    child_command = [sys.executable, '-I', '-S', '-B', '-c', 'sum(i * i for i in range(200000))']
    child = subprocess.run(child_command, capture_output=True, check=True)
    assert child.stdout == child.stderr == b''
    references, observations = [], []
    result = dict(schema=SCHEMA, status='RUNNING', native_report=str(report_path), inputs=inputs,
                  host=dict(system=platform.system(), machine=platform.machine(), release=platform.release(),
                            version=platform.version(), python=sys.version, page_size=PAGE),
                  child_command=child_command, child_exit=child.returncode, loaded_library=loaded,
                  host_linux_getrusage_calls=0, native_subject_entry_calls=0, successful_copyouts=0,
                  invalid_selector_refusals=0, guest_executions=0, real_scheduler_samples_acquired_by_hia=0,
                  default_syscall_integration_qualified=False, pinned_linux_execution_qualified=False,
                  full_linux_acceptance='HOLD')
    journal = output / 'attempts.jsonl'

    def append(value):
        with journal.open('a') as stream:
            stream.write(json.dumps(value, sort_keys=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())

    def reference(selector):
        index = len(references)
        allocation = Allocation(bytes([0xA5]) * 144, f'linux:{index}')
        append(dict(kind='linux-attempt', index=index, raw_selector=selector))
        C.set_errno(0)
        code = libc.syscall(C.c_long(98), C.c_long(selector), C.c_void_p(allocation.address))
        observed_errno = C.get_errno()
        row = dict(index=index, raw_selector=selector, result=int(code), errno=observed_errno,
                   allocation=allocation.record())
        references.append(row)
        result['host_linux_getrusage_calls'] += 1
        append(dict(kind='linux-return', **row))
        if selector & 0xFFFFFFFF in SELECTORS:
            assert code == 0 and observed_errno == 0
        else:
            assert code == -1 and observed_errno == errno.EINVAL
            assert allocation.snapshot() == allocation.initial
        return row, allocation.payload()

    try:
        records = [record_from_linux(reference(selector)[1]) for selector in SELECTORS]
        for upper in UPPERS:
            for lower in (*SELECTORS, *INVALID):
                selector = (upper << 32) | lower
                ref, linux_bytes = reference(selector)
                valid = lower in SELECTORS
                if valid:
                    records[SELECTORS.index(lower)] = record_from_linux(linux_bytes)
                for offset in OFFSETS if valid else (0,):
                    index = len(observations)
                    request = struct.pack('<4Q', 1, selector, BASE + offset, BASE) + b''.join(records)
                    page = bytes((index + 37 * at) & 255 for at in range(PAGE))
                    roots = [Allocation(request, f'native:{index}:request'),
                             Allocation(bytes([0x6A]) * 288, f'native:{index}:work'),
                             Allocation(page, f'native:{index}:page')]
                    append(dict(kind='native-attempt', index=index, reference_index=ref['index']))
                    returned = function(*[value for root in roots for value in (root.address, root.size)])
                    result['native_subject_entry_calls'] += 1
                    assert roots[0].payload() == request
                    row = dict(index=index, reference_index=ref['index'], return_code=int(returned),
                               roots=[root.record() for root in roots])
                    observations.append(row)
                    append(dict(kind='native-return', **row))
                    if valid:
                        assert returned == 0
                        assert roots[2].payload() == page[:offset] + linux_bytes + page[offset + 144:]
                        result['successful_copyouts'] += 1
                    else:
                        assert returned == MASK + 1 - errno.EINVAL and roots[2].payload() == page
                        result['invalid_selector_refusals'] += 1
        host.check_loaded(loaded, text)
        native.verify(built)
        assert {path: sha(Path(path).read_bytes()) for path in inputs} == inputs
        result['status'] = 'PASS'
        result['saved_readback'] = verify_rows(result, observations, references)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        save(output / 'references.json', references)
        save(output / 'observations.json', observations)
        result['artifacts'] = {name: sha((output / name).read_bytes()) for name in
                               ('references.json', 'observations.json', 'attempts.jsonl')}
        save(output / 'report.json', result)
    return result


def verify_saved(path):
    path = Path(path).resolve()
    result = json.loads(path.read_bytes())
    for name, expected in result['artifacts'].items():
        assert sha((path.parent / name).read_bytes()) == expected
    for name, expected in result['inputs'].items():
        assert sha(Path(name).read_bytes()) == expected
    return verify_rows(result, json.loads((path.parent / 'observations.json').read_bytes()),
                       json.loads((path.parent / 'references.json').read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.native_report is None and args.output is None
        result = verify_saved(args.verify_only)
    else:
        assert args.native_report and args.output
        result = run(args.native_report, args.output)
    keys = ('status', 'host_linux_getrusage_calls', 'native_subject_entry_calls', 'successful_copyouts',
            'invalid_selector_refusals', 'native_entries_added', 'host_linux_syscalls_added')
    print(json.dumps({key: result[key] for key in keys if key in result}, sort_keys=True))


if __name__ == '__main__':
    main()
