#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Generated cached-observers.v1; predecessor: tests/test_task_getrusage_frame_linux_reference.py
"""Execute the HIA frame route against retained actual Linux getrusage records.

This campaign reuses an immutable corpus from 21 earlier host Linux syscalls.
It performs new HIA frame entries but no new Linux getrusage reference call.
Every supplied address names an ordinary live allocation. Saved readback
executes neither the HIA subject nor a Linux reference syscall.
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
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Frame Linux comparison requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import task_getrusage_frame_build_support_cached_v1 as native
import test_task_getrusage_frame_cached_v1 as host
import test_task_getrusage_mapped_linux_reference_cached_v1 as reference

MASK, PAGE, GUARD = (1 << 64) - 1, 4096, 32
SCHEMA = 'heptakernel.task-getrusage-frame-linux-reference.cached-observers.v1'
RAW = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8', 'rbp',
       'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax', 'rip', 'cs', 'flags', 'rsp', 'ss')
SAVED = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9', 'r10',
         'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
ARTIFACT_NAMES = ('observations.json', 'attempts.jsonl', 'reference-report.json',
                  'references.json', 'mapper-observations.json', 'reference-attempts.jsonl')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def specifications():
    """All 54 original cases, eight number-highword cases and ten nonmatches."""
    cases = [dict(mapper_index=index, syscall_number=98, category='original-linux-case')
             for index in range(54)]
    for upper in (0x9ABCDEF0, 0xFFFFFFFF):
        for index in (0, 5, 10, 15):
            cases.append(dict(mapper_index=index, syscall_number=(upper << 32) | 98,
                              category='syscall-number-highword'))
    for number in (0, 61, 99, 0x40000062, MASK):
        for index in (0, 15):
            cases.append(dict(mapper_index=index, syscall_number=number,
                              category='unsupported-number'))
    assert len(cases) == 72
    return cases


def raw_frame(index, number, selector, destination):
    values = {name: int.from_bytes(hashlib.sha256(f'{index}:{name}'.encode()).digest()[:8],
                                  'little') for name in RAW}
    values.update(rax=number, rdi=selector, rsi=destination,
                  rip=0x400234 + 16 * (index % 64), rsp=0x602000 - 8 * (index % 32),
                  cs=0x43, ss=0x3B, flags=0x202 if index % 2 == 0 else 0x246)
    values.update(rcx=values['rip'], r11=values['flags'])
    return struct.pack('<20Q', *(values[name] for name in RAW))


def input_roots(index, spec, mapper_rows):
    row = mapper_rows[spec['mapper_index']]
    request, same_request = reference.payloads(row['roots'][0], 296)
    assert request == same_request
    version, selector, destination, base = struct.unpack_from('<4Q', request)
    assert version == 1
    raw = raw_frame(index, spec['syscall_number'], selector, destination)
    prefix = struct.pack('<2Q', 1, base) + request[32:]
    assert len(prefix) == 280
    scratch = bytes((index * 19 + at * 41 + 0x63) & 255 for at in range(728))
    context = prefix + scratch
    page = reference.payloads(row['roots'][2], PAGE)[0]
    return raw, context, page


def expected_roots(index, spec, mapper_rows, references):
    raw, context, page = input_roots(index, spec, mapper_rows)
    regs = dict(zip(RAW, struct.unpack('<20Q', raw), strict=True))
    expected_context = bytearray(context)
    struct.pack_into('<2Q', expected_context, 864, 0, 0)
    expected_context[880:1008] = struct.pack('<16Q', *(regs[name] for name in SAVED))
    if spec['syscall_number'] & 0xFFFFFFFF != 98:
        return MASK + 1 - errno.ENOSYS, raw, bytes(expected_context), page

    mapper = mapper_rows[spec['mapper_index']]
    old_request = reference.payloads(mapper['roots'][0], 296)[0]
    saved_reference = references[mapper['reference_index']]
    assert regs['rdi'] == saved_reference['raw_selector']
    version, base = struct.unpack_from('<2Q', context)
    request = struct.pack('<4Q', version, regs['rdi'], regs['rsi'], base) + context[16:280]
    assert request == old_request
    expected_context[280:576] = request

    linux_before, linux_after = reference.payloads(saved_reference['allocation'], 144)
    if regs['rdi'] & 0xFFFFFFFF in reference.SELECTORS:
        assert saved_reference['result'] == saved_reference['errno'] == 0
        offset = regs['rsi'] - base
        assert 0 <= offset <= PAGE - 144
        expected_page = page[:offset] + linux_after + page[offset + 144:]
        expected_context[576:864] = linux_after + linux_after
        syscall_result = 0
    else:
        assert saved_reference['result'] == -1 and saved_reference['errno'] == errno.EINVAL
        assert linux_before == linux_after
        expected_page = page
        syscall_result = MASK + 1 - errno.EINVAL
    struct.pack_into('<2Q', expected_context, 864, 1, syscall_result)
    expected_raw = bytearray(raw)
    struct.pack_into('<Q', expected_raw, 112, syscall_result)
    return 0, bytes(expected_raw), bytes(expected_context), expected_page


def verify_reference_copies(directory):
    directory = Path(directory)
    original = json.loads((directory / 'reference-report.json').read_bytes())
    references = json.loads((directory / 'references.json').read_bytes())
    mapper_rows = json.loads((directory / 'mapper-observations.json').read_bytes())
    copied = {'references.json': 'references.json', 'observations.json': 'mapper-observations.json',
              'attempts.jsonl': 'reference-attempts.jsonl'}
    assert set(original['artifacts']) == set(copied)
    for old, new in copied.items():
        assert sha((directory / new).read_bytes()) == original['artifacts'][old]
    reference.verify_rows(original, mapper_rows, references)
    journal = [json.loads(line) for line in (directory / 'reference-attempts.jsonl').read_text().splitlines()]
    linux_attempts = [row for row in journal if row['kind'] == 'linux-attempt']
    linux_returns = [row for row in journal if row['kind'] == 'linux-return']
    mapper_attempts = [row for row in journal if row['kind'] == 'native-attempt']
    mapper_returns = [row for row in journal if row['kind'] == 'native-return']
    assert len(journal) == 2 * (21 + 54)
    assert len(linux_attempts) == len(linux_returns) == len(references) == 21
    assert len(mapper_attempts) == len(mapper_returns) == len(mapper_rows) == 54
    for attempt, returned, row in zip(linux_attempts, linux_returns, references, strict=True):
        assert (attempt['index'], attempt['raw_selector']) == (row['index'], row['raw_selector'])
        assert {key: value for key, value in returned.items() if key != 'kind'} == row
    for attempt, returned, row in zip(mapper_attempts, mapper_returns, mapper_rows, strict=True):
        assert (attempt['index'], attempt['reference_index']) == (row['index'], row['reference_index'])
        assert {key: value for key, value in returned.items() if key != 'kind'} == row
    return original, mapper_rows, references


def verify_rows(report, observations, mapper_rows, references):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    cases = specifications()
    assert len(observations) == report['native_subject_entry_calls'] == len(cases) == 72
    assert report['new_host_linux_getrusage_calls'] == 0
    assert report['reused_host_linux_getrusage_calls'] == len(references) == 21
    assert report['reused_mapper_observations'] == len(mapper_rows) == 54
    assert report['original_linux_cases'] == 54 and report['highword_number_cases'] == 8
    assert report['unsupported_number_cases'] == 10
    assert report['successful_copyouts'] == 51 and report['published_einval_results'] == 11
    assert report['distinct_selected_linux_references'] == 18
    assert report['guest_executions'] == report['real_scheduler_samples_acquired_by_hia'] == 0
    assert report['default_syscall_integration_qualified'] is False
    assert report['pinned_linux_execution_qualified'] is False
    for index, (spec, row) in enumerate(zip(cases, observations, strict=True)):
        assert row['index'] == index and row['case'] == spec
        mapper = mapper_rows[spec['mapper_index']]
        assert row['reference_index'] == mapper['reference_index']
        before = input_roots(index, spec, mapper_rows)
        expected = expected_roots(index, spec, mapper_rows, references)
        actual_roots = [reference.payloads(root, length)
                        for root, length in zip(row['roots'], (160, 1008, PAGE), strict=True)]
        assert tuple(pair[0] for pair in actual_roots) == before
        assert (row['return_code'], *(pair[1] for pair in actual_roots)) == expected
        assert actual_roots[1][0][:280] == actual_roots[1][1][:280]
        original_raw, updated_raw = actual_roots[0]
        assert original_raw[:112] == updated_raw[:112] and original_raw[120:] == updated_raw[120:]
    return dict(status='PASS_SAVED_READBACK', native_entries_added=0,
                host_linux_getrusage_calls_added=0, frame_observations=len(observations),
                reused_linux_references=len(references))


def verify_journal(directory, observations):
    rows = [json.loads(line) for line in (Path(directory) / 'attempts.jsonl').read_text().splitlines()]
    assert len(rows) == 2 * len(observations)
    for index, observed in enumerate(observations):
        attempt, returned = rows[2 * index:2 * index + 2]
        assert attempt['kind'] == 'frame-attempt' and attempt['index'] == index
        assert attempt['case'] == observed['case']
        assert attempt['roots_before_hex'] == [root['before_hex'] for root in observed['roots']]
        assert returned['kind'] == 'frame-return'
        assert {key: value for key, value in returned.items() if key != 'kind'} == observed


def run(native_report, reference_report, output):
    assert platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64')
    assert C.sizeof(C.c_void_p) == C.sizeof(C.c_long) == 8 and sys.byteorder == 'little'
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_report, reference_report = Path(native_report).resolve(), Path(reference_report).resolve()
    built = json.loads(native_report.read_bytes())
    native.verify(built)
    assert built.get('control') is None
    reference.verify_saved(reference_report)
    original = json.loads(reference_report.read_bytes())
    copies = {'reference-report.json': reference_report,
              'references.json': reference_report.parent / 'references.json',
              'mapper-observations.json': reference_report.parent / 'observations.json',
              'reference-attempts.jsonl': reference_report.parent / 'attempts.jsonl'}
    for name, path in copies.items():
        (output / name).write_bytes(path.read_bytes())
    original, mapper_rows, references = verify_reference_copies(output)
    selected_indices = sorted({row['reference_index'] for row in mapper_rows})
    assert len(selected_indices) == 18
    input_paths = [Path(__file__).resolve(), native_report, Path(built['shared_library']['path']),
                   *copies.values()]
    inputs = {str(path): sha(path.read_bytes()) for path in input_paths}
    library, function, loaded, text = host.load_library(built['shared_library']['path'])
    result = dict(schema=SCHEMA, status='RUNNING', native_report=str(native_report),
                  reference_report=str(reference_report), reference_report_sha256=sha(reference_report.read_bytes()),
                  reference_host=original['host'], reused_host_linux_getrusage_calls=21,
                  reused_mapper_observations=54, distinct_selected_linux_references=18,
                  new_host_linux_getrusage_calls=0, native_subject_entry_calls=0,
                  successful_copyouts=0, published_einval_results=0, original_linux_cases=0,
                  highword_number_cases=0, unsupported_number_cases=0,
                  inputs=inputs, loaded_library=loaded, guest_executions=0,
                  real_scheduler_samples_acquired_by_hia=0, default_syscall_integration_qualified=False,
                  pinned_linux_execution_qualified=False, full_linux_acceptance='HOLD')
    observations = []
    journal_path = output / 'attempts.jsonl'

    def append(value):
        with journal_path.open('a') as stream:
            stream.write(json.dumps(value, sort_keys=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())

    try:
        for index, spec in enumerate(specifications()):
            payloads = input_roots(index, spec, mapper_rows)
            roots = [reference.Allocation(payload, f'frame:{index}:{label}')
                     for payload, label in zip(payloads, ('raw', 'context', 'page'), strict=True)]
            append(dict(kind='frame-attempt', index=index, case=spec,
                        roots_before_hex=[root.initial.hex() for root in roots]))
            returned = function(*[value for root in roots for value in (root.address, root.size)])
            result['native_subject_entry_calls'] += 1
            row = dict(index=index, case=spec, reference_index=mapper_rows[spec['mapper_index']]['reference_index'],
                       return_code=int(returned), roots=[root.record() for root in roots])
            observations.append(row)
            append(dict(kind='frame-return', **row))
            assert (returned, *(root.payload() for root in roots)) == expected_roots(index, spec, mapper_rows, references)
            if spec['category'] == 'unsupported-number':
                result['unsupported_number_cases'] += 1
            else:
                result['original_linux_cases' if spec['category'] == 'original-linux-case'
                       else 'highword_number_cases'] += 1
                linux_result = struct.unpack_from('<Q', roots[0].payload(), 112)[0]
                result['successful_copyouts' if linux_result == 0 else 'published_einval_results'] += 1
        host.check_loaded(loaded, text)
        native.verify(built)
        assert {path: sha(Path(path).read_bytes()) for path in inputs} == inputs
        verify_reference_copies(output)
        result['status'] = 'PASS'
        result['saved_readback'] = verify_rows(result, observations, mapper_rows, references)
        verify_journal(output, observations)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        save(output / 'observations.json', observations)
        result['artifacts'] = {name: sha((output / name).read_bytes()) for name in ARTIFACT_NAMES
                               if (output / name).is_file()}
        save(output / 'report.json', result)
    return result


def verify_saved(path):
    path = Path(path).resolve()
    result = json.loads(path.read_bytes())
    assert set(result['artifacts']) == set(ARTIFACT_NAMES)
    for name, expected in result['artifacts'].items():
        assert sha((path.parent / name).read_bytes()) == expected
    for name, expected in result['inputs'].items():
        assert sha(Path(name).read_bytes()) == expected
    assert sha((path.parent / 'reference-report.json').read_bytes()) == result['reference_report_sha256']
    original, mapper_rows, references = verify_reference_copies(path.parent)
    assert original['host'] == result['reference_host']
    observations = json.loads((path.parent / 'observations.json').read_bytes())
    verify_journal(path.parent, observations)
    return verify_rows(result, observations, mapper_rows, references)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report', 'reference-report', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.native_report is args.reference_report is args.output is None
        result = verify_saved(args.verify_only)
    else:
        assert args.native_report and args.reference_report and args.output
        result = run(args.native_report, args.reference_report, args.output)
    keys = ('status', 'native_subject_entry_calls', 'new_host_linux_getrusage_calls',
            'reused_host_linux_getrusage_calls', 'successful_copyouts', 'published_einval_results',
            'unsupported_number_cases', 'native_entries_added', 'host_linux_getrusage_calls_added')
    print(json.dumps({key: result[key] for key in keys if key in result}, sort_keys=True))


if __name__ == '__main__':
    main()
