#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject inconsistent saved component records without executing native code.

Byte cases use private copies and refresh their artifact hashes deliberately:
the rejection must come from source/output/ELF cross-checks, not stale digests.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start saved-record tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_syscall_start_build_support as support

SCHEMA = 'heptakernel.disk-init-syscall-start-saved-record-tests.v1'


def metadata_cases():
    def swap_predecessors(row):
        row['predecessors']['gs'], row['predecessors']['setup'] = (
            row['predecessors']['setup'], row['predecessors']['gs'])
    return {
        'source-omission': ('source input closure',
            lambda row: row['source_inputs'].pop(sorted(row['source_inputs'])[0])),
        'source-extra': ('source input closure',
            lambda row: row['source_inputs'].update(extra=row['binding']['source'])),
        'tool-omission': ('tool closure', lambda row: row['tools'].pop('objcopy')),
        'predecessor-omission': ('predecessor inventory',
            lambda row: row['predecessors'].pop('setup')),
        'object-path-omission': ('object path inventory',
            lambda row: row.update(object_paths=[])),
        'object-digest-mismatch': ('object digest inventory',
            lambda row: row.update(object_sha256=['0' * 64])),
        'source-digest-mismatch': ('compiled source digest',
            lambda row: row['caller'].update(source_sha256='0' * 64)),
        'source-rebound-to-gs': ('compiled source identity',
            lambda row: row['caller'].update(source=row['predecessors']['gs']['source'])),
        'predecessor-swap': ('compiled object path', swap_predecessors),
        'export-name-mismatch': ('compiled export name',
            lambda row: row['caller'].update(native_export='f0')),
        'text-digest-mismatch': ('compiled text digest',
            lambda row: row['caller'].update(native_text_sha256='0' * 64)),
        'text-extent-mismatch': ('compiled text extent',
            lambda row: row['caller'].update(native_text_bytes=row['caller']['native_text_bytes'] + 1)),
        'compile-count-mismatch': ('compile reproducibility count',
            lambda row: row['caller'].update(empty_PATH_identical_compiles=1)),
        'artifact-omission': ('artifact inventory',
            lambda row: row['artifacts'].pop('caller/compile-0.stderr')),
        'artifact-empty': ('artifact inventory', lambda row: row.update(artifacts={})),
        'artifact-extra': ('artifact inventory',
            lambda row: row['artifacts'].update(extra=row['caller']['source'])),
        'artifact-identity-mismatch': ('artifact identities',
            lambda row: row['artifacts']['caller/compile-0.stderr'].update(sha256='0' * 64)),
    }


BYTE_CASES = {
    'compile-stdout-mismatch': 'compile stdout equality',
    'compile-stderr-nonempty': 'compile stderr empty',
    'renamed-text-mismatch': 'renamed object text equality',
    'export-info-mismatch': 'object export attributes',
    'export-other-mismatch': 'object export attributes',
    'export-size-mismatch': 'renamed object symbols',
}


def relocate(value, old, new):
    if isinstance(value, dict):
        return {key: relocate(item, old, new) for key, item in value.items()}
    if isinstance(value, list):
        return [relocate(item, old, new) for item in value]
    if isinstance(value, str) and (value == old or value.startswith(old + '/')):
        return new + value[len(old):]
    return value


def byte_case(baseline, directory, name, *, write):
    directory = Path(directory).resolve()
    old = Path(baseline['output'])
    row = relocate(baseline, str(old), str(directory))
    relative = {'compile-stdout-mismatch': 'caller/compile-1.stdout',
                'compile-stderr-nonempty': 'caller/compile-0.stderr'}.get(
                    name, 'caller/syscall-start.o')
    modified = bytearray((old / relative).read_bytes())
    if name == 'compile-stdout-mismatch':
        modified[-1] ^= 1
    elif name == 'compile-stderr-nonempty':
        modified += b'unexpected compiler diagnostic\n'
    else:
        parsed = support.elf(bytes(modified))
        if name == 'renamed-text-mismatch':
            modified[parsed['sections']['.text']['offset']] ^= 1
        else:
            ordinal = next(i for i, symbol in enumerate(parsed['records'])
                           if symbol['name'] == support.EXPORT)
            symbol = parsed['records'][ordinal]
            at = parsed['sections']['.symtab']['offset'] + ordinal * 24
            if name == 'export-info-mismatch':
                modified[at + 4] = 17  # STB_GLOBAL/STT_OBJECT, not STT_FUNC.
            elif name == 'export-other-mismatch':
                modified[at + 5] = 1
            else:
                assert name == 'export-size-mismatch' and symbol['size'] > 1
                modified[at + 16:at + 24] = (symbol['size'] - 1).to_bytes(8, 'little')
    if write:
        directory.mkdir(parents=True, exist_ok=False)
    for artifact, original in support.artifact_paths(old).items():
        data = bytes(modified) if artifact == relative else original.read_bytes()
        target = directory / artifact
        if write:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        assert target.read_bytes() == data, (name, artifact)
    row['artifacts'][relative] = support.identity(directory / relative)
    if relative.endswith('/syscall-start.o'):
        row['caller']['object_sha256'] = support.sha(modified)
        row['object_sha256'] = [row['caller']['object_sha256']]
        text = support.elf(bytes(modified))['sections']['.text']['data']
        row['caller']['native_text_sha256'] = support.sha(text)
        row['caller']['native_text_bytes'] = len(text)
    return row


def require_rejection(record, reason):
    try:
        support.verify(record)
    except AssertionError as error:
        assert str(error) == reason, (reason, repr(error))
        return dict(rejected=True, exception='AssertionError', reason=reason)
    raise AssertionError('inconsistent saved record was accepted')


def verify_saved(path):
    path = Path(path).resolve()
    report = json.loads(path.read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert report['source_inputs'] == {str(source): support.identity(source)
                                      for source in support.source_paths()}
    receipt = report['component_report']
    assert support.identity(receipt['path']) == receipt
    baseline = support.verify(receipt['path'])
    expected_cases = {name: reason for name, (reason, _) in metadata_cases().items()}
    expected_cases.update(BYTE_CASES)
    assert list(report['cases']) == sorted(expected_cases)
    for name, saved in report['cases'].items():
        record = Path(saved['record']['path'])
        assert support.identity(record) == saved['record']
        if name in BYTE_CASES:
            expected = byte_case(baseline, record.parent, name, write=False)
        else:
            expected = copy.deepcopy(baseline)
            metadata_cases()[name][1](expected)
        assert json.loads(record.read_bytes()) == expected
        assert saved['result'] == require_rejection(record, expected_cases[name])
    assert report['rejected_records'] == len(expected_cases) == 23
    assert report['accepted_baselines'] == 1
    assert report['native_entries'] == report['guest_boots'] == 0
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = verify_saved(args.verify_only)
    else:
        if not args.component_report or not args.output:
            parser.error('fresh run needs --component-report and --output')
        baseline = support.verify(args.component_report)
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=False)
        report = dict(schema=SCHEMA, status='RUNNING',
            component_report=support.identity(args.component_report),
            source_inputs={str(source): support.identity(source) for source in support.source_paths()},
            cases={}, accepted_baselines=1, native_entries=0, guest_boots=0)
        try:
            for name, (reason, mutate) in metadata_cases().items():
                row = copy.deepcopy(baseline)
                mutate(row)
                record = output / (name + '.json')
                support.write_json(record, row)
                report['cases'][name] = dict(record=support.identity(record),
                    result=require_rejection(record, reason))
            for name, reason in BYTE_CASES.items():
                directory = output / name
                row = byte_case(baseline, directory, name, write=True)
                record = directory / 'report.json'
                support.write_json(record, row)
                report['cases'][name] = dict(record=support.identity(record),
                    result=require_rejection(record, reason))
            support.verify(args.component_report)
            assert support.identity(args.component_report) == report['component_report']
            report.update(status='PASS', rejected_records=len(report['cases']))
        except BaseException as error:
            report.update(status='FAIL', error=repr(error))
            raise
        finally:
            support.write_json(output / 'report.json', report)
        report = verify_saved(output / 'report.json')
    print(json.dumps(dict(status=report['status'], rejected_records=report['rejected_records'],
                          native_entries=0, guest_boots=0)))


if __name__ == '__main__':
    main()
