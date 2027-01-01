#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every retained capsule member and its revision-specific source closure.

This archive check does not execute the compiler, a subject, the original-C
reference, or a guest. Native semantic replay is a separate retained result.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 evidence verification requires assertions')


def identify(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


class VerifiedArchiveStream:
    """A bounded-memory reader over ordered whole-file or split-file pins."""
    def __init__(self, rows, archive_pin):
        self.rows, self.archive_pin = rows, archive_pin
        self.index, self.file, self.part_size = 0, None, 0
        self.part_hash = None
        self.total, self.total_hash = 0, hashlib.sha256()

    def read(self, size):
        assert size >= 0
        chunks, obtained = [], 0
        while obtained < size and self.index < len(self.rows):
            path, pin = self.rows[self.index]
            if self.file is None:
                assert not path.is_symlink() and path.is_file()
                self.file = path.open('rb')
                self.part_size, self.part_hash = 0, hashlib.sha256()
            chunk = self.file.read(size - obtained)
            if chunk:
                chunks.append(chunk)
                obtained += len(chunk)
                self.part_size += len(chunk)
                self.total += len(chunk)
                self.part_hash.update(chunk)
                self.total_hash.update(chunk)
            else:
                self.file.close()
                self.file = None
                assert self.part_size == pin['bytes']
                assert self.part_hash.hexdigest() == pin['sha256']
                self.index += 1
        return b''.join(chunks)

    def finish(self):
        while self.read(1024 * 1024):
            pass
        assert self.index == len(self.rows)
        assert self.total == self.archive_pin['bytes']
        assert self.total_hash.hexdigest() == self.archive_pin['sha256']

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None


def check(manifest_path, archive_path, parts_directory=None):
    manifest = json.loads(manifest_path.read_text())
    assert manifest['schema'] == 'heptakernel.atomic32-extensions-capsule.v1'
    if archive_path.exists():
        rows = [(archive_path, manifest['archive'])]
        transport = dict(kind='whole-archive', parts=0)
    else:
        directory = parts_directory or manifest_path.parent
        rows, names = [], set()
        for pin in manifest['archive']['parts']:
            name = pin['file']
            assert Path(name).name == name and name not in names
            names.add(name)
            assert 0 < pin['bytes'] <= 4 * 1024 * 1024
            rows.append((directory / name, pin))
        assert names == {path.name for path in directory.glob('raw-evidence.tar.xz.part-*')}
        transport = dict(kind='verified-parts-streamed', parts=len(rows))
    if 'members' in manifest:
        members = manifest['members']
    else:
        pin = manifest['member_index']
        assert Path(pin['file']).name == pin['file']
        index_path = manifest_path.parent / pin['file']
        compressed = index_path.read_bytes()
        assert identify(compressed) == {key: pin[key] for key in ('bytes', 'sha256')}
        raw_index = gzip.decompress(compressed)
        assert identify(raw_index) == pin['uncompressed']
        members = json.loads(raw_index)
    expected = {row['member']: row for row in members}
    assert len(expected) == len(members) == manifest['member_count']
    saved, seen = {}, set()
    source = VerifiedArchiveStream(rows, manifest['archive'])
    try:
        with tarfile.open(fileobj=source, mode='r|xz') as archive:
            for member in archive:
                assert member.isfile() and member.name not in seen
                path = PurePosixPath(member.name)
                assert not path.is_absolute() and '..' not in path.parts
                pin = expected[member.name]
                size, digest, chunks = 0, hashlib.sha256(), []
                retain_json = member.name.endswith('.json')
                with archive.extractfile(member) as payload:
                    while chunk := payload.read(1024 * 1024):
                        size += len(chunk)
                        digest.update(chunk)
                        if retain_json:
                            chunks.append(chunk)
                assert dict(bytes=size, sha256=digest.hexdigest()) == {
                    key: pin[key] for key in ('bytes', 'sha256')}
                assert member.mode == pin['mode'] and member.size == pin['bytes']
                seen.add(member.name)
                if retain_json:
                    saved[member.name] = json.loads(b''.join(chunks))
        source.finish()
    finally:
        source.close()
    assert seen == set(expected)
    assert sum(row['bytes'] for row in expected.values()) == manifest['member_bytes']
    preserved = saved['campaign/preserved-r1-index.json']
    assert preserved['status'] == 'PASS'
    for row in preserved['members']:
        pin = expected['campaign/' + row['path']]
        assert all(pin[key] == row[key] for key in ('bytes', 'sha256', 'mode'))
    counts = {}
    for revision in ('r1', 'r2'):
        for kind in ('derived', 'conditional'):
            name = 'native-' + kind + '-' + revision
            report = saved['campaign/' + name + '/report.json']
            assert report['status'] == 'PASS' and report['native_call_counts_known'] is True
            assert report['component'] == kind
            assert report['misaligned_SIGILL_observations'] == 18
            assert report['original_C_misaligned_calls'] == report['guest_executions'] == 0
            assert report['accounting']['status'] == 'PASS'
            assert report['native_subject_calls'] == report['accounting']['returned_calls_lower_bound']['subject']
            assert report['native_reference_calls'] == report['accounting']['returned_calls_lower_bound']['reference']
            assert all(row['started'] and row['exit_code'] == 0 and not row['timed_out']
                       for row in report['commands'])
            for row in report['immutable_inputs']:
                path = PurePosixPath(row['path'])
                root = manifest['original_roots']
                if path.is_relative_to(root['repository']):
                    member = 'campaign/source-' + revision + '/' + str(path.relative_to(root['repository']))
                elif path.is_relative_to(root['campaign']):
                    member = 'campaign/' + str(path.relative_to(root['campaign']))
                elif path.is_relative_to(root['provider']):
                    member = 'provider/' + str(path.relative_to(root['provider']))
                else:
                    assert row in manifest['system_input_identities']
                    continue
                assert all(expected[member][key] == row[key] for key in ('bytes', 'sha256'))
            replay = saved['campaign/replay-' + kind + '-' + revision + '.json']
            assert replay['status'] == 'PASS' and replay['accounting'] == report['accounting']
            for key in ('native_subject_calls', 'native_reference_calls', 'hia_compiler_invocations',
                        'c_compiler_invocations', 'guest_executions', 'subject_library_loads'):
                assert replay[key] == 0
            for key in ('bytes', 'sha256'):
                assert replay['original_report'][key] == expected['campaign/' + name + '/report.json'][key]
            counts[name] = dict(subject=report['native_subject_calls'],
                               reference=report['native_reference_calls'],
                               separate_SIGILL_observations=report['misaligned_SIGILL_observations'])
    rejected = {}
    for kind, count in (('derived', 12), ('conditional', 11)):
        report = saved['campaign/saved-controls-' + kind + '-r2/report.json']
        assert report['status'] == 'PASS' and report['original_inputs_unchanged'] is True
        assert report['rejected_mutations'] == len(report['controls']) == count
        for row in report['controls']:
            assert row['detected'] is True
            pin = expected['campaign/' + str(PurePosixPath(row['input']['path']).relative_to(
                manifest['original_roots']['campaign']))]
            assert all(pin[key] == row['input'][key] for key in ('bytes', 'sha256'))
        for key in ('native_subject_calls', 'native_reference_calls', 'hia_compiler_invocations',
                    'c_compiler_invocations', 'guest_executions', 'subject_library_loads'):
            assert report[key] == 0
        rejected[kind] = count
    return dict(schema='heptakernel.atomic32-extensions-capsule-check.v1', status='PASS',
        archive_transport=transport, checker=identify(Path(__file__).read_bytes()),
        member_count=len(seen), member_bytes=manifest['member_bytes'],
        all_member_payloads_and_modes_verified=True, original_r1_members_unchanged=True,
        revision_specific_immutable_source_closures_verified=True, observed_return_counts=counts,
        saved_mutations_rejected=rejected, new_native_subject_calls=0, new_reference_calls=0,
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0, new_guest_executions=0,
        semantic_replay_executed_by_this_archive_check=False, full_linux_acceptance='HOLD')


def main():
    directory = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=directory / 'archive-manifest.json')
    parser.add_argument('--archive', type=Path, default=directory / 'raw-evidence.tar.xz')
    parser.add_argument('--parts-directory', type=Path,
                        help='Read the exact manifest part names here when the whole archive is absent')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = check(args.manifest, args.archive, args.parts_directory)
    text = json.dumps(result, sort_keys=True, indent=2) + '\n'
    if args.output:
        with args.output.open('x') as stream:
            stream.write(text)
    print(text, end='')


if __name__ == '__main__':
    raise SystemExit(main())
