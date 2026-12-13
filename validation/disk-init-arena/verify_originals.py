#!/usr/bin/env python3
"""Verify the complete arena capsule without executing native code or a guest."""
from __future__ import annotations
import argparse, gzip, hashlib, json, tarfile
from pathlib import Path

if __import__('sys').flags.optimize or not __debug__:
    raise SystemExit('Capsule verification requires assertions')

def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''): value.update(block)
    return value.hexdigest()

class Parts:
    def __init__(self, paths):
        self.paths = iter(paths); self.current = None
    def read(self, size):
        assert size >= 0
        chunks = []; left = size
        while left:
            if self.current is None:
                try: self.current = next(self.paths).open('rb')
                except StopIteration: break
            chunk = self.current.read(left)
            if not chunk:
                self.current.close(); self.current = None; continue
            chunks.append(chunk); left -= len(chunk)
        return b''.join(chunks)
    def close(self):
        if self.current is not None: self.current.close()

def verify(directory, check_current_sources=False, summary=None):
    directory = Path(directory).resolve()
    summary = summary or json.loads((directory / 'report.json').read_bytes())
    assert summary['status'] == 'PASS' and summary['full_linux_acceptance'] == 'HOLD'
    index_path = directory / summary['index']['file']
    assert index_path.stat().st_size == summary['index']['bytes']
    assert digest(index_path) == summary['index']['sha256']
    indexed = json.loads(gzip.decompress(index_path.read_bytes()))
    expected = {row['archive_path']: row for row in indexed}
    assert len(expected) == len(indexed) == summary['archived_files']
    assert sum(row['bytes'] for row in indexed) == summary['original_bytes']
    originals = {}
    for row in indexed:
        old = originals.setdefault(row['path'], row)
        assert (old['bytes'], old['sha256']) == (row['bytes'], row['sha256'])
    paths = []; joined = hashlib.sha256(); total = 0
    for number, part in enumerate(summary['archive']['parts'], 1):
        assert part['file'] == f'originals.tar.xz.part-{number:03d}'
        path = directory / part['file']; local = hashlib.sha256(); count = 0
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                local.update(block); joined.update(block); count += len(block)
        assert (count, local.hexdigest()) == (part['bytes'], part['sha256'])
        total += count; paths.append(path)
    assert (total, joined.hexdigest()) == (summary['archive']['bytes'], summary['archive']['sha256'])
    reports = {row['archive_report']: name for name, row in summary['campaigns'].items()}
    wanted = set(reports) | {'runtime-r4/report.json', 'evidence/arena-feature-changes.json',
                             'evidence/arena-native-preservation.json'}
    captured = {}; seen = set(); source = Parts(paths)
    try:
        with tarfile.open(fileobj=source, mode='r|xz') as archive:
            for member in archive:
                assert member.isfile() and member.name in expected and member.name not in seen
                row = expected[member.name]; assert member.size == row['bytes']
                content = archive.extractfile(member); value = hashlib.sha256(); count = 0
                chunks = [] if member.name in wanted else None
                for block in iter(lambda: content.read(1024 * 1024), b''):
                    value.update(block); count += len(block)
                    if chunks is not None: chunks.append(block)
                assert (count, value.hexdigest()) == (row['bytes'], row['sha256']), member.name
                if chunks is not None: captured[member.name] = json.loads(b''.join(chunks))
                seen.add(member.name)
    finally: source.close()
    assert seen == set(expected)
    runtime = captured['runtime-r4/report.json']
    assert expected['runtime-r4/report.json']['sha256'] == summary['runtime_report_sha256']
    assert runtime['status'] == 'BUILT' and runtime['runtime_qualified'] is False
    assert runtime['executable']['image'] == summary['image']
    assert runtime['native']['linked_object_count'] == summary['native_object_count'] == 77
    assert len(runtime['source_inputs']) == summary['runtime_source_inputs'] == 322
    assert runtime['physical_binding']['symbols']['__kernel_end'] == summary['kernel_end'] == 0x4ce000
    assert runtime['resource_layout']['profile'] == 'disk-init-arena-v1'
    assert runtime['resource_layout']['geometry']['kernel_end_maximum'] == 0x5df000
    assert runtime['boot_stack_proof']['status'] == 'PASS'
    assert runtime['boot_stack_proof']['maximum_stack_bytes'] == 20032
    assert runtime['boot_stack_proof']['required_stack_bytes'] == 64192
    assert runtime['boot_stack_proof']['candidate_only'] is False

    def bound(row):
        recorded = originals[row['path']]
        assert (recorded['bytes'], recorded['sha256']) == (row['bytes'], row['sha256'])
    for key in ('image', 'linked'): bound(runtime['executable'][key])
    for path, sha in zip(runtime['native']['object_paths'], runtime['native']['object_sha256'], strict=True):
        assert originals[path]['sha256'] == sha
    for name, row in runtime['source_inputs'].items():
        bound(row); assert expected['source-final/' + name]['sha256'] == row['sha256']
    for archive_name, name in reports.items():
        report = captured[archive_name]; published = summary['campaigns'][name]
        assert report['status'] == published['status'] == 'PASS'
        assert expected[archive_name]['sha256'] == published['report_sha256']
        for key, value in published['counts'].items(): assert report[key] == value, (name, key)
        if name in summary['default_guest_campaigns'] or name == 'entry-boundaries-r4':
            assert report['runtime_report']['sha256'] == summary['runtime_report_sha256']
            assert report['runtime_image'] == summary['image']
            assert all(item['status'] == 'PASS' for item in report['results'])
        for key, row in report.get('source_inputs', {}).items():
            if isinstance(row, dict) and {'path', 'bytes', 'sha256'} <= row.keys(): bound(row)
            elif isinstance(row, str): assert expected['source-final/' + key]['sha256'] == row
    guests = summary['default_guest_campaigns']
    assert sum(captured[summary['campaigns'][n]['archive_report']]['boots'] for n in guests) == 54
    assert sum(captured[summary['campaigns'][n]['archive_report']]['actual_syscalls'] for n in guests) == 1844
    assert sum(captured[summary['campaigns'][n]['archive_report']]['completed_returns'] for n in guests) == 1844
    assert captured['entry-boundaries-r4/report.json']['native_calls'] == 196
    preservation = captured['evidence/arena-native-preservation.json']
    assert preservation['status'] == 'PASS' and preservation['unchanged_complete_objects'] == 61
    assert preservation['unchanged_complete_object_bytes'] == 1831696 and preservation['changed_objects'] == 16
    for row in preservation['objects']: bound(row['before']); bound(row['after'])
    features = captured['evidence/arena-feature-changes.json']
    assert features['reviewed_parent'] == summary['reviewed_parent']
    assert len(features['files']) == summary['source_file_count'] == 79
    for row in features['files']:
        assert expected['source-final/' + row['path']]['sha256'] == row['sha256']
        if row['before'] is not None:
            assert expected['source-predecessor/' + row['path']]['sha256'] == row['before']['sha256']
    if check_current_sources:
        repository = directory.parents[1]
        checks = {row['path']: row['sha256'] for row in features['files']}
        checks.update({name: row['sha256'] for name, row in runtime['source_inputs'].items()})
        for name, value in checks.items(): assert digest(repository / name) == value, name
    return dict(status='VERIFIED', archived_files=len(seen), original_bytes=summary['original_bytes'],
                default_image_boots=54, completed_returns=1844, entry_fixture_boots=4,
                entry_native_calls=196, current_sources_checked=check_current_sources,
                native_or_guest_executions=0, full_linux_acceptance='HOLD')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-current-sources', action='store_true')
    args = parser.parse_args()
    print(json.dumps(verify(Path(__file__).resolve().parent, args.check_current_sources), sort_keys=True))
