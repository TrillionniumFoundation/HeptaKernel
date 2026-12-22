#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal existing pair evidence; execute no compiler, subject, or guest.

New files are retained losslessly by SHA256 plus mode, with every original
absolute alias recorded. Unchanged external inputs may refer to an exact member
of the separately sealed workspace-lease capsule. That dependency remains
explicit: this is not a standalone replacement for its 495 MB raw closure.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

PINS = {
    'guest': ('787d47a5eeaf04249a051f6375b70506af9e44a7275e84d00e2d2c8a8c251b1c', 4561111),
    'runtime': ('45dba28517a0dbf322f61e68b30082ca1bfd04f20cc773cfa5473d31dc135b77', 1550076),
    'native': ('f829c4d8188db8c4eac0e290d3852338cc245060d9ee36287bae2194a2329afc', 166649),
    'review': ('274e44fa68399cf3269ba606fe9b3536d696cdd0060fa67b5d3e6facff709d25', 780448),
    'lease_archive': ('2844d2f14d2b9c95284c10407d75da23f3c2fcd8e887136c43ca79556fb737fb', 29662680),
}
SKIP_DIRS = {'.git', '__pycache__', '.hepta-lock', 'tmp', 'review-transfer-r1'}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()


def identity(path):
    path = Path(path).absolute()
    st = path.lstat()
    assert stat.S_ISREG(st.st_mode), ('not regular', str(path))
    return {'path': str(path), 'bytes': st.st_size, 'sha256': digest(path),
            'mode': stat.S_IMODE(st.st_mode)}


def pinned(path, role):
    row = identity(path)
    assert (row['sha256'], row['bytes']) == PINS[role], (role, row)
    return row


def write_json(path, value):
    data = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(data)
    return data


def equal_files(left, right):
    with Path(left).open('rb') as a, Path(right).open('rb') as b:
        while True:
            x, y = a.read(1048576), b.read(1048576)
            assert x == y, ('alias bytes differ', str(left), str(right))
            if not x:
                return


def nodes(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from nodes(child)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--base', type=Path, required=True)
    ap.add_argument('--guest-report', type=Path, required=True)
    ap.add_argument('--runtime-report', type=Path, required=True)
    ap.add_argument('--pair-report', type=Path, required=True)
    ap.add_argument('--review-report', type=Path, required=True)
    ap.add_argument('--lease-capsule-dir', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--compiler-dir', type=Path, action='append', default=[])
    ap.add_argument('--job-id', action='append', default=[])
    ap.add_argument('--part-bytes', type=int, default=4 * 1024 * 1024)
    args = ap.parse_args()
    base = args.base.absolute()
    out = args.output.absolute()
    assert base.is_dir() and not out.exists()
    assert args.part_bytes > 0
    out.mkdir(parents=True)
    report_paths = {'guest': args.guest_report, 'runtime': args.runtime_report,
                    'native': args.pair_report, 'review': args.review_report}
    report_ids = {key: pinned(path, key) for key, path in report_paths.items()}
    reports = {key: json.loads(path.read_text()) for key, path in report_paths.items()}
    assert reports['review']['status'] == 'PASS'
    assert reports['review']['guest_report']['sha256'] == PINS['guest'][0]
    assert reports['review']['new_compiler_executions'] == 0
    assert reports['review']['new_guest_executions'] == 0
    assert reports['review']['new_subject_calls'] == 0
    old = args.lease_capsule_dir.absolute()
    old_archive = old / 'full-evidence.tar.xz'
    old_identity = pinned(old_archive, 'lease_archive')
    old_members = json.loads((old / 'archive-members.json').read_text())['members']
    old_by_key = {(row['sha256'], row['mode']): row for row in old_members}
    old_by_name = {row['member']: row for row in old_members}
    assert len(old_by_key) == len(old_members)
    paths, unique, groups = {}, {}, {}
    external_aliases = {}
    excluded = []

    def add(path, group, expected=None, force_own=False):
        path = Path(path).absolute()
        row = identity(path)
        if expected is not None:
            assert row['sha256'] == expected['sha256'], (str(path), 'sha256')
            expected_size = expected.get('bytes', expected.get('size'))
            if expected_size is not None:
                assert row['bytes'] == expected_size, (str(path), 'bytes')
        name = str(path)
        groups.setdefault(group, set()).add(name)
        if name in paths:
            assert all(paths[name][key] == row[key] for key in row), name
            return
        key = row['sha256'], row['mode']
        owns = path.is_relative_to(base) or force_own
        old_row = old_by_key.get(key)
        if not owns and old_row is not None:
            assert old_row['bytes'] == row['bytes']
            row.update(storage='lease-capsule', member=old_row['member'])
            external_aliases.setdefault(old_row['member'], []).append(name)
        else:
            row.update(storage='this-capsule', member='payload/%s-%o' % key)
            if key in unique:
                equal_files(path, unique[key]['path'])
            else:
                unique[key] = dict(row)
        paths[name] = row

    def tree(root, group):
        root = Path(root).absolute()
        assert root.is_dir(), str(root)
        for directory, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                             and not (Path(directory) / d).is_relative_to(out))
            for name in sorted(files):
                path = Path(directory) / name
                if path.is_relative_to(out):
                    continue
                mode = path.lstat().st_mode
                if stat.S_ISREG(mode):
                    add(path, group)
                else:
                    excluded.append({'path': str(path), 'reason': 'nonregular runtime endpoint'})

    tree(base, 'all-new-attempts-and-frozen-sources')
    add(Path(__file__), 'packager-source', force_own=True)
    for key, report in reports.items():
        add(report_paths[key], 'final-reports', expected=report_ids[key])
        for row in nodes(report):
            name, sha = row.get('path'), row.get('sha256')
            if isinstance(name, str) and name.startswith('/') and isinstance(sha, str) and len(sha) == 64:
                add(name, 'report-bound-inputs', expected=row)
    for directory in args.compiler_dir:
        tree(directory, 'original-compiler-qualification')
    for name in ('summary.json', 'inventory.json', 'archive-members.json',
                 'original-paths.json', 'archive-readback.json'):
        add(old / name, 'exact-predecessor-capsule-metadata', force_own=True)
    for job in args.job_id:
        assert job and all(ch.isalnum() or ch == '-' for ch in job)
        directory = Path('/home/qq/.local/state/hepta-runtime-mac-worker/jobs') / job
        assert directory.is_dir(), ('missing durable job', job)
        for name in ('stdout.log', 'stderr.log', 'exit.json', 'exit.witness.json'):
            add(directory / name, 'durable-job-logs')

    # Re-read every old payload member by its recorded bytes and mode. For all
    # referenced aliases, compare complete actual bytes, not only a summary hash.
    checked_old = set()
    with tarfile.open(old_archive, 'r:xz') as archive:
        for member in archive:
            if member.name not in old_by_name:
                continue
            wanted = old_by_name[member.name]
            assert member.isfile() and member.size == wanted['bytes']
            assert member.mode == wanted['mode']
            stream = archive.extractfile(member)
            aliases = [Path(name).open('rb') for name in external_aliases.get(member.name, [])]
            try:
                h = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1048576), b''):
                    h.update(chunk)
                    for alias in aliases:
                        assert alias.read(len(chunk)) == chunk, ('external alias', member.name)
                assert h.hexdigest() == wanted['sha256'], member.name
                assert all(alias.read(1) == b'' for alias in aliases)
            finally:
                stream.close()
                for alias in aliases:
                    alias.close()
            checked_old.add(member.name)
    assert checked_old == set(old_by_name)
    assert set(external_aliases) <= checked_old

    payload = sorted(unique.values(), key=lambda row: (
        Path(row['path']).suffix, Path(row['path']).name, row['bytes'], row['sha256']))
    inventory = {
        'schema': 'heptakernel.task-pair-bootstrap-capsule-inventory.v1',
        'reports': report_ids, 'required_predecessor_archive': old_identity,
        'all_original_paths': len(paths), 'new_payload_members': len(payload),
        'new_payload_bytes': sum(row['bytes'] for row in payload),
        'external_aliases': sum(len(v) for v in external_aliases.values()),
        'external_payload_members': len(external_aliases),
        'skipped_directory_names': sorted(SKIP_DIRS), 'excluded_nonregular': excluded,
        'old_full101_nested_verifier': 'additional original dependency; unchanged predecessor boundary',
        'new_compiler_calls': 0, 'new_subject_calls': 0, 'new_guest_boots': 0,
        'original_reports_rewritten': False,
    }
    members = {'schema': 'heptakernel.lossless-payload-members.v1',
               'members': [{k: row[k] for k in ('member', 'bytes', 'sha256', 'mode')} for row in payload]}
    aliases = {'schema': 'heptakernel.original-paths-with-explicit-prerequisite.v1',
               'paths': [paths[name] for name in sorted(paths)],
               'groups': {key: sorted(value) for key, value in sorted(groups.items())},
               'required_predecessor_archive': old_identity}
    metadata = {name: write_json(out / name, value) for name, value in (
        ('inventory.json', inventory), ('archive-members.json', members), ('original-paths.json', aliases))}
    archive_path = out / 'task-pair-evidence.tar.xz'
    expected_members = {row['member']: row for row in payload}
    with tarfile.open(archive_path, 'w:xz', preset=6, format=tarfile.PAX_FORMAT) as archive:
        for name, data in metadata.items():
            info = tarfile.TarInfo('metadata/' + name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            archive.addfile(info, io.BytesIO(data))
            expected_members[info.name] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                                            'mode': info.mode, 'data': data}
        for row in payload:
            info = tarfile.TarInfo(row['member'])
            info.size, info.mode, info.mtime = row['bytes'], row['mode'], 0
            with Path(row['path']).open('rb') as stream:
                archive.addfile(info, stream)
    checked = set()
    with tarfile.open(archive_path, 'r:xz') as archive:
        for member in archive:
            assert member.name in expected_members and member.name not in checked
            row = expected_members[member.name]
            assert member.isfile() and (member.size, member.mode) == (row['bytes'], row['mode'])
            original = io.BytesIO(row['data']) if 'data' in row else Path(row['path']).open('rb')
            with archive.extractfile(member) as stream, original:
                h = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1048576), b''):
                    assert original.read(len(chunk)) == chunk, member.name
                    h.update(chunk)
                assert original.read(1) == b'' and h.hexdigest() == row['sha256']
            checked.add(member.name)
    assert checked == set(expected_members)
    for row in paths.values():
        actual = identity(row['path'])
        assert all(actual[key] == row[key] for key in actual), row['path']
        if row['storage'] == 'this-capsule':
            equal_files(row['path'], unique[row['sha256'], row['mode']]['path'])
    assert pinned(old_archive, 'lease_archive') == old_identity
    archive_id = identity(archive_path)
    parts = []
    concat = hashlib.sha256()
    with archive_path.open('rb') as stream:
        for index, data in enumerate(iter(lambda: stream.read(args.part_bytes), b'')):
            path = out / ('task-pair-evidence.tar.xz.part-%03d' % index)
            with path.open('xb') as target:
                target.write(data)
            assert path.read_bytes() == data
            concat.update(data)
            parts.append(identity(path))
    assert concat.hexdigest() == archive_id['sha256']
    readback = {
        'schema': 'heptakernel.lossless-pair-capsule-readback.v1', 'status': 'PASS',
        'archive': archive_id, 'parts': parts, 'parts_concatenated_sha256': concat.hexdigest(),
        'archive_members_byte_compared': len(checked), 'archive_member_modes_checked': len(checked),
        'new_payload_members': len(payload), 'new_payload_bytes': inventory['new_payload_bytes'],
        'original_aliases_unchanged': len(paths),
        'predecessor_payload_members_reread': len(checked_old),
        'predecessor_aliases_byte_compared': inventory['external_aliases'],
        'required_predecessor_archive': old_identity,
        'new_compiler_calls': 0, 'new_subject_calls': 0, 'new_guest_boots': 0,
        'original_reports_rewritten': False, 'archive_github_delivery': 'PENDING',
    }
    write_json(out / 'archive-readback.json', readback)
    summary = json.loads((base / 'delivery-summary-r1.json').read_text())
    summary.update(independent_review=report_ids['review'], archive=archive_id,
                   archive_readback=identity(out / 'archive-readback.json'),
                   required_predecessor_archive=old_identity,
                   archive_github_delivery='PENDING')
    write_json(out / 'summary.json', summary)
    print(json.dumps({'status': 'PASS', 'archive': archive_id,
                      'members': len(checked), 'original_aliases': len(paths),
                      'raw_payload_bytes': inventory['new_payload_bytes'],
                      'external_aliases': inventory['external_aliases']}, sort_keys=True))


if __name__ == '__main__':
    main()
