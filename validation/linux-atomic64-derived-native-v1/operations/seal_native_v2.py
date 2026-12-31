#!/usr/bin/env python3
"""Seal completed raw derived-helper inputs and outputs without executing them."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import tarfile

BASE = Path('/tmp/heptakernel-a10c-linux-atomic64-derived-v1')
OUT = BASE / 'native-evidence-r2'
ROOTS = (
    'source', 'build-r1', 'build-control-inc-return-returns-old',
    'build-control-andnot-missing-complement', 'native-correct-r1',
    'native-correct-r2', 'native-inc-return-returns-old-r2',
    'native-andnot-missing-complement-r2', 'campaign-r1', 'campaign-r2',
    'pre-native-checks-r1', 'run_native_campaign_v1.py', 'run_native_campaign_v2.py',
    'run_native_campaign_v1.before-count-fix.py', 'campaign-count-fix.diff',
    'check_pre_native_v1.py', 'campaign-launch.stdout', 'campaign-launch.stderr',
    'campaign-r2-launch.stdout', 'campaign-r2-launch.stderr',
    'seal_failed_environment_v1.py', 'seal_native_v2.py',
)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                git_sha1=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())
def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
def main():
    assert json.loads((BASE / 'campaign-r2/report.json').read_text())['status'] == 'PASS'
    assert not OUT.exists()
    OUT.mkdir(exist_ok=False)
    paths = []
    for name in ROOTS:
        root = BASE / name
        assert root.exists() and not root.is_symlink()
        paths.append(root)
        if root.is_dir():
            paths.extend(sorted(root.rglob('*')))
    paths = sorted(paths, key=lambda p:p.relative_to(BASE).as_posix())
    assert len(set(paths)) == len(paths)
    records = []
    for path in paths:
        state = path.lstat()
        assert not stat.S_ISLNK(state.st_mode)
        row = dict(path=path.relative_to(BASE).as_posix(), mode=stat.S_IMODE(state.st_mode))
        if stat.S_ISDIR(state.st_mode):
            row.update(kind='directory', bytes=0)
        else:
            assert stat.S_ISREG(state.st_mode) and state.st_nlink == 1
            raw = path.read_bytes()
            row.update(kind='file', bytes=len(raw), sha256=sha(raw),
                git_sha1=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())
        records.append(row)
    archive = OUT / 'native-r2.tar.xz'
    with tarfile.open(archive, 'x:xz', format=tarfile.PAX_FORMAT, preset=6) as tar:
        for path in paths:
            tar.add(path, arcname=path.relative_to(BASE).as_posix(), recursive=False)
    archive_before = identity(archive)
    with tarfile.open(archive, 'r:xz') as tar:
        members = tar.getmembers()
        assert len(members) == len(records)
        assert [m.name for m in members] == [r['path'] for r in records]
        for member, row in zip(members, records):
            assert member.mode == row['mode']
            current = BASE / row['path']
            assert stat.S_IMODE(current.lstat().st_mode) == row['mode']
            if row['kind'] == 'directory':
                assert member.isdir() and current.is_dir()
            else:
                assert member.isfile() and member.size == row['bytes']
                raw = tar.extractfile(member).read()
                assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
                assert raw == current.read_bytes()
    assert identity(archive) == archive_before
    index = dict(schema='heptakernel.linux-atomic64-derived-native-capsule-index.v1',
        original_root=str(BASE), roots=list(ROOTS), archive=archive_before, members=records)
    index_path = OUT / 'index.json'
    save(index_path, index)
    report = dict(schema='heptakernel.linux-atomic64-derived-native-capsule-seal.v1',
        status='PASS', archive=archive_before, index=identity(index_path),
        members=len(records), files=sum(r['kind']=='file' for r in records),
        payload_bytes=sum(r['bytes'] for r in records),
        all_archive_members_byte_and_mode_read_back=True,
        original_input_output_bytes_unchanged=True,
        campaign_report=identity(BASE/'campaign-r2/report.json'),
        native_calls=0, hia_compiler_invocations=0, c_compiler_invocations=0,
        guest_executions=0)
    save(OUT/'report.json',report)
    print(json.dumps(report,sort_keys=True))
if __name__ == '__main__':
    main()
