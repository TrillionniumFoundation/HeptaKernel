#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve source/layout review evidence without adding execution credit."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
RESULTS = Path('/dev/shm/heptakernel-runtime102-review-results-2d97')
SOURCE = ROOT / 'build/current-retirement-source-2d97'
LAYOUT = ROOT / 'build/current-workspace-layout-2d97'
SOURCE_COMMIT = 'd9113123ccfdf4034b8392a132807c65fa33821b'
SOURCE_TREE = 'a1f26355e18b40cafa0a54c97ff2f18203083896'
REMOTE_SOURCE_COMMIT = '7eeefd262c7bc170dfd03eb249435385696f8ed0'


def main():
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT).decode().strip() == SOURCE_COMMIT
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT).decode().strip() == SOURCE_TREE
    successful = ['accounting-unit', 'accounting-source', 'wait4-v1-providers',
                  'retirement-source-r2', 'workspace-layout-r2',
                  'retirement-saved', 'workspace-layout-saved']
    for name in successful:
        assert json.loads((RESULTS / (name + '.json')).read_bytes())['exit_code'] == 0
    source = json.loads((SOURCE / 'source-readback.json').read_bytes())
    layout = json.loads((LAYOUT / 'qualification.json').read_bytes())
    assert source['status'] == 'PASS_CURRENT_RETIREMENT_SOURCE'
    assert layout['status'] == 'PASS_SELECTED_RELATIVE_LAYOUT'
    assert source['source_commit'] == layout['source_commit'] == SOURCE_COMMIT
    assert source['runtime_qualified'] is layout['runtime_qualified'] is False
    assert layout['host_assembler_invocations'] == 4
    assert layout['hia_compiler_invocations'] == layout['native_subject_entries'] == layout['guest_executions'] == 0
    files = sorted({p for directory in (RESULTS, SOURCE, LAYOUT)
                    for p in directory.rglob('*') if p.is_file()} | {Path(__file__).resolve()})
    assert all(not p.is_symlink() for p in files)
    members = []
    for path in files:
        raw = path.read_bytes()
        members.append(dict(original_path=str(path), archive_path='original' + str(path),
                            bytes=len(raw), sha256=digest(raw)))
    manifest = dict(schema='heptakernel.getrusage-runtime102-source-review-archive.v1',
                    observed_source_commit=SOURCE_COMMIT, remote_source_commit=REMOTE_SOURCE_COMMIT,
                    identical_source_tree=SOURCE_TREE, successful_commands=successful,
                    retained_failed_invocations=['retirement-source', 'workspace-layout'],
                    failed_invocation_reason='Output outside required repository build directory; fresh reruns used valid paths.',
                    historical_accounting_entries_retained=532, historical_entries_are_not_new_execution_credit=True,
                    new_host_assembler_invocations=4, new_hia_compiler_invocations=0,
                    new_native_subject_entries=0, new_linux_calls=0, new_guest_executions=0,
                    runtime_qualified=False, full_linux_acceptance='HOLD',
                    source_checkout_and_host_toolchain_are_replay_prerequisites=True,
                    saved_verifiers_require_original_absolute_paths_and_source_commit=True,
                    files=members, file_count=len(members),
                    uncompressed_file_bytes=sum(row['bytes'] for row in members))
    manifest_raw = encoded(manifest)
    archive = OUT / 'evidence.tar.xz'
    assert not archive.exists()
    with tarfile.open(archive, 'w:xz', preset=6, format=tarfile.PAX_FORMAT) as handle:
        for row in members:
            raw = Path(row['original_path']).read_bytes()
            assert len(raw) == row['bytes'] and digest(raw) == row['sha256']
            item = tarfile.TarInfo(row['archive_path'])
            item.size, item.mode, item.mtime = len(raw), 0o644, 0
            handle.addfile(item, io.BytesIO(raw))
        item = tarfile.TarInfo('manifest.json')
        item.size, item.mode, item.mtime = len(manifest_raw), 0o644, 0
        handle.addfile(item, io.BytesIO(manifest_raw))
    expected = {row['archive_path']: row for row in members}
    with tarfile.open(archive, 'r:xz') as handle:
        actual = handle.getmembers()
        assert len(actual) == len(expected) + 1 and len({item.name for item in actual}) == len(actual)
        for item in actual:
            assert item.isfile()
            raw = handle.extractfile(item).read()
            if item.name == 'manifest.json':
                assert raw == manifest_raw
            else:
                row = expected[item.name]
                assert len(raw) == row['bytes'] and digest(raw) == row['sha256']
    (OUT / 'manifest.json').write_bytes(manifest_raw)
    raw = archive.read_bytes()
    receipt = dict(schema='heptakernel.getrusage-runtime102-source-review-receipt.v1', status='PASS',
                   archive=dict(path=archive.name, bytes=len(raw), sha256=digest(raw)),
                   manifest=dict(path='manifest.json', bytes=len(manifest_raw), sha256=digest(manifest_raw)),
                   all_archive_members_read_back=True, verified_original_files=len(members),
                   packaging_native_calls=0, packaging_linux_calls=0, packaging_guest_executions=0,
                   runtime_qualified=False, full_linux_acceptance='HOLD')
    (OUT / 'archive-receipt.json').write_bytes(encoded(receipt))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
