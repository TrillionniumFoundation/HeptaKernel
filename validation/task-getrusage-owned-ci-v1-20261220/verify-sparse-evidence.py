#!/usr/bin/env python3
"""Read every sparse bootstrap byte from the delta and its retained base archive."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence verification requires Python assertions')


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and '..' not in path.parts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, default=Path(__file__).resolve().parent.parent / 'task-getrusage-owned-ai395-20261220/evidence.tar.xz')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    delta = here / 'sparse-cold-evidence-delta.tar.xz'
    receipt = json.loads((here / 'sparse-cold-archive-receipt.json').read_bytes())
    delta_bytes = delta.read_bytes()
    assert len(delta_bytes) == receipt['bytes'] == 183544
    assert digest(delta_bytes) == receipt['sha256'] == '205d47fac7b6d9f527795e02a398a185ea5c6938aad14c31f248b947491b4aa4'
    assert digest(args.base.read_bytes()) == '0f30a3a0485a593df00016f945a137329231b6d9f5ba89777e93217f2e94af49'
    with tarfile.open(delta, 'r:xz') as archive:
        manifest_data = archive.extractfile('MANIFEST.json').read()
    assert len(manifest_data) == receipt['manifest_bytes'] == 912773
    assert digest(manifest_data) == receipt['manifest_sha256'] == '7fe2cf4ad4b1bf84e55f5ff3099e28d59d8bb371cee65efe644a58265b2c4b57'
    manifest = json.loads(manifest_data)
    assert manifest['schema'] == 'heptakernel.sparse-cold-bootstrap-delta.v1'
    assert manifest['base_archive_sha256'] == digest(args.base.read_bytes())
    rows = manifest['files']
    assert len(rows) == manifest['file_count'] == receipt['total_files'] == 3237
    assert all(safe(name) for name in rows)
    expected = {'base_archive': {}, 'delta_archive': {}}
    for path, row in rows.items():
        origin = row['origin']
        key = 'base_member' if origin == 'base_archive' else 'delta_member'
        assert origin in expected and safe(row[key])
        assert row[key] not in expected[origin]
        expected[origin][row[key]] = (path, row)
    assert len(expected['base_archive']) == receipt['reused_files'] == 3116
    assert len(expected['delta_archive']) == receipt['embedded_files'] == 121
    checked = set()
    completion = None
    source_audits = {}
    command_results = {}
    base_manifest = None
    for origin, filename in [('base_archive', args.base), ('delta_archive', delta)]:
        found = set()
        names = set()
        with tarfile.open(filename, 'r|xz') as archive:
            for member in archive:
                assert safe(member.name) and member.isfile()
                assert member.name not in names
                names.add(member.name)
                if member.name == 'MANIFEST.json':
                    data = archive.extractfile(member).read()
                    if origin == 'base_archive':
                        assert digest(data) == manifest['base_manifest_sha256']
                        base_manifest = json.loads(data)
                    else:
                        assert data == manifest_data and member.mode == 0o644
                    continue
                if member.name not in expected[origin]:
                    assert origin == 'base_archive'
                    continue
                path, row = expected[origin][member.name]
                data = archive.extractfile(member).read()
                assert len(data) == row['bytes'] and digest(data) == row['sha256']
                assert member.mode == row['mode']
                found.add(member.name)
                assert path not in checked
                checked.add(path)
                if path == 'completion.json':
                    completion = json.loads(data)
                if path in ['sparse-core-source-inputs.json', 'sparse-kernel-source-inputs.json']:
                    source_audits[path] = json.loads(data)
                if path.startswith('bootstrap-') and path.endswith('.json') and '/' not in path:
                    command_results[path] = json.loads(data)
        assert found == set(expected[origin])
        if origin == 'delta_archive':
            assert names == found | {'MANIFEST.json'}
    assert checked == set(rows)
    assert base_manifest is not None
    for _, row in expected['base_archive'].values():
        old = base_manifest['files'][row['base_member']]
        assert all(row[key] == old[key] for key in ['bytes', 'sha256', 'mode'])
    assert completion['status'] == 'PASS_SPARSE_COLD_BOOTSTRAPS'
    assert completion['native_kernel_subject_calls'] == completion['guest_executions'] == 0
    assert completion['not_a_github_actions_run'] is True
    assert len(command_results) == 6 and all(row['exit_code'] == 0 for row in command_results.values())
    assert source_audits['sparse-core-source-inputs.json']['commit'] == 'f33d8da316de8fdf27b504371f1a5310997ff548'
    assert source_audits['sparse-kernel-source-inputs.json']['commit'] == '565ee9bb13c06e6aaf748611747617379b76c4c2'
    assert all(len(row['files']) == 729 for row in source_audits.values())
    result = {
        'schema': 'heptakernel.sparse-cold-bootstrap-local-readback.v1',
        'status': 'PASS_ALL_RECONSTRUCTED_BYTES',
        'base_archive_sha256': manifest['base_archive_sha256'],
        'delta_archive_sha256': receipt['sha256'],
        'manifest_sha256': digest(manifest_data),
        'total_files': len(checked),
        'total_payload_bytes': sum(row['bytes'] for row in rows.values()),
        'reused_file_count': 3116,
        'embedded_file_count': 121,
        'source_inputs_per_upstream': 729,
        'cold_bootstrap_exit_codes': {name: row['exit_code'] for name, row in command_results.items()},
        'kernel_subject_calls_added': 0,
        'guest_executions_added': 0,
        'not_a_github_actions_run': True,
        'full_linux_acceptance': 'HOLD',
    }
    assert result['total_payload_bytes'] == receipt['total_payload_bytes'] == 100698405
    encoded = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
