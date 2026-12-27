#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stream-verify retained user-boot and boot-memory evidence without execution."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Archive verification requires assertions')

ROOT = Path(__file__).resolve().parents[1]


def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path.relative_to(ROOT)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def check(kind):
    directory = ROOT / ('validation/runtime102-'+kind+'-20261227')
    compact_path = directory/'remote-compact.json'
    compact = json.loads(compact_path.read_bytes())
    expected = compact['raw_archive']
    archive = directory/'raw'/Path(expected['archive']['path']).name
    receipt = identity(archive)
    assert (receipt['bytes'], receipt['sha256']) == (expected['archive']['bytes'], expected['archive']['sha256'])
    sources = json.loads((directory/'source-manifest.json').read_bytes())['files']
    selected_sources = {}
    for name, row in sources.items():
        local = identity(ROOT/name)
        assert (local['bytes'], local['sha256']) == (row['bytes'], row['sha256'])
    # The packaging order is not part of the archive contract. Read the
    # manifest in a separate streaming pass, then check the complete stream.
    manifests = []
    with tarfile.open(archive, 'r|xz') as stream:
        for member in stream:
            if member.name == 'manifest.json':
                assert member.isfile()
                manifests.append(stream.extractfile(member).read())
    assert len(manifests) == 1
    manifest_raw = manifests[0]; manifest = json.loads(manifest_raw)
    manifest_receipt = dict(bytes=len(manifest_raw), sha256=hashlib.sha256(manifest_raw).hexdigest(), mode=0o600)
    assert (manifest_receipt['bytes'], manifest_receipt['sha256']) == (expected['manifest']['bytes'], expected['manifest']['sha256'])
    seen = set(); raw_bytes = 0
    verified_paths = {}
    with tarfile.open(archive, 'r|xz') as stream:
        for member in stream:
            name = PurePosixPath(member.name)
            assert member.isfile() and member.name not in seen
            assert not name.is_absolute() and '..' not in name.parts and str(name) == member.name
            seen.add(member.name)
            raw = stream.extractfile(member).read(); raw_bytes += len(raw)
            digest = hashlib.sha256(raw).hexdigest()
            if member.name == 'manifest.json':
                assert raw == manifest_raw and member.mode == manifest_receipt['mode']
                continue
            row = manifest['members'][member.name]
            assert (len(raw), digest, member.mode) == (row['bytes'], row['sha256'], row['mode'])
            verified_paths.setdefault(row['path'], []).append(dict(member=member.name, bytes=len(raw), sha256=digest))
            for relative, source in sources.items():
                if row['path'].endswith('/'+relative) and digest == source['sha256']:
                    assert raw == (ROOT/relative).read_bytes()
                    selected_sources.setdefault(relative, []).append(member.name)
    assert seen == set(manifest['members']) | {'manifest.json'}
    assert len(seen) == expected['archive_members'] and raw_bytes == expected['all_archive_member_bytes']
    assert set(selected_sources) == set(sources)
    assert len(manifest['members']) == manifest['original_member_count'] == expected['original_member_count']
    assert sum(row['bytes'] for row in manifest['members'].values()) == manifest['original_member_bytes'] == expected['original_member_bytes']
    required = [compact['independent_replay']['execution'][key] for key in ('stdout','stderr')]
    required += [expected[key] for key in ('producer_report','original_report','qualification_report') if key in expected]
    for row in required:
        matches = verified_paths.get(row['path'], [])
        assert matches and all((v['bytes'], v['sha256']) == (row['bytes'],row['sha256']) for v in matches)
    assert compact['status'] == compact['independent_replay']['result']['status'] == 'PASS'
    assert compact['full_linux_acceptance'] == 'HOLD' and compact['runtime_qualified'] is False
    result = dict(schema='heptakernel.runtime102-boot-archive-root-verification.v1', status='PASS',
        archive=receipt, remote_compact=identity(compact_path), verifier=identity(Path(__file__).resolve()),
        manifest=manifest_receipt, archive_members=len(seen), archive_payload_bytes=raw_bytes,
        all_members_regular_unique_safe=True, every_member_size_mode_sha256_checked=True,
        complete_executing_sources_byte_identical=selected_sources,
        original_reports_and_fresh_replay_logs_present=True, sources_and_reports_changed=False,
        new_native_calls=0, new_guest_executions=0, new_hia_compiler_executions=0,
        external_dependencies_remain_external=True, full_linux_acceptance='HOLD')
    (directory/'root-archive-verification.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return dict(kind=kind, archive=receipt, members=len(seen), payload_bytes=raw_bytes, status='PASS')


if __name__ == '__main__':
    print(json.dumps([check(kind) for kind in ('user-boot','boot-memory')], sort_keys=True))
