#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read and verify every retained bootstrap artifact without execution."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Archive verification requires assertions')
root = Path(__file__).resolve().parent
report = json.loads((root/'report.json').read_bytes())
manifest = json.loads((root/'artifact-manifest.json').read_bytes())
archive = root/report['archive']['file']
raw = archive.read_bytes()
assert len(raw) == report['archive']['bytes']
assert hashlib.sha256(raw).hexdigest() == report['archive']['sha256']
with tarfile.open(archive, 'r:gz') as retained:
    members = retained.getmembers()
    assert len(members) == len({row.name for row in members}) == len(manifest) == report['archive']['files']
    assert {row.name for row in members} == set(manifest)
    for row in members:
        assert row.isfile() and not Path(row.name).is_absolute() and '..' not in Path(row.name).parts
        data = retained.extractfile(row).read()
        assert manifest[row.name] == dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    qualification = json.loads(retained.extractfile(report['qualification_report']).read())
    assert qualification['status'] == report['status'] == 'PASS'
    assert qualification['assembly'] == report['assembly']
    assert qualification['complete_frozen_source_bytes_rechecked'] is True
    assert qualification['assembled_source_hashes_match_derivation'] is True
    assert len(qualification['source_inputs']) == report['source_inputs'] == 13
    for name, identity in qualification['source_inputs'].items():
        assert manifest['qualification/inputs/'+name] == {key:identity[key] for key in ('bytes', 'sha256')}
    for name, identity in qualification['objects'].items():
        assert manifest['qualification/'+name+'.o'] == {key:identity[key] for key in ('bytes', 'sha256')}
    for command in qualification['commands']:
        assert command['returncode'] == 0
        for field in ('source', 'stdout', 'stderr'):
            identity = command[field]
            assert manifest['qualification/'+Path(identity['path']).name] == {key:identity[key] for key in ('bytes', 'sha256')}
    assert manifest['qualification/original.S']['sha256'] == qualification['derivation']['original_sha256']
    assert manifest['qualification/candidate.S']['sha256'] == qualification['derivation']['derived_sha256']
    assert len(qualification['controls']) == qualification['rejected_controls'] == report['rejected_controls'] == 7
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in qualification['controls'])
    for field in ('native_executions', 'guest_executions', 'changed_image_executions'):
        assert qualification[field] == report[field] == 0
    assert qualification['runtime_qualified'] is report['runtime_qualified'] is False
print(json.dumps(dict(status='PASS', verified_files=len(manifest), artifact_executions=0), sort_keys=True))
