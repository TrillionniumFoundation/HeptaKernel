#!/usr/bin/env python3
"""Read every retained evidence byte; this does not execute a kernel subject."""
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent
assert __debug__

def check(raw, row):
    assert len(raw) == row['bytes'], row['path']
    assert hashlib.sha256(raw).hexdigest() == row['sha256'], row['path']

bundle = json.loads((ROOT / 'bundle-manifest.json').read_bytes())
for row in bundle['files']:
    assert Path(row['path']).name == row['path']
    check((ROOT / row['path']).read_bytes(), row)
manifest = json.loads((ROOT / 'archive-manifest.json').read_bytes())
archive = ROOT / 'complete-review.tar.gz'
check(archive.read_bytes(), manifest['archive'])
with tarfile.open(archive, 'r:gz') as saved:
    members = saved.getmembers()
    assert len(members) == len(manifest['members']) == 8
    assert all(row.isfile() for row in members)
    assert {row.name for row in members} == {row['path'] for row in manifest['members']}
    for row in manifest['members']:
        check(saved.extractfile(row['path']).read(), row)
review = json.loads((ROOT / 'independent-review.json').read_bytes())
layout = json.loads((ROOT / 'layout-report.json').read_bytes())
assert review['status'] == 'PASS_INDEPENDENT_METADATA_AND_RELOCATABLE_LAYOUT_REVIEW'
assert len(review['changed_files']) == 9
assert all(row['exact_forward_and_inverse'] for row in review['changed_files'].values())
assert len(review['original_six_source_negative_controls']) == 6
assert len(review['original_five_object_negative_controls']) == 5
assert layout['status'] == 'PASS' and layout['host_assembler_invocations'] == 2
assert review['subject_entry_calls'] == layout['subject_entry_calls'] == 0
assert review['guest_executions'] == layout['guest_executions'] == 0
assert review['runtime_qualified'] is layout['runtime_qualified'] is False
for name in ('reviewer-first-failure.json', 'local-native-failure.json'):
    assert json.loads((ROOT / name).read_bytes())['status'] == 'FAIL'
print(json.dumps(dict(status='PASS_COMPLETE_EVIDENCE_READBACK',
                     retained_files=len(bundle['files']), archive_members=8,
                     subject_entry_calls=0, guest_executions=0), sort_keys=True))
