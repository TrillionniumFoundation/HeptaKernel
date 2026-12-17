#!/usr/bin/env python3
"""Retain complete original Analyzer outputs with their immutable input recipe."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import tarfile

TASK = Path('/workspace/scratch/8180d1087e74/stack-local-work')
BASE = TASK.parent

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

sources = {
    'original-output/report.json': TASK / 'actual-analysis/report.json',
    'original-output/decoded-instructions.jsonl': TASK / 'actual-analysis/decoded-instructions.jsonl',
    'observations/input-restoration.json': TASK / 'input-restoration.json',
    'observations/root-saved-data-observation.json': TASK / 'root-saved-data-observation.json',
    'provenance/original-input-table.json': TASK / 'sources/original-input-table.json',
    'provenance/stack-connection-config.json': BASE / 'stack-work/config.json',
    'provenance/prior-complete-inspector-custody.json': TASK / 'sources/root-original-data-custody.json',
}
for name in ('start.json', 'result.json', 'stdout', 'stderr'):
    sources['invocation/' + name] = TASK / 'local-invocation' / name
for name in ('restore_exact_inputs.py', 'run_original_once.py', 'review_saved_result.py'):
    sources['method/' + name] = TASK / name
for name in ('independent-image-review.json', 'original-views-stack-helper.py', 'original-Analyzer.py',
             'original-stack-policy.json', 'original-stack-bound.py'):
    sources['original-source/' + name] = TASK / 'inputs/original-inputs' / name
for name in ('reader-before-ELF-type-correction.py.txt', 'failure.json'):
    sources['review-corrections/' + name] = TASK / 'review-correction-1' / name
assert len(sources) == 21 and len(sources) <= 96
payload = {}
for name, path in sorted(sources.items()):
    assert path.is_file() and not path.is_symlink()
    raw = path.read_bytes()
    assert len(raw) <= 67108864
    payload[name] = raw
buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
    for name, raw in payload.items():
        row = tarfile.TarInfo(name)
        row.size, row.mode, row.mtime = len(raw), 0o600, 0
        row.uid = row.gid = 0
        row.uname = row.gname = ''
        archive.addfile(row, io.BytesIO(raw))
tar_raw = buffer.getvalue()
packed = gzip.compress(tar_raw, compresslevel=9, mtime=0)
assert gzip.decompress(packed) == tar_raw
with tarfile.open(fileobj=io.BytesIO(tar_raw), mode='r:') as archive:
    members = archive.getmembers()
    assert len(members) == len(payload)
    for member in members:
        assert member.isfile() and member.mode == 0o600 and not member.pax_headers
        assert archive.extractfile(member).read() == payload[member.name]
    end = max(m.offset_data + ((m.size + 511) // 512) * 512 for m in members)
    assert len(tar_raw) - end >= 1024 and not any(tar_raw[end:])
for name, path in sources.items():
    assert path.read_bytes() == payload[name]
manifest = {'schema': 'heptakernel.original98-local-stack-complete-output-archive.v1',
    'archive': identity(packed), 'decompressed': identity(tar_raw),
    'members': {name: {**identity(raw), 'mode': 0o600} for name, raw in payload.items()},
    'member_count': len(payload), 'raw_member_bytes': sum(map(len, payload.values())),
    'complete_original_report_and_decoded_transcript': True,
    'complete_local_invocation_streams_and_failure_correction': True,
    'all126_original_input_reconstruction': {
       'complete_recipe': 'provenance/stack-connection-config.json',
       'complete126_identities': 'observations/input-restoration.json',
       'five_exact_review_inputs': 'original-source/',
       'original_inspector_gzip_git_blob': '4fc603d5518330435c5f726e4fa4e14f8bfd6090',
       'three_graph_canonical_base64_git_blobs': ['301881b18aabba25d76e7d40e1bc6309a746398e',
          '5cd5991820a77ed1a0c0ecdbfc4bf5a31f9b8129', '1ede73aae06c3e36fa0ed00799d23f357a89a33f']},
    'packaging_executes_Analyzer_or_subject': False}
destination = TASK / 'complete-output-evidence.tar.gz'
with destination.open('xb') as f:
    f.write(packed)
manifest_raw = json.dumps(manifest, sort_keys=True, indent=2).encode() + b'\n'
with (TASK / 'complete-output-manifest.json').open('xb') as f:
    f.write(manifest_raw)
roots = [TASK, BASE / 'inspector-work',
         Path('/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection')]
physical = []
for root in roots:
    files = [p for p in root.rglob('*') if p.is_file()]
    assert not any(p.is_symlink() for p in root.rglob('*'))
    physical.append({'root': str(root), 'files': len(files), 'bytes': sum(p.stat().st_size for p in files)})
assert sum(r['bytes'] for r in physical) < 134217728
budget = {'schema': 'heptakernel.original98-local-retained-evidence-byte-count.v1',
          'roots': physical, 'payload_bytes_before_this_receipt': sum(r['bytes'] for r in physical),
          'cap_bytes': 134217728, 'original_partials_deleted_to_fit': False,
          'same_as_GitHub_collector_environment_or_budget_scope': False}
with (TASK / 'local-physical-budget.json').open('xb') as f:
    f.write(json.dumps(budget, sort_keys=True, indent=2).encode() + b'\n')
print(json.dumps({'archive': identity(packed), 'manifest': identity(manifest_raw),
                  'members': len(payload), 'physical': budget}, sort_keys=True))
