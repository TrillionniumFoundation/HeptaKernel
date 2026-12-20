#!/usr/bin/env python3
"""Verify this retained review bundle without native execution."""
import gzip, hashlib, json
from pathlib import Path
root=Path(__file__).resolve().parent
manifest=json.loads((root/'manifest.json').read_bytes())
for row in manifest['files']:
    data=(root/row['path']).read_bytes()
    assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'],row['path']
pub=json.loads((root/'publication.json').read_bytes())
reports={}
for name,expected in pub['original_uncompressed_artifacts'].items():
    data=gzip.decompress((root/name).read_bytes())
    assert len(data)==expected['uncompressed_bytes']
    assert hashlib.sha256(data).hexdigest()==expected['uncompressed_sha256']
    reports[name]=json.loads(data)
r=reports['root-review.json.gz']; p=reports['combined-source-preflight.json.gz']
assert len(r['selected_files_verified'])==495 and r['full_remote_file_count']==524 and r['locally_omitted_file_count']==29
assert len(r['canonical_source_checks'])==443 and r['native_source_count']==218 and r['host_union_source_count']==225
assert len(p['source_paths'])==219 and p['tree']==pub['published_tree']==pub['local_preflight_tree']
assert p['local_candidate']==pub['local_preflight_commit']
s=json.loads((root/'stack-report.json').read_bytes())
assert s['status']=='PASS' and s['complete_export_count']==s['declared_export_count']==14
assert s['required_stack_bytes']==r['required_stack_bytes']==63808 and s['fixed_stack_bytes']==r['fixed_stack_bytes']==65536
assert not s['analysis_failures'] and not s['policy_failures']
assert r['all_14_original_export_bounds_recomputed'] and r['exact_reversible_two_helper_projection']
assert r['unchanged_original_functions']==30
assert all(pub[k]==0 for k in ('additional_native_compiles','additional_native_entries','additional_guest_boots'))
assert p['runtime_qualified'] is False and p['retirement_behavior_qualified'] is False
print(json.dumps(dict(status='PASS_RETAINED_BUNDLE',files=len(manifest['files']),selected_files=495,canonical_source_comparisons=443,combined_sources=219,original_export_bounds=14,new_subjects=0,new_guests=0),sort_keys=True))
