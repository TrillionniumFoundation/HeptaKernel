#!/usr/bin/env python3
"""Reassemble and read every evidence member, without loading or calling HIA code."""
import hashlib
import io
import json
import tarfile
from pathlib import Path, PurePosixPath

if not __debug__:
    raise SystemExit('Assertions required')
root=Path(__file__).resolve().parent
manifest=json.loads((root/'archive-manifest.json').read_bytes())
summary=json.loads((root/'summary.json').read_bytes())
source=json.loads((root/'source-candidate-binding.json').read_bytes())
assert manifest['source_candidate']==summary['source_candidate']==source['candidate']=='db659e48db5a2c0fa58dda8a3274f36ee6c999fb'
parts=[];offset=0
for number,row in enumerate(manifest['parts']):
    assert row['file']==f'complete-evidence.tar.gz.part{number:03d}'
    assert row['offset']==offset and 0<row['bytes']<=512*1024
    raw=(root/row['file']).read_bytes()
    assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    parts.append(raw);offset+=len(raw)
raw=b''.join(parts)
assert len(raw)==manifest['archive']['bytes']==5180819
assert hashlib.sha256(raw).hexdigest()==manifest['archive']['sha256']=='94ceed0337a633b967e7dba3e5c2e75e46b5241cbd585f32283f65f21b299f15'
seen=set();records={}
wanted={
    'execution/accounting-local-cpu-host-r1/report.json',
    'execution/accounting-local-snapshot-host-r2/report.json',
    'execution/accounting-local-cpu-host-r1/counters.json',
    'execution/accounting-local-snapshot-host-r2/counters.json',
    'execution/accounting-local-runner-r1/report.json',
    'execution/accounting-local-runner-r2/report.json',
}
source_count=0
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz')as archive:
    for entry in archive:
        path=PurePosixPath(entry.name)
        assert entry.isfile()and not path.is_absolute()and '..'not in path.parts
        assert entry.name in manifest['members']and entry.name not in seen
        expected=manifest['members'][entry.name]
        assert entry.size==expected['bytes']and entry.size<=16*1024*1024
        payload=archive.extractfile(entry).read()
        assert len(payload)==expected['bytes']and hashlib.sha256(payload).hexdigest()==expected['sha256']
        seen.add(entry.name)
        if entry.name in wanted:records[entry.name]=json.loads(payload)
        if entry.name.startswith('sources/current/'):
            name=entry.name[len('sources/current/'):];row=source['files'][name]
            assert (len(payload),hashlib.sha256(payload).hexdigest())==(row['bytes'],row['sha256'])
            assert hashlib.sha1(b'blob '+str(len(payload)).encode()+b'\0'+payload).hexdigest()==row['git_blob']
            source_count+=1
assert seen==set(manifest['members'])and len(seen)==manifest['complete_member_count']==1349
assert source_count==len(source['files'])==94
assert set(records)==wanted
for name,count in [('cpu-host-r1',323),('snapshot-host-r2',209)]:
    report=records['execution/accounting-local-'+name+'/report.json']
    counters=records['execution/accounting-local-'+name+'/counters.json']
    assert report['status']=='PASS'and report['subject_entry_calls']==count
    assert counters['status']=='PASS'and counters['phase']=='DONE'
    assert all(counters[key]==count for key in ['attempts','returns','raw_records','verified','planned_entries'])
assert records['execution/accounting-local-runner-r1/report.json']['status']=='FAIL'
terminal=records['execution/accounting-local-runner-r2/report.json']
assert terminal['status']=='PASS'and terminal['native_subject_entries_qualified']==532
assert terminal['new_native_subject_entries_qualified']==209
assert terminal['source_inputs_unchanged']is terminal['producers_unchanged']is True
assert terminal['saved_readback_additional_native_entries']==0
for name,row in summary['reports'].items():
    payload=(root/name).read_bytes()
    assert len(payload)==row['bytes']and hashlib.sha256(payload).hexdigest()==row['sha256']
assert summary['nonduplicate_subject_entries']==532
assert summary['saved_readback_added_subject_entries']==summary['guest_executions']==0
assert summary['kernel_runtime_qualified']is summary['syscall_complete']is False
print(json.dumps(dict(status='PASS',complete_members=len(seen),source_files=source_count,
    archive_parts=len(parts),archive_bytes=len(raw),retained_subject_entries=532,
    additional_subject_entries=0,additional_guest_executions=0,first_failure_retained=True)))
