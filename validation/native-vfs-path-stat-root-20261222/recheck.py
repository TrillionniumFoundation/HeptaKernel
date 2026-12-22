#!/usr/bin/env python3
"""Verify archive members and replay saved root-stat calls without native execution."""
import argparse,hashlib,json,pathlib,sys,tarfile
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--archive',type=pathlib.Path,required=True)
p.add_argument('--manifest',type=pathlib.Path,required=True)
p.add_argument('--output',type=pathlib.Path,required=True)
a=p.parse_args();manifest=json.loads(a.manifest.read_bytes());rows=manifest['files'];seen={}
a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
with tarfile.open(a.archive,'r:xz') as tar:
 members=tar.getmembers()
 for m in members:
  path=pathlib.PurePosixPath(m.name)
  assert m.isfile() and not path.is_absolute() and '..' not in path.parts and m.name in rows and m.name not in seen
  data=tar.extractfile(m).read();row=rows[m.name]
  assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'] and m.mode==row['mode']
  seen[m.name]=True
 assert set(seen)==set(rows) and len(seen)==manifest['members']
 tar.extractall(a.output,members=members,filter='data')
sys.path.insert(0,str(a.output/'native-host/inputs/tests'))
import test_x86_vfs_path_stat_root as subject
replay=subject.replay_trace(a.output/'native-host/calls.jsonl.gz')
host=json.loads((a.output/'native-host/report.json').read_bytes())
assert host['status']=='PASS' and replay==host['trace_replay']
results=[]
controls=json.loads((a.output/'review/replay-controls/report.json').read_bytes())
for row in controls['controls']:
 path=a.output/'review/replay-controls'/row['file']
 assert hashlib.sha256(path.read_bytes()).hexdigest()==row['sha256']
 try:subject.replay_trace(path)
 except ValueError as error:
  assert str(error)==row['reason'];results.append(row['name'])
 else:raise AssertionError('Saved changed-evidence control was accepted')
report=dict(status='PASS',archive_sha256=hashlib.sha256(a.archive.read_bytes()).hexdigest(),members_read_back=len(seen),every_member_size_mode_sha256_verified=True,replayed_records=replay['records'],refused_saved_trace_controls=len(results),additional_native_calls=0,guest_executions=0,raw_hia_execution=False)
(a.output/'recheck-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report))
