#!/usr/bin/env python3
"""Independent complete R4 archive readback; file-only, no subject execution."""
from pathlib import Path
from decimal import Decimal
import hashlib,json,stat,tarfile
ROOT=Path(__file__).resolve().parents[1]
def ident(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
manifest=ROOT/'manifest.json';archive=ROOT/'raw-evidence.tar.xz'
assert ident(manifest)['sha256']=='101c908a197b47b7e55e46bcb12f95a483c3acfbb6fd455841e043f0bb9afeba'
assert ident(archive)['sha256']=='1e3d10afb02ce8e9087b85bd791a5ef0438b4f24a2de71fdb613da9aa8610b41'
m=json.loads(manifest.read_bytes());rows={r['member']:r for r in m['files']}
assert len(rows)==len(m['files'])==765
seen=set();total=0
with tarfile.open(archive,'r:xz') as t:
 for member in t:
  assert member.isfile(),(member.name,'unexpected member type')
  assert member.name in rows and member.name not in seen,member.name
  row=rows[member.name];source=Path(row['original_path']);raw=t.extractfile(member).read();original=source.read_bytes();s=source.stat()
  assert len(raw)==row['bytes']==member.size
  assert raw==original and hashlib.sha256(raw).hexdigest()==row['sha256'],member.name
  assert stat.S_IMODE(s.st_mode)==member.mode==row['mode'],member.name
  assert int(Decimal(member.pax_headers['mtime'])*1000000000)==row['original_mtime_ns']==s.st_mtime_ns,member.name
  seen.add(member.name);total+=len(raw)
assert seen==set(rows) and total==m['original_bytes']==442727104
root_members=[]
for root in m['roots']:
 path=Path(root['path']);prefix=root['name']+'/'
 expected={prefix+p.relative_to(path).as_posix() for p in path.rglob('*') if p.is_file()}
 actual={name for name in seen if name.startswith(prefix)}
 assert expected==actual,(root['name'],sorted(expected^actual))
 report=path/root.get('report','report.json')
 if root.get('expected_status'):assert json.loads(report.read_bytes())['status']==root['expected_status']
 if 'expected_returncode' in root:assert json.loads(report.read_bytes())[root['returncode_key']]==root['expected_returncode']
 root_members.append({'name':root['name'],'files':len(actual)})
summary=json.loads((ROOT/'summary.json').read_bytes())
assert summary['status']=='PASS' and summary['frozen_source_files']==223
for record in [summary['campaign_report'],*[s['report'] for s in summary['saved_reports']]]:
 assert ident(Path(record['path']))==record
 assert json.loads(Path(record['path']).read_bytes())['status']=='PASS'
for record in summary['prior_capsule'].values():assert ident(Path(record['path']))==record
report={'schema':'heptakernel.copyout-r4-independent-root-readback.v1','status':'PASS','checker':ident(Path(__file__)),'archive':ident(archive),'manifest':ident(manifest),'files':len(seen),'original_bytes':total,'complete_bytes_compared':True,'all_modes_compared':True,'all_nanosecond_mtimes_compared':True,'complete_roots':root_members,'original_reports_and_prior_capsule_unchanged':True,'compiler_invocations':0,'native_entries':0,'guest_executions':0}
(ROOT/'root-review'/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
