#!/usr/bin/env python3
"""Independent complete archive readback for the corrected retirement graph."""
from pathlib import Path
from decimal import Decimal
import hashlib,json,stat,tarfile
ROOT=Path(__file__).resolve().parents[1]
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
manifest=ROOT/'manifest.json';archive=ROOT/'raw-evidence.tar.xz'
assert identity(manifest)['sha256']=='22b367c2b7028cdd4c0308ad0b3e551cba3ef5419904ea36fa6c616a9bf4f25c'
assert identity(archive)['sha256']=='756c14d8126ccac5f2a8786af6c4c0b9563d6b935a5f0812e4afc3d55f6ab6e4'
m=json.loads(manifest.read_bytes());rows={r['member']:r for r in m['entries']};assert len(rows)==len(m['entries'])==4443
seen=set();files=dirs=total=0
with tarfile.open(archive,'r:xz') as tar:
 for member in tar:
  assert member.name in rows and member.name not in seen,member.name
  row=rows[member.name];original=Path(row['original_path']);s=original.lstat()
  assert member.mode==row['mode']==stat.S_IMODE(s.st_mode)
  assert member.uid==row['uid']==s.st_uid and member.gid==row['gid']==s.st_gid
  assert int(Decimal(member.pax_headers['mtime'])*1000000000)==row['mtime_ns']==s.st_mtime_ns
  if row['kind']=='directory':
   assert member.isdir() and original.is_dir();dirs+=1
  else:
   assert row['kind']=='file' and member.isfile() and stat.S_ISREG(s.st_mode)
   raw=tar.extractfile(member).read();assert raw==original.read_bytes()
   assert member.size==len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
   files+=1;total+=len(raw)
  seen.add(member.name)
assert seen==set(rows) and files==m['regular_files']==4232 and dirs==m['directories']==211
assert total==m['complete_original_bytes']==96260675
originals={r['original_path'] for r in rows.values()}
root_counts=[]
for name in m['source_roots']:
 root=Path(name);expected={str(root),*(str(p) for p in root.rglob('*'))}
 assert expected<=(originals),('source root incomplete',name,sorted(expected-originals))
 actual={p for p in originals if p==name or p.startswith(name+'/')};assert actual==expected
 root_counts.append(dict(path=name,entries=len(expected)))
for pair in m['historical_r1_capsule']:
 for key in ('original','published'):
  row=pair[key];assert identity(row['path'])==row
 assert Path(pair['original']['path']).read_bytes()==Path(pair['published']['path']).read_bytes()
s=json.loads((ROOT/'summary.json').read_bytes());assert s['status']=='PASS'
for key in ('native_report','saved_report','independent_saved_report'):
 row=s['current_r3'][key];assert identity(row['path'])==row and json.loads(Path(row['path']).read_bytes())['status']=='PASS'
report=dict(schema='heptakernel.retirement-r3-root-complete-readback.v1',status='PASS',checker=identity(__file__),manifest=identity(manifest),archive=identity(archive),regular_files=files,directories=dirs,complete_original_bytes=total,all_bytes_modes_uid_gid_ns_mtimes_compared=True,complete_source_roots=root_counts,historical_r1_capsule_unchanged=True,original_r3_and_both_saved_reports_unchanged=True,compiler_invocations=0,native_calls=0,guest_executions=0)
(ROOT/'root-review/report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
