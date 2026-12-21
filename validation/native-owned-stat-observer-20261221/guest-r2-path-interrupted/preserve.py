import hashlib,io,json,tarfile,time
from pathlib import Path
base=Path('/home/qq/heptakernel-2a79-20261221')
old=base/'owned-stat-oracle-fix/guest-r2-path'
out=base/'owned-path-saved-preservation/capsule-r2';out.mkdir(parents=True,exist_ok=False)
def identity(p):
 h=hashlib.sha256();n=0
 with p.open('rb') as f:
  while b:=f.read(1048576):h.update(b);n+=len(b)
 return dict(path=str(p),bytes=n,sha256=h.hexdigest())
raw=(old/'report.json').read_bytes()
assert hashlib.sha256(raw).hexdigest()=='8f5e84666eb5171710170ad97b740f7bfe6027912346c720f443f86fb50c3d7f'
saved=json.loads(raw);assert saved['status']=='FAIL' and not saved.get('error') and len(saved['results'])==4
sources={}
for p in sorted(old.rglob('*')):
 assert not p.is_symlink()
 if p.is_file():sources['guest-r2-path/'+str(p.relative_to(old))]=p
binding=base/'owned-stat-oracle-fix/guest-r2-path-observer-binding.json'
assert identity(binding)['sha256']=='d78d08085747451c2ee12ed465e928636c850bc17cf8e7cd77a6632abab460e3'
sources['guest-r2-path-observer-binding.json']=binding
sources['interruption-r2-path.json']=base/'owned-stat-oracle-fix/stage2-publication/interruption-r2-path.json'
for name,row in saved['observer_inputs'].items():
 p=Path(row['path']);assert identity(p)==row;sources['observer-source/'+name]=p
for name,row in saved['source_inputs'].items():
 copy=old/'inputs'/name;assert identity(copy)['sha256']==row['sha256']
for r in saved['results']:
 case=old/r['case']['name']
 assert r['status']=='PASS' and json.loads((case/'report.json').read_bytes())==r
 assert json.loads((case/'machine.json').read_bytes())==r['machine']
 assert json.loads((case/'program/program.json').read_bytes())==r['program']
 for row in r['machine']['dumps'].values():assert identity(Path(row['file']['path']))==row['file']
 for key in ('source','object','linked','syscall_plan','pathname_inputs'):assert identity(Path(r['program'][key]['path']))==r['program'][key]
 for row in r['fixture']['files'].values():
  ident=identity(Path(row['payload_path']));assert ident['bytes']==row['size'] and ident['sha256']==row['sha256']
members={name:identity(p) for name,p in sources.items()}
archive=out/'complete-interrupted-path-artifacts.tar.xz'
with tarfile.open(archive,'w:xz',preset=6) as tar:
 for name,p in sources.items():
  info=tarfile.TarInfo(name);info.size=members[name]['bytes'];info.mode=0o644;info.mtime=0
  with p.open('rb') as stream:tar.addfile(info,stream)
with tarfile.open(archive,'r:xz') as tar:
 seen=set()
 for member in tar:
  assert member.isfile() and member.name in members and member.name not in seen;seen.add(member.name)
  stream=tar.extractfile(member);h=hashlib.sha256();n=0
  while b:=stream.read(1048576):h.update(b);n+=len(b)
  assert n==members[member.name]['bytes'] and h.hexdigest()==members[member.name]['sha256']
 assert seen==set(members)
assert {name:identity(p) for name,p in sources.items()}==members
(out/'artifact-members.json').write_text(json.dumps(members,indent=2,sort_keys=True)+'\n')
external={}
for name,row in [('runtime_report',saved['runtime_report']),('runtime_image',saved['runtime_image'])]:
 p=Path(row['path']);current=identity(p) if p.is_file() else None
 external[name]=dict(expected=row,present=current is not None,identity=current,exact=current==row)
summary=dict(schema='heptakernel.owned-path-interrupted-preservation.v1',status='PRESERVED',original_campaign_status='FAIL',
 original_job='1a299bf06b3-d253-4e4a',cancelled=True,exit_code=-15,timed_out=False,whole_campaign_qualified=False,
 preserved_case_reports=4,historical_completed_returns=sum(r['observations']['completed_returns'] for r in saved['results']),
 new_guest_boots=0,new_native_calls=0,archive=identity(archive),members=len(members),member_bytes=sum(r['bytes'] for r in members.values()),
 all_archive_members_and_original_files_reread=True,external_native_dependencies=external,
 original_report_unchanged=True,publication_prefix='validation/native-owned-stat-observer-20261221/guest-r2-path-interrupted')
(out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print(json.dumps(summary))
