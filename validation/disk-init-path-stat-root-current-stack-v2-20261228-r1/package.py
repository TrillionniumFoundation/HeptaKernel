#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive unchanged current103 static-control failures and v2 successes."""
from pathlib import Path
import hashlib,io,json,tarfile,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Capsule packaging requires assertions')
T=Path('/home/qq/heptakernel-b6dee9659703');R=T/'repo'
O=T/'path-stat-root-current103-stack-v2-r1'
C=R/'validation/disk-init-path-stat-root-current-stack-v2-20261228-r1'
S=['tools/author_disk_init_path_stat_root_current_stack_controls_v2.py',
'tests/test_disk_init_path_stat_root_current_stack_controls_v2.py',
'tests/test_disk_init_path_stat_root_current_stack_controls_v2_support.py',
'tools/disk_init_path_stat_root_current_stack_controls_v2.mk',
'docs/disk-init-path-stat-root-current-stack-controls-v2.md']
def ident(p):
 p=Path(p).resolve();b=p.read_bytes()
 return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def read(p):return json.loads(Path(p).read_bytes())
def write(p,v):Path(p).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
def check(v):
 a=ident(v['path']);assert all(a[k]==v[k] for k in ('path','bytes','sha256')),v['path']
a=read(O/'report.json');assert a['status']=='PASS'
assert len(a['stages'])==6 and all(s['status']=='PASS' and s['exit_code']==0 for s in a['stages'])
profiles={};replays={};previous={}
for k,n,reserve in [('syscall',57,262144),('fault',40,16384)]:
 p=O/k;v=read(p/'report.json')
 q=json.loads((O/'logs'/(k+'-public-replay.stdout')).read_bytes().splitlines()[-1])
 old=T/f'path-stat-root-current103-{k}-r1'
 f=read(old/'report.json');child=read(old/'controls/report.json')
 assert v['status']==q['status']==child['status']=='PASS' and f['status']=='FAIL'
 assert v['rejection_controls']==q['replayed_original_refusals']==child['rejection_controls']==n
 assert f['error']=="ValueError('Expected a JSON report object')"
 assert v['required_stack_bytes']==3*v['maximum_stack_bytes']+4096<=v['reserved_stack_bytes']==reserve
 assert q['complete_cohort_reexecuted'] and q['complete_artifact_comparison'] and q['saved_outputs_unchanged']
 assert q['report']==ident(p/'report.json')
 for z in (v,q):
  for field in ('hia_compiler_invocations','native_owner_calls','guest_executions','altered_image_executions'):assert z[field]==0
  for field in ('runtime_qualified','default_runtime_integrated','full_rewrite_complete'):assert z[field] is False
  assert z['full_linux_acceptance']=='HOLD'
 for field in ('image_report','transport_report','child_report','artifact_manifest','canonical_manifest'):check(v[field])
 for row in v['source_inputs'].values():check(row)
 for row in read(v['artifact_manifest']['path']).values():check(row)
 profiles[k]={field:v[field] for field in ('rejection_controls','maximum_stack_bytes','required_stack_bytes','reserved_stack_bytes')}
 profiles[k]['report']=ident(p/'report.json');replays[k]=q
 previous[k]=dict(wrapper=ident(old/'report.json'),child=ident(old/'controls/report.json'),error=f['error'],wrapper_status='FAIL',child_status='PASS')
C.mkdir(parents=True,exist_ok=False);entries={}
def add(p,name):
 p=Path(p).resolve()
 assert p.is_file() and not p.is_symlink() and name not in entries
 assert not Path(name).is_absolute() and '..' not in Path(name).parts
 assert p.name not in ('disk_init_exec_commit_terminal_v1.hepta','author_disk_init_exec_commit_terminal_v1.py')
 entries[name]=p
def tree(p,prefix):
 p=Path(p)
 for f in sorted(p.rglob('*')):
  assert not f.is_symlink()
  if f.is_file():add(f,prefix+'/'+str(f.relative_to(p)))
  else:assert f.is_dir()
tree(O,'v2-run')
for k in ('syscall','fault'):tree(T/f'path-stat-root-current103-{k}-r1','original-v1-'+k+'-failure')
tree(T/'path-stat-root-current103-stack-v2-source-r1','original-source-snapshot')
tree(T/'path-stat-root-current103-stack-v2-original-failure-logs-r1','original-job-logs')
for name in S:add(R/name,'source/'+name)
add(T/'path-stat-root-current103-stack-v2-acquire-r1.py','drivers/acquire.py')
add(__file__,'drivers/package.py')
base=R/'validation/disk-init-path-stat-root-current103-native-static-20261228-r1'
for name in ('summary.json','receipt.json','archive-parts.json'):add(base/name,'static-prerequisites/'+name)
rows=[]
for name,p in entries.items():
 x=ident(p);rows.append(dict(member=name,source=x['path'],bytes=x['bytes'],sha256=x['sha256']))
rows.sort(key=lambda x:(Path(x['member']).name,x['sha256'],x['member']))
total=sum(x['bytes'] for x in rows)
write(C/'manifest.json',dict(schema='heptakernel.current103-stack-v2-capsule-members.v1',status='PASS',
 member_count=len(rows),uncompressed_bytes=total,archive_order='basename,sha256,logical-path',members=rows))
archive=C/'current103-stack-v2.tar.xz'
print('START complete regular-member archive',len(rows),total,flush=True)
with tarfile.open(archive,'w:xz',format=tarfile.PAX_FORMAT,preset=7) as tar:
 for x in rows:
  b=Path(x['source']).read_bytes();assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256']
  info=tarfile.TarInfo(x['member']);info.size=len(b);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
  tar.addfile(info,io.BytesIO(b))
with tarfile.open(archive,'r:xz') as tar:
 members=tar.getmembers();assert len(members)==len(rows)
 for m,x in zip(members,rows):
  assert m.name==x['member'] and m.isfile() and m.size==x['bytes']
  b=tar.extractfile(m).read();assert b==Path(x['source']).read_bytes() and hashlib.sha256(b).hexdigest()==x['sha256']
raw=archive.read_bytes();parts=[]
for i,offset in enumerate(range(0,len(raw),8*1024*1024)):
 p=C/(archive.name+'.part'+str(i).zfill(3));p.write_bytes(raw[offset:offset+8*1024*1024])
 parts.append(dict(name=p.name,**ident(p)))
assert b''.join(Path(x['path']).read_bytes() for x in parts)==raw
write(C/'archive-parts.json',dict(schema='heptakernel.archive-parts.v1',archive=ident(archive),
 member_count=len(rows),uncompressed_bytes=total,parts=parts,reassembled_identical=True))
summary=dict(schema='heptakernel.current103-stack-v2-qualified-static-controls.v1',status='PASS',
 acquisition=ident(O/'report.json'),profiles=profiles,saved_replays=replays,original_failures=previous,
 source_files={n:ident(R/n) for n in S},source_regressions=1,distinct_refusal_cases=97,
 successful_complete_cohorts_per_profile=2,total_successful_refusal_observations=194,
 original_failure_child_refusals_preserved=97,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
 image_report=a['image_report'],transport_report=a['transport_report'],
 hia_compiler_invocations=0,native_owner_calls=0,guest_executions=0,altered_image_executions=0,
 runtime_qualified=False,default_runtime_integrated=False,full_rewrite_complete=False,full_linux_acceptance='HOLD',
 archive=ident(archive),archive_parts=parts,manifest=ident(C/'manifest.json'),
 archive_members_compared_byte_for_byte=len(rows),independently_relocatable=False,
 external_prerequisites=['frozen runtime101-r1 closure','qualified 13-profile toolchains-v2','completed current103 image/transport tree'],
 public_entry='tools/disk_init_path_stat_root_current_stack_controls_v2.mk')
write(C/'summary.json',summary);write(C/'previous-failures.json',previous)
for k in replays:write(C/('replay-'+k+'.json'),replays[k])
(C/'acquire.py').write_bytes((T/'path-stat-root-current103-stack-v2-acquire-r1.py').read_bytes())
(C/'package.py').write_bytes(Path(__file__).read_bytes())
(C/'README.md').write_text(f"""# Current103 syscall/fault control array repair

Both original cohorts passed their controls before their wrappers failed on
array-valued patch artifacts. This capsule preserves both FAIL reports,
complete child PASS directories, original durable-job stderr, and all new runs.

The five versioned source files add strict readers for patches.json and
program-header-changes.json. All ordinary reports retain the object-only
decoder. Duplicate keys and nonfinite values remain errors. The author pins
both complete original sources, checks the entire original comparison function,
and proves seven reversible replacements. The comparison body has one decoder
change. Original controls, object/image binding, and stack policy are unchanged.

The public source regression, two public builds, and two full saved-verification
entries passed. Each saved verification actually reexecutes the full original
static cohort, then compares complete canonical artifacts.

| Profile | Distinct refusals | Full successful cohort executions | Peak bytes | Required bytes | Reserved bytes |
|---|---:|---:|---:|---:|---:|
| syscall | 57 | 2 | 61200 | 187696 | 262144 |
| fault | 40 | 2 | 3984 | 16048 | 16384 |

There are 97 distinct refusals and 194 successful observations. The original
failed parents retain 97 child PASS refusals separately. Requirements remain
three times the actual peak plus 4096 bytes.

From the original repository, run:

    make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk test-disk-init-path-stat-root-current-stack-controls-v2-source

For a complete fresh-cohort replay:

    make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk verify-disk-init-path-stat-root-current-stack-controls-v2 PATH_STAT_ROOT_STACK_V2_SAVED_REPORT={O/'syscall/report.json'}

Use {O/'fault/report.json'} for fault. Full build commands are documented in
docs/disk-init-path-stat-root-current-stack-controls-v2.md.

All {len(rows)} regular file members ({total} uncompressed bytes) were compared
byte for byte after compression. Sorting members by basename and content hash
improves compression without omitting files or substituting references.
Reassemble the listed archive parts to recover the tar.xz file.

Exact frozen runtime101, 13 qualified profiles, and current103 image/transport
trees remain external requirements. Original gates bind absolute paths; this
capsule is not independently relocatable.

There were zero HIA compiler calls, native owner calls, guest executions or
altered-image executions. Runtime qualification, default adoption and full
rewrite completion remain false. Full Linux acceptance stays HOLD.
""")
write(C/'receipt.json',dict(schema='heptakernel.current103-stack-v2-capsule-receipt.v1',status='PASS',
 archive=ident(archive),manifest=ident(C/'manifest.json'),summary=ident(C/'summary.json'),
 member_count=len(rows),uncompressed_bytes=total,all_members_equal_original_bytes=True,
 part_reassembly_identical=True,original_failures_and_child_successes_preserved=True,
 original_sources_and_gate_policy_unchanged=True,guest_executions=0,native_owner_calls=0,
 default_runtime_integrated=False,full_linux_acceptance='HOLD'))
publication=[]
for p in sorted([R/n for n in S]+[p for p in C.iterdir() if p.is_file() and p!=archive]):
 b=p.read_bytes();x=ident(p)
 publication.append(dict(path=str(p.relative_to(R)),bytes=len(b),sha256=x['sha256'],
 expected_git_blob_sha=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()))
inventory=T/'path-stat-root-current-stack-v2-publication-r1.json';write(inventory,publication)
print(json.dumps(dict(status='PASS',capsule=str(C),archive=ident(archive),parts=len(parts),
 members=len(rows),uncompressed_bytes=total,publication_files=len(publication),inventory=ident(inventory)),sort_keys=True),flush=True)
