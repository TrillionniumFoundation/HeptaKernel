#!/usr/bin/env python3
"""Preserve complete original qualification bytes and independently rebind frozen inputs."""
from pathlib import Path
import gzip,hashlib,io,json,subprocess,tarfile
ROOT=Path('/home/qq/heptakernel-runtime99-951e7f116f9f')
RUN=ROOT/'build/runtime99-run-001'
DRIVER=Path('/home/qq/heptakernel-runtime99-campaign-1a47-951e7f116f9f.py')
Q=ROOT/'build/import-prepare-progress-ci/report.json'
OUT=Path('/home/qq/heptakernel-runtime99-full32-compact-951e7f116f9f.tar.gz')
MANIFEST=OUT.with_name(OUT.name+'.manifest.json')
READBACK=OUT.with_name(OUT.name+'.readback.json')
SOURCE='1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51'
TREE='e9d9c5a8b0bdd327bcb27ae4f367e4bcf1fb5691'
def identity(p):
 p=Path(p);h=hashlib.sha256();count=0
 with p.open('rb')as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b);count+=len(b)
 return dict(path=str(p),bytes=count,sha256=h.hexdigest())
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT).decode().strip()
def dump(p,r):p.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
assert not OUT.exists()and not MANIFEST.exists()and not READBACK.exists()
assert git('rev-parse','HEAD')==SOURCE and git('rev-parse','HEAD^{tree}')==TREE and git('status','--porcelain=v1','-uno')==''
assert identity(DRIVER)['sha256']=='00e9ecb3c818fcb376cc6694d4998df415ae477e2a8bb52b667b88d727100be2'
qid=identity(Q);assert qid['bytes']==54109061 and qid['sha256']=='68d7f13290502ebd43e30fa04cdeaaeedaffb37a6cf6fda46142297a0a9f5b0b'
state=json.loads((RUN/'status.json').read_bytes());q=json.loads(Q.read_bytes());inv=json.loads((RUN/'source-inventory.json').read_bytes())
assert state['status']==q['status']=='PASS'and state['source_commit']==q['source_commit']==SOURCE
assert state['qualification']==qid and len(state['stages'])==4 and all(s['status']=='PASS'and s['exit_code']==0 for s in state['stages'])
assert q['campaign_count']==len(q['reports'])==32 and q['native_objects']==99 and q['assembly_call_sites']==29 and q['actual_guest_boots']==42
assert q['boot_progress_runtime_qualified']is True and q['full_linux_acceptance']=='HOLD'and q['full_hia_rewrite_complete']is False
assert state['source_files']==len(inv)==522 and state['builder_source_files']==517
before=json.loads((RUN/'producer-snapshot-before.json').read_bytes());after=json.loads((RUN/'producer-snapshot-after.json').read_bytes());assert before==after
for n,row in before.items():assert identity(n)==row,n
assert identity(state['emulator']['path'])==state['emulator']
source_rows={}
for n,row in inv.items():
 p=ROOT/n;assert identity(p)==row,n;b=p.read_bytes();oid=git('rev-parse',SOURCE+':'+n)
 assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==oid,n
 source_rows[n]=dict(**row,git_blob=oid)
summary=dict(schema='heptakernel.runtime99-full32-original-byte-readback.v1',status='PASS',source_commit=SOURCE,source_tree=TREE,original_driver=identity(DRIVER),qualification=qid,original_driver_status=identity(RUN/'status.json'),campaign_count=32,campaign_names=sorted(q['reports']),native_objects=99,assembly_call_sites=29,actual_guest_boots=42,original_stages=state['stages'],source_files=522,builder_source_files=517,qualification_context_extra_sources=state['qualification_context_extra_sources'],source_inputs=source_rows,producer_artifacts=len(before),producers_before_after_and_now_equal=True,emulator=state['emulator'],source_git_tree_unchanged=True,new_compiler_invocations=0,new_native_entries=0,new_guest_boots=0,full_linux_acceptance='HOLD',full_hia_rewrite_complete=False,complete_runtime_matrix_qualified=False,scope='Byte-authentication of original full32 report and frozen sources; no campaign rerun and no full82 claim')
dump(READBACK,summary)
files={f'run/{p.relative_to(RUN)}':p for p in RUN.rglob('*')if p.is_file()}
files.update({'orchestration/original-driver.py':DRIVER,'qualification/full32-report.json':Q,'readback.json':READBACK})
files.update({f'source/{n}':ROOT/n for n in inv})
rows={n:identity(p)for n,p in sorted(files.items())}
with OUT.open('xb')as out,gzip.GzipFile(filename='',fileobj=out,mode='wb',mtime=0,compresslevel=9)as zipped,tarfile.open(fileobj=zipped,mode='w|',format=tarfile.PAX_FORMAT)as tar:
 for n,p in sorted(files.items()):
  info=tarfile.TarInfo(n);info.size=rows[n]['bytes'];info.mode=0o644;info.mtime=0;info.uid=info.gid=0
  with p.open('rb')as source:tar.addfile(info,source)
for n,p in files.items():assert identity(p)==rows[n],n
assert git('rev-parse','HEAD')==SOURCE and git('status','--porcelain=v1','-uno')==''
manifest=dict(schema='heptakernel.runtime99-full32-compact-archive.v1',status='PASS',source_commit=SOURCE,source_tree=TREE,archive=identity(OUT),file_count=len(rows),files=rows,readback=identity(READBACK),original_files_unchanged=True,new_native_entries=0,new_guest_boots=0)
dump(MANIFEST,manifest)
print(json.dumps(dict(status='PASS',archive=identity(OUT),manifest=identity(MANIFEST),readback=identity(READBACK),file_count=len(rows),new_native_entries=0,new_guest_boots=0),sort_keys=True),flush=True)
