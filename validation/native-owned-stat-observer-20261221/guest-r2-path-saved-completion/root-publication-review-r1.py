import os,sys,json,hashlib,tarfile,gzip,traceback,time
from pathlib import Path,PurePosixPath
os.umask(0o077)
BASE=Path('/home/qq/heptakernel-2a79-20261221')
WORK=BASE/'owned-path-saved-completion'
OUT=WORK/'root-publication-review-r1'
OUT.mkdir(exist_ok=False)
def digest(path):
 p=Path(path);assert p.is_file() and not p.is_symlink()
 h=hashlib.sha256();n=0
 with p.open('rb') as f:
  while b:=f.read(1048576):h.update(b);n+=len(b)
 return dict(path=str(p.resolve()),bytes=n,sha256=h.hexdigest())
def check_id(row):
 current=digest(row['path'])
 assert current==row,(current,row)
 return current
def write(value):
 (OUT/'report.json').write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
started=time.monotonic()
report=dict(schema='heptakernel.owned-path-root-publication-review.v1',status='RUNNING',new_native_calls=0,new_guest_boots=0,new_syscall_executions=0,original_verify_inputs_reexecuted=0,review_driver=digest(__file__),capsules=[],publication_entries=[])
write(report)
try:
 pubpath=WORK/'final-publication.json'
 assert digest(pubpath)['sha256']=='9d502400809011bdd0c4609e0da02bd112db24a6ea3eb6d43eb2235170b08cb0'
 pub=json.loads(pubpath.read_bytes());entries=pub['entries']
 assert len(entries)==23 and len({e['path'] for e in entries})==23
 for e in entries:
  raw=Path(e['local']).read_bytes()
  assert len(raw)==e['bytes'] and hashlib.sha256(raw).hexdigest()==e['sha256']
  git=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
  assert git==e['sha'] and e['mode']=='100644' and e['type']=='blob'
  report['publication_entries'].append(dict(path=e['path'],bytes=len(raw),sha256=e['sha256'],git_blob_sha1=git))
 assert sum(e['bytes'] for e in entries)==20127167==pub['total_published_bytes']
 for label,key,count,total in [('recovery','recovery_capsule',67,765971119),('interrupted','interrupted_capsule',1261,88675834),('completion','completed_capsule',80,10353800)]:
  root=Path(pub['paths'][key]);summary=json.loads((root/'summary.json').read_bytes())
  members=json.loads((root/'artifact-members.json').read_bytes())
  assert len(members)==count
  archive=check_id(summary['archive'])
  if label=='recovery':
   joined=hashlib.sha256();n=0
   for i,part in enumerate(summary['parts']):
    assert Path(part['path']).name.endswith('.part%03d'%i)
    assert digest(part['path'])=={k:part[k] for k in ('path','bytes','sha256')}
    with Path(part['path']).open('rb') as f:
     while b:=f.read(1048576):joined.update(b);n+=len(b)
   assert n==archive['bytes'] and joined.hexdigest()==archive['sha256']
   assert (summary['restored_reports'],summary['exact_embedded_reports'],summary['exact_inverse_reports'])==(25,3,22)
   assert summary['original_receipts_rewritten']==summary['surviving_files_overwritten']==0
  seen=set();size=0;modes={}
  with tarfile.open(archive['path'],'r:xz') as tar:
   for member in tar:
    name=PurePosixPath(member.name)
    assert member.isfile() and not name.is_absolute() and '..' not in name.parts
    assert member.name in members and member.name not in seen and member.mode in (0o644,0o755)
    seen.add(member.name);modes[str(member.mode)]=modes.get(str(member.mode),0)+1
    row=members[member.name];h=hashlib.sha256();n=0
    stream=tar.extractfile(member)
    while b:=stream.read(1048576):h.update(b);n+=len(b)
    assert member.size==n==row['bytes'] and h.hexdigest()==row['sha256']
    source=row.get('source',row.get('path'));assert isinstance(source,str)
    current=digest(source)
    assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
    size+=n
  assert seen==set(members) and size==total
  if label=='recovery':
   assert len([n for n in members if n.startswith('restored/')])==25
   inv=json.loads(Path(members['recovery/inventory-after.json']['source']).read_bytes())
   assert inv['status']=='CLOSED' and inv['all_explicit_identity_references']==inv['verified_existing']==22797
   assert inv['verified_bytes']==1261659040
   assert inv['missing']==inv['mismatched']==inv['symlink_identity_paths']==[]
   assert inv['source_or_receipt_mutations'] is False and inv['native_calls']==inv['guest_boots']==0
   report['native_dependency_inventory']=dict(report=digest(members['recovery/inventory-after.json']['source']),identity_count=22797,verified_bytes=1261659040,missing=0,mismatched=0)
  report['capsules'].append(dict(label=label,archive=archive,members=count,raw_bytes=size,modes=modes,all_archive_members_and_originals_reread=True))
  write(report)
 completion=Path(pub['paths']['successful_report'])
 raw=completion.read_bytes()
 assert len(raw)==2475304 and hashlib.sha256(raw).hexdigest()=='3b767d5960d81d285efdb6f65a8997f44e00060a4cb8f1d15fac00e6977df811'
 assert gzip.decompress((Path(pub['paths']['completed_capsule'])/'report.json.gz').read_bytes())==raw
 done=json.loads(raw)
 assert done['status']=='PASS' and done['saved_evidence_qualified'] is True
 assert done['original_campaign_qualified'] is done['original_make_target_exit_zero'] is False
 assert done['new_guest_boots']==done['new_syscall_executions']==done['new_qmp_commands']==0
 assert done['original_verify_inputs_calls']==2
 assert done['historical_completed_returns']==done['replayed_totals']['completed_returns']==done['replayed_totals']['actual_syscalls']==122
 assert done['full_linux_acceptance']=='HOLD'
 assert len(done['results'])==4 and {(r['case']['board'],r['case']['variant']) for r in done['results']}=={('pc','c'),('pc','d'),('q35','c'),('q35','d')}
 for r in done['results']:
  assert r['status']=='PASS' and r['new_guest_boots']==r['new_syscall_executions']==0
  for pair in r['replayed_outputs'].values():
   old=check_id(pair['original']);new=check_id(pair['replayed'])
   assert (old['bytes'],old['sha256'])==(new['bytes'],new['sha256'])
 assert done['source_inputs_count']==553 and len(done['module_origins'])==233 and len(done['verifier_functions'])==168
 for row in done['module_origins'].values():check_id(row)
 original=check_id(done['original_report']);old=json.loads(Path(original['path']).read_bytes())
 assert old['status']=='FAIL' and old.get('error') is None
 summary=json.loads((Path(pub['paths']['completed_capsule'])/'summary.json').read_bytes())
 state=summary['process_status']
 assert state['job_id']=='1a29a09707c-d253-54f2' and state['state']=='succeeded' and type(state['exit_code']) is int and state['exit_code']==0
 assert state['cancelled'] is state['timed_out'] is False and state['output_complete'] is True
 assert summary['regression_tests']==44 and summary['old_helper_fails_new_representation_controls']==4
 check_id(summary['runtime_report']);check_id(summary['runtime_image']);check_id(summary['original_binding'])
 binding=json.loads(Path(summary['original_binding']['path']).read_bytes())
 assert binding['status']=='FAIL'
 report.update(status='PASS',all_23_publication_files_exact=True,all_three_capsules_fully_reread=True,complete_report=digest(completion),full_report_gzip_exact=True,source_inputs_count=553,module_origins=233,verifier_functions=168,historical_completed_returns=122,original_verify_inputs_completed=2,original_failed_reports_preserved=True,original_make_target_exit_zero=False,full_linux_acceptance='HOLD',publication_manifest=digest(pubpath),elapsed=time.monotonic()-started)
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),elapsed=time.monotonic()-started)
 raise
finally:
 write(report)
 print(json.dumps(dict(status=report['status'],report=str(OUT/'report.json'),error=report.get('error'),new_native_calls=0,new_guest_boots=0)))
