import os,json,hashlib,tarfile,re,traceback
from pathlib import Path
os.umask(0o077)
B=Path('/home/qq/heptakernel-2a79-20261221');O=B/'runtime101-source-attributed-completion';O.mkdir(exist_ok=False)
def ident(p):
 p=Path(p);assert p.is_file() and not p.is_symlink();d=p.read_bytes()
 return dict(path=str(p.resolve()),bytes=len(d),sha256=hashlib.sha256(d).hexdigest())
def bind(r):
 v=ident(r['path']);assert v==r,(v,r);return v
def write(p,v):Path(p).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
def git(d):return hashlib.sha1(b'blob '+str(len(d)).encode()+b'\0'+d).hexdigest()
audit=dict(status='RUNNING',schema='heptakernel.runtime101-scoped-preservation.v1',new_native_calls=0,new_guest_boots=0,new_syscall_executions=0,original_verifiers_reexecuted=0)
try:
 old=B/'cloexec-saved-completion/publication-inputs-r1/ledger/original-80-target-progress.json';raw=old.read_bytes()
 assert git(raw)=='5609e7b11a39f3bb29111b08b891f531d58c2880'
 base=json.loads(raw);assert base['completed_pass_targets']==80 and base['required_targets']==82
 assert len(base['targets'])==len({r['target'] for r in base['targets']})==82
 sources={'original-80-target-ledger.json':old};rows=[];size=0
 for row in base['targets']:
  assert re.fullmatch('test-[a-z0-9-]+',row['target'])
  if row['status']=='PASS':
   q=bind(row['report']);size+=q['bytes'];sources['reports/'+row['target']+'.json']=Path(q['path'])
   rows.append(dict(row,qualification_kind='original-completed-target'))
 assert len(rows)==80 and size==base['complete_pass_report_bytes_reread']==136264541
 tasks=[('test-disk-init-owned-path-runtime',B/'owned-path-saved-completion/completion-r2/report.json','3b767d5960d81d285efdb6f65a8997f44e00060a4cb8f1d15fac00e6977df811',122),('test-disk-init-ioctl-cloexec-runtime',B/'cloexec-saved-completion/completion-r1/report.json','21f3224ca05862796f6894beb11f2b03f203fe93043ff6d60d5605c311855acc',344)]
 assert set(base['pending_targets'])=={x[0] for x in tasks};runtime=None
 for target,p,sha,count in tasks:
  q=ident(p);assert q['sha256']==sha;r=json.loads(p.read_bytes())
  assert r['status']=='PASS' and r['saved_evidence_qualified'] is True
  assert r['original_verify_inputs_calls']==2 and r['historical_completed_returns']==count
  assert r['original_campaign_qualified'] is r['original_make_target_exit_zero'] is False
  assert r['new_guest_boots']==r['new_syscall_executions']==r['new_qmp_commands']==0
  assert r['runtime_image']==base['image']
  if runtime is None:runtime=r['runtime_report']
  else:assert runtime==r['runtime_report']
  bind(r['original_report']);assert json.loads(Path(r['original_report']['path']).read_bytes())['status']=='FAIL'
  sources['reports/'+target+'.json']=p
  rows.append(dict(target=target,status='SAVED_EVIDENCE_QUALIFIED',qualification_kind='independent-saved-evidence-completion',report=q,original_report=r['original_report'],original_make_target_exit_zero=False,historical_completed_returns=count,new_guest_boots=0,new_syscall_executions=0,original_verify_inputs_calls=2,native_source_root=r['native_source_root'],observer_source_root=r.get('observer_source_root',r['native_source_root']),prior_target_record=next(x for x in base['targets'] if x['target']==target)))
 bind(runtime);bind(base['image'])
 inv=B/'owned-path-saved-completion/recovery-closed-r1/inventory-after.json';assert ident(inv)['sha256']=='4641a380da02c3ad04b567ee9a9ca66c599ea8f61fb10727a184a1368e62d094'
 dep=json.loads(inv.read_bytes());assert dep['status']=='CLOSED' and dep['verified_existing']==22797 and dep['verified_bytes']==1261659040 and dep['missing']==dep['mismatched']==[]
 sources['native-dependency-inventory.json']=inv;sources['preserve.py']=Path(__file__);assert len(sources)==85
 members={}
 for name,p in sources.items():
  q=ident(p);members[name]=dict(source=q['path'],bytes=q['bytes'],sha256=q['sha256'])
 archive=O/'complete-scoped-reports.tar.xz'
 with tarfile.open(archive,'w:xz',preset=6) as tar:
  for name,p in sources.items():
   t=tarfile.TarInfo(name);t.size=members[name]['bytes'];t.mode=0o644;t.mtime=0
   with p.open('rb') as f:tar.addfile(t,f)
 seen=set();total=0
 with tarfile.open(archive,'r:xz') as tar:
  for t in tar:
   assert t.isfile() and t.mode==0o644 and t.name in members and t.name not in seen
   seen.add(t.name);d=tar.extractfile(t).read();q=members[t.name]
   assert len(d)==t.size==q['bytes'] and hashlib.sha256(d).hexdigest()==q['sha256'] and Path(q['source']).read_bytes()==d
   total+=len(d)
 assert seen==set(members);write(O/'report-members.json',members)
 ledger=dict(schema='heptakernel.runtime101-source-attributed-qualification.v2',status='SCOPED_EVIDENCE_COMPLETE',required_targets=82,qualified_scoped_targets=82,original_completed_targets=80,separate_saved_evidence_qualifications=2,original_interrupted_campaigns_reclassified=0,historical_saved_returns_requalified=466,new_execution_credit_from_aggregation=0,new_native_calls=0,new_guest_boots=0,new_syscall_executions=0,original_80_target_ledger=ident(old),original_80_target_ledger_git_blob='5609e7b11a39f3bb29111b08b891f531d58c2880',complete_original_pass_report_bytes_reread=size,image=base['image'],runtime_report=runtime,same_native_image_but_multiple_observer_source_domains=True,single_current_source_82_target_pass=False,full_linux_acceptance='HOLD',full_rewrite_complete=False,dependency_inventory=ident(inv),recovered_native_dependency_identity_count=22797,recovered_native_dependency_bytes=1261659040,complete_receipt_archive=ident(archive),targets=sorted(rows,key=lambda r:r['target']))
 write(O/'source-attributed-qualification.json',ledger)
 audit.update(status='PASS',original_pass_reports_reread=80,original_pass_report_bytes=size,new_saved_reports_reread=2,archive=ident(archive),archive_members=85,archive_raw_bytes=total,all_archive_members_and_original_files_reread=True,qualified_scoped_targets=82,original_completed_targets=80,separate_saved_evidence_qualifications=2,full_linux_acceptance='HOLD',full_native_artifacts_and_toolchains_required_externally=True,qualification_ledger=ident(O/'source-attributed-qualification.json'))
 write(O/'summary.json',audit)
 files=[(n,O/n) for n in ('source-attributed-qualification.json','summary.json','report-members.json','complete-scoped-reports.tar.xz')]+[('preserve.py',Path(__file__))]
 entries=[]
 for name,p in files:
  q=ident(p);entries.append(dict(path='validation/runtime101-source-attributed-completion-20261221/'+name,local=str(p),bytes=q['bytes'],sha256=q['sha256'],sha=git(p.read_bytes()),mode='100644',type='blob'))
 write(O/'publication-index.json',dict(schema='heptakernel.runtime101-scoped-publication.v1',status='READY',entries=entries,total_bytes=sum(x['bytes'] for x in entries)))
 print(json.dumps(dict(status='READY',publication=str(O/'publication-index.json'),archive=ident(archive),members=85,raw_bytes=total,scoped_targets=82,original_targets=80,saved_qualifications=2,new_executions=0)))
except BaseException as e:
 audit.update(status='FAIL',error=repr(e),traceback=traceback.format_exc());write(O/'summary.json',audit);raise
