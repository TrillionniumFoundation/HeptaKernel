from pathlib import Path
import json,hashlib,subprocess,sys,time,datetime,tarfile,io,gzip,stat,os,traceback
W=Path('/workspace/scratch/f5e805a347a4/vm-workspace');R=W/'source-r2';P=W/'source/build'
OUT=Path('/tmp/heptakernel-c5db-native-third');C=Path('/tmp/heptakernel-c5db-third-command');A=Path('/tmp/heptakernel-c5db-third-preservation')
assert not OUT.exists() and not C.exists() and not A.exists()
C.mkdir();A.mkdir()
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
git=json.loads((W/'r2-tree.json').read_bytes());tree={x['path']:x for x in git['tree'] if x['type']=='blob'}
pre=json.loads((W/'r2-preflight/candidate-preflight.json').read_bytes())
for row in pre['source_inputs']:
 i=ident((R/row['path']).read_bytes());assert i=={k:row[k] for k in ('bytes','sha256','git_blob')};assert tree[row['path']]['sha']==i['git_blob']
assert len(pre['source_inputs'])==229
command=[sys.executable,'-I','-S','-B',str(R/'tests/default_task_domain_vm_transition_build_support.py'),'--output',str(OUT),'--core-compiler',str(P/'core-compiler/native-compiler'),'--disjoint-compiler-dir',str(P/'link-disjoint-compiler'),'--views-compiler-dir',str(P/'link-views-compiler')]
start=time.perf_counter();record=dict(command=command,cwd=str(R),source_commit='c5dbcc5575e814807cdb9715975d95c014b3a900',source_tree=git['sha'],status='RUNNING',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),new_original_producer_bootstraps=0,source_is_materialized_snapshot_not_git_checkout=True,distinct_full_execution=True,output_filesystem_free_before=os.statvfs(OUT.parent).f_bavail*os.statvfs(OUT.parent).f_frsize)
assert record['output_filesystem_free_before']>300000000
def save():(C/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
save();result=None
try:
 with (C/'stdout.txt').open('xb') as out,(C/'stderr.txt').open('xb') as err:result=subprocess.run(command,cwd=R,stdout=out,stderr=err,timeout=900)
 record.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL')
except BaseException as error:
 record.update(status='FAIL',returncode=None,error=repr(error));(C/'runner-exception.txt').write_text(traceback.format_exc())
finally:
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.perf_counter()-start)
 for name in ('stdout','stderr'):
  p=C/(name+'.txt')
  if p.exists():record[name]=dict(path=str(p),**ident(p.read_bytes()))
 save()
summary=dict(command=record)
try:
 report=json.loads((OUT/'report.json').read_bytes())
 if 'stack' in report:
  sys.path[:0]=[str(R/'tests'),str(R/'tools')]
  import default_task_domain_vm_transition_build_support as native
  native.verify_sources(report);native.verify_outputs(report);counts=native.count_inventory(report)
  assert (counts['total_subject_object_compiles'],counts['original_native_gate_calls_with_subject_inputs'])==(44,8)
  assert report['stack']['complete_export_count']==report['stack']['export_analysis_attempts']==15
  summary.update(native_status=report['status'],all_sources_and_outputs_reread=True,compilations=44,original_gates=8,all15_export_bounds=report['stack']['exports'],object_sha256={k:report[k]['object_sha256'] for k in native.LINK_ORDER},library=report['graph']['linked'],source_count=len(report['source_inputs']))
 else:summary.update(native_status=report.get('status'),final_stack_missing=True)
except BaseException as error:
 summary['reread_error']=repr(error);(C/'reread-error.txt').write_text(traceback.format_exc())
(C/'complete-reread.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(native_returncode=record.get('returncode'),status=record['status'],native_status=summary.get('native_status'),reread_error=summary.get('reread_error'),compilations=summary.get('compilations'),gates=summary.get('original_gates'),bounds={k:dict(C=v['export_stack_bytes'],required=v['required_stack_bytes'],status=v['status']) for k,v in summary.get('all15_export_bounds',{}).items()},objects=summary.get('object_sha256')),sort_keys=True),flush=True)
entries=[]
def add(name,p):
 assert p.is_file() and not p.is_symlink();b=p.read_bytes();entries.append(dict(path=name,local_path=str(p),mode=oct(stat.S_IMODE(p.stat().st_mode)),**ident(b)))
for p in sorted(R.rglob('*')):
 if not p.is_file() or p.is_relative_to(R/'build'):continue
 name=p.relative_to(R).as_posix();i=ident(p.read_bytes());assert tree[name]['sha']==i['git_blob'] and tree[name]['size']==i['bytes'];add('source-snapshot/'+name,p)
assert len(entries)==233
counts_by_group={}
for group,folder in [('third-native-output',OUT),('third-command',C),('second-ENOSPC-output',R/'build/default-task-domain-vm-transition-c5db-local-native-replay'),('second-ENOSPC-command',W/'r2-native-replay-command'),('source-preflight',W/'r2-preflight')]:
 n=0
 for p in sorted(folder.rglob('*')):
  if p.is_file():add(group+'/'+p.relative_to(folder).as_posix(),p);n+=1
 counts_by_group[group]=n
for name in ('r2-tree.json','r2-candidate-inputs.json','materialize-r2-and-preflight.py','run-r2-native-replay.py','run-c5db-third-with-preservation.py'):add('materialization/'+name,W/name)
manifest=dict(schema='heptakernel.c5db-native-third-and-ENOSPC-preservation.v1',source_commit=record['source_commit'],source_tree=record['source_tree'],third_execution=summary,second_execution=json.loads((W/'r2-native-replay-command/command.json').read_bytes()),first_interrupted_archive_commit='36ade997e5f5975e6e81fb74993165ea951b7e05',original_producer_zip_preserved_in_efcb_archive_sha256='5efc643aeeffcbf7b579f4fbfce4930e545e118e90c8d5af62137f179ada4a93',source_files=233,groups=counts_by_group,payload_files=len(entries),payload_bytes=sum(x['bytes'] for x in entries),files=[{k:v for k,v in x.items() if k!='local_path'} for x in entries])
mb=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode();arc=A/'complete.tar.xz'
with tarfile.open(arc,'w:xz',preset=3,format=tarfile.PAX_FORMAT) as tf:
 for row in entries:
  b=Path(row['local_path']).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256','git_blob')}
  t=tarfile.TarInfo(row['path']);t.size=len(b);t.mode=int(row['mode'],8);t.mtime=0;tf.addfile(t,io.BytesIO(b))
 t=tarfile.TarInfo('MANIFEST.json');t.size=len(mb);t.mode=0o644;t.mtime=0;tf.addfile(t,io.BytesIO(mb))
wanted={x['path']:x for x in entries};seen=False
with tarfile.open(arc,'r:xz') as tf:
 for t in tf:
  assert t.isfile();b=tf.extractfile(t).read()
  if t.name=='MANIFEST.json':assert b==mb and not seen;seen=True
  else:
   row=wanted.pop(t.name);assert ident(b)=={k:row[k] for k in ('bytes','sha256','git_blob')} and t.mode==int(row['mode'],8)
assert not wanted and seen
raw=arc.read_bytes();free=os.statvfs(W).f_bavail*os.statvfs(W).f_frsize
D=W/'r2-third-preservation' if free>len(raw)+5000000 else A/'delivery'
D.mkdir();(D/'parts').mkdir();parts=[]
for n,offset in enumerate(range(0,len(raw),524288)):
 b=raw[offset:offset+524288];p=D/'parts'/f'part-{n:04d}.bin';p.write_bytes(b);parts.append(dict(path=p.name,**ident(b)))
assert b''.join((D/'parts'/x['path']).read_bytes() for x in parts)==raw
index=dict(schema='heptakernel.c5db-third-ordered-parts.v1',source_commit=record['source_commit'],archive=ident(raw),parts=parts,groups=counts_by_group,payload_files=len(entries),payload_bytes=manifest['payload_bytes'],all_original_bytes_modes_and_parts_reread=True)
(D/'parts/index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n');(D/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
for n in ('command.json','complete-reread.json','stdout.txt','stderr.txt'):(D/n).write_bytes((C/n).read_bytes())
if (OUT/'standalone-stack.json').is_file():(D/'standalone-stack.json').write_bytes((OUT/'standalone-stack.json').read_bytes())
delivery=[dict(path=p.relative_to(D).as_posix(),local_path=str(p),**ident(p.read_bytes())) for p in sorted(D.rglob('*')) if p.is_file()]
(D/'delivery.json').write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(preservation_complete=True,directory=str(D),workspace_delivery=D.is_relative_to(W),archive=ident(raw),parts=len(parts),payload_files=len(entries),payload_bytes=manifest['payload_bytes'],groups=counts_by_group,delivery=delivery),sort_keys=True),flush=True)
sys.exit(0 if record.get('returncode')==0 and not summary.get('reread_error') else 1)
