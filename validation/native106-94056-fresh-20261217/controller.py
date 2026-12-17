import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
raw=sys.stdin.buffer.read();request=json.loads(raw)
D=Path(request['root']);R=D/'source';EV=D/'evidence';M=D/'matrix-build'
P=Path('/data/heptakernel-284970-build/fionbio-runtime-preflight19')
OLD=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c')
def ident(path):
 p=Path(path);value=p.read_bytes()
 return dict(path=str(p),bytes=len(value),sha256=hashlib.sha256(value).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(value)).encode()+b'\0'+value).hexdigest(),
  mode='100755' if p.stat().st_mode&0o111 else '100644')
def save(path,value):
 with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
assert D.resolve()==D and not D.exists()
D.mkdir(mode=0o700);R.mkdir();EV.mkdir();(D/'tmp').mkdir()
(EV/'pipeline-parameters.json').write_bytes(raw)
record=dict(schema='heptakernel.native106-fresh-source-build-pipeline.v1',
 candidate_commit=request['candidate_commit'],candidate_tree=request['candidate_tree'],
 source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,status='RUNNING',
 stages=[],guest_executions=0,native_objects_reused_from_old_attempts=False)
begin=time.time()
try:
 base_raw=(OLD/'evidence/source-freeze-before.json').read_bytes()
 assert hashlib.sha256(base_raw).hexdigest()=='1f4826a00c79b7df987da2fafec019d04755d804ca6380f564ce8e2155ecd6dc'
 base=json.loads(base_raw);assert len(base['all_files'])==2994
 prior_raw=(P/'source-freeze.json').read_bytes();prior=json.loads(prior_raw)
 overlay_raw=(P/'overlay.json').read_bytes();overlay=json.loads(overlay_raw)
 assert prior['base_commit']==base['source_commit'] and prior['overlay_files']==len(overlay)==35
 expected_names=set(base['all_files'])|{row['path'] for row in overlay}
 assert len(expected_names)==3023 and set(prior['all_files'])==expected_names
 all_git={name:dict(path=name,mode=mode,bytes=size,git_blob_sha1=sha) for name,mode,size,sha in request['candidate_git_tuples']}
 assert len(all_git)==len(request['candidate_git_tuples'])==7091
 for name,row in prior['all_files'].items():
  p=P/'source'/name;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(P/'source')
  observed=ident(p);assert all(observed[k]==row[k] for k in ('bytes','sha256','git_blob_sha1','mode')),name
 patch=request['checker'];assert patch['path']=='tools/check_disk_init_fionbio_syscall_exit_stack.py'
 assert ident(P/'source'/patch['path'])['git_blob_sha1']=='c18125385953ed281e6a078971a3850b59110adc'
 staged=[]
 for name in sorted(expected_names):
  relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
  wanted=all_git[name];target=R/relative;target.parent.mkdir(parents=True,exist_ok=True)
  value=patch['content'].encode() if name==patch['path'] else (P/'source'/relative).read_bytes()
  target.write_bytes(value);target.chmod(0o755 if wanted['mode']=='100755' else 0o644)
  observed=ident(target)
  assert all(observed[k]==wanted[k] for k in ('bytes','git_blob_sha1','mode')),name
  staged.append(wanted)
 assert ident(R/patch['path'])['git_blob_sha1']==patch['git_blob_sha1']=='1e1105a791092847df55065f7d2059f2fb065333'
 assert (P/'source-freeze.json').read_bytes()==prior_raw and (P/'overlay.json').read_bytes()==overlay_raw
 for name,row in prior['all_files'].items():
  observed=ident(P/'source'/name)
  assert all(observed[k]==row[k] for k in ('bytes','sha256','git_blob_sha1','mode')),name
 save(EV/'candidate-git-source-manifest.json',staged)
 old_tools=OLD/'evidence/stage-init-report.json';old_tools_raw=old_tools.read_bytes()
 (EV/'stage-init-report.json').write_bytes(old_tools_raw)
 save(EV/'stage-files-01-report.json',dict(status='EXACT_CANDIDATE_BLOBS_INSTALLED',
  candidate_commit=request['candidate_commit'],candidate_tree=request['candidate_tree'],
  staged_files=len(staged),source_preflight_manifest=ident(P/'source-freeze.json'),
  original_tools_manifest=ident(old_tools),changed_preflight_source_paths=[patch['path']],
  original_preflight_source_unchanged=True,old105_source_or_output_written=False))
 M.mkdir();(M/'disk-init-runtime').mkdir();(R/'build').mkdir();(D/'output').mkdir();(D/'output/runtime').mkdir()
 save(EV/'namespace-layout.json',request['layout'])
 for name,source in (('freeze-source.py',request['freeze_source']),('fresh-build.py',request['build_source'])):
  compile(source,name,'exec');(EV/name).write_text(source)
 for name,script,timeout in (('freeze','freeze-source.py',300),('fresh-build','fresh-build.py',15300)):
  argv=request['prefix']+['/usr/bin/python3.12','-I','-S','-B',str(EV/script)]
  print(json.dumps(dict(phase=name,argv=argv),sort_keys=True),flush=True);started=time.time()
  with (EV/(name+'.stdout')).open('xb') as out,(EV/(name+'.stderr')).open('xb') as err:
   completed=subprocess.run(argv,stdout=out,stderr=err,timeout=timeout,check=False)
  stage=dict(phase=name,argv=argv,exit_code=completed.returncode,duration_seconds=time.time()-started)
  save(EV/(name+'.status.json'),stage);record['stages'].append(stage)
  print(json.dumps(stage,sort_keys=True),flush=True)
  if completed.returncode:record['status']='STAGE_FAILED';break
 else:record['status']='BUILT_AND_INDEPENDENTLY_VERIFIED'
except BaseException as error:
 record.update(status='CONTROLLER_ERROR',error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 record['duration_seconds']=time.time()-begin;save(EV/'fresh-build-pipeline-summary.json',record)
 print(json.dumps(dict(status=record['status'],duration_seconds=record['duration_seconds']),sort_keys=True),flush=True)
sys.exit(0 if record['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' else 1)
