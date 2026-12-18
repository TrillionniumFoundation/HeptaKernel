import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
raw=sys.stdin.buffer.read();request=json.loads(raw)
D=Path(request['root']);R=D/'source';EV=D/'evidence';M=D/'matrix-build'
BASE=Path('/data/heptakernel-284970-build/native106-5a65bec5e394')
OLD105=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c')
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
for name,content in request['inline_source_files'].items():
 relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
 target=D/'provided-source'/relative;target.parent.mkdir(parents=True,exist_ok=True)
 target.write_text(content);target.chmod(0o644)
 assert request['source_overrides'][name]==str(target)
record=dict(schema='heptakernel.native106-fresh-source-build-pipeline.v3',
 candidate_commit=request['candidate_commit'],candidate_tree=request['candidate_tree'],
 source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,status='RUNNING',
 stages=[],guest_executions=0,native_objects_reused_from_old_attempts=False,
 earlier_failed_build_relabelled=False)
begin=time.time()
try:
 frozen_path=BASE/'evidence/source-freeze-before.json';frozen_raw=frozen_path.read_bytes()
 assert hashlib.sha256(frozen_raw).hexdigest()=='fbcc14b9a7b9c264b50e57a0674ad683de545ffadbf92ccaada72579a6c2a503'
 frozen=json.loads(frozen_raw)
 assert frozen['source_commit']=='5a65bec5e3940a3b60f0f99fc36cae65c8146cb2'
 assert frozen['source_tree']=='4e6b59d75e98cf4ef50e766b9fb9a96d0fcf89b2'
 assert len(frozen['all_files'])==3031 and not frozen['problems']
 all_git={name:dict(path=name,mode=mode,bytes=size,git_blob_sha1=sha)
  for name,mode,size,sha in request['candidate_git_tuples']}
 assert len(all_git)==len(request['candidate_git_tuples'])==request['candidate_blob_count']
 assert all(len(row['git_blob_sha1'])==40 and row['mode'] in ('100644','100755') for row in all_git.values())
 overrides=request['source_overrides'];assert overrides and len(overrides)==len(set(overrides))
 expected_names=set(frozen['all_files'])|set(overrides)
 assert len(expected_names)==request['expected_staged_files']
 before={}
 for name,row in frozen['all_files'].items():
  path=BASE/'source'/name
  assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(BASE/'source')
  observed=ident(path)
  assert all(observed[k]==row[k] for k in ('bytes','sha256','git_blob_sha1','mode')),name
  before[str(path)]=observed
 source_inputs={}
 for name,path in overrides.items():
  relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
  p=Path(path);assert p.is_absolute() and p.is_file() and not p.is_symlink() and p.resolve()==p
  value=ident(p);wanted=all_git[name]
  assert all(value[k]==wanted[k] for k in ('bytes','git_blob_sha1')),name
  source_inputs[name]=value;before[str(p)]=value
 staged=[]
 for name in sorted(expected_names):
  relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
  wanted=all_git[name];target=R/relative;target.parent.mkdir(parents=True,exist_ok=True)
  source=Path(overrides[name]) if name in overrides else BASE/'source'/name
  value=source.read_bytes()
  assert hashlib.sha1(b'blob '+str(len(value)).encode()+b'\0'+value).hexdigest()==wanted['git_blob_sha1'],name
  target.write_bytes(value);target.chmod(0o755 if wanted['mode']=='100755' else 0o644)
  observed=ident(target)
  assert all(observed[k]==wanted[k] for k in ('bytes','git_blob_sha1','mode')),name
  staged.append(wanted)
 assert frozen_path.read_bytes()==frozen_raw
 for path,item in before.items():assert ident(path)==item
 save(EV/'candidate-git-source-manifest.json',staged)
 save(EV/'original-copy-inputs.json',before)
 old_tools=OLD105/'evidence/stage-init-report.json';old_tools_raw=old_tools.read_bytes()
 (EV/'stage-init-report.json').write_bytes(old_tools_raw)
 save(EV/'stage-files-report.json',dict(status='EXACT_CANDIDATE_BLOBS_INSTALLED',
  candidate_commit=request['candidate_commit'],candidate_tree=request['candidate_tree'],
  staged_files=len(staged),source_base_manifest=ident(frozen_path),
  original_tools_manifest=ident(old_tools),overridden_source_inputs=source_inputs,
  original_sources_unchanged=True,old105_or_failed106_source_or_output_written=False))
 M.mkdir();(M/'disk-init-runtime').mkdir();(R/'build').mkdir()
 (D/'output').mkdir();(D/'output/runtime').mkdir()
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
 for path,item in before.items():assert ident(path)==item
 record['all_original_copy_inputs_unchanged_after_build']=True
except BaseException as error:
 record.update(status='CONTROLLER_ERROR',error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 record['duration_seconds']=time.time()-begin;save(EV/'fresh-build-pipeline-summary.json',record)
 print(json.dumps(dict(status=record['status'],duration_seconds=record['duration_seconds']),sort_keys=True),flush=True)
sys.exit(0 if record['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' else 1)
