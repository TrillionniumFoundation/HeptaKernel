import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
PARAMS=json.loads((Path(__file__).resolve().parent/'pipeline-parameters.json').read_bytes())
TASK=Path(PARAMS['root']);ROOT=TASK/'source';EV=TASK/'evidence';ATT=EV/'build01';OUT=ROOT/'build/disk-init-runtime'
COMMIT=PARAMS['candidate_commit'];TREE=PARAMS['candidate_tree']
ATT.mkdir()
def ident(p):
 p=Path(p);data=p.read_bytes()
 return dict(path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
def write(p,data):
 with Path(p).open('x') as h:json.dump(data,h,indent=2,sort_keys=True);h.write('\n')
freeze_path=EV/'source-freeze-before.json';freeze_identity=ident(freeze_path)
def verify_sources():
 assert ident(freeze_path)==freeze_identity
 frozen=json.loads(freeze_path.read_bytes())
 assert frozen['source_commit']==COMMIT and frozen['source_tree']==TREE and not frozen['problems']
 assert frozen['staged_file_count']==len(frozen['all_files'])==PARAMS['expected_staged_files']
 assert frozen['source_count']==len(frozen['source_inputs'])>0
 for name,row in frozen['all_files'].items():
  path=ROOT/name;assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
  actual=ident(path)
  assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256'] and actual['git_blob_sha1']==row['git_blob_sha1'],name
  assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
 return frozen
def verify_tools():
 initial=json.loads((EV/'stage-init-report.json').read_bytes())
 for old in initial['tools']:
  actual=ident(old['path'])
  assert actual['bytes']==old['bytes'] and actual['sha256']==old['sha256'] and actual['git_blob_sha1']==old['git_blob_sha1'],old['path']
 return len(initial['tools'])
assert ident('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
assert os.environ['GITHUB_SHA']==COMMIT and 'LD_LIBRARY_PATH' not in os.environ and 'LD_PRELOAD' not in os.environ
assert os.environ['TMPDIR']==str(TASK/'tmp')
frozen=verify_sources();tools=verify_tools()
config=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
assert ident(config)['sha256']=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
arguments=json.loads(config.read_bytes())['compiler_arguments'];assert len(arguments)==30
assert OUT.is_dir() and not any(OUT.iterdir())
argv=[sys.executable,'-B',str(ROOT/'tools/ensure_disk_init_fionbio_runtime.py'),*arguments,'--output',str(OUT)]
record=dict(schema='heptakernel.native106-fresh-original-ensure-execution.v2',source_commit=COMMIT,source_tree=TREE,
 source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,source_count=frozen['source_count'],staged_file_count=frozen['staged_file_count'],
 source_freeze=freeze_identity,compiler_inputs=ident(config),pinned_file_count=tools,argv=argv,cwd=str(ROOT),
 namespace_layout=json.loads((EV/'namespace-layout.json').read_bytes()),
 environment=dict(PATH=os.environ['PATH'],TMPDIR=os.environ['TMPDIR'],GITHUB_SHA=COMMIT,LD_LIBRARY_PATH='ABSENT'),
 original_inner_command_timeout_seconds=7200,outer_timeout_seconds=15000,status='RUNNING',guest_executions=0,native_objects_reused_from_old_attempts=False,
 original105_build_read_only=True,full_linux_acceptance='HOLD',full_runtime_qualification_claimed=False)
write(ATT/'command.json',record);start=time.time()
print(json.dumps(dict(phase='ensure-runtime',argv=argv,source_count=frozen['source_count'],source_commit=COMMIT),sort_keys=True),flush=True)
try:
 with (ATT/'stdout').open('xb') as out,(ATT/'stderr').open('xb') as err:
  result=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=15000,check=False)
 record['exit_code']=result.returncode;record['status']='ENSURE_FAILED'
 record['sources_unchanged']=bool(verify_sources());record['pinned_tools_unchanged']=verify_tools()==tools
 if result.returncode==0:
  path=(OUT/'report.json').resolve();report=json.loads(path.read_bytes())
  assert report['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1'
  assert report['status']=='BUILT' and report['runtime_qualified'] is False
  assert report['native_linked_object_count']==len(report['native']['object_paths'])==106
  assert report['native']['status']=='COMPILED'
  assert len(report['native_call_binding'])==44
  assert len({row['target_symbol'] for row in report['native_call_binding'].values()})==34
  revision=path.parent.parent
  assert json.loads((revision/'build.status.json').read_bytes())=={'exit_code':0}
  assert json.loads((revision/'verify.status.json').read_bytes())=={'exit_code':0}
  verification_command=json.loads((revision/'verify.command.json').read_bytes())
  assert verification_command==[sys.executable,'-B',str(ROOT/'tools/build_disk_init_fionbio_runtime.py'),'--verify-only',str(path)]
  for name,row in report['source_inputs'].items():
   frozen_row=frozen['all_files'][name]
   assert row['sha256']==frozen_row['sha256'] and row['bytes']==frozen_row['bytes']
  record.update(status='BUILT_AND_INDEPENDENTLY_VERIFIED',runtime_report=ident(path),native_report=ident(path.parent/'native/report.json'),
   native_linked_object_count=106,native_call_count=44,unique_called_exports=34,runtime_qualified=False,
   actual_runtime_source_input_count=len(report['source_inputs']),actual_native_source_input_count=len(report['native']['source_inputs']),
   independent_verify_status=ident(revision/'verify.status.json'),independent_verify_command=verification_command,
   original_builder_status=ident(revision/'build.status.json'),current_link=os.readlink(OUT/'current'),
   actual_source_subset_not_in_initial_runtime_paths=sorted(set(report['source_inputs'])-{row['path'] for row in frozen['source_inputs']}),
   original_runtime_paths_not_in_actual_source_subset=sorted({row['path'] for row in frozen['source_inputs']}-set(report['source_inputs'])))
except BaseException as error:
 record['error']=repr(error);record['status']='RUNNER_ERROR';traceback.print_exc()
finally:
 record['duration_seconds']=time.time()-start
 for name in ('stdout','stderr'):
  path=ATT/name
  if path.exists():record[name]=ident(path)
 write(ATT/'summary.json',record)
 print(json.dumps({key:record[key] for key in ('status','exit_code','error','duration_seconds','runtime_report','native_report','actual_runtime_source_input_count','sources_unchanged','pinned_tools_unchanged') if key in record},sort_keys=True),flush=True)
sys.exit(0 if record['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' else 1)
