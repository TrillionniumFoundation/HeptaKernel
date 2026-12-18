import hashlib,json,subprocess,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba')
ROOT=D/'source';EV=D/'evidence';ATT=EV/'recovered-freeze-build56'
PARAMS=json.loads((EV/'pipeline-parameters.json').read_bytes())
COMMIT='3d282b5fc6bad2127f00188ec6ce27c4be43793a';TREE='6a8c729a4330614982f5e426e0e82cc92aabe204'
ATT.mkdir()
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):
 with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
original_paths=[EV/'fresh-build-pipeline-summary.json',EV/'freeze.status.json',
 EV/'freeze.stdout',EV/'freeze.stderr',EV/'source-freeze-before.json',
 EV/'pipeline-parameters.json',EV/'fresh-build.py']
originals={str(p):identity(p) for p in original_paths}
record=dict(schema='heptakernel.native106-source-closure-review-and-fresh-build.v1',
 status='FAIL',source_commit=COMMIT,source_tree=TREE,original_attempt_status='STAGE_FAILED',
 original_failure_relabelled=False,stages=[],original_files=originals,
 native_objects_reused_from_old_attempts=False,guest_executions=0,full_linux_acceptance='HOLD')
start=time.monotonic()
try:
 original=json.loads((EV/'fresh-build-pipeline-summary.json').read_bytes())
 assert original['status']=='STAGE_FAILED' and len(original['stages'])==1
 assert original['stages'][0]['phase']=='freeze' and original['stages'][0]['exit_code']==1
 assert original['candidate_commit']==COMMIT and original['candidate_tree']==TREE
 assert not (EV/'build01').exists() and not any((D/'output/runtime').iterdir())
 observed=json.loads((EV/'freeze.stdout').read_bytes())
 assert observed['status']=='EXACT_SOURCE_FREEZE_PASS' and observed['saved_readback']['status']=='PASS'
 assert observed['saved_readback']['complete_saved_readback'] is True
 current=json.loads((EV/'source-freeze-before.json').read_bytes())
 assert current['source_commit']==COMMIT and current['source_tree']==TREE
 assert current['staged_file_count']==len(current['all_files'])==3037
 assert current['source_count']==len(current['source_inputs'])==617
 assert current['native_source_count']==len(current['native_source_paths'])==550
 assert identity(EV/'source-freeze-before.json')['sha256']=='05b09d51290d92527055b5420eeff6b7cdf507bcdd81bdfa9dcc8b7bcb98edff'
 old_path=Path('/data/heptakernel-284970-build/native106-source-freezer-preflight46/source-freeze.json')
 old_id=identity(old_path);assert old_id['sha256']=='a805d525027767d5aa992b7c23f67e6a3e18e9954228e714aa837b59312d4332'
 previous=json.loads(old_path.read_bytes())
 assert previous['source_count']==616 and previous['native_source_count']==549
 old_runtime={x['path'] for x in previous['source_inputs']}
 new_runtime={x['path'] for x in current['source_inputs']}
 old_native=set(previous['native_source_paths']);new_native=set(current['native_source_paths'])
 producer='tools/freeze_disk_init_fionbio_source.py'
 assert new_runtime-old_runtime==new_native-old_native=={producer}
 assert old_runtime<=new_runtime and old_native<=new_native
 assert current['all_files'][producer]['git_blob_sha1']=='e284108774d6870c5ee4a96ed698fdb22cc5119c'
 assert current['freezer']==current['all_files'][producer]
 difference=dict(schema='heptakernel.source-freezer-same-scope-difference.v1',status='PASS',
 old_freeze=old_id,new_freeze=identity(EV/'source-freeze-before.json'),
 old_runtime_count=616,new_runtime_count=617,old_native_count=549,new_native_count=550,
 added_runtime=[producer],added_native=[producer],removed_runtime=[],removed_native=[],
 cause='The source collector includes __main__ when its file is inside ROOT; the released freezer now resides in ROOT/tools.',
 original_outer_count_assertion_failed=True,source_freezer_saved_readback_passed=True,
 native_output_initially_empty=True,native_compilations=0,guest_executions=0)
 write(ATT/'closure-difference.json',difference);record['closure_difference']=identity(ATT/'closure-difference.json')
 commands=[
 ('reverify-frozen-source',PARAMS['prefix']+['/usr/bin/python3.12','-I','-S','-B',
   str(ROOT/producer),'--verify-only',str(EV/'source-freeze-before.json')],300),
 ('first-native-build',PARAMS['prefix']+['/usr/bin/python3.12','-I','-S','-B',
   str(EV/'fresh-build.py')],15300)]
 for phase,argv,timeout in commands:
  write(ATT/(phase+'.command.json'),argv)
  print(json.dumps(dict(phase=phase,argv=argv),sort_keys=True),flush=True)
  begin=time.monotonic()
  with (ATT/(phase+'.stdout')).open('xb') as out,(ATT/(phase+'.stderr')).open('xb') as err:
   result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout,check=False)
  row=dict(phase=phase,argv=argv,exit_code=result.returncode,duration_seconds=time.monotonic()-begin,
   stdout=identity(ATT/(phase+'.stdout')),stderr=identity(ATT/(phase+'.stderr')))
  write(ATT/(phase+'.status.json'),row);record['stages'].append(row)
  print(json.dumps(dict(phase=phase,exit_code=result.returncode,duration_seconds=row['duration_seconds']),sort_keys=True),flush=True)
  assert result.returncode==0,phase
  if phase=='reverify-frozen-source':
   verified=json.loads((ATT/(phase+'.stdout')).read_bytes())
   assert verified['status']=='PASS' and verified['complete_saved_readback'] is True
   assert (verified['staged_file_count'],verified['source_count'],verified['native_source_count'])==(3037,617,550)
   assert verified['source_commit']==COMMIT
  else:
   built=json.loads((EV/'build01/summary.json').read_bytes())
   assert built['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and built['exit_code']==0
   assert built['source_commit']==COMMIT and built['sources_unchanged'] and built['pinned_tools_unchanged']
   record['native_build_summary']=identity(EV/'build01/summary.json')
 assert {str(p):identity(p) for p in original_paths}==originals
 assert identity(old_path)==old_id
 record.update(status='BUILT_AND_INDEPENDENTLY_VERIFIED',all_original_failure_and_source_records_unchanged=True)
except BaseException as error:
 record.update(status='FAILED',error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 record['duration_seconds']=time.monotonic()-start;write(ATT/'summary.json',record)
 print(json.dumps({key:record[key] for key in ('status','error','duration_seconds','native_build_summary') if key in record},sort_keys=True),flush=True)
sys.exit(0 if record['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' else 1)
