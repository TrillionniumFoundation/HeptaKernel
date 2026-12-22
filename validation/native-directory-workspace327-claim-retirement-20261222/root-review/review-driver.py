import ctypes,hashlib,json,os,shutil,subprocess,sys,time,traceback,types
from pathlib import Path
BASE=Path('/home/qq/.heptakernel-active-6caa')
COHORT=BASE/'directory-workspace327-claim-retirement-native-r1'
ROOT=COHORT/'HeptaKernel'
OUT=BASE/'directory-claim-retirement-root-review-r2';OUT.mkdir(exist_ok=False)
CFG=json.loads(Path(sys.argv[1]).read_bytes())
(OUT/'input.json').write_text(json.dumps(CFG,indent=2,sort_keys=True)+'\n')
commands=[];started=[];originals={}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def ident(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def write(name,v): (OUT/name).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
result=dict(schema='heptakernel.directory327-claim-retirement-root-saved-review.v1',status='FAIL',
 new_hia_compiler_processes=0,new_native_gate_calls=0,new_native_subject_calls=0,new_guest_executions=0,
 new_physical_or_privileged_calls=0,full_linux_acceptance='HOLD',original_reports={})
start=time.monotonic()
try:
 prior=BASE/'directory-claim-retirement-root-review-r1/report.json'
 prior_data=json.loads(prior.read_bytes())
 assert prior_data['status']=='FAIL' and prior_data['error']=="KeyError('observed_process_launches')" and prior_data['actual_decoder_processes']==0
 result['previous_review_attempt']=dict(report=ident(prior),error=prior_data['error'],new_decoders=0,new_subject_calls=0)

 for name,expected in CFG['reports'].items():
  p=COHORT/name/'report.json';raw=p.read_bytes()
  assert len(raw)==expected['bytes'] and sha(raw)==expected['sha256'],name
  originals[str(p)]=raw;result['original_reports'][name]=ident(p)
 graph=json.loads(originals[str(COHORT/'closed-graph-r1/report.json')])
 native=json.loads(originals[str(COHORT/'host-r1/report.json')])
 saved=json.loads(originals[str(COHORT/'saved-r1/report.json')])
 assert graph['status']=='COMPILED' and native['status']==saved['status']=='PASS'
 assert len(graph['source_inputs'])==247 and len(native['source_inputs'])==268
 pins={**CFG['published_git_pins'],**CFG['candidate_git_pins']}
 assert len(CFG['published_git_pins'])==259 and len(CFG['candidate_git_pins'])==9
 assert set(pins)==set(native['source_inputs'])
 source_checks={}
 for name,row in native['source_inputs'].items():
  p=ROOT/name;raw=p.read_bytes()
  assert row==ident(p) and git(raw)==pins[name],name
  source_checks[name]={**row,'git_blob_sha':git(raw),'identity_source':'candidate-primary-bytes' if name in CFG['candidate_git_pins'] else 'published-github-blob'}
 for name,row in graph['source_inputs'].items():
  assert row==native['source_inputs'][name],name
 missing_originals=('src/default_task_workspace_activation.hepta','src/disk_init_workspace_claim.hepta','compatibility/disk-init-workspace-claim-abi.json','tests/default_task_workspace_mapping_cases.py')
 assert all(n in graph['source_inputs'] and n in native['source_inputs'] for n in missing_originals)
 write('source-checks.json',source_checks)
 audit=json.loads(originals[str(COHORT/'source-audit-r1/report.json')])
 assert audit['status']=='PASS' and audit['declared_source_count']==268
 assert audit['actual_project_read_count']==225 and audit['loaded_project_module_count']==167
 assert audit['pure_model_transitions']==2401
 assert set(audit['source_inputs'])=={str(ROOT/name) for name in native['source_inputs']}
 for path,row in audit['source_inputs'].items():assert row==ident(path)
 assert all(name in audit['actual_project_reads'] for name in missing_originals)
 assert {row['omitted_declaration'] for row in audit['omission_controls']}==set(missing_originals)
 assert all(row['actual_open_observed'] and row['omitted_inventory_would_be_rejected'] for row in audit['omission_controls'])
 assert audit['missing_declared_inputs']==[] and audit['project_writes']==[] and audit['process_launch_attempts']==[] and audit['native_loading_attempts']==[]
 native_load_attempts=[];allow_process=[False]
 def root_audit(event,args):
  if event.startswith('ctypes.dl'):
   native_load_attempts.append(event);raise AssertionError(('native loading/resolution forbidden',event))
  if event in ('os.system','os.exec'):raise AssertionError(('process execution forbidden',event))
  if event in ('subprocess.Popen','os.posix_spawn') and not allow_process[0]:
   raise AssertionError(('project import process forbidden',event))
 sys.addaudithook(root_audit)
 result['source_open_audit_identity']=ident(COHORT/'source-audit-r1/report.json')
 result['actual_project_reads_in_producer_audit']=225
 result['actual_loaded_modules_in_producer_audit']=167
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import test_directory_workspace327_claim_retirement as original
 assert original.__file__==str(ROOT/'tests/test_directory_workspace327_claim_retirement.py')
 original_run,original_popen=subprocess.run,subprocess.Popen
 decoder=Path(graph['tools']['objdump']['path']).resolve()
 assert ident(decoder)==graph['tools']['objdump']
 def forbidden(*a,**k):raise AssertionError('Root review prohibits native library loading or subject execution')
 def guarded_popen(*a,**k):
  args=a[0] if a else k['args']
  assert not k.get('shell') and isinstance(args,(list,tuple)) and len(args)==13,args
  assert Path(args[0]).resolve()==decoder and list(args[1:11])==['-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel','--insn-width=16'],args
  assert args[11].startswith('--adjust-vma=') and Path(args[12]).name=='text.bin'
  assert Path(args[12]).is_relative_to(Path(os.environ['TMPDIR']))
  p=original_popen(*a,**k);started.append(dict(argv=list(args),pid=p.pid,tool='original-full-text-decoder'));return p
 def recorded_run(*a,**k):
  args=a[0] if a else k['args'];index=len(commands);row=dict(index=index,argv=list(args),status='RUNNING');commands.append(row)
  try:
   run=original_run(*a,**k)
   row.update(returncode=run.returncode,status='PASS' if run.returncode==0 else 'FAIL')
   for label,value in (('stdout',run.stdout),('stderr',run.stderr)):
    raw=value.encode() if isinstance(value,str) else value
    assert isinstance(raw,bytes),(label,type(raw))
    p=OUT/('decoder-'+str(index)+'.'+label);p.write_bytes(raw);row[label]=ident(p)
   return run
  except BaseException as error:row.update(status='FAIL',error=repr(error));raise
  finally:write('decoder-commands.json',commands)
 ctypes.CDLL=forbidden;ctypes.PyDLL=forbidden;subprocess.Popen=guarded_popen;subprocess.run=recorded_run;allow_process[0]=True
 args=types.SimpleNamespace(verify_only=str(COHORT/'host-r1/report.json'),output=str(OUT/'independent-saved'))
 reviewed=original.saved(args)
 assert reviewed['status']=='PASS' and reviewed['replayed_observations']==2401
 assert reviewed['entries']==native['entries']==saved['entries']=={'check':1125,'prepare':493,'validate':749,'claim':34}
 assert reviewed['verified_original_gate_refusals']==reviewed['replayed_synthetic_observation_controls']==3
 assert (graph['actual_hia_compiler_processes'],graph['actual_native_gate_calls'],native['actual_hia_compiler_processes'],native['actual_native_gate_calls'])==(34,6,1,3)
 assert all(row['status']=='PASS' and row['returncode']==0 for row in commands)
 assert len(commands)==len(started) and len(started)>0
 for path,raw in originals.items():assert Path(path).read_bytes()==raw,path
 for name,row in source_checks.items():assert ident(ROOT/name)=={k:row[k] for k in ('path','bytes','sha256')}
 result.update(status='PASS',source_inputs_checked=268,published_source_blobs_checked=259,new_candidate_source_blobs_checked=9,
 corrected_native_source_inputs=247,corrected_observer_source_inputs=268,four_dynamic_original_inputs_bound=True,
 original_ordinary_native_returns=2401,independently_replayed_observations=2401,
 entries=reviewed['entries'],original_native_gate_refusals_rechecked=3,synthetic_observation_controls_replayed=3,
 independent_saved_report=ident(OUT/'independent-saved/report.json'),source_checks=ident(OUT/'source-checks.json'),
 unchanged_original_full_saved_reader=True,native_load_attempts=native_load_attempts,complete_source_object_text_and_buffer_recheck=True,
 original_reports_unchanged=True,original_63808_standalone_stack_recomputed=True,
 protected_state_or_whole_image_qualification=False)
except BaseException as error:
 result.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 result.update(elapsed_seconds=time.monotonic()-start,actual_decoder_processes=len(started),decoder_processes=started)
 write('report.json',result)
 print(json.dumps({k:result[k] for k in ('schema','status','actual_decoder_processes','new_hia_compiler_processes','new_native_gate_calls','new_native_subject_calls','new_guest_executions','error') if k in result},sort_keys=True))
