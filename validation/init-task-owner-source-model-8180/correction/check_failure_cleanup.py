from pathlib import Path
import ast,copy,hashlib,json,tempfile
oldp=Path('/workspace/scratch/8180d1087e74/heptakernel-8180/init-task-owner-model-work/tools/check_disk_init_task_owner_source.py')
newp=Path('/workspace/scratch/8180d1087e74/heptakernel-8180/init-task-owner-model-failure-fix-work/tools/check_disk_init_task_owner_source.py')
root=newp.parents[1]
oldraw,newraw=oldp.read_bytes(),newp.read_bytes()
oldtree,newtree=ast.parse(oldraw),ast.parse(newraw)
def functions(tree):
 return {n.name:n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
of,nf=functions(oldtree),functions(newtree)
assert set(of)==set(nf)
unchanged=[name for name in of if name!='main' and ast.dump(of[name],include_attributes=False)==ast.dump(nf[name],include_attributes=False)]
assert len(unchanged)==len(of)-1
om,nm=copy.deepcopy(of['main']),copy.deepcopy(nf['main'])
ot=[n for n in om.body if isinstance(n,ast.Try)]
nt=[n for n in nm.body if isinstance(n,ast.Try)]
assert len(ot)==len(nt)==1 and len(ot[0].handlers)==len(nt[0].handlers)==1
fixed_body=copy.deepcopy(nt[0].handlers[0].body)
nt[0].handlers[0].body=copy.deepcopy(ot[0].handlers[0].body)
assert ast.dump(om,include_attributes=False)==ast.dump(nm,include_attributes=False)
whole_old,whole_new=copy.deepcopy(oldtree),copy.deepcopy(newtree)
for i,n in enumerate(whole_new.body):
 if isinstance(n,ast.FunctionDef) and n.name=='main':whole_new.body[i]=copy.deepcopy(of['main'])
assert ast.dump(whole_old,include_attributes=False)==ast.dump(whole_new,include_attributes=False)
exercise=ast.FunctionDef(name='exercise_failure_handler',
 args=ast.arguments(posonlyargs=[],args=[ast.arg(arg=n) for n in ('output','base','campaign','model_loaded','error')],kwonlyargs=[],kw_defaults=[],defaults=[]),
 body=fixed_body,decorator_list=[])
module=ast.Module(body=[copy.deepcopy(nf[n]) for n in ('require','json_bytes','write_checked')]+[exercise],type_ignores=[])
ast.fix_missing_locations(module)
body_dump=ast.dump(ast.Module(body=fixed_body,type_ignores=[]),include_attributes=False).encode()
captured=[]
env={'json':json,'print':lambda *args,**kwargs:captured.append(' '.join(map(str,args)))}
exec(compile(module,str(newp)+'#failure-handler-only','exec'),env)
real_write=env['write_checked']
rows=[]
class Stream:
 def __init__(self,path,events):self.closed=False;self.path=path;self.events=events
 def flush(self):
  assert not self.path.exists(),'PASS existed during secondary flush'
  self.events.append('flush-failed-after-PASS-removal')
  raise OSError('simulated persistent stream flush failure')
 def close(self):
  assert not self.path.exists(),'PASS existed during secondary close'
  self.closed=True
  self.events.append('close-failed-after-PASS-removal')
  raise OSError('simulated persistent stream close failure')
class FakeCampaign:
 def __init__(self,path,events):
  self.attempt_file=Stream(path,events);self.case_file=Stream(path,events)
 def summary(self):return {'component_export_source_model_attempts':0}
for label,preexisting,stream_errors,write_error in [
 ('persistent-inventory-IO',True,False,False),
 ('no-prior-report-and-inventory-IO',False,False,False),
 ('stream-and-inventory-IO',True,True,False),
 ('inventory-and-FAILED-write-IO',True,False,True)]:
 with tempfile.TemporaryDirectory(prefix='cleanup-'+label+'-',dir=root) as directory:
  output=Path(directory);path=output/'report.json';events=[]
  before=b'{"status":"SOURCE_MODEL_CHECKS_PASS","synthetic_cleanup_fixture":true}\n' if preexisting else None
  if before is not None:path.write_bytes(before)
  def inventory(_output):
   assert _output==output and not path.exists(),'PASS not removed before inventory'
   events.append('inventory-failed-after-PASS-removal')
   raise OSError('simulated persistent inventory read failure')
  def failing_write(target,raw):
   assert target==path and not target.exists()
   target.write_bytes(b'{"status":"FAILED","synthetic_partial":')
   events.append('FAILED-write-partial-then-error')
   raise OSError('simulated FAILED receipt write failure')
  env['inventory_tree']=inventory
  env['write_checked']=failing_write if write_error else real_write
  campaign=FakeCampaign(path,events) if stream_errors else None
  result=env['exercise_failure_handler'](output,{'schema':'cleanup-file-IO-only'},campaign,False,OSError('simulated final artifact reread failure'))
  assert result==1
  after=path.read_bytes() if path.exists() else None
  if write_error:
   assert after is None
  else:
   obj=json.loads(after)
   assert obj['status']=='FAILED' and obj['artifact_inventory']=={} and obj['secondary_io_errors']
  assert after is None or b'SOURCE_MODEL_CHECKS_PASS' not in after
  rows.append({'case':label,'initial_report_hex':None if before is None else before.hex(),
   'final_report_hex':None if after is None else after.hex(),'exit_code':result,
   'events':events,'no_unverified_PASS_remained':True,
   'temporary_directory_removed_after_recording':True,'HIA_entries':0,'model_module_loads':0})
def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
assert oldp.read_bytes()==oldraw and newp.read_bytes()==newraw
report={'schema':'heptakernel.init-task-owner-model-failure-cleanup-check.v1','status':'TEMPORARY_FILE_FAILURE_CHECKS_PASS',
 'original_driver':identity(oldraw),'corrected_driver':identity(newraw),
 'delta':'Only main except-handler body changed; all normal-path source, fixture/oracle, model loading and replay functions are byte/AST-preserved.',
 'unchanged_other_functions_or_classes':unchanged,'main_nonexception_AST_unchanged':True,'all_other_top_level_AST_unchanged':True,
 'exercised_handler_AST_sha256':hashlib.sha256(body_dump).hexdigest(),
 'method':'Extracted exactly the new main except-handler AST and unchanged require/json_bytes/write_checked definitions; injected temporary-file I/O errors only. No driver main, HIA model, compiler or subject was invoked.',
 'cases':rows,'captured_failure_prints':captured,'case_count':len(rows),
 'executions':{'HIA_entries':0,'model_module_loads':0,'compiler_invocations':0,'linker_invocations':0,'native_subject_entries':0,'native_library_loads':0,'guest_runs':0},
 'preserved_original_positive_report':'3564efdfbf2bbcfea809dfda6882d1b566923b34',
 'preserved_original_byte_archive':'5674714d36d4bd9fddec83e4ff650a5d5e6fb2a7',
 'old_3377_source_model_attempts_not_relabelled_as_corrected_driver_execution':True,
 'scope':'The concrete persistent secondary-inventory and failure-write cases use ordinary writable temporary files; this does not claim that software can erase a filesystem artifact when every deletion/write operation is denied.'}
raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
out=root/'failure-cleanup-report.json'
assert not out.exists();out.write_bytes(raw);assert out.read_bytes()==raw
print(json.dumps({'status':report['status'],'old_driver':report['original_driver'],'new_driver':report['corrected_driver'],
 'cases':len(rows),'unchanged_functions_or_classes':len(unchanged),'report':identity(raw),'HIA_entries':0},sort_keys=True))
