import argparse,ast,builtins,copy,gc,hashlib,json,re,runpy,sys,textwrap,time,traceback
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument('--runtime-report',type=Path,required=True)
parser.add_argument('--expected-report-sha256',required=True)
parser.add_argument('--expected-report-bytes',type=int,required=True)
parser.add_argument('--expected-source-count',type=int,required=True)
parser.add_argument('--output-report',type=Path,required=True)
args=parser.parse_args()
assert re.fullmatch('[0-9a-f]{64}',args.expected_report_sha256)
assert args.expected_report_bytes>0 and args.expected_source_count>0
ROOT=Path('/home/qq/heptakernel-a34-loader-alias-runtime100-r1')
STAGE=ROOT/'build/a34-loader-alias-runtime100-r1/ci100-adaptation-r1'
REPORT=args.output_report.resolve()
assert REPORT.parent==STAGE and not REPORT.exists()
assert args.runtime_report.resolve().is_relative_to(ROOT)
started=time.time()
def identity(path):
 p=Path(path).resolve();h=hashlib.sha256();size=0
 with p.open('rb') as f:
  while chunk:=f.read(1048576):h.update(chunk);size+=len(chunk)
 return dict(path=str(p),bytes=size,sha256=h.hexdigest())
def authenticated_report(receipt):
 assert identity(receipt['path'])==receipt
 return json.loads(Path(receipt['path']).read_bytes())
def blocks(text):
 lines=text.splitlines();out=[];i=0
 while i<len(lines):
  m=re.search(r"\bpython3\b.*<<['\"]?([A-Za-z0-9_]+)['\"]?",lines[i])
  if m:
   j=i+1
   while j<len(lines) and lines[j].strip()!=m.group(1):j+=1
   assert j<len(lines)
   code=textwrap.dedent('\n'.join(lines[i+1:j]))+'\n'
   out.append(dict(code=code,first_line=i+2,tree=ast.parse(code)));i=j
  i+=1
 return out
def names(node):
 local={n.id for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)}
 return {n.id for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load)}-local
def targets(node):
 ts=node.targets if isinstance(node,ast.Assign) else []
 return {n.id for t in ts for n in ast.walk(t) if isinstance(n,ast.Name)}
def execute(node,env,filename):
 module=ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(node)],type_ignores=[]))
 exec(compile(module,filename,'exec'),env,env)
def prefix(body,env,filename,first_line):
 start=next(i for i,n in enumerate(body) if isinstance(n,ast.Assert) and names(n)&{'built','native'})
 executed=[];dynamic={};stop=None
 for node in body[start:]:
  if targets(node)&{'reports','out','receipt','summary','output','guest_reports','result'}:
   stop=dict(line=first_line+node.lineno-1,reason='campaign or output boundary');break
  missing=names(node)-set(env)-set(builtins.__dict__)
  if missing:
   stop=dict(line=first_line+node.lineno-1,reason='campaign inputs outside targeted execution',missing=sorted(missing));break
  assert isinstance(node,(ast.Assert,ast.Assign,ast.For)),type(node).__name__
  assertion_lines={n.lineno for n in ast.walk(node) if isinstance(n,ast.Assert)}
  def trace(frame,event,arg):
   if event=='line' and frame.f_code.co_filename==filename and frame.f_code.co_name=='<module>' and frame.f_lineno in assertion_lines:
    dynamic[frame.f_lineno]=dynamic.get(frame.f_lineno,0)+1
   return trace
  sys.settrace(trace)
  try:execute(node,env,filename)
  finally:sys.settrace(None)
  executed.append(dict(line=first_line+node.lineno-1,kind=type(node).__name__,assertion_statements=len(assertion_lines),source=ast.unparse(node)))
 return dict(status='PASS',statements=executed,assertion_statements=sum(x['assertion_statements'] for x in executed),
  actual_assertion_evaluations=sum(dynamic.values()),assertion_evaluations_by_line={str(first_line+k-1):v for k,v in sorted(dynamic.items())},stop_boundary=stop)
result=dict(schema='heptakernel.runtime100-ci-targeted-execution.v1',status='RUNNING',source_root=str(ROOT),
 full_github_workflows_executed=False,full_ci_matrix_executed=False,new_builds_executed=0,new_guest_boots_executed=0,
 binding_campaigns_reexecuted=False,original_reports_modified=False,full_linux_acceptance='HOLD',workflows=[])
result['invocation']=dict(runtime_report=str(args.runtime_report.resolve()),
 expected_report_sha256=args.expected_report_sha256,expected_report_bytes=args.expected_report_bytes,
 expected_source_count=args.expected_source_count,output_report=str(REPORT))
try:
 manifest_path=STAGE/'ci100-source-manifest.json'
 assert identity(manifest_path)['sha256']=='d4f39e0913e1db6c3f1fa98574bd2380de00045c71bf976578feb00705558929'
 manifest=json.loads(manifest_path.read_bytes())
 assert len(manifest['files'])==13;result['source_manifest']=identity(manifest_path)
 runtime_path=args.runtime_report.resolve();runtime_identity=identity(runtime_path)
 assert runtime_identity['bytes']==args.expected_report_bytes and runtime_identity['sha256']==args.expected_report_sha256
 built=json.loads(runtime_path.read_bytes());native=built['native'];executable=built['executable']['executable_binding'];aggregate=executable['bootcall_aggregate']
 assert built['status']=='BUILT' and built['native_linked_object_count']==native['linked_object_count']==100
 assert len(native['object_paths'])==len(native['object_sha256'])==100 and len(built['native_call_binding'])==25
 assert executable['total_native_object_count']==100 and executable['base_native_object_count']==99
 assert aggregate['object_inventory_count']==100 and executable['timercall_aggregate']['object_inventory_count']==99
 assert len(native['compiler_identities'])==12
 assert len({**native['compiler_identities'],'irq':native['timer']['compilers']['irq']})==13
 for name in ('boot','fault','syscall_exit','callback_finish'):assert built[name+'_stack_proof']['status']=='PASS'
 result['runtime_report']=runtime_identity
 result['runtime_facts']=dict(native_objects=100,assembly_calls=25,compiler_profiles=13,top_level_compiler_identities=12,
  executable_base_objects=99,aggregate_inventory=aggregate['object_inventory_count'],timercall_inventory=99,
  boot_required_bytes=built['boot_stack_proof']['required_stack_bytes'],boot_capacity=built['boot_stack_proof']['configured_stack_bytes'])
 result['images']=[]
 for key in ('linked','image'):
  receipt=built['executable'][key];assert identity(receipt['path'])==receipt;result['images'].append(dict(kind=key,identity=receipt))
 result['native_inputs']=[]
 for path,digest in zip(native['object_paths'],native['object_sha256']):
  row=identity(path);assert row['sha256']==digest;result['native_inputs'].append(row)
 for relative,receipt in built['source_inputs'].items():
  assert identity(ROOT/relative)==receipt,relative
  captured=identity(Path(built['output'])/'inputs'/relative)
  assert captured['bytes']==receipt['bytes'] and captured['sha256']==receipt['sha256'],relative
 assert len(built['source_inputs'])==args.expected_source_count;result['source_inputs_reread']=len(built['source_inputs'])
 base_env=dict(built=built,native=native,executable=executable,aggregate=aggregate,runtime_path=runtime_path,
  runtime_identity=runtime_identity,identity=identity,authenticated_report=authenticated_report,Path=Path,json=json,
  hashlib=hashlib,__builtins__=builtins.__dict__)
 direct=contracts=receipts=statements=evaluations=0
 for row in manifest['files']:
  if not row['path'].startswith('.github/workflows/'):continue
  path=ROOT/row['path'];assert identity(path)==dict(path=str(path.resolve()),**{k:v for k,v in row['after'].items() if k!='git_blob_sha'})
  before_path=STAGE/'before-ci100'/row['path']
  assert identity(before_path)==dict(path=str(before_path.resolve()),**{k:v for k,v in row['before'].items() if k!='git_blob_sha'})
  old=before_path.read_text();new=path.read_text();before_blocks,after_blocks=blocks(old),blocks(new)
  assert len(before_blocks)==len(after_blocks)
  one=dict(path=row['path'],source=identity(path),direct_guards=[],campaign_field_contracts=[],receipt_field_contracts=[],runtime_prefixes=[])
  for block_index,(before,after) in enumerate(zip(before_blocks,after_blocks)):
   a=[n for n in ast.walk(before['tree']) if isinstance(n,ast.Assert)]
   b=[n for n in ast.walk(after['tree']) if isinstance(n,ast.Assert)];assert len(a)==len(b)
   changed=False
   for previous,node in zip(a,b):
    if ast.dump(previous,include_attributes=False)==ast.dump(node,include_attributes=False):continue
    changed=True;details=dict(before=ast.unparse(previous),after=ast.unparse(node),source_line=after['first_line']+node.lineno-1)
    dependencies=names(node)
    if dependencies<=set(base_env)|set(builtins.__dict__):
     refused=False
     try:execute(previous,base_env,'old99/'+row['path'])
     except AssertionError:refused=True
     assert refused,details
     execute(node,base_env,'current100/'+row['path'])
     one['direct_guards'].append(dict(**details,old_result='ASSERTION_REJECTED',current_result='PASS'));direct+=1
    else:
     fields=[]
     ac=[n for n in ast.walk(previous) if isinstance(n,ast.Compare)]
     bc=[n for n in ast.walk(node) if isinstance(n,ast.Compare)];assert len(ac)==len(bc)
     for old_cmp,new_cmp in zip(ac,bc):
      if ast.dump(old_cmp,include_attributes=False)==ast.dump(new_cmp,include_attributes=False):continue
      assert isinstance(new_cmp.left,ast.Subscript) and isinstance(new_cmp.left.slice,ast.Constant)
      field=new_cmp.left.slice.value
      assert field in {'current_runtime_native_object_count','current_native_object_count','unchanged_native_object_count'}
      assert len(new_cmp.comparators)==1 and isinstance(new_cmp.comparators[0],ast.Constant) and new_cmp.comparators[0].value==len(native['object_paths'])==100
      fields.append(dict(field=field,actual_runtime_value=100,expected=100,status='PASS_CONTRACT_PROJECTION'));contracts+=1
     assert fields
     one['campaign_field_contracts'].append(dict(**details,full_assertion_executed=False,fields=fields))
   ak=[n for n in ast.walk(before['tree']) if isinstance(n,ast.keyword)]
   bk=[n for n in ast.walk(after['tree']) if isinstance(n,ast.keyword)];assert len(ak)==len(bk)
   for old_kw,new_kw in zip(ak,bk):
    if ast.dump(old_kw,include_attributes=False)==ast.dump(new_kw,include_attributes=False):continue
    assert new_kw.arg in {'native_objects','native_object_count'} and isinstance(new_kw.value,ast.Constant) and new_kw.value.value==100
    one['receipt_field_contracts'].append(dict(field=new_kw.arg,before=old_kw.value.value,expected=100,actual_runtime_value=100,full_receipt_emitted=False,status='PASS_CONTRACT_PROJECTION'));receipts+=1
   if changed:
    env=dict(base_env);p=prefix(after['tree'].body,env,'inline100/'+row['path']+'/'+str(block_index),after['first_line'])
    one['runtime_prefixes'].append(p);statements+=p['assertion_statements'];evaluations+=p['actual_assertion_evaluations']
    env.clear();gc.collect()
  one['status']='PASS_TARGETED_INLINE' if one['direct_guards'] else 'SHARED_QUALIFIER_COVERED'
  result['workflows'].append(one)
  print(json.dumps(dict(workflow=row['path'],status=one['status'],direct_guards=len(one['direct_guards'])),sort_keys=True),flush=True)
 assert direct==23 and sum(bool(x['direct_guards']) for x in result['workflows'])==9
 qualifier=ROOT/'tools/qualify_disk_init_descriptor_start.py';qual_env=runpy.run_path(str(qualifier),run_name='ci100_targeted_qualifier')
 qual_text=qualifier.read_text();main=next(n for n in ast.parse(qual_text).body if isinstance(n,ast.FunctionDef) and n.name=='main')
 shared_env=dict(qual_env);shared_env.update(built=built,native=native,runtime_path=runtime_path,runtime_identity=runtime_identity)
 shared=prefix(main.body,shared_env,'shared-qualifier100/'+str(qualifier),1)
 profiles=shared_env['compiler_profiles'];assert profiles['top_level_compiler_identity_count']==12 and profiles['compiler_profile_count']==13
 syscall=qual_env['check_syscall_start_predecessor'](native)
 imported=qual_env['authenticated'](syscall['preserved_import_prepare_runtime_report'])
 device=qual_env['authenticated'](imported['preserved_device_prepare_runtime_report'])
 historical=qual_env['check_compiler_profiles'](imported,device)
 assert historical['top_level_compiler_identity_count']==11 and historical['compiler_profile_count']==12
 timer=qual_env['check_timer_activate_predecessor'](native)
 assert timer['linked_object_count']==99
 assert shared_env['extension']==qual_env['authenticated'](native['loader_alias_start_inventory_extension_file'])
 shared.update(current_compiler_profiles=profiles,preserved_timer_activate_receipt=native['preserved_timer_activate_runtime_report'],
  loader_alias_start_inventory_extension=shared_env['extension'],complete_check_timer_activate_predecessor_executed=True,
  current_bootcall_inventory_count=100,fixed_timercall_inventory_count=99,
  preserved_syscall_start_receipt=native['preserved_syscall_start_runtime_report'],
  historical_import_compiler_profiles=historical,authenticated_current_prefix_chain=[100,99,98,97,96],
  complete_check_import_component_executed=True,complete_check_device_component_executed=True,
  current_thirteen_profile_branch_executed=True,historical_twelve_profile_branch_executed=True)
 result['shared_qualifier']=shared
 result['totals']=dict(workflows=12,inline_workflows=9,shared_wrapper_workflows=3,direct_old_guards_rejected=direct,direct_new_guards_passed=direct,
  inline_runtime_assertion_statements=statements,inline_runtime_assertion_evaluations=evaluations,
  shared_runtime_assertion_statements=shared['assertion_statements'],shared_runtime_assertion_evaluations=shared['actual_assertion_evaluations'],
  campaign_field_contract_projections=contracts,receipt_field_contract_projections=receipts,current_compiler_profiles=13,historical_component_compiler_profiles=12)
 for relative,receipt in built['source_inputs'].items():assert identity(ROOT/relative)==receipt,relative
 for row in manifest['files']:assert identity(ROOT/row['path'])==dict(path=str((ROOT/row['path']).resolve()),**{k:v for k,v in row['after'].items() if k!='git_blob_sha'}),row['path']
 for row in result['images']:assert identity(row['identity']['path'])==row['identity']
 for row in result['native_inputs']:assert identity(row['path'])==row
 assert identity(runtime_path)==runtime_identity
 result['limits']=[
  f'The pinned real runtime100 report, both images, 100 native objects and {len(built["source_inputs"])} runtime inputs were reread before and after checks.',
  'Nine inline runtime assertion prefixes and the shared qualifier runtime prefix were executed, including authenticated loader-to-timer prefix, complete import/device component checks, inventory extension and released timercall profile validation.',
  'The shared qualifier Git cleanliness/source-commit gates, campaign report loading and final CI receipt emission were not executed.',
  'Changed fields from other campaign reports and CI receipts are numerical contract projections only, explicitly identified per field.',
  'No full GitHub workflow, full CI matrix, compiler build, binding campaign or guest boot was executed by this validation.'
 ]
 result['status']='PASS_TARGETED_CURRENT100_COMPATIBILITY'
except BaseException as exc:
 result['status']='FAIL_TARGETED_CURRENT100_COMPATIBILITY';result['error']=dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc());raise
finally:
 result['elapsed_seconds']=time.time()-started
 REPORT.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps(dict(status=result['status'],report=identity(REPORT),totals=result.get('totals'),error=result.get('error')),sort_keys=True),flush=True)
