#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only CI qualification; canonical producer verifiers are never rebound."""
from __future__ import annotations
import argparse,hashlib,importlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('CI qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SCHEMA='heptakernel.task-pair-syscall32-ci.v1'
PREFLIGHT_SCHEMA='heptakernel.task-pair-syscall32-ci-preflight.v1'
SAVED_SCHEMA='heptakernel.task-pair-syscall32-ci-saved-readback.v1'
QEMU_SHA256='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
CORE_COMMIT='f33d8da316de8fdf27b504371f1a5310997ff548'
KERNEL_COMMIT='565ee9bb13c06e6aaf748611747617379b76c4c2'
SOURCE_ROLES=('native','host','image','prepared','guest')
SOURCE_CLOSURE_POLICY='exact independently enumerated canonical source_paths identities'
MODULES=dict(native='task_pair_syscall32_build_support',host='test_task_pair_syscall32',
 image='task_pair_syscall32_guest_build_support',guest='test_task_pair_syscall32_guest',
 prepared='test_task_pair_syscall32_guest',tr_text='test_task_pair_syscall32_tr_cache',
 qmp_tests='test_task_pair_syscall32_qmp_stdio')
SCHEMAS=dict(native='heptakernel.task-pair-syscall32-native.v1',host='heptakernel.task-pair-syscall32-host.v1',
 image='heptakernel.task-pair-syscall32-guest-image.v1',guest='heptakernel.task-pair-syscall32-guest.v1',
 prepared='heptakernel.task-pair-syscall32-guest-prepared-observation.v1',
 source_prepared='heptakernel.task-pair-syscall32-guest-prepared.v1',
 tr_text='heptakernel.task-pair-syscall32-tr-cache-text.v1',qmp_tests='heptakernel.task-pair-syscall32-qmp-stdio-tests.v1')
STATUSES=dict(native='COMPILED',image='STATIC_PROVED',prepared='PREPARED',source_prepared='PREPARED',
 host='PASS',guest='PASS',tr_text='PASS',qmp_tests='PASS')
TOTALS=dict(owner_entry_calls=240,init_entries=32,pit_entries=32,syscall_entries=176,
 completed_syscall_returns=112,complete_trace_rows=208,complete_trace_bytes_compared=5701632,
 complete_final_authority_bytes_compared=40960,complete_parent_and_child_bytes_compared=786432,
 fixed_mapped_page_status_copyout_bytes=128,original_imports_in_bound_control_flow=dict(
 raw_wait=112,terminal_plan=112,terminal_consume=96,terminal_publish=32),
 blocked_parent_continuations_restored=16,bounded_children_terminated=32)
HOST_REPLAY=dict(status='PASS',replayed_native_calls=710,new_native_calls=0,new_guest_boots=0)
GUEST_REPLAY=dict(status='PASS',replayed_original_owner_entries=240,new_owner_entries=0,new_guest_executions=0)
MODEL_REPLAY=dict(status='PASS',model_cases=16,modeled_owner_entries=120,new_owner_entries=0,new_guest_executions=0)
TR_REPLAY=dict(status='PASS',accepted_text_cases=4,rejected_text_cases=33,accepted_persistence_cases=4,
 rejected_persistence_cases=4,rf_model_complete_frame_cases=23,rf_model_interpreted_instructions=12,
 rf_from_observed_hint=False,new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
REQUIRED_STEPS=('install','checkout','core_checkout','kernel_checkout','source_before','qemu_archive',
 'materialize','source_checks','bootstrap','borrowed_compilers','native','host','host_replay','images',
 'models','preflight','guests','guest_replay','source_after')
STACK_POLICY=dict(boot=65536,fault=16384,syscall=262144,irq=262144)
def require(condition,message):
 if not condition:raise AssertionError(message)
def same(actual,expected,message):
 require(type(actual) is type(expected),message+': type differs')
 if isinstance(expected,dict):
  require(actual.keys()==expected.keys(),message+': keys differ')
  for k in expected:same(actual[k],expected[k],message+'/'+str(k))
 elif isinstance(expected,(list,tuple)):
  require(len(actual)==len(expected),message+': length differs')
  for i,(a,b) in enumerate(zip(actual,expected,strict=True)):same(a,b,message+'/'+str(i))
 else:require(actual==expected,f'{message}: {actual!r} != {expected!r}')
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def read(path):return json.loads(Path(path).read_bytes())
def write(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n')
def source_owner(report,role):
 relative='tests/'+MODULES[role]+'.py';row=report['source_inputs'][relative];path=Path(row['path']).resolve()
 same(identity(path),row,'Producer identity');root=path.parents[1];same(root/relative,path,'Producer layout')
 for name,item in report['source_inputs'].items():
  require(not Path(name).is_absolute() and '..' not in Path(name).parts,'Unsafe source key')
  same((root/name).resolve(),Path(item['path']).resolve(),'Mixed producer roots')
  same(identity(item['path']),item,'Changed source input')
 return root
def source_closure(report,module):
 """Verify exact producer inputs before reporting their observed cardinality."""
 root=Path(module.ROOT).resolve();expected={}
 for source in module.source_paths():
  path=Path(source).resolve();name=path.relative_to(root).as_posix()
  require(name not in expected,'Duplicate expected source '+name)
  expected[name]=identity(path)
 require(bool(expected),'Empty expected source closure')
 same(report['source_inputs'],expected,'Independently enumerated source identities')
 return dict(paths=sorted(expected),count=len(expected))
def verified_source_closure(role,report,verified):
 """Bind aggregate gates to the closure returned by the fresh original worker."""
 expected=dict(paths=sorted(report['source_inputs']),count=len(report['source_inputs']))
 same(verified[role]['source_closure'],expected,role+' verified source closure')
 return expected['count']
def worker(role,path,producer_report=None):
 report=read(path);owner_role='image' if role=='source_prepared' else role
 owner=read(producer_report) if role=='source_prepared' else report;producer=source_owner(owner,owner_role)
 sys.path[:0]=[str(producer/'tests'),str(producer/'tools')]
 module=importlib.import_module(MODULES[owner_role])
 same(Path(module.__file__).resolve(),producer/'tests'/(MODULES[owner_role]+'.py'),'Imported verifier')
 same(module.ROOT,producer,'Canonical ROOT');before=identity(path)
 closure=source_closure(owner,module) if owner_role in SOURCE_ROLES else None
 if role=='native':
  module.verify(report);answer=dict(status='PASS',export_names=list(module.EXPORTS),
   raw_wait_object_sha256=module.RAW_OBJECT_SHA256,terminal_object_sha256=module.raw_wait.PROVIDER_OBJECT_SHA256)
 elif role=='host':answer=module.verify_existing(Path(path).parent)
 elif role=='image':answer=dict(verification=module.verify(report),cases=module.cases())
 elif role=='guest':answer=module.replay(Path(path).parent)
 elif role=='prepared':answer=module.verify_prepared_observation(Path(path).parent)
 elif role=='tr_text':answer=module.verify(Path(path).parent)
 elif role=='source_prepared':
  same([r['case'] for r in report['cases']],module.cases(),'Prepared matrix')
  require(all(module.verify_prepared(r) for r in report['cases']),'Prepared sources')
  answer=dict(status='PASS',prepared_cases=16,new_native_calls=0,new_guest_executions=0)
 elif role=='qmp_tests':
  same(report['qmp_transport'],'stdio','QMP transport')
  require(len(report['cases'])==len(set(report['cases']))==7,'Seven QMP cases')
  for k in ('native_subject_entries','guest_executions','privileged_host_executions'):same(report[k],0,'QMP scope')
  answer=dict(status='PASS',cases=7,new_native_calls=0,new_guest_executions=0)
 else:raise AssertionError('Unsupported verifier')
 same(identity(path),before,'Report changed by verification');source_owner(owner,owner_role)
 if closure is not None:same(source_closure(owner,module),closure,'Source closure changed during original verification')
 return dict(producer_root=str(producer),producer_module=identity(module.__file__),answer=answer,
  source_closure=closure,
  new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
def invoke(role,path,output,commands,producer_report=None):
 directory=output/'verifiers';directory.mkdir(exist_ok=True)
 scratch=output/'verifier-tmp';scratch.mkdir(exist_ok=True);env=dict(os.environ,TMPDIR=str(scratch))
 argv=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--worker',role,'--worker-report',str(path)]
 if producer_report is not None:argv+=['--worker-producer-report',str(producer_report)]
 started=time.monotonic_ns();command=dict(arguments=argv,status='STARTED',returncode=None)
 commands[role]=command;write(directory/(role+'.command.json'),command)
 with (directory/(role+'.stdout')).open('wb') as out,(directory/(role+'.stderr')).open('wb') as err:
  result=subprocess.run(argv,env=env,stdout=out,stderr=err,check=False)
 command.update(status='PASS' if result.returncode==0 else 'FAIL',returncode=result.returncode,elapsed_ns=time.monotonic_ns()-started)
 write(directory/(role+'.command.json'),command);require(result.returncode==0,'Original verifier failed: '+role)
 answer=read(directory/(role+'.stdout'))
 for k in ('new_compiler_invocations','new_native_subject_entries','new_guest_executions'):same(answer[k],0,'Readback credit')
 return answer
def check_counts(bundle,verified):
 """Additional acceptance gates; original verifiers remain authoritative."""
 for role,report in bundle.items():
  same((report['schema'],report['status']),(SCHEMAS[role],STATUSES[role]),role+' schema/status')
  if role in SOURCE_ROLES:verified_source_closure(role,report,verified)
 built,host,static=(bundle[k] for k in ('native','host','image'))
 sets={k:set(v['source_inputs']) for k,v in bundle.items() if 'source_inputs' in v}
 require(sets['native']<=sets['host'] and sets['native']<=sets['image'],'Native closure preserved')
 sources={}
 for report in bundle.values():
  for name,row in report.get('source_inputs',{}).items():
   value=(row['bytes'],row['sha256'])
   if name in sources:same(value,sources[name],'Mixed source bytes '+name)
   sources[name]=value
 gate=built['graph']['prelink']
 same(tuple(gate[k] for k in ('objects','records','relocations','object_capacity','code')),(3,12,4,24,0),'Prelink gate')
 same(gate['admitted_object_sha256'],[built[k]['object_sha256'] for k in ('caller','raw_wait','terminal')],'Admitted order')
 require(gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True,'Sealed gate inputs')
 same((gate['linux_memfd_seals'],gate['output_bytes']),(15,256),'Gate seals/output')
 same(tuple(built[k] for k in ('native_object_count','preserved_original_objects','new_caller_count',
  'ordinary_export_count','preserved_original_exports')),(3,2,1,8,5),'Ordinary graph')
 original=verified['native']['answer']
 same(built['raw_wait']['object_sha256'],original['raw_wait_object_sha256'],'Original raw wait')
 same(built['terminal']['object_sha256'],original['terminal_object_sha256'],'Original terminal')
 for k in ('caller','raw_wait','terminal'):same(built[k]['empty_PATH_identical_compiles'],2,'Identical compiles')
 binding=built['native_text_binding']
 for k in ('nonoverlapping_whole_texts','both_original_whole_objects_preserved',
  'all_five_original_exports_preserved','only_declared_rel32_changed'):require(binding[k] is True,k)
 same(binding['metadata']['record_counts'],[6,2,4],'Metadata records')
 require(binding['metadata']['complete_original_sections_concatenated'] is True,'Original metadata')
 same(binding['metadata']['extra_padding_bytes'],0,'Metadata padding')
 bounds=built['stack']
 same(tuple(bounds[k] for k in ('fixed_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')),
  (65536,3,4096),'Standalone stack policy')
 for k in ('all_eight_complete_export_graphs_analyzed','standalone_only',
  'full_image_four_stack_proofs_required','actual_task_transfer_stack_not_proved_here'):require(bounds[k] is True,k)
 same(set(bounds['exports']),set(original['export_names']),'Eight export graphs')
 for row in bounds['exports'].values():
  same(row['with_one_call_return_bytes'],row['export_stack_bytes']+8,'Return address')
  same(row['required_stack_bytes'],3*row['with_one_call_return_bytes']+4096,'Standalone stack formula')
  require(0<row['required_stack_bytes']<=65536,'Standalone stack capacity')
 for k in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations',
  'actual_wait_syscalls','privileged_operations_executed','guest_executions'):same(built[k],0,'Compile-only scope')
 for k in ('attempted_native_calls','actual_native_calls','raw_observed_calls','verified_native_calls'):
  same(host[k],710,'Complete host calls')
 same((host['scenario_count'],host['normal_lifecycle_scenarios'],host['retained_root_reuses'],
  host['retained_allocation_count']),(205,40,685,1325),'Retained host lifecycles')
 same(host['calls_by_export'],dict(native_task_pair_init=205,native_task_pair_pit_capture=120,
  native_task_pair_syscall=385),'Host entry distribution')
 require(host['host_qualified'] is host['all_sources_library_and_outputs_reread'] is True,'Host qualification')
 require(host['bounded_pair_runtime_qualified'] is False,'Host cannot qualify guest')
 for k in ('guest_boots','actual_task_terminations','privileged_host_executions'):same(host[k],0,'Host scope')
 same(verified['host']['answer'],HOST_REPLAY,'Saved host replay')
 same(verified['image']['answer']['verification'],dict(status='PASS',component_entry_calls=0,
  guest_executions=0,images=16),'Complete image replay')
 cases=verified['image']['answer']['cases'];same([r['case'] for r in static['images']],cases,'Full image matrix')
 require(len(cases)==16 and static['development_filtered'] is False,'No filtered images')
 same(static['native_object_count'],19,'Whole image object count')
 same(static['ordinary_graph'],dict(objects=3,records=12,relocations=4,capacity=24),'Image ordinary graph')
 same((static['original_ordinary_objects_reused_without_recompiling'],static['core_identical_native_compiles']),
  (3,32),'Core compiles/ordinary reuse')
 same((static['component_entry_calls'],static['guest_executions']),(0,0),'Static proof scope')
 stacks=[]
 for image in static['images']:
  proof=image['static_stack_proof']
  same((proof['status'],proof['native_objects'],proof['minimum_capacity_multiple'],proof['additional_reserve_bytes']),
   ('STATIC_PROVED',19,3,4096),'Full stack policy')
  require(proof['complete_final_image_call_graph_remeasured'] is True,'Remeasured full graph')
  require(proof['standalone_stack_bound_reused'] is proof['hardware_entry_runtime_observed'] is False,'Stack proof scope')
  same(proof['assembly_deliberate_exception_opcodes'],0,'Deliberate exception')
  require(proof['legacy_UD_completion_reachable'] is False,'Legacy completion')
  same((proof['actual_subject_entries'],proof['guest_executions']),(0,0),'Stack execution credit')
  same(set(proof['stacks']),set(STACK_POLICY),'All four stack graphs')
  for name,size in STACK_POLICY.items():
   row=proof['stacks'][name];same(row['reservation_bytes'],size,'Original reservation')
   require(row['maximum_stack_bytes']>0,'Positive stack measurement')
   same(row['required_stack_bytes'],3*row['maximum_stack_bytes']+4096,'Full stack formula')
   same(row['margin_bytes'],size-row['required_stack_bytes'],'Stack margin')
   require(row['margin_bytes']>=0,'Stack capacity')
  stacks.append(dict(case=image['case']['name'],stacks=proof['stacks'],
   syscall_peak=proof['syscall_peak'],IRQ_peak=proof['IRQ_peak']))
 if 'prepared' in bundle:
  prepared=bundle['prepared']
  same(prepared['source_inputs'],static['source_inputs'],'Model/image source identities')
  same(verified['prepared']['answer'],MODEL_REPLAY,'Independent model replay')
  same((prepared['actual_owner_entry_calls'],prepared['guest_executions']),(0,0),'Models are not executions')
 if 'source_prepared' in bundle:
  prepared=bundle['source_prepared'];same(len(prepared['cases']),16,'Prepared cases')
  same((prepared['component_entry_calls'],prepared['native_object_compiles'],prepared['guest_executions']),(0,0,0),'Source scope')
  require(prepared['runtime_qualified'] is False,'Source preparation scope')
 if 'tr_text' in bundle:same(verified['tr_text']['answer'],TR_REPLAY,'TR/custody/RF replay')
 if 'guest' in bundle:
  observed=bundle['guest'];same(observed['source_inputs'],static['source_inputs'],'Guest/image source identities')
  same(observed['totals'],TOTALS,'Observed guest totals')
  same((observed['guest_executions'],observed['actual_owner_entry_calls']),(32,240),'Actual guest entries')
  require(observed['development_filtered'] is False,'No filtered guests')
  require(observed['bounded_task_pair_runtime_qualified'] is True,'Bounded pair qualification')
  same(observed['boards'],['pc','q35'],'Both boards');same(observed['cases'],cases,'Full guest matrix')
  same([(r['board'],r['case']) for r in observed['results']],
   [(b,c['name']) for b in ('pc','q35') for c in cases],'Unique ordered 32 boots')
  same(observed['qmp_transport'],'stdio','Read-only QMP transport')
  for k in ('native_host_subject_entries','privileged_host_executions','deliberate_guest_faults',
   'protected_memory_probes','modified_machine_code_executions','observed_kernel_or_user_exceptions'):same(observed[k],0,'Guest scope')
  for k in ('resource_reclamation_qualified','fork_qualified','general_scheduler_qualified'):require(observed[k] is False,'Unsupported scope')
  require(observed['all_sources_images_and_tools_reread'] is True,'Complete guest readback')
  same(verified['guest']['answer'],GUEST_REPLAY,'Independent guest replay')
 for role in ('native','host','image','guest'):
  if role in bundle:
   report=bundle[role];require(report['runtime_qualified'] is report['default_wait4_qualified'] is False,'Default not qualified')
   same(report['full_linux_acceptance'],'HOLD','Full Linux boundary')
 return stacks
def step_outcomes(value):
 require(isinstance(value,dict),'GitHub step outcomes required')
 for name in REQUIRED_STEPS:
  row=value[name];same((row['outcome'],row['conclusion']),('success','success'),'Required step '+name)
 return {name:value[name] for name in REQUIRED_STEPS}
def check_links(bundle,identities):
 same(bundle['host']['native_report'],identities['native'],'Host/native link')
 same(bundle['image']['original_native_report'],identities['native'],'Image/native link')
 for role in ('prepared','guest'):
  if role in bundle:same(bundle[role]['image_report'],identities['image'],role+'/image link')
def check_observations(report):
 for item in report['results']:
  row=read(item['observation']['path']);same(identity(item['observation']['path']),item['observation'],'Observation identity')
  same((row['status'],row['whole_native_objects_bound']),('PASS',19),'Whole image observed')
  for k in ('defined_user_registers_flags_and_rip_independently_checked',
   'logical_AF_is_only_undefined_flag_observation','bounded_child_execution_terminated',
   'all_exception_paths_are_failures'):require(row[k] is True,'Observation '+k)
  same((row['ignored_RF_bits'],row['directly_instrumented_original_provider_calls']),(0,0),'Observation attribution')
  same(row['retained_resource_slots'],2,'Retained slots');require(row['slot_reuse'] is False,'No reuse qualification')
  same(row['fixed_mapped_page_status_copyout_bytes'],4,'Status copyout')
def check_archive(path,qemu):
 receipt=path/'receipt.json';r=read(receipt);same(r['status'],'PASS','Emulator archive')
 same(r['qemu_sha256'],qemu['sha256'],'Archive executable')
 require(r['guest_executions']==0 and r['original_sources_reread'],'Paused archive scope')
 name=Path(r['archive']);require(not name.is_absolute() and '..' not in name.parts,'Unsafe archive name')
 archive=identity(path/name);same((archive['bytes'],archive['sha256']),(r['bytes'],r['sha256']),'Full archive identity')
 same(len(r['portable_machine_initializations']),2,'Both paused machines')
 require(all(x['cpu_paused'] and x['guest_executions']==x['returncode']==0 for x in r['portable_machine_initializations']),'Paused checks')
 return dict(receipt=identity(receipt),archive=archive,paused_initializations=2,guest_executions=0)
def github_context():
 require(os.environ.get('GITHUB_ACTIONS')=='true','CI PASS requires GitHub Actions; use check-saved locally')
 commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
 same(commit,os.environ['GITHUB_SHA'],'GitHub commit')
 same((ROOT/'build/task-pair-syscall32-source-state/source-commit.txt').read_text().strip(),commit,'Source-state commit')
 subprocess.run(['git','diff','--exit-code'],cwd=ROOT,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 same(subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],cwd=ROOT),b'','Clean source tree')
 for directory,pin in (('hepta-core',CORE_COMMIT),('hepta-kernel',KERNEL_COMMIT)):
  same(subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT/'.toolchain'/directory,text=True).strip(),pin,'Compiler pin')
 return dict(source_commit=commit,repository=os.environ['GITHUB_REPOSITORY'],run_id=os.environ['GITHUB_RUN_ID'],
  run_attempt=os.environ['GITHUB_RUN_ATTEMPT'],workflow_ref=os.environ['GITHUB_WORKFLOW_REF'],workflow_sha=os.environ['GITHUB_WORKFLOW_SHA'])
def snapshots(paths):
 rows={}
 for role,path in paths.items():
  try:
   value=read(path)
   if not isinstance(value,dict):raise ValueError('Saved report must be a JSON object')
   rows[role]=dict(identity=identity(path),status=value.get('status'),
    unverified_saved_counts={k:value[k] for k in ('attempted_native_calls','actual_native_calls','raw_observed_calls',
     'verified_native_calls','guest_executions','actual_owner_entry_calls','completed_owner_entry_calls',
     'partial_owner_entry_count_unknown') if k in value})
  except (OSError,ValueError,TypeError) as error:rows[role]=dict(path=str(path),unavailable=repr(error))
 return rows
def execute(args):
 output=args.output.resolve()
 paths={role:getattr(args,role+'_report') for role in SCHEMAS if getattr(args,role+'_report') is not None}
 protected=[path.resolve().parent for path in paths.values()]
 if args.preflight_report is not None:protected.append(args.preflight_report.resolve().parent)
 if args.qemu_archive is not None:protected.append(args.qemu_archive.resolve())
 require(all(not output.is_relative_to(root) for root in protected),'Output must stay outside immutable evidence trees')
 output.mkdir(parents=True,exist_ok=False)
 result=dict(schema={'preflight':PREFLIGHT_SCHEMA,'final':SCHEMA,'check-saved':SAVED_SCHEMA}[args.phase],
  status='FAIL',phase=args.phase,ci_qualified=False,bounded_task_pair_runtime_qualified=False,
  runtime_qualified=False,default_wait4_qualified=False,full_linux_acceptance='HOLD',
  new_native_subject_entries=0,new_guest_executions=0,new_compiler_invocations=0,
  source_closure_policy=SOURCE_CLOSURE_POLICY,source_counts={},commands={},helper=identity(__file__),saved_reports=snapshots(paths))
 write(output/'report.json',result)
 try:
  expected={'native','host','image'}
  if args.phase!='preflight':expected.add('guest')
  if args.phase!='check-saved':expected|={'source_prepared','prepared','tr_text','qmp_tests'}
  same(set(paths),expected,'Exact receipt set')
  require(args.qemu_binary is not None,'Pinned QEMU binary required')
  if args.phase=='final':result['required_step_outcomes']=step_outcomes(json.loads(os.environ.get('HEPTAKERNEL_CI_STEPS','null')))
  if args.phase!='check-saved':result['github']=github_context()
  bundle={role:read(path) for role,path in paths.items()};identities={role:identity(path) for role,path in paths.items()}
  result['source_counts']={role:len(value['source_inputs']) for role,value in bundle.items() if role in SOURCE_ROLES}
  for role,value in bundle.items():same((value['schema'],value['status']),(SCHEMAS[role],STATUSES[role]),role+' input qualification')
  check_links(bundle,identities);qemu=identity(args.qemu_binary)
  same(qemu['sha256'],QEMU_SHA256,'Exact QEMU 10.0.13 executable');result['qemu_binary']=qemu
  if args.phase!='check-saved':
   require(args.qemu_archive is not None,'Qualified emulator archive required')
   result['qualified_qemu']=check_archive(args.qemu_archive,qemu)
  if 'guest' in bundle:
   used=bundle['guest']['qemu'];same(identity(used['path']),used,'Actual emulator launcher')
   if args.phase!='check-saved':same(used,qemu,'CI uses pinned executable directly')
   result['observed_qemu_launcher']=used
  verified={}
  for role in ('native','host','image','source_prepared','prepared','tr_text','qmp_tests','guest'):
   if role in paths:
    verified[role]=invoke(role,paths[role],output,result['commands'],paths['image'] if role=='source_prepared' else None)
    if args.phase!='check-saved':same(verified[role]['producer_root'],str(ROOT),'CI producer checkout')
  result['complete_four_stack_receipts']=check_counts(bundle,verified)
  if 'guest' in bundle:check_observations(bundle['guest'])
  if args.phase=='final':
   require(args.preflight_report is not None,'Same-run preflight required');preflight=read(args.preflight_report)
   same((preflight['schema'],preflight['status']),(PREFLIGHT_SCHEMA,'PASS'),'Preflight status')
   for key in ('github','helper','qemu_binary','qualified_qemu'):same(preflight[key],result[key],'Preflight '+key)
   same(preflight['input_reports'],{role:row for role,row in identities.items() if role!='guest'},'Preflight receipt identities')
   same(preflight['source_closure_policy'],SOURCE_CLOSURE_POLICY,'Preflight source requirements')
   same(preflight['source_counts'],{role:count for role,count in result['source_counts'].items() if role!='guest'},'Preflight actual counts')
   require(preflight['ci_qualified'] is preflight['bounded_task_pair_runtime_qualified'] is False,'Preflight not runtime')
   result['preflight_report']=identity(args.preflight_report)
  for role,path in paths.items():same(identity(path),identities[role],'Receipt changed during readback')
  if args.phase!='check-saved':same(github_context(),result['github'],'Final GitHub source identity')
  same(identity(__file__),result['helper'],'Helper changed')
  result.update(status='SAVED_EVIDENCE_PASS' if args.phase=='check-saved' else 'PASS',
   ci_qualified=args.phase=='final',bounded_task_pair_runtime_qualified=args.phase=='final',
   input_reports=identities,verified=verified,historical_host_calls_verified=710,
   historical_guest_boots_verified=32 if 'guest' in bundle else 0,
   historical_owner_entries_verified=240 if 'guest' in bundle else 0,observed_totals=TOTALS if 'guest' in bundle else None,
   source_domains={role:value['producer_root'] for role,value in verified.items()},
   no_producer_paths_rebound=True,all_original_verifiers_retained=True,
   ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),whole_image_native_objects=19,
   ordinary_object_compiles=6,core_native_compiles=32,original_ordinary_objects_reused_without_recompiling=3,
   fork_qualified=False,general_scheduler_qualified=False,resource_reclamation_qualified=False,
   original_provider_attribution='bound control-flow imports; no independent provider-entry counters')
 except BaseException as error:
  result.update(error=repr(error),failure_traceback=traceback.format_exc(),saved_reports=snapshots(paths));raise
 finally:write(output/'report.json',result)
 return result
def main():
 p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--phase',choices=('preflight','final','check-saved'))
 for role in SCHEMAS:p.add_argument('--'+role.replace('_','-')+'-report',type=Path)
 for name in ('preflight-report','qemu-binary','qemu-archive','output'):p.add_argument('--'+name,type=Path)
 p.add_argument('--worker',choices=tuple(SCHEMAS),help=argparse.SUPPRESS)
 p.add_argument('--worker-report',type=Path,help=argparse.SUPPRESS)
 p.add_argument('--worker-producer-report',type=Path,help=argparse.SUPPRESS);args=p.parse_args()
 for name,value in vars(args).items():
  if isinstance(value,Path):setattr(args,name,value.resolve())
 if args.worker:
  require(args.phase is None and args.worker_report is not None and args.output is None,'Worker is saved-data only')
  answer=worker(args.worker,args.worker_report,args.worker_producer_report)
 else:
  require(args.phase is not None and args.output is not None,'Phase and fresh output required');answer=execute(args)
 print(json.dumps(answer,sort_keys=True,allow_nan=False))
if __name__=='__main__':main()
