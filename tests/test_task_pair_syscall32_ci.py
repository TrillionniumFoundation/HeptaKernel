#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic CI gate rejection tests; no compiler, native subject or guest calls."""
from __future__ import annotations
import ast,copy,hashlib,importlib.util,json,os,re,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('syscall32_ci',ROOT/'tools/qualify_task_pair_syscall32_ci.py')
ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)

def fixture():
 def sources(indices):
  return {f'source/{i:03d}':dict(path=f'/synthetic/source/{i:03d}',bytes=i+1,sha256=f'{i:064x}') for i in indices}
 native_sources=sources(range(188));host_sources=sources(range(190))
 image_sources=sources(list(range(188))+list(range(190,235)))
 common=dict(runtime_qualified=False,default_wait4_qualified=False,full_linux_acceptance='HOLD')
 exports=[f'synthetic_export_{i}' for i in range(8)]
 native=dict(common,schema=ci.SCHEMAS['native'],status='COMPILED',source_inputs=native_sources,
  native_object_count=3,preserved_original_objects=2,new_caller_count=1,ordinary_export_count=8,preserved_original_exports=5,
  graph=dict(prelink=dict(objects=3,records=12,relocations=4,object_capacity=24,code=0,
   admitted_object_sha256=['caller','raw','terminal'],immutable_link_inputs=True,complete_readonly_input_unchanged=True,
   linux_memfd_seals=15,output_bytes=256)),
  caller=dict(object_sha256='caller',empty_PATH_identical_compiles=2),
  raw_wait=dict(object_sha256='raw',empty_PATH_identical_compiles=2),
  terminal=dict(object_sha256='terminal',empty_PATH_identical_compiles=2),
  native_text_binding=dict(nonoverlapping_whole_texts=True,both_original_whole_objects_preserved=True,
   all_five_original_exports_preserved=True,only_declared_rel32_changed=True,
   metadata=dict(record_counts=[6,2,4],complete_original_sections_concatenated=True,extra_padding_bytes=0)),
  stack=dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
   all_eight_complete_export_graphs_analyzed=True,standalone_only=True,
   full_image_four_stack_proofs_required=True,actual_task_transfer_stack_not_proved_here=True,
   exports={name:dict(export_stack_bytes=8,with_one_call_return_bytes=16,required_stack_bytes=4144) for name in exports}))
 for key in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations',
  'actual_wait_syscalls','privileged_operations_executed','guest_executions'):native[key]=0
 host=dict(common,schema=ci.SCHEMAS['host'],status='PASS',source_inputs=host_sources,
  attempted_native_calls=710,actual_native_calls=710,raw_observed_calls=710,verified_native_calls=710,
  scenario_count=205,normal_lifecycle_scenarios=40,retained_root_reuses=685,retained_allocation_count=1325,
  calls_by_export=dict(native_task_pair_init=205,native_task_pair_pit_capture=120,native_task_pair_syscall=385),
  host_qualified=True,all_sources_library_and_outputs_reread=True,bounded_pair_runtime_qualified=False,
  guest_boots=0,actual_task_terminations=0,privileged_host_executions=0)
 cases=[dict(name=f'synthetic-{i}') for i in range(16)]
 proof=dict(status='STATIC_PROVED',native_objects=19,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
  complete_final_image_call_graph_remeasured=True,standalone_stack_bound_reused=False,hardware_entry_runtime_observed=False,
  assembly_deliberate_exception_opcodes=0,legacy_UD_completion_reachable=False,actual_subject_entries=0,guest_executions=0,
  stacks={name:dict(reservation_bytes=size,maximum_stack_bytes=8,required_stack_bytes=4120,margin_bytes=size-4120)
   for name,size in ci.STACK_POLICY.items()},syscall_peak={},IRQ_peak={})
 image=dict(common,schema=ci.SCHEMAS['image'],status='STATIC_PROVED',source_inputs=image_sources,
  images=[dict(case=row,static_stack_proof=copy.deepcopy(proof)) for row in cases],development_filtered=False,
  native_object_count=19,ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),
  original_ordinary_objects_reused_without_recompiling=3,core_identical_native_compiles=32,
  component_entry_calls=0,guest_executions=0)
 guest=dict(common,schema=ci.SCHEMAS['guest'],status='PASS',source_inputs=copy.deepcopy(image_sources),
  totals=copy.deepcopy(ci.TOTALS),guest_executions=32,actual_owner_entry_calls=240,development_filtered=False,
  bounded_task_pair_runtime_qualified=True,boards=['pc','q35'],cases=cases,
  results=[dict(board=board,case=row['name']) for board in ('pc','q35') for row in cases],qmp_transport='stdio',
  resource_reclamation_qualified=False,fork_qualified=False,general_scheduler_qualified=False,
  all_sources_images_and_tools_reread=True)
 for name in ('native_host_subject_entries','privileged_host_executions','deliberate_guest_faults',
  'protected_memory_probes','modified_machine_code_executions','observed_kernel_or_user_exceptions'):guest[name]=0
 verified=dict(native=dict(answer=dict(status='PASS',export_names=exports,raw_wait_object_sha256='raw',
  terminal_object_sha256='terminal')),host=dict(answer=copy.deepcopy(ci.HOST_REPLAY)),
  image=dict(answer=dict(verification=dict(status='PASS',component_entry_calls=0,guest_executions=0,images=16),cases=cases)),
  guest=dict(answer=copy.deepcopy(ci.GUEST_REPLAY)))
 bundle=dict(native=native,host=host,image=image,guest=guest)
 for role,report in bundle.items():
  verified[role]['source_closure']=dict(paths=sorted(report['source_inputs']),count=len(report['source_inputs']))
 return bundle,verified

def steps(text):
 result=[];current=[]
 for line in text.splitlines():
  if re.match(r'^      - (?:name|uses|id):',line):
   if current:result.append('\n'.join(current))
   current=[line]
  elif current:current.append(line)
 if current:result.append('\n'.join(current))
 return result
def run_body(block):
 if '        run: |\n' not in block:return None
 tail=block.split('        run: |\n',1)[1].splitlines();lines=[]
 for line in tail:
  if line and not line.startswith('          '):break
  lines.append(line[10:] if line.startswith('          ') else line)
 return '\n'.join(lines).rstrip()+'\n'
def named(text,name):
 return next(x for x in steps(text) if x.startswith('      - name: '+name+'\n'))

class Gates(unittest.TestCase):
 def test_complete_synthetic_shape(self):
  bundle,verified=fixture();self.assertEqual(len(ci.check_counts(bundle,verified)),16)
 def test_incomplete_or_wrongly_typed_host_calls(self):
  for field in ('attempted_native_calls','actual_native_calls','raw_observed_calls','verified_native_calls'):
   for value in (709,711,710.0):
    with self.subTest(field=field,value=value):
     b,v=fixture();b['host'][field]=value
     with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_missing_source_rejected_against_verified_closure(self):
  for role in fixture()[0]:
   with self.subTest(role=role):
    b,v=fixture();b[role]['source_inputs'].pop(next(iter(b[role]['source_inputs'])))
    with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_same_count_substitution_rejected(self):
  for role in fixture()[0]:
   with self.subTest(role=role):
    b,v=fixture();rows=b[role]['source_inputs'];old=next(iter(rows))
    rows['source/substituted']=rows.pop(old)
    with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_legitimate_source_growth_requires_worker_closure(self):
  b,v=fixture();extra=dict(path='/synthetic/source/extra',bytes=1,sha256='f'*64)
  for role in ('image','guest'):b[role]['source_inputs']['source/extra']=dict(extra)
  with self.assertRaises(AssertionError):ci.check_counts(b,v)
  for role in ('image','guest'):
   rows=b[role]['source_inputs']
   v[role]['source_closure']=dict(paths=sorted(rows),count=len(rows))
  self.assertEqual(len(ci.check_counts(b,v)),16)
 def test_worker_closure_rereads_independent_paths_and_identity(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);first=root/'first.py';second=root/'second.py'
   first.write_bytes(b'first\n');second.write_bytes(b'second\n')
   paths=[first,second];module=types.SimpleNamespace(ROOT=root,source_paths=lambda:paths)
   report=dict(source_inputs={p.name:ci.identity(p) for p in paths})
   self.assertEqual(ci.source_closure(report,module),dict(paths=['first.py','second.py'],count=2))
   extra=root/'extra.py';extra.write_bytes(b'extra\n');paths.append(extra)
   with self.assertRaises(AssertionError):ci.source_closure(report,module)
   report['source_inputs'][extra.name]=ci.identity(extra)
   self.assertEqual(ci.source_closure(report,module)['count'],3)
   first.write_bytes(b'FIRST\n')
   with self.assertRaises(AssertionError):ci.source_closure(report,module)
 def test_worker_closure_rejects_duplicate_empty_and_substituted_paths(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);first=root/'first.py';other=root/'other.py'
   first.write_bytes(b'one\n');other.write_bytes(b'one\n')
   report=dict(source_inputs={first.name:ci.identity(first)})
   for paths in ([],[first,first],[other]):
    with self.subTest(paths=paths),self.assertRaises(AssertionError):
     ci.source_closure(report,types.SimpleNamespace(ROOT=root,source_paths=lambda:paths))
 def test_mixed_source_bytes(self):
  b,v=fixture();b['host']['source_inputs']['source/000']['sha256']='f'*64
  with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_original_graph_and_metadata(self):
  for field,value in [('objects',4),('records',13),('relocations',5),('object_capacity',64),('linux_memfd_seals',7)]:
   b,v=fixture();b['native']['graph']['prelink'][field]=value
   with self.subTest(field=field),self.assertRaises(AssertionError):ci.check_counts(b,v)
  b,v=fixture();b['native']['native_text_binding']['metadata']['record_counts']=[6,2,5]
  with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_original_stack_rules(self):
  for field,value in [('reservation_bytes',524288),('required_stack_bytes',1),('margin_bytes',-1)]:
   b,v=fixture();b['image']['images'][0]['static_stack_proof']['stacks']['irq'][field]=value
   with self.subTest(field=field),self.assertRaises(AssertionError):ci.check_counts(b,v)
  b,v=fixture();b['image']['images'][0]['static_stack_proof']['minimum_capacity_multiple']=2
  with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_every_guest_total_and_duplicate_case(self):
  for field,value in ci.TOTALS.items():
   if not isinstance(value,int):continue
   b,v=fixture();b['guest']['totals'][field]=value+1
   with self.subTest(field=field),self.assertRaises(AssertionError):ci.check_counts(b,v)
  b,v=fixture();b['guest']['results'][-1]=copy.deepcopy(b['guest']['results'][0])
  with self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_filtered_or_overclaimed_scope(self):
  for role,field,value in [('image','development_filtered',True),('guest','development_filtered',True),
   ('guest','guest_executions',31),('guest','status','SMOKE'),('guest','fork_qualified',True),
   ('host','bounded_pair_runtime_qualified',True),('native','runtime_qualified',True)]:
   b,v=fixture();b[role][field]=value
   with self.subTest(role=role,field=field),self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_replay_cannot_add_execution_credit(self):
  for role,field in [('host','new_native_calls'),('guest','new_guest_executions'),('guest','new_owner_entries')]:
   b,v=fixture();v[role]['answer'][field]=1
   with self.subTest(role=role,field=field),self.assertRaises(AssertionError):ci.check_counts(b,v)
 def test_each_step_failure_skip_or_continue_on_error_is_rejected(self):
  base={name:dict(outcome='success',conclusion='success') for name in ci.REQUIRED_STEPS}
  self.assertEqual(ci.step_outcomes(base),base)
  for name in ci.REQUIRED_STEPS:
   for outcome,conclusion in [('failure','failure'),('failure','success'),('cancelled','cancelled'),('skipped','skipped')]:
    value=copy.deepcopy(base);value[name]=dict(outcome=outcome,conclusion=conclusion)
    with self.subTest(name=name,outcome=outcome),self.assertRaises(AssertionError):ci.step_outcomes(value)
 def test_report_link_substitution(self):
  ids={k:dict(path='/synthetic/'+k,bytes=1,sha256=k) for k in ('native','image')}
  b=dict(host=dict(native_report=ids['native']),image=dict(original_native_report=ids['native']),
   guest=dict(image_report=ids['image']));ci.check_links(b,ids)
  b['guest']['image_report']=dict(ids['image'],path='/another/image')
  with self.assertRaises(AssertionError):ci.check_links(b,ids)
 def test_canonical_paths_are_not_relocated(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);(root/'tests').mkdir();path=root/'tests'/('test_task_pair_syscall32.py');path.write_text('# source\n')
   report=dict(source_inputs={'tests/test_task_pair_syscall32.py':ci.identity(path)})
   self.assertEqual(ci.source_owner(report,'host'),root)
   other=root/'outside.py';other.write_bytes(path.read_bytes())
   report['source_inputs']['outside.py']=ci.identity(other)
   report['source_inputs']['../outside.py']=report['source_inputs'].pop('outside.py')
   with self.assertRaises(AssertionError):ci.source_owner(report,'host')
 def test_partial_failure_counts_preserved_without_aggregation(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/'report.json';ci.write(p,dict(status='FAIL',guest_executions=9,completed_owner_entry_calls=60,
    actual_owner_entry_calls=None,partial_owner_entry_count_unknown=True))
   saved=ci.snapshots({'guest':p})['guest']
   self.assertIsNone(saved['unverified_saved_counts']['actual_owner_entry_calls'])
   self.assertEqual(saved['unverified_saved_counts']['completed_owner_entry_calls'],60)
 def test_failure_receipt_is_written_before_any_verifier(self):
  with tempfile.TemporaryDirectory() as tmp:
   args=types.SimpleNamespace(phase='final',output=Path(tmp)/'result',qemu_binary=None,qemu_archive=None,preflight_report=None)
   for role in ci.SCHEMAS:setattr(args,role+'_report',None)
   with self.assertRaises(AssertionError):ci.execute(args)
   report=ci.read(args.output/'report.json')
   self.assertEqual(report['status'],'FAIL');self.assertIs(report['ci_qualified'],False)
   self.assertEqual(report['source_counts'],{});self.assertEqual(report['commands'],{})
 def test_malformed_saved_json_is_recorded_as_unavailable(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);p=root/'malformed.json'
   for value in (None,[],3,'PASS'):
    ci.write(p,value);result=ci.snapshots({'guest':p})['guest']
    self.assertIn('unavailable',result);self.assertNotIn('unverified_saved_counts',result)
 def test_output_cannot_modify_an_input_evidence_tree(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);evidence=root/'frozen';evidence.mkdir();p=evidence/'report.json';ci.write(p,dict(status='PASS'))
   before=p.read_bytes();args=types.SimpleNamespace(phase='check-saved',output=evidence/'new-output',
    qemu_binary=None,qemu_archive=None,preflight_report=None)
   for role in ci.SCHEMAS:setattr(args,role+'_report',None)
   args.native_report=p
   with self.assertRaisesRegex(AssertionError,'outside immutable evidence'):ci.execute(args)
   self.assertEqual(p.read_bytes(),before);self.assertEqual(sorted(x.name for x in evidence.iterdir()),['report.json'])
 def test_report_options_cannot_be_abbreviated(self):
  result=subprocess.run([sys.executable,'-I','-S','-B',str(ROOT/'tools/qualify_task_pair_syscall32_ci.py'),
   '--phas','preflight'],capture_output=True)
  self.assertEqual(result.returncode,2);self.assertIn(b'unrecognized arguments',result.stderr)
 def test_local_context_cannot_claim_github_ci_pass(self):
  with patch.dict(os.environ,{'GITHUB_ACTIONS':'false'}):
   with self.assertRaises(AssertionError):ci.github_context()
 def test_optimized_python_is_rejected(self):
  r=subprocess.run([sys.executable,'-I','-S','-B','-O',str(ROOT/'tools/qualify_task_pair_syscall32_ci.py'),'--help'],capture_output=True)
  self.assertNotEqual(r.returncode,0);self.assertIn(b'requires assertions',r.stderr)
 def test_worker_has_no_subject_execution_route_or_root_rebinding(self):
  tree=ast.parse((ROOT/'tools/qualify_task_pair_syscall32_ci.py').read_bytes())
  worker=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='worker')
  attrs={n.func.attr for n in ast.walk(worker) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)}
  self.assertFalse({'build','run','qualify','CDLL'}&attrs)
  for node in ast.walk(tree):
   if isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)):
    targets=node.targets if isinstance(node,ast.Assign) else [node.target]
    self.assertFalse(any(isinstance(t,ast.Attribute) and t.attr=='ROOT' for t in targets))

class Workflow(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.old=(ROOT/'.github/workflows/native-task-pair-normal.yml').read_text()
  cls.new=(ROOT/'.github/workflows/native-task-pair-syscall32.yml').read_text()
 def test_original_workflow_is_exact(self):
  raw=self.old.encode();self.assertEqual(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
   'a78664f8fe05c65287f6986171fa6f80f5f26c09')
 def test_install_materialization_and_bootstrap_are_unchanged(self):
  for name in ('Install exact existing emulator and native build tools','Materialize explicit pinned bootstrap inputs',
   'Reproduce the unchanged Core and kernel producer locks','Reproduce unchanged borrowed-view compiler locks'):
   with self.subTest(name=name):self.assertEqual(run_body(named(self.old,name)),run_body(named(self.new,name)))
  for pin in (ci.CORE_COMMIT,ci.KERNEL_COMMIT,'d23441a48e516b6c34aea4fa41551a30e30af803'):
   self.assertEqual(self.new.count(pin),self.old.count(pin))
 def test_step_order_and_no_filtered_execution(self):
  ids=re.findall(r'^\s+(?:-\s+)?id: ([a-z_]+)$',self.new,re.M)
  self.assertEqual(ids,list(ci.REQUIRED_STEPS)+['receipt'])
  self.assertNotRegex(self.new,r'--(?:case|board)(?:\s|=)')
  self.assertIn('cancel-in-progress: false',self.new);self.assertIn('  contents: read',self.new)
 def test_failure_receipt_and_artifacts_are_unconditional(self):
  receipt=next(b for b in steps(self.new) if '        id: receipt\n' in b)
  archive=next(b for b in steps(self.new) if 'uses: actions/upload-artifact@v4' in b)
  self.assertIn('        if: always()',receipt);self.assertIn('        if: always()',archive)
  self.assertIn('HEPTAKERNEL_CI_STEPS: $'+'{{ toJSON(steps) }}',receipt)
  self.assertIn('--phase final',receipt);self.assertIn('include-hidden-files: true',archive)
  for suffix in ('native','host','images','guests','preflight','ci','qualified-qemu'):
   self.assertIn('build/task-pair-syscall32-'+suffix+'/',archive)
 def test_all_shell_blocks_parse_without_execution(self):
  for block in steps(self.new):
   source=run_body(block)
   if source is None:continue
   result=subprocess.run(['sh','-n'],input=source,text=True,capture_output=True)
   self.assertEqual(result.returncode,0,(block.splitlines()[0],result.stderr))

if __name__=='__main__':unittest.main(verbosity=2)
