import sys,ast,json,hashlib
from pathlib import Path
basepath=Path('/home/qq/heptakernel-cc6-image-plan-boot-v1')
root=basepath/'runtime-source-r2';out=basepath/'independent-review-native-validation-r1';out.mkdir(mode=0o700)
(out/'review.py').write_text(sys.stdin.read())
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import build_disk_init_task_pair_image_plan_v1_runtime as runtime
import test_guest_disk_init_task_pair_image_plan_v1 as guest
def ident(p):
 p=Path(p);raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def check(row):
 assert ident(row['path'])==row,row['path'];return Path(row['path']).read_bytes()
rp,gp,sp=(basepath/x/'report.json' for x in ('runtime-r2','guests-r1','saved-r1'))
ids=[ident(p) for p in (rp,gp,sp)]
assert ids[0]['sha256']=='b667647f9d8accc8fed994c3e77f5cb3c006d64cefd235936639571620777212'
assert ids[1]['sha256']=='140ed4a0fdaaf4ca6ab60a4d4ca55365f5f124ed28cd8898e747d6aaef20b74e'
assert ident(runtime.__file__)['sha256']=='8da37a872c97e94419ad22e961af013c75fc652ddfae14fcf5f2bfb77bbd736a'
assert ident(guest.__file__)['sha256']=='c93f35e0e28d80ab6f4f503f10d8e5176fad9e375e6d56c3d38cda9894a610ca'
b,g,s=(json.loads(p.read_bytes()) for p in (rp,gp,sp))
events=[]
def audit(event,args):
 if event in ('subprocess.Popen','ctypes.dlopen'):
  events.append(dict(event=event,args=repr(args)));raise AssertionError('Read-only review must not launch or load native code')
sys.addaudithook(audit)
assert b['status']=='BUILT' and g['status']==s['status']=='PASS'
previous=json.loads(check(b['predecessor']['report']))
assert b['predecessor']['report']['sha256']==runtime.BASE_SHA
assert b['native_objects']['paths'][:110]==previous['native_objects']['paths']
assert b['native_objects']['sha256'][:110]==previous['native_objects']['sha256']
assert len(b['native_objects']['paths'])==111 and b['native_objects']['sha256'][-1]==runtime.NATIVE_OBJECT_SHA
for name,row in previous['source_inputs'].items():
 raw=check(row);assert (root/name).read_bytes()==raw,name
def fn(path,name):
 source=Path(path).read_text();nodes=[n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name==name]
 assert len(nodes)==1;return ast.get_source_segment(source,nodes[0]).encode()
derivations={}
for name,changes in runtime.BINDER_CHANGES.items():
 old=fn(runtime.domain.__file__,name);new=fn(runtime.__file__,name);expected=old
 for before,after in changes:
  assert expected.count(before.encode())==1;expected=expected.replace(before.encode(),after.encode(),1)
 assert expected==new
 for before,after in reversed(changes):expected=expected.replace(after.encode(),before.encode(),1)
 assert expected==old
 derivations[name]=dict(original_sha256=hashlib.sha256(old).hexdigest(),new_sha256=hashlib.sha256(new).hexdigest(),exact_declared_changes=True)
assert fn(guest.__file__,'observe_domain')==fn(guest.domain_previous.__file__,'observe').replace(b'def observe(',b'def observe_domain(',1)
assert fn(guest.__file__,'observe_lease')==fn(guest.previous.__file__,'observe').replace(b'def observe(',b'def observe_lease(',1)
assert (Path(b['output'])/'boot.S').read_bytes()==runtime.derive_boot()
assert b['binder_derivations']==runtime.binder_derivations()
paths,hashes=b['native_objects']['paths'],b['native_objects']['sha256']
binding=runtime.native_image_binding(paths,hashes,b['executable']['linked']['path'],b['executable']['image']['path'])
assert binding==b['executable']['executable_binding']
assert binding['native_objects']==111 and binding['native_external_call_sites']==147
assert binding['all_native_text_bytes_bound'] and binding['allocated_sections_identical']
physical,leased=runtime.physical_and_transport(b['executable'],previous,'production')
assert physical==b['physical_binding'] and leased==b['lease_binding']
old105=json.loads(Path(previous['predecessor']['report']['path']).read_bytes());ancestor,_=runtime.domain.ancestral_lease(old105)
paired=runtime.pair_transport_binding(b['executable'],ancestor,physical,leased)
domains=runtime.domain_transport_binding(b['executable'],old105,physical,leased,paired)
plan=runtime.plan_transport_binding(b['executable'],previous,physical,leased,paired,domains)
assert paired==b['pair_binding'] and domains==b['domain_binding'] and plan==b['image_plan_binding']
assert plan['resident_end']==0x562000 and plan['physical_page_writes']==plan['live_grants']==0
stack=b['boot_stack'];analysis=stack['original_boot_analysis']
assert stack['required_stack_bytes']==65056<=stack['capacity']==65536
assert stack['required_stack_bytes']==3*stack['maximum_stack_bytes']+4096
assert stack['no_stack_enlargement'] and stack['no_RSP_reset'] and stack['original_analyzer_and_policy_unchanged']
assert stack['required_stack_bytes']==previous['boot_stack']['required_stack_bytes']
symbols=physical['symbols'];assert symbols[runtime.PLAN_EXPORT] in {r['start'] for r in analysis['functions']}
for label,r in [('runtime',b),('guests',g)]:
 for row in r['output_files'].values():check(row)
 for name,row in r['source_inputs'].items():
  assert check(row)==(Path(r['output'])/'inputs'/name).read_bytes()
guest.verify(g,verify_image=False)
assert g['guest_boots']==6 and g['observed_image_plan_calls']==g['genuine_image_plans']==4 and g['skipped_image_plans']==2
assert not g['ownership_handoff_qualified'] and not g['default_profile_changed'] and g['live_grants']==g['physical_page_writes']==g['completed_user_syscalls']==0
assert not events and [ident(p) for p in (rp,gp,sp)]==ids
result=dict(status='PASS',runtime_report=ids[0],guest_report=ids[1],saved_report=ids[2],reviewer=ident(out/'review.py'),
 frozen_source_root=str(root),current_main_default_qualification_claimed=False,
 complete_original_110_objects_preserved=True,original_object_count=110,new_object_count=111,external_relocations=147,
 whole_loaded_text_metadata_and_two_images_rebound=True,exact_binder_derivations=derivations,
 original_domain_and_lease_observers_retained=True,readonly_qmp_and_breakpoint_transcripts_rechecked=True,
 source_inputs_runtime=len(b['source_inputs']),source_inputs_guests=len(g['source_inputs']),
 complete_runtime_artifacts=len(b['output_files']),complete_guest_artifacts=len(g['output_files']),
 saved_guest_results_reobserved=6,actual_original_planner_calls=4,original_refusal_skips=2,
 original_stack_analysis_reexecuted=False,original_full_stack_required=65056,original_stack_capacity=65536,
 actual_preplan_arguments_and_full_plan_bytes_checked=True,all_earlier_roots_and_candidate_pages_rechecked=True,
 physical_handoff_qualified=False,physical_copy_executed=False,new_native_calls=0,new_compilers=0,new_guests=0,new_external_processes=0,full_linux_acceptance='HOLD')
(out/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
