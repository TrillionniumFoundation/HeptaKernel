#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-only review of the frozen 112-object retained-V1 snapshot."""
import json,sys,hashlib,os
from pathlib import Path
BASE=Path('/home/qq/heptakernel-cc6-image-snapshot-v1');ROOT=BASE/'runtime-source-r1';OUT=BASE/'independent-review-native-validation-r1'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_task_pair_image_snapshot_v1_runtime as runtime
import test_guest_disk_init_task_pair_image_snapshot_v1 as guest
import test_task_pair_image_snapshot_v1_native as native
import author_task_pair_image_snapshot_v1 as author
import task_pair_image_snapshot_v1_cases as model
def audit(event,args):
 if event in ('subprocess.Popen','ctypes.dlopen','ctypes.dlsym','ctypes.dlsym/handle'):raise AssertionError('Read-only review forbids '+event)
 if event=='open' and args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
  assert isinstance(args[0],str) and Path(args[0]).resolve().is_relative_to(OUT),('foreign write',args[0])
 if event in ('os.remove','os.rename','os.rmdir','os.truncate'):raise AssertionError('Read-only review forbids mutation '+event)
sys.addaudithook(audit)
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
seen={}
def checked(row):
 assert ident(row['path'])==row,row['path'];seen[row['path']]=row;return Path(row['path']).read_bytes()
def read(p):return json.loads(Path(p).read_bytes())
inputs={n:ident(BASE/p) for n,p in {'runtime':'runtime-r1/report.json','guests':'guests-r1/report.json','native':'native-r2/report.json','strict':'strict-saved-r2.json','saved':'saved-r1/report.json'}.items()}
built,guests,nat,strict,saved=[read(inputs[n]['path']) for n in ('runtime','guests','native','strict','saved')]
assert built['status']=='BUILT' and guests['status']==nat['status']==strict['status']==saved['status']=='PASS'
assert inputs['native']['sha256']==runtime.NATIVE_SHA and inputs['strict']['sha256']==runtime.STRICT_SHA
pins={'tools/build_disk_init_task_pair_image_snapshot_v1_runtime.py':'321533c01fe436cef6858866cb49c532fc39835cffbfb1ac5ef2849cf942ddc6','tests/test_guest_disk_init_task_pair_image_snapshot_v1.py':'de85325243c7b31c66c0f8056fe1dd98023124a59d7dcf85c6a7eb0acf01ea82','src/task_pair_image_snapshot_v1.hepta':'3c10a71bd8786b61646ec81a52bbb325e47ab837269fff1ef4c0c39625347d7b','tools/author_task_pair_image_snapshot_v1.py':'a34617b3d295e7b602989b2d700b2f76119489b423921bd0553b47b1d75e7df7','tests/task_pair_image_snapshot_v1_cases.py':'dfc9e1d482897bef40deb22b40f4938da24cdbde12e6cec8fd8b63fec6072990','tests/test_task_pair_image_snapshot_v1_native.py':'a750c8c1d51540c19ca0df12a1444b8a5b1e2f0ebdd81e918100a98e8e1a77df'}
for n,h in pins.items():assert sha((ROOT/n).read_bytes())==h
assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
binders=runtime.binder_derivations();observers=guest.previous_observer_derivations()
assert built['binder_derivations']==binders and len(binders['functions'])==5
assert guests['previous_observers']==observers and len(observers['functions'])==4
assert all(r['complete_forward_and_inverse_equal'] for r in binders['functions'].values())
assert all(r['complete_forward_and_inverse_equal'] for r in observers['functions'].values())
assert built['contract']==runtime.contract()
for r in (built,guests):
 for n,row in r['source_inputs'].items():
  checked(row);assert sha((Path(r['output'])/'inputs'/n).read_bytes())==row['sha256']
  assert sha((ROOT/n).read_bytes())==row['sha256']
 for row in r['output_files'].values():checked(row)
for row in nat['source_inputs']+nat['artifacts']:checked(row)
base=read(built['predecessor']['report']['path']);checked(built['predecessor']['report'])
assert built['predecessor']['report']['sha256']==runtime.BASE_SHA
paths,hashes=runtime.selected_objects(base,nat)
assert built['native_objects']==dict(paths=paths,sha256=hashes) and len(paths)==112
assert paths[:111]==base['native_objects']['paths'] and hashes[:111]==base['native_objects']['sha256']
assert hashes[-1]==runtime.NATIVE_OBJECT_SHA
exe=built['executable']
for key in ('linked','image','observer','linker'):checked(exe[key])
bound=runtime.native_image_binding(paths,hashes,exe['linked']['path'],exe['image']['path'])
assert exe['executable_binding']==bound and bound['native_objects']==112 and bound['preserved_original_objects']==111 and bound['native_external_call_sites']==147
assert (Path(built['output'])/'boot.S').read_bytes()==runtime.derive_boot()
assert built['image_snapshot_binding']==runtime.snapshot_transport_binding(exe,base,built['physical_binding'],built['lease_binding'],built['pair_binding'],built['domain_binding'],built['image_plan_binding'])
assert built['boot_stack']['required_stack_bytes']==65056 and built['boot_stack']['capacity']==65536 and built['boot_stack']['no_stack_enlargement']
for k in ('original_analyzer','original_policy'):checked(built['boot_stack']['original_boot_analysis'][k])
assert native.verify(nat)['new_subject_calls']==0 and nat['subject_calls']==64 and nat['positive_calls']==18
cases=list(model.cases());assert len(cases)==64;compared=0
for row,(name,code,data,work,lengths) in zip(nat['cases'],cases,strict=True):
 assert row['label']==name and row['lengths']==list(lengths)
 before=[checked(r) for r in row['before']];after=[checked(r) for r in row['after']]
 assert [x[64:-64] for x in before]==[code,data,work]
 status,wanted=model.reference(code,data,work,lengths)
 assert row['actual_signed']==status and after[:2]==before[:2] and after[2]==before[2][:64]+wanted+before[2][-64:]
 compared+=sum(map(len,before))+sum(map(len,after))
assert strict['report']==inputs['native'] and strict['actual_original_calls']==64 and len(strict['mutation_refusals'])==7
assert strict['reviewer']['sha256']==runtime.STRICT_CHECKER_SHA;checked(strict['reviewer'])
assert saved['guest_report']==inputs['guests'] and saved['runtime_report']==inputs['runtime']
assert saved['new_compiler_calls']==saved['new_guest_boots']==saved['new_native_subject_calls']==0 and saved['returncode']==0
for k in ('verifier','stdout','stderr'):checked(saved[k])
assert not Path(saved['stderr']['path']).read_bytes()
assert guests['runtime_report']==inputs['runtime'] and not guests['single']
assert guests['source_inputs']=={str(p.relative_to(ROOT)):ident(p) for p in guest.source_paths(built)}
assert guests['qemu']==guest.claim_guest.check_qemu(guests['qemu']['wrapper']['path'],guests['qemu']['binary']['path'])
for row in guests['fixture_tools'].values():checked(row)
snaps=[];reobserved=[]
for result,case in zip(guests['results'],guest.cases(False),strict=True):
 directory=Path(guests['output'])/case['name']
 assert result['case']==case and result==read(directory/'report.json') and result['status']=='PASS'
 assert result['machine']==read(directory/'machine.json') and result['image']==exe['image']
 observed=guest.observe(directory,built,result['fixture'],result['machine']);assert observed==result['observations']
 snap=observed['image_snapshot'];snaps.append(snap)
 disk=Path(result['fixture']['image']).read_bytes()
 assert sha(disk)==result['disk_before_sha256']==result['fixture']['image_sha256']
 assert len(disk)==result['complete_backing_disk_bytes_compared'] and result['backing_disk_unchanged']
 assert checked(result['seed'])==guest.claim_guest.seed_bytes()
 reobserved.append(dict(case=case['name'],calls=snap['observed_calls'],ready=snap['ready'],bytes=snap['snapshot_bytes_copied']))
assert len(snaps)==guests['guest_boots']==6
assert sum(s['observed_calls'] for s in snaps)==guests['actual_snapshot_calls']==4
assert sum(s['skipped'] for s in snaps)==guests['skipped_snapshots']==2
assert sum(s['snapshot_bytes_copied'] for s in snaps)==guests['snapshot_bytes_copied']==81920
assert sum(s['workspace_pages_written'] for s in snaps)==guests['workspace_pages_written']==24
for s in snaps:
 assert s['physical_handoff_qualified'] is s['ownership_handoff_qualified'] is s['old_claim_retyped'] is False
 assert s['live_grants']==s['old_image_page_writes']==0 and s['original_claim_retained_until_boot_halt']
 if s['ready']:
  assert s['complete_table_words_compared']==3072 and s['complete_source_bytes_unchanged']==24576
  assert s['complete_workspace_and_guards_bytes_compared']==1056768 and s['complete_output_bytes_compared']==24576
  assert s['all_other_workspace_bytes_preserved']
for r in (built,guests):
 assert r['default_profile_changed'] is r['ownership_handoff_qualified'] is r['legacy_claim_retyped'] is False
 assert r['live_grants']==0 and r['full_linux_acceptance']=='HOLD'
for row in inputs.values():assert ident(row['path'])==row
receipt=dict(schema='heptakernel.independent-image-snapshot-runtime-review.v1',status='PASS',reviewer=ident(__file__),inputs=inputs,
 five_complete_binder_derivations=True,four_complete_prior_observers_preserved=True,whole_objects_preserved=111,whole_objects_bound=112,external_rel32_calls=147,
 source_inputs=dict(runtime=len(built['source_inputs']),guest=len(guests['source_inputs']),native=len(nat['source_inputs'])),
 checked_unique_file_identities=len(seen),checked_unique_file_bytes=sum(r['bytes'] for r in seen.values()),
 original_native_calls=64,native_positive_calls=18,native_guarded_root_bytes_compared=compared,strict_saved_mutation_refusals=7,
 guest_observations=reobserved,guest_boots_reobserved=6,snapshot_calls_reobserved=4,snapshot_skip_paths_reobserved=2,physical_snapshot_payload_bytes_reobserved=81920,
 original_stack_requirement=65056,original_stack_capacity=65536,stack_analyzer_rerun=False,old_six_physical_pages_unchanged=True,
 original_claim_retained_until_halt=True,real_CR3_and_all_table_words_reobserved=True,complete_workspace_and_guards_reobserved=True,
 new_native_calls=0,new_admission_calls=0,new_compiler_calls=0,new_guest_boots=0,new_external_processes=0,
 scope='frozen historical 112-object exclusive-BSP retained-V1 snapshot only',physical_ownership_handoff_qualified=False,
 default_main_runtime_qualified=False,full_linux_acceptance='HOLD',historical_temporary_admission_libraries_reconstructed=False,all_input_reports_and_frozen_sources_unchanged=True)
(OUT/'report.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status='PASS',receipt=ident(OUT/'report.json'),reviewer=ident(__file__),guest_boots=6,actual_snapshot_calls=4),sort_keys=True))
