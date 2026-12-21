import json,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import task_pair_authority_build_support as native
import task_pair_normal_guest_build_support as images
import test_task_pair_normal_guest as guest
import test_task_pair_tr_cache as tr_text
read=lambda p:json.loads(Path(p).read_bytes())
built=read('build/task-pair-authority-native/report.json')
static=read('build/task-pair-normal-images/report.json')
prepared=read('build/task-pair-normal-prepared/report.json')
constructed=read('build/task-pair-source-prepared/report.json')
native.verify(built)
assert images.verify(static)==dict(status='PASS',component_entry_calls=0,guest_executions=0,images=8)
model=guest.verify_prepared_observation(Path('build/task-pair-normal-prepared'))
parser_replay=tr_text.verify(Path('build/task-pair-tr-cache-text'))
assert parser_replay==dict(status='PASS',accepted_text_cases=4,rejected_text_cases=33,
    accepted_persistence_cases=4,rejected_persistence_cases=4,
    rf_model_complete_frame_cases=23,rf_model_interpreted_instructions=12,rf_from_observed_hint=False,
    new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
assert model==dict(status='PASS',model_cases=8,modeled_owner_entries=60,new_owner_entries=0,new_guest_executions=0)
assert constructed['schema']=='heptakernel.task-pair-normal-guest-prepared.v1'
assert constructed['status']=='PREPARED' and len(constructed['cases'])==8
assert [r['case'] for r in constructed['cases']]==images.cases()
assert all(images.verify_prepared(r) for r in constructed['cases'])
assert constructed['component_entry_calls']==constructed['native_object_compiles']==constructed['guest_executions']==0
assert constructed['runtime_qualified'] is False
assert static['original_native_report']==guest.identity('build/task-pair-authority-native/report.json')
assert prepared['image_report']==guest.identity('build/task-pair-normal-images/report.json')
assert (len(built['source_inputs']),len(static['source_inputs']),len(prepared['source_inputs']))==(179,207,213)
assert guest.identity('/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/run-qemu')['sha256']=='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
out=Path('build/task-pair-preflight');out.mkdir()
receipt=dict(schema='heptakernel.task-pair-normal-preflight.v1',status='PASS',
    source_preparation=guest.identity('build/task-pair-source-prepared/report.json'),
    native_report=guest.identity('build/task-pair-authority-native/report.json'),
    image_report=guest.identity('build/task-pair-normal-images/report.json'),
    prepared_report=guest.identity('build/task-pair-normal-prepared/report.json'),
    model_replay=model,tr_cache_text_report=guest.identity('build/task-pair-tr-cache-text/report.json'),
    tr_cache_text_replay=parser_replay,source_counts=dict(native=179,image=207,observation=213),
    guest_executions=0,owner_entry_calls=0,runtime_qualified=False,
    bounded_task_pair_runtime_qualified=False,default_wait4_qualified=False)
(out/'report.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True))
