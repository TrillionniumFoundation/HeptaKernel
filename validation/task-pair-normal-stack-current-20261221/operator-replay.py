import json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import task_pair_authority_build_support as native
import task_pair_normal_guest_build_support as images
import test_task_pair_normal_guest as guest
import test_task_pair_tr_cache as tr_text
def read(path,schema,status):
    value=json.loads(Path(path).read_bytes())
    assert value['schema']==schema and value['status']==status
    return value,guest.identity(path)
built,built_id=read('build/task-pair-authority-native/report.json',native.SCHEMA,'COMPILED')
static,static_id=read('build/task-pair-normal-images/report.json',images.SCHEMA,'STATIC_PROVED')
prepared,prepared_id=read('build/task-pair-normal-prepared/report.json',guest.PREPARED_SCHEMA,'PREPARED')
observed,observed_id=read('build/task-pair-normal-guests/report.json',guest.SCHEMA,'PASS')
preflight,preflight_id=read('build/task-pair-preflight/report.json','heptakernel.task-pair-normal-preflight.v1','PASS')
native.verify(built)
assert images.verify(static)==dict(status='PASS',component_entry_calls=0,guest_executions=0,images=8)
model=guest.verify_prepared_observation(Path('build/task-pair-normal-prepared'))
parser_replay=tr_text.verify(Path('build/task-pair-tr-cache-text'))
assert parser_replay==dict(status='PASS',accepted_text_cases=4,rejected_text_cases=33,
    accepted_persistence_cases=4,rejected_persistence_cases=4,
    rf_model_complete_frame_cases=23,rf_model_interpreted_instructions=12,rf_from_observed_hint=False,
    new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
replay=guest.replay(Path('build/task-pair-normal-guests'))
assert model==preflight['model_replay']==dict(status='PASS',model_cases=8,modeled_owner_entries=60,new_owner_entries=0,new_guest_executions=0)
assert replay==dict(status='PASS',replayed_original_owner_entries=120,new_owner_entries=0,new_guest_executions=0)
assert preflight['native_report']==static['original_native_report']==built_id
assert preflight['image_report']==prepared['image_report']==observed['image_report']==static_id
assert preflight['prepared_report']==prepared_id and preflight['guest_executions']==preflight['owner_entry_calls']==0
assert preflight['tr_cache_text_report']==guest.identity('build/task-pair-tr-cache-text/report.json')
assert preflight['tr_cache_text_replay']==parser_replay
assert preflight['runtime_qualified'] is preflight['bounded_task_pair_runtime_qualified'] is preflight['default_wait4_qualified'] is False
assert prepared['source_inputs']==observed['source_inputs']
assert (len(built['source_inputs']),len(static['source_inputs']),len(prepared['source_inputs']))==(179,207,213)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,12,4,24,0)
assert gate['admitted_object_sha256']==[built[n]['object_sha256'] for n in native.LINK_ORDER]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
assert (built['native_object_count'],built['preserved_original_objects'],built['new_caller_count'],
    built['ordinary_export_count'],built['preserved_original_exports'])==(3,2,1,8,5)
assert built['raw_wait']['object_sha256']==native.RAW_OBJECT_SHA256
assert built['terminal']['object_sha256']==native.raw_wait.PROVIDER_OBJECT_SHA256
assert all(built[n]['empty_PATH_identical_compiles']==2 for n in native.LINK_ORDER)
binding=built['native_text_binding']
assert binding['nonoverlapping_whole_texts'] is binding['both_original_whole_objects_preserved'] is True
assert binding['all_five_original_exports_preserved'] is binding['only_declared_rel32_changed'] is True
assert binding['metadata']['record_counts']==[6,2,4]
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert binding['metadata']['extra_padding_bytes']==0
bounds=built['stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],bounds['additional_reserve_bytes'])==(65536,3,4096)
assert bounds['all_eight_complete_export_graphs_analyzed'] is bounds['standalone_only'] is True
assert bounds['full_image_four_stack_proofs_required'] is bounds['actual_task_transfer_stack_not_proved_here'] is True
assert set(bounds['exports'])==set(native.EXPORTS)
for value in bounds['exports'].values():
    assert value['with_one_call_return_bytes']==value['export_stack_bytes']+8
    assert value['required_stack_bytes']==3*value['with_one_call_return_bytes']+4096
    assert 0<value['required_stack_bytes']<=65536
assert static['native_object_count']==19 and static['ordinary_graph']==dict(objects=3,records=12,relocations=4,capacity=24)
assert static['original_ordinary_objects_reused_without_recompiling']==3 and static['core_identical_native_compiles']==32
assert not static['development_filtered'] and [x['case'] for x in static['images']]==images.cases()
policy=dict(boot=65536,fault=16384,syscall=262144,irq=262144)
stack_receipts=[]
for image in static['images']:
    proof=image['static_stack_proof']
    assert proof['status']=='STATIC_PROVED' and proof['native_objects']==19
    assert (proof['minimum_capacity_multiple'],proof['additional_reserve_bytes'])==(3,4096)
    assert proof['complete_final_image_call_graph_remeasured'] is True
    assert proof['standalone_stack_bound_reused'] is False
    assert proof['hardware_entry_runtime_observed'] is False
    assert proof['assembly_deliberate_exception_opcodes']==0 and proof['legacy_UD_completion_reachable'] is False
    assert proof['actual_subject_entries']==proof['guest_executions']==0
    assert set(proof['stacks'])==set(policy)
    for name,size in policy.items():
        row=proof['stacks'][name]
        assert row['reservation_bytes']==size and row['maximum_stack_bytes']>0
        assert row['required_stack_bytes']==3*row['maximum_stack_bytes']+4096
        assert row['margin_bytes']==size-row['required_stack_bytes']>=0
    stack_receipts.append(dict(case=image['case']['name'],stacks=proof['stacks'],
        syscall_peak=proof['syscall_peak'],IRQ_peak=proof['IRQ_peak']))
for name in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations',
    'actual_wait_syscalls','privileged_operations_executed','guest_executions'):
    assert built[name]==0
assert static['component_entry_calls']==static['guest_executions']==0
assert prepared['actual_owner_entry_calls']==prepared['guest_executions']==0
expected=dict(owner_entry_calls=120,init_entries=16,pit_entries=16,syscall_entries=88,
    completed_syscall_returns=56,complete_trace_rows=104,complete_trace_bytes_compared=2850816,
    complete_final_authority_bytes_compared=20480,complete_parent_and_child_bytes_compared=393216,
    fixed_mapped_page_status_copyout_bytes=64,
    original_imports_in_bound_control_flow=dict(raw_wait=56,terminal_plan=56,terminal_consume=48,terminal_publish=16),
    blocked_parent_continuations_restored=8,bounded_children_terminated=16)
assert observed['totals']==expected
assert observed['guest_executions']==16 and observed['actual_owner_entry_calls']==120
assert not observed['development_filtered']
assert observed['bounded_task_pair_runtime_qualified'] is True
assert observed['runtime_qualified'] is observed['default_wait4_qualified'] is False
assert observed['resource_reclamation_qualified'] is observed['fork_qualified'] is observed['general_scheduler_qualified'] is False
assert observed['boards']==['pc','q35'] and observed['cases']==images.cases()
assert observed['qmp_transport']=='stdio'
for name in ('native_host_subject_entries','privileged_host_executions','deliberate_guest_faults',
    'protected_memory_probes','modified_machine_code_executions','observed_kernel_or_user_exceptions'):
    assert observed[name]==0
assert observed['all_sources_images_and_tools_reread'] is True
assert observed['full_linux_acceptance']=='HOLD'
assert observed['qemu']==guest.identity('/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/run-qemu')
assert observed['qemu']['sha256']=='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
for item in observed['results']:
    row=json.loads(Path(item['observation']['path']).read_bytes())
    assert row['status']=='PASS' and row['whole_native_objects_bound']==19
    assert row['defined_user_registers_flags_and_rip_independently_checked'] is True
    assert row['logical_AF_is_only_undefined_flag_observation'] is True and row['ignored_RF_bits']==0
    assert row['directly_instrumented_original_provider_calls']==0
    assert row['bounded_child_execution_terminated'] is True and row['retained_resource_slots']==2
    assert row['slot_reuse'] is False and row['all_exception_paths_are_failures'] is True
    assert row['fixed_mapped_page_status_copyout_bytes']==4

receipt=dict(schema='heptakernel.task-pair-normal-operator-replay.v1',status='PASS',native_report=built_id,image_report=static_id,prepared_report=prepared_id,guest_report=observed_id,preflight_report=preflight_id,observation_replay=replay,source_counts=dict(native=179,image=207,observation=213),whole_image_native_objects=19,complete_four_stack_receipts=stack_receipts,guest_executions=16,actual_owner_entry_calls=120,bounded_task_pair_runtime_qualified=True,runtime_qualified=False,default_wait4_qualified=False,full_linux_acceptance='HOLD',producer_bootstraps='qualified cached compilers; not new producer runs',qemu_wrapper=observed['qemu'],totals=expected)
out=Path('build/task-pair-operator-replay');out.mkdir()
(out/'report.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True))
