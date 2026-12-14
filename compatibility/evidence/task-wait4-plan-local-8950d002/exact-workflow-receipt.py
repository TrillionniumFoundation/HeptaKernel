import json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import task_wait4_plan_build_support as native
import test_task_wait4_plan as host_test
def read(path,schema,status):
    path=Path(path).resolve();value=json.loads(path.read_bytes())
    assert value['schema']==schema and value['status']==status
    return value,native.identity(path)
prepared,prepared_id=read('build/task-wait4-plan-prepared/report.json',
    'heptakernel.task-wait4-plan-prepared.v1','PREPARED')
built,built_id=read('build/task-wait4-plan-native/report.json',
    'heptakernel.task-wait4-plan-native.v1','COMPILED')
host,host_id=read('build/task-wait4-plan-host/report.json',
    'heptakernel.task-wait4-plan-host.v1','PASS')
native.verify(built)
assert host['native_report']==built_id
assert prepared['designed_inventory']==host['designed_inventory']
assert prepared['designed_inventory']['entries']==2097
assert prepared['designed_inventory']['by_entry']==dict(wrapper=1585,publish=128,consume=384)
assert prepared['designed_inventory']['by_kind']=={
    'original':1987,'original-witness':32,'compiled-control':32,'controlled-import':46}
assert prepared['source_inputs']==host['source_inputs']
assert prepared['fixed_linux_reference']==host['fixed_linux_reference']
for key in ('actual_native_entry_calls','actual_raw_wait4_entry_calls',
        'actual_original_auxiliary_owner_calls','actual_compiled_control_calls','actual_controlled_c_import_calls'):
    assert prepared[key]==0
assert prepared['semantic_qualification'] is False
assert prepared['all_inputs_and_artifacts_reread'] is True
host_test.reread_inputs(Path(prepared['output']),prepared['source_inputs'])
host_test.reread_inventory(Path(prepared['output']),prepared['artifact_files'])
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,6,1,24,0)
assert gate['admitted_object_sha256']==[built['caller']['object_sha256'],built['provider']['object_sha256']]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15
assert built['caller']['empty_PATH_identical_compiles']==built['provider']['empty_PATH_identical_compiles']==2
assert built['provider']['object_sha256']==native.PROVIDER_OBJECT_SHA256
assert built['provider']['text_sha256']==native.PROVIDER_TEXT_SHA256
assert (built['native_object_count'],built['ordinary_export_count'],built['original_provider_exports'])==(2,5,4)
binding=built['native_text_binding']
assert binding['nonoverlapping_whole_texts'] is binding['original_owner_whole_bytes_preserved'] is True
assert binding['all_four_original_exports_preserved'] is binding['only_declared_rel32_changed'] is True
assert binding['metadata']['explicit_link_order']==['caller','original_owner']
assert binding['metadata']['record_counts']==[2,4]
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert (binding['metadata']['bytes'],binding['metadata']['alignment'],binding['metadata']['extra_padding_bytes'])==(1984,8,0)
assert binding['mixed_privileged_prelink_claim'] is False
bounds=built['stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],bounds['additional_reserve_bytes'])==(65536,3,4096)
assert bounds['all_five_complete_export_graphs_analyzed'] is bounds['standalone_only'] is True
assert bounds['full_runtime_stack_proof_required'] is bounds['actual_syscall_stack_not_proved_here'] is True
assert set(bounds['exports'])==set(native.EXPORTS)
for row in bounds['exports'].values():
    assert row['export_stack_bytes']>0 and row['reachable_functions']>0
    assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
    assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096<=65536
assert bounds['required_stack_bytes']==max(row['required_stack_bytes'] for row in bounds['exports'].values())
assert bounds['caller_required_stack_bytes']==bounds['exports'][native.EXPORT]['required_stack_bytes']
expected=dict(actual_native_entry_calls=2097,actual_raw_wait4_entry_calls=1585,
    original_graph_entry_calls=2019,original_raw_wait4_entry_calls=1507,
    actual_original_auxiliary_owner_calls=512,actual_original_publish_calls=128,
    actual_original_consume_calls=384,actual_original_validate_calls=0,
    actual_compiled_control_calls=32,compiled_control_witness_calls=32,
    actual_controlled_wrapper_calls=46,actual_controlled_c_import_calls=32,
    observed_no_import_refusals=14,observer_configuration_calls=46,
    actual_root_reuses=1952,fixed_linux_case_comparisons=128,
    fixed_linux_native_plan_comparisons=384,fixed_linux_history_native_entries=896,
    fixed_linux_raw_high32_option_groups=4)
for key,value in expected.items():assert host[key]==value,(key,host.get(key),value)
assert host['fixed_linux_machine_counts']==dict(pc=64,q35=64)
assert host['native_raw_to_canonical_and_original_plan_qualified'] is True
assert host['original_wait_plan_entries_inferred_from_sealed_call_graph'] is True
assert host['original_wait_plan_import_instrumentation'] is False
assert host['controlled_import_is_production_provider'] is False
assert host['semantic_qualification'] is host['all_inputs_sources_objects_tools_and_returned_bytes_reread'] is True
assert host['original_graph']==built['graph']
assert host['original_complete_object_binding']==binding and host['original_stack']==bounds
replay=host_test.verify_saved('build/task-wait4-plan-host')
assert replay==host['complete_readback']
assert replay['status']=='PASS' and replay['complete_records']==replay['complete_attempt_records']==2097
assert replay['actual_allocation_reuses_replayed']==1952
assert len(replay['compiled_controls_replayed'])==32
assert replay['controlled_import_observations_replayed']==46
assert replay['observed_c_import_calls']==32 and replay['actual_native_plan_comparisons']==384
assert replay['actual_replay_native_entries']==0
assert replay['complete_terminal_bytes_and_addresses_replayed'] is True
assert replay['complete_payload_bytes_compared']>0
assert replay['complete_guarded_bytes_compared']==replay['complete_payload_bytes_compared']+replay['complete_guard_bytes_compared']
reference=host['fixed_linux_reference']
assert reference['reference_commit']=='7ee82a9b39053e8ec4dc35565d805028d395d4d1'
assert reference['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
assert reference['complete_archive_members_verified']==36
assert reference['compared_pinned_cases']==128
assert reference['historical_pinned_wait4_calls']==384 and reference['historical_pinned_fork_calls']==128
assert reference['linux_calls_added']==reference['linux_boots_added']==reference['guest_calls_added']==0
assert reference['external_distribution_bytes_remeasured_here'] is False
assert reference['external_distributions_executed_here'] is False
for result in (prepared,host):
    for key in ('actual_task_terminations','actual_wait_syscalls','new_linux_executions',
            'guest_executions','privileged_operations_executed','new_fault_probes',
            'new_invalid_pointer_probes','new_protected_memory_probes','modified_machine_code_executions',
            'actual_user_copyout_calls','python_subject_parameter_normalization_calls','python_status_projection_calls'):
        assert result[key]==0,key
    for key in ('runtime_qualified','default_wait4_qualified','physical_task_termination_observed',
            'scheduler_or_block_wakeup_qualified'):
        assert result[key] is False,key
    assert result['full_linux_acceptance']=='HOLD'
assert host['new_linux_reference_syscalls']==host['fixed_linux_host_618_cases_compared']==0
assert built['component_entry_calls']==built['original_owner_entry_calls']==0
assert built['runtime_qualified'] is built['default_wait4_qualified'] is False
assert built['full_linux_acceptance']=='HOLD'
for row in (prepared_id,built_id,host_id):assert native.identity(row['path'])==row
assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==os.environ['GITHUB_SHA']
assert subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True)==''
receipt=dict(schema='heptakernel.task-wait4-plan-ci.v1',status='PASS',
    source_commit=os.environ['GITHUB_SHA'],source=native.identity(native.SOURCE),abi=native.identity(native.ABI),
    prepared_report=prepared_id,native_report=built_id,host_report=host_id,
    graph={key:gate[key] for key in ('objects','records','relocations','object_capacity','code')},
    complete_native_text_binding=binding,standalone_stack=bounds,complete_readback=replay,
    fixed_linux_reference=reference,
    admitted_original_wait_plan_calls=host['admitted_original_wait_plan_calls'],
    admitted_original_wait_plan_calls_are_not_import_observer_counts=True,
    original_four_export_object_unchanged=True,source_controls_are_bounded_normal_HIA=True,
    controlled_C_import_is_production_provider=False,
    native_raw_to_canonical_and_plan_qualified=True,
    actual_task_terminations=0,actual_wait_syscalls=0,guest_executions=0,privileged_executions=0,
    new_linux_executions=0,new_linux_syscalls=0,actual_user_copyouts=0,
    python_subject_parameter_normalizations=0,python_status_projections=0,
    invalid_pointer_probes=0,deliberate_faults=0,protected_memory_probes=0,modified_machine_code_executions=0,
    scheduler_or_block_wakeup_qualified=False,physical_task_termination_observed=False,
    runtime_qualified=False,default_wait4_qualified=False,full_linux_acceptance='HOLD',**expected)
out=Path('build/task-wait4-plan-ci');out.mkdir()
(out/'report.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print('HEPTAKERNEL_TASK_WAIT4_PLAN_RECEIPT_BEGIN')
print(json.dumps(receipt,sort_keys=True))
print('HEPTAKERNEL_TASK_WAIT4_PLAN_RECEIPT_END')
