import json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import task_terminal_wait_build_support as native
import test_task_terminal_wait as host_test
def read(path,schema,status):
    path=Path(path).resolve();value=json.loads(path.read_bytes())
    assert value['schema']==schema and value['status']==status
    return value,native.identity(path)
prepared,prepared_id=read('build/task-terminal-wait-prepared/report.json',
    'heptakernel.task-terminal-wait-prepared.v1','PREPARED')
built,built_id=read('build/task-terminal-wait-native/report.json',
    'heptakernel.task-terminal-wait-native.v1','COMPILED')
host,host_id=read('build/task-terminal-wait-host/report.json',
    'heptakernel.task-terminal-wait-host.v1','PASS')
native.verify(built)
kinds={'original':5614,'original-witness':32,'compiled-control':32}
entries={'publish':1469,'prepare':1124,'validate':1670,'consume':1415}
assert prepared['source_binding']==built['binding']
assert prepared['planned_owner_entries']==5678 and prepared['planned_source_controls']==32
assert prepared['planned_kinds']==host['original_case_kinds']==kinds
assert prepared['planned_entries']==host['entry_counts']==entries
assert prepared['all_declared_extents_fully_allocated'] is True
for name in ('native_owner_calls','compiler_executions','privileged_executions',
        'guest_executions','actual_task_terminations','actual_wait_syscalls'):
    assert prepared[name]==0
for name in ('host_qualified','runtime_qualified','source_control_compilation_qualified'):
    assert prepared[name] is False
assert prepared['preparation_is_not_native_execution'] is True
assert host['native_report']==built_id and host['host_qualified'] is True
expected={'actual_owner_entry_calls':5678,'original_owner_entry_calls':5646,
    'compiled_control_entry_calls':32,'normal_return_calls':5678,'attempted_calls':5678,
    'actual_calls':5678,'original_shape_refusals':64,'actual_roots_reused_without_host_reset':1924}
for name,value in expected.items():assert host[name]==value,(name,host.get(name),value)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,4,0,24,0)
assert (built['native_object_count'],built['ordinary_export_count'],built['external_provider_count'])==(1,4,0)
assert gate['admitted_object_sha256']==[built['caller']['object_sha256']]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15
assert built['caller']['empty_PATH_identical_compiles']==2
assert built['component_entry_calls']==built['privileged_operations_executed']==built['guest_executions']==0
binding=built['native_text_binding']
assert binding['all_four_exports_bound_to_same_complete_object'] is True
assert set(binding['exports'])==set(native.EXPORTS)
assert binding['original_text_sha256']==binding['loaded_text_sha256']==built['caller']['text_sha256']
assert binding['metadata']['bytes']==1312 and binding['metadata']['alignment']==8
assert binding['metadata']['exact_complete_section'] is True
assert binding['relocations']==[] and binding['original_provider_count']==0
assert binding['mixed_privileged_prelink_claim'] is False
stack=built['stack']
assert (stack['fixed_stack_bytes'],stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(65536,3,4096)
assert stack['standalone_only'] is stack['all_four_complete_export_graphs_analyzed'] is True
assert stack['full_runtime_callback_stack_proof_required'] is stack['actual_syscall_stack_not_proved_here'] is True
assert set(stack['exports'])==set(native.EXPORTS)
for name,row in stack['exports'].items():
    assert row['export_stack_bytes']>0 and row['reachable_functions']>0
    assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
    assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096<=65536
assert stack['required_stack_bytes']==max(row['required_stack_bytes'] for row in stack['exports'].values())
assert host['original_graph']==dict(objects=1,records=4,relocations=0,object_capacity=24,
    original_object_sha256=built['caller']['object_sha256'])
for name in ('all_allocations_and_guards_compared','all_declared_extents_fully_allocated',
        'all_sources_tools_and_native_inputs_reread','every_control_uses_original_profile_and_gate',
        'complete_native_text_reread'):
    assert host[name] is True
replay=host['complete_readback']
assert replay==host_test.verify_saved('build/task-terminal-wait-host')
assert replay['status']=='PASS' and replay['complete_records']==5678
assert replay['kinds']==kinds and replay['entries']==entries
assert replay['complete_owned_payload_bytes_replayed']==2576640
assert replay['complete_before_and_after_payload_bytes_replayed']==5153280
assert replay['complete_guard_bytes_replayed']==2180352
assert replay['actual_roots_reused_without_host_reset']==1924
assert replay['native_calls_added']==replay['guest_executions']==0
for name in ('exact_seeded_inventory_replayed','complete_attempt_and_return_journal_replayed',
        'all_readonly_roots_preserved','all_original_refusals_preserve_complete_roots'):
    assert replay[name] is True
assert len(host['controls'])==32
assert [row['name'] for row in host['controls']]==[row[0] for row in host_test.CONTROL_ROWS]
for row in host['controls']:
    assert row['normal_return_only'] is True and row['providers']==0
    assert row['observation']['normal_return'] is row['observation']['difference_observed'] is True
    assert row['observation']['all_readonly_roots_preserved'] is True
    graph=row['linked']['graph']['prelink']
    assert (graph['objects'],graph['records'],graph['relocations'],graph['object_capacity'],graph['code'])==(1,4,0,24,0)
    assert graph['immutable_link_inputs'] is graph['complete_readonly_input_unchanged'] is True
    assert graph['linux_memfd_seals']==15
    compiled=row['compiled'];assert compiled['empty_PATH_identical_compiles']==2
    native.inspect_object(compiled)
    assert row['linked']['whole_text_binding']==native.text_binding(compiled,row['linked']['library']['path'])
    assert native.identity(row['linked']['library']['path'])==row['linked']['library']
    obj=Path(compiled['path'])
    wanted=host_test.changed_source(native.SOURCE.read_bytes(),row['source_change'])
    assert obj.with_suffix('.hepta').read_bytes()==wanted and native.sha(wanted)==compiled['source_sha256']
    assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
    for generation in range(2):
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stdout').read_bytes()==obj.read_bytes()
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stderr').read_bytes()==b''
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        item=row['linked']['gate_files'][name]
        assert native.identity(item['path'])==item and item['sha256']==graph[field]
for name in ('actual_task_terminations','actual_wait_syscalls','actual_child_creations',
        'actual_resource_reclamations','actual_user_copyouts','actual_scheduler_blocks_or_wakes',
        'guest_executions','privileged_host_executions','deliberate_memory_faults',
        'invalid_memory_probes','protected_memory_probes','machine_code_mutations',
        'provider_entry_calls','linux_reference_calls','independent_model_replay_native_calls'):
    assert host[name]==0
for name in ('runtime_qualified','default_wait4_supported','intermediate_publication_observed',
        'concurrent_atomic_ownership_qualified','raw_wait4_argument_normalization_qualified'):
    assert host[name] is False
assert built['runtime_qualified'] is built['default_wait_route_changed'] is False
assert built['actual_task_terminations']==built['actual_wait_syscalls']==0
assert prepared['full_linux_acceptance']==built['full_linux_acceptance']==host['full_linux_acceptance']=='HOLD'
for name,row in host['source_inputs'].items():
    assert native.identity(Path(name).resolve())==row
    assert native.sha((Path(host['output'])/'inputs'/name).read_bytes())==row['sha256']
assert set(host['source_inputs'])=={str(path.relative_to(native.ROOT)) for path in host_test.source_paths()}
for row in host['tools'].values():assert native.identity(row['path'])==row
for key in ('seed','case_inventory','trace','attempt_journal'):
    assert native.identity(host[key]['path'])==host[key]
for row in (prepared_id,built_id,host_id):assert native.identity(row['path'])==row
summary=dict(schema='heptakernel.task-terminal-wait-ci.v1',status='PASS',
    scope='serialized normal terminal-event and complete private wait-plan ownership only',
    source_commit=os.environ['GITHUB_SHA'],source=native.identity(native.SOURCE),abi=native.identity(native.ABI),
    prepared_report=prepared_id,native_report=built_id,host_report=host_id,
    native_graph={key:gate[key] for key in ('objects','records','relocations','object_capacity','code')},
    complete_text_binding=binding,standalone_stack=stack,entry_calls=entries,call_kinds=kinds,**expected,
    complete_readback=replay,source_controls_are_normal_compiled_programs=True,
    logical_event_publications_observed=host['observed_logical_event_publications'],
    logical_event_consumptions_observed=host['observed_logical_event_consumptions'],
    actual_task_terminations=0,actual_child_creations=0,actual_wait_syscalls=0,
    actual_resource_reclamations=0,actual_user_copyouts=0,actual_scheduler_blocks_or_wakes=0,
    privileged_host_executions=0,guest_executions=0,linux_reference_calls=0,
    deliberate_memory_faults=0,invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
    intermediate_publication_observed=False,concurrent_atomic_ownership_qualified=False,
    raw_wait4_argument_normalization_qualified=False,runtime_qualified=False,
    default_wait4_supported=False,full_linux_acceptance='HOLD')
output=Path('build/task-terminal-wait-ci');output.mkdir()
(output/'report.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print('HEPTAKERNEL_TASK_TERMINAL_WAIT_RECEIPT_BEGIN')
print(json.dumps(summary,sort_keys=True))
print('HEPTAKERNEL_TASK_TERMINAL_WAIT_RECEIPT_END')
