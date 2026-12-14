import json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import disk_init_exec_image_plan_build_support as native
def read(path,schema,status):
    path=Path(path).resolve();value=json.loads(path.read_bytes())
    assert value['schema']==schema and value['status']==status
    return value,native.identity(path)
prepared,prepared_id=read('build/exec-image-plan-prepared/report.json',
    'heptakernel.disk-init-exec-image-plan-prepared.v1','PREPARED')
built,built_id=read('build/exec-image-plan-native/report.json',
    'heptakernel.disk-init-exec-image-plan-native.v1','COMPILED')
host,host_id=read('build/exec-image-plan-host/report.json',
    'heptakernel.disk-init-exec-image-plan-host.v1','PASS')
native.verify(built)
assert prepared['source_binding']==built['binding']
assert prepared['planned_owner_entries']==3336
kinds=dict(original=3253,**{'original-witness':32,'compiled-control':32,'controlled-provider':19})
entries=dict(prepare=847,validate=2489)
assert prepared['planned_kinds']==host['call_kinds']==kinds
assert prepared['planned_entries']==host['entry_calls']==entries
assert (prepared['planned_caller_controls'],prepared['planned_controlled_provider_graphs'])==(32,19)
assert prepared['all_declared_extents_fully_allocated'] is True
assert prepared['native_owner_calls']==prepared['compiler_executions']==prepared['guest_executions']==0
assert prepared['host_qualified'] is prepared['runtime_qualified'] is prepared['source_control_compilation_qualified'] is False
assert prepared['preparation_is_not_native_execution'] is True
assert host['native_report']==built_id
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(7,16,10,24,0)
assert (built['native_object_count'],built['external_provider_count'],built['unchanged_whole_provider_objects'],
    built['privileged_provider_count'])==(7,6,6,0)
assert built['object_order']==list(native.ROLES)
assert gate['admitted_object_sha256']==[built['objects'][name]['object_sha256'] for name in native.ROLES]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15
for role,row in built['objects'].items():
    assert row['empty_PATH_identical_compiles']==2
    if role!='caller':assert row['object_sha256']==native.PROVIDER_PINS[role]['object_sha256']
binding=built['native_text_binding']
for field in ('complete_text_intervals_disjoint','both_exports_bound_to_same_whole_caller',
    'complete_supplied_provider_texts_bound','all_ten_native_import_relocations_bound'):
    assert binding[field] is True
assert binding['mixed_privileged_prelink_claim'] is False
assert binding['metadata']['bytes']==5344
assert binding['metadata']['object_order']==list(native.ROLES)
assert binding['metadata']['alignment']==8 and binding['metadata']['exact_complete_sections_concatenated'] is True
assert (built['candidate_file_bytes'],built['private_plan_bytes'],built['live_mutable_roots'])==(4096,43752,0)
stack=built['stack']
assert stack['fixed_stack_bytes']==65536
assert (stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(3,4096)
assert set(stack['exports'])==set(native.EXPORTS)
for row in stack['exports'].values():
    assert row['export_stack_bytes']>0
    assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
    assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096<=65536
assert stack['required_stack_bytes']==max(row['required_stack_bytes'] for row in stack['exports'].values())
for field in ('standalone_only','full_runtime_callback_stack_proof_required','actual_syscall_stack_not_proved_here',
    'complete_transitive_providers_analyzed','validate_full_recomputation_included'):
    assert stack[field] is True
expected=dict(actual_owner_entry_calls=3336,original_graph_entry_calls=3285,
    original_campaign_calls=3253,original_control_witness_calls=32,
    compiled_caller_control_calls=32,controlled_provider_graph_calls=19,
    compiled_normal_return_source_variants=51,original_shape_refusals=34,
    actual_prepared_roots_reused_without_host_reset=1080)
for key,value in expected.items():assert host[key]==value,(key,host[key],value)
assert host['attempted_calls']==host['actual_calls']==3336
assert host['original_provider_admitted_path_entries']==dict(fd_plan=2101,metadata=2042,layout=1908,pages=1891)
assert host['provider_entries_directly_instrumented'] is False
assert host['combined_graph']==dict(objects=7,records=16,relocations=10,object_capacity=24)
replay=host['complete_readback']
assert replay['status']=='PASS' and replay['complete_records']==3336 and replay['kinds']==kinds
assert replay['entries']==entries and replay['native_calls_added']==0
assert replay['complete_owned_payload_bytes_replayed']==285119812
assert replay['complete_before_and_after_payload_bytes_replayed']==570239624
assert replay['complete_guard_bytes_replayed']==1172608
assert replay['actual_prepared_roots_reused_without_host_reset']==1080
for field in ('exact_seeded_inventory_replayed','complete_attempt_and_return_journal_replayed',
    'all_readonly_roots_preserved','workspace_terminal_bytes_compared'):
    assert replay[field] is True

for field in ('full_declared_buffer_extents_allocated','all_readonly_live_bytes_preserved',
    'complete_input_candidate_private_plan_and_workspace_compared',
    'full_original_canonical_and_staged_fd_graphs_compared',
    'original_provider_statuses_and_partial_private_effects_compared',
    'snapshot_freshness_is_not_atomic_commit','early_validation_refusals_preserve_workspace',
    'late_validation_refusals_may_rebuild_ready_workspace',
    'shape_valid_prepare_refusal_clears_old_private_ready','host_observes_only_terminal_state',
    'full_runtime_callback_stack_qualification_pending','all_sources_objects_loaded_text_and_saved_roots_reread',
    'all_compilers_linker_decoder_and_python_reread'):
    assert host[field] is True
for field in ('runtime_qualified','default_execve_supported','live_image_commit_implemented',
    'intermediate_ready_publication_observed','atomic_commit_observed',
    'nonblock_sidecar_freshness_qualified','shape_payload_read_order_observed',
    'actual_pathname_or_argv_envp_capture','default_syscall59_route_changed','readback_adds_native_calls'):
    assert host[field] is False
for field in ('actual_image_replacements','guest_executions','privileged_host_executions',
    'deliberate_memory_faults','invalid_memory_probes','protected_memory_probes',
    'machine_code_mutations','actual_mapping_or_fd_publications','actual_privileged_exec_calls'):
    assert host[field]==0
assert built['component_entry_calls']==built['guest_executions']==built['actual_image_replacements']==0
assert built['runtime_qualified'] is built['live_image_commit_implemented'] is built['default_execve_route_changed'] is False
assert prepared['full_linux_acceptance']==built['full_linux_acceptance']==host['full_linux_acceptance']=='HOLD'
assert len(host['controls'])==32
assert all(row['normal_return_only'] and row['all_six_original_provider_objects_preserved']
    and row['observation']['normal_return'] and row['observation']['difference_observed'] for row in host['controls'])
assert len(host['provider_fixtures'])==19
assert all(row['caller_is_original'] and row['only_named_provider_replaced']
    and row['actual_live_image_effects']==0 and row['normal_return_only']
    and row['observation']['normal_return'] and not row['observation']['difference_observed']
    for row in host['provider_fixtures'])
for row in host['controls']+host['provider_fixtures']:
    graph=row['linked']['graph']['prelink']
    assert (graph['objects'],graph['records'],graph['relocations'],graph['object_capacity'],graph['code'])==(7,16,10,24,0)
    assert graph['immutable_link_inputs'] is graph['complete_readonly_input_unchanged'] is True
    assert graph['linux_memfd_seals']==15
    assert row['compiled']['empty_PATH_identical_compiles']==2
assert native.identity(built_id['path'])==built_id
assert native.identity(host_id['path'])==host_id
assert native.identity(prepared_id['path'])==prepared_id
summary=dict(schema='heptakernel.disk-init-exec-image-plan-ci.v1',status='PASS',
    scope='ordinary private default-layout executable materialization and complete recomputation only',
    source_commit=os.environ['GITHUB_SHA'],source=native.identity(native.SOURCE),abi=native.identity(native.ABI),
    prepared_report=prepared_id,native_report=built_id,host_report=host_id,
    native_graph={key:gate[key] for key in ('objects','records','relocations','object_capacity','code')},
    six_complete_original_providers=True,provider_pins=native.PROVIDER_PINS,
    complete_text_binding=binding,standalone_stack=stack,actual_entry_calls=entries,call_kinds=kinds,**expected,
    original_provider_admitted_path_entries=host['original_provider_admitted_path_entries'],
    provider_entries_directly_instrumented=False,complete_readback=replay,
    source_control_normal_returns_only=True,controlled_provider_graphs_are_fixtures=True,
    runtime_qualified=False,default_execve_supported=False,actual_image_replacements=0,
    privileged_host_executions=0,guest_executions=0,deliberate_memory_faults=0,
    invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
    intermediate_ready_publication_observed=False,atomic_commit_observed=False,
    nonblock_sidecar_freshness_qualified=False,argv_envp_and_stack_materialization_pending=True,
    physical_mapping_and_live_commit_pending=True,architectural_return_pending=True,
    candidate_file_bytes=4096,private_plan_bytes=43752,live_mutable_roots=0,full_linux_acceptance='HOLD')
output=Path('build/exec-image-plan-ci');output.mkdir()
(output/'report.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print('HEPTAKERNEL_EXEC_IMAGE_PLAN_RECEIPT_BEGIN')
print(json.dumps(summary,sort_keys=True))
print('HEPTAKERNEL_EXEC_IMAGE_PLAN_RECEIPT_END')
