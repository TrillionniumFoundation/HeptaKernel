python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import default_task_domain_vm_transition_build_support as native
import bootstrap_hia as core
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_disjoint as disjoint
def read(path,schema,status):
    value=json.loads(Path(path).read_bytes())
    assert value['schema']==schema and value['status']==status
    return value
source=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
assert source==os.environ['GITHUB_SHA']
preflight=read('build/default-task-domain-vm-transition-preflight/report.json',
    'heptakernel.default-task-domain-vm-transition-compile-preflight.v1','PREPARED')
assert source==preflight['source_commit']==Path('build/default-task-domain-vm-transition-source-state/source-commit.txt').read_text().strip()
core_lock=json.loads(core.LOCK.read_bytes());kernel_lock=json.loads(kernel.LOCK.read_bytes())
assert core_lock['commit']=='f33d8da316de8fdf27b504371f1a5310997ff548'
assert kernel_lock['commit']=='565ee9bb13c06e6aaf748611747617379b76c4c2'
upstream=dict(core=core.source_identity(Path('.toolchain/hepta-core').resolve(),core_lock),
    kernel=kernel.source_identity(Path('.toolchain/hepta-kernel').resolve(),kernel_lock['commit']))
assert upstream==preflight['upstream']
producer_reports={}
core_report=read('build/core-compiler/bootstrap-report.json','heptakernel.hia-bootstrap.v1','PASS')
assert core_report['source']==upstream['core']
assert core_report['toolchain_lock_sha256']==native.sha(core.LOCK.read_bytes())
assert core_report['compiler_source_sha256']==core_lock['compiler_source_sha256']
assert core_report['native_compiler_sha256']==core_lock['compiler_sha256']
assert [r['generation'] for r in core_report['native_generations']]==['B1','B2','B3']
for row in core_report['native_generations']:
    raw=(Path('build/core-compiler')/(row['generation']+'.image.bin')).read_bytes()
    assert native.sha(raw)==row['image_sha256']==core_lock['B1_B2_B3_sha256']
    assert len(raw)==row['image_bytes']
assert [r['generation'] for r in core_report['standalone_rebuilds']]==[1,2]
for row in core_report['standalone_rebuilds']:
    assert row['environment']==dict(PATH='') and row['exit_code']==0
    assert row['sha256']==core_lock['compiler_sha256']
for name in ('native-compiler','native-compiler-rebuilt-1','native-compiler-rebuilt-2'):
    assert native.sha((Path('build/core-compiler')/name).read_bytes())==core_lock['compiler_sha256']
producer_reports['core']=dict(report=native.identity('build/core-compiler/bootstrap-report.json'),
    compiler=native.identity('build/core-compiler/native-compiler'),
    native_generations=core_report['native_generations'],empty_PATH_rebuilds=core_report['standalone_rebuilds'])
kernel_report=read('build/kernel-compiler/kernel-bootstrap-report.json','heptakernel.hia-kernel-bootstrap.v1','PASS')
kernel_verified=kernel.validate_compiler(Path('build/kernel-compiler'))
assert kernel_report['source']==upstream['kernel'] and kernel_report['returncode']==0
assert kernel_report['compiler']==kernel_verified
producer_reports['kernel']=dict(report=native.identity('build/kernel-compiler/kernel-bootstrap-report.json'),
    qualification_report=native.identity('build/kernel-compiler/report.json'),validated=kernel_verified)
for label,module,directory in (('views',views,'build/link-views-compiler'),
        ('subviews',subviews,'build/link-subviews-compiler'),('disjoint',disjoint,'build/link-disjoint-compiler')):
    verified=module.validate_compiler(Path(directory))
    report=read(Path(directory)/'report.json','heptakernel.hia-link-'+label+'-bootstrap.v1','PASS')
    assert report['upstream']==module.validate_upstream(Path('.toolchain/hepta-core'))
    assert report['producer_sha256']==kernel_lock['compiler_sha256']
    assert report['native_successor_rebuilds']==3 and report['all_four_native_executables_byte_identical'] is True
    assert report['source_and_producer_reread_unchanged'] is True
    for name,expected in report['source_inputs'].items():assert native.sha(Path(name).read_bytes())==expected
    producer_reports[label]=dict(report=native.identity(Path(directory)/'report.json'),
        compiler=native.identity(Path(directory)/'compiler-rebuilt-2'),validated=verified)
assert set(producer_reports)=={'core','kernel','views','subviews','disjoint'}
built=read('build/default-task-domain-vm-transition-native/report.json',native.SCHEMA,'COMPILED')
native.verify(built)
assert built['source_inputs']==preflight['source_inputs'] and built['binding']==preflight['source_binding']
for name in ('core','disjoint','views'):
    assert built['compilers'][name]==producer_reports[name]['compiler']
assert (built['native_object_count'],built['preserved_original_objects'],built['new_caller_count'],
    built['ordinary_export_count'],built['preserved_original_exports'])==(8,7,1,15,13)
source_binding=built['binding']
assert source_binding['old_vm_and_usercopy_sources_unchanged'] is True
assert source_binding['complete_original_seven_provider_sources_preserved'] is True
assert source_binding['expected_original_object_hashes_not_fabricated'] is True
assert len(source_binding['exact_derived_functions'])==12
assert len(source_binding['new_function_identities'])==61
assert len(source_binding['provider_source_identities'])==12
assert len(source_binding['derivation_source_identities'])==3
assert source_binding['original_request_builder']['sha256']==native.REQUEST_BUILDER_SHA256
assert source_binding['full_current_bytes_preserved']==122880 and source_binding['full_private_owner_bytes']==4640
assert source_binding['full_proposal_bytes']==524288
assert source_binding['validator_input_proposal_preserved'] is source_binding['validator_work_half_writable'] is True
for field in ('transition_is_actual_syscall_return','transition_is_commit_authorization',
        'transition_proves_physical_zero','old_allocate_zero_retain_order_implemented',
        'config_numbers_prove_actual_pointer_identity','hardware_task_provenance_qualified',
        'resident_fit_proved','full_image_four_stack_proofs_done'):
    assert source_binding[field] is False
map_reduction=source_binding['transition_map_path_restructuring']
map_contract=source_binding['contract']['map_path_stack_restructuring']
assert map_reduction['contract']==map_contract
assert map_reduction['schema']=='heptakernel.default-task-domain-vm-transition-map-path-restructuring.v1'
assert map_contract['current_source_checkpoint']=='5ffb949cb41a4b6f8d3e46ebb758dc4de36554bf'
assert map_reduction['current_source']==dict(bytes=80167,
    sha256='05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae',
    git_blob_sha1='21db43bee5a9008a680cc31e96055f4e440c6fce')
assert map_reduction['predecessor_source']==dict(bytes=79802,
    sha256='0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64',
    git_blob_sha1='0eeb1b7f1de01774806ee3a047d4b377ed686a2b')
assert source_binding['source']['sha256']==native.SOURCE_SHA256==map_reduction['current_source']['sha256']
assert map_reduction['complete_predecessor_reconstructed'] is map_reduction['complete_candidate_reconstructed'] is True
assert (map_reduction['preserved_complete_functions'],map_reduction['changed_complete_functions'],
    map_reduction['added_private_functions'],map_reduction['removed_private_functions'],
    map_reduction['total_functions'],map_reduction['original_provider_call_sites'])==(70,1,2,0,73,7)
assert [row['bytes'] for row in map_reduction['exact_moved_fragments']]==[862,189,1254]
assert map_reduction['original_context_borrow_call_end_unchanged'] is True
assert map_reduction['original_full_u32_and_complete_reply_checks_unchanged'] is True
assert map_reduction['historical_PMM_contract_checked_against_reconstructed_R2'] is True
assert source_binding['transition_pmm_path_restructuring_applies_to']=='complete reconstructed 0b66028 predecessor'
assert map_reduction['fresh_complete_all15_stack_analysis_required'] is True
assert map_reduction['measured_new_stack_bounds'] is None
assert map_reduction['current_source_refactor_grants_execution_credit'] is False
assert map_contract['complete_graph']==dict(objects=8,abi_records=26,relocations=14,exports=15,metadata_bytes=8576)
assert map_contract['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
assert map_contract['current_object_hashes'] is map_contract['current_measured_complete_export_bounds'] is None
assert map_contract['original_full_call_sequence']==['vt_map_prepare','vt_map_run','vt_map_finish']
assert map_contract['finish_parameter_rename']=={'v23':'status'}
assert map_contract['context_subview_unchanged']==[128128,122880]
assert map_contract['original_inner_request_reply_book_views_unchanged']==[[9280,544],[448,32],[16384,544]]
for field in ('full_u32_result_transport','preparation_returns_before_original_call',
        'full_reply_checks_start_only_after_original_call_and_context_loan_end',
        'original_status_zero_extension_and_full_reply_word_checks_unchanged',
        'exact_source_reconstructed_forward_and_inverse','no_new_branch_or_public_error_case',
        'original_public_bodies_and_all_phase_gates_unchanged',
        'original_private_failure_bytes_and_refusal_order_unchanged',
        'no_new_call_or_slice_of_original_provider',
        'all12_derived_helpers_and_seven_whole_providers_unchanged',
        'original_request_loans_and_all82_explicit_loan_ends_unchanged',
        'full4096_step_records_and524288_compare_unchanged',
        'all_zero_completed_publish_commit_and_syscall_fields_remain_zero',
        'all15_whole_export_paths_must_be_reanalyzed'):
    assert map_contract[field] is True
for field in ('actual_allocate_zero_retain_order_implemented','physical_or_resident_fit_proved',
        'old_native_or_model_qualification_reassigned'):
    assert map_contract[field] is False
assert all(map_contract[field]==0 for field in ('actual_new_compiler_runs',
    'actual_new_native_gate_calls','actual_new_subject_entries','actual_new_guest_executions'))
pmm_reduction=source_binding['transition_pmm_path_restructuring']
pmm_contract=source_binding['contract']['pmm_path_stack_restructuring']
assert pmm_reduction['contract']==pmm_contract
assert pmm_reduction['schema']=='heptakernel.default-task-domain-vm-transition-pmm-path-restructuring.v1'
assert pmm_contract['current_source_checkpoint']=='047bd18cbb83b63b5d2c706a46269abbc2dfca14'
assert pmm_reduction['current_source']==dict(bytes=79802,
    sha256='0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64',
    git_blob_sha1='0eeb1b7f1de01774806ee3a047d4b377ed686a2b')
assert map_reduction['predecessor_source']==pmm_reduction['current_source']
assert source_binding['abi']['sha256']==native.ABI_SHA256=='a86ae3ae9f9f628ea314f0f8b4864897426a686ecac4c7f0c4fa6f6450a4f9fd'
assert pmm_reduction['predecessor_source']==dict(bytes=77776,
    sha256='c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87',
    git_blob_sha1='221e8d4365521f66fc56ba2675d550a42ee8eb5b')
assert pmm_reduction['complete_predecessor_reconstructed'] is pmm_reduction['complete_candidate_reconstructed'] is True
assert (pmm_reduction['preserved_complete_functions'],pmm_reduction['changed_complete_functions'],
    pmm_reduction['added_private_functions'],pmm_reduction['removed_private_functions'],
    pmm_reduction['total_functions'],pmm_reduction['original_provider_call_sites'])==(62,4,5,0,71,7)
assert [row['bytes'] for row in pmm_reduction['exact_moved_fragments']]==[966,1664]
assert pmm_reduction['previous_source_contracts_checked_against_reconstructed_predecessor'] is True
assert source_binding['transition_stack_restructuring_applies_to']=='complete reconstructed c14e predecessor'
assert source_binding['current_dependency_sync_transition_source_is_historical'] is True
assert pmm_reduction['fresh_complete_all15_stack_analysis_required'] is True
assert pmm_reduction['measured_new_stack_bounds'] is None
assert pmm_reduction['current_source_refactor_grants_execution_credit'] is False
assert pmm_contract['complete_graph']==dict(objects=8,abi_records=26,relocations=14,exports=15,metadata_bytes=8576)
assert pmm_contract['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
assert pmm_contract['current_object_hashes'] is pmm_contract['current_measured_complete_export_bounds'] is None
assert pmm_contract['split_PMM_step']['call_order']==['vt_step_prepare','vt_pmm_invoke','vt_step_finish']
for field in ('shape_and_validate_preflight_still_before_any_write',
        'request_borrow_call_and_loan_end_sequences_unchanged',
        'request_failure_still_skips_copy_and_observation',
        'full_u64_first_refusal_and_late_private_effects_preserved',
        'all_whole_4096_records_and_524288_comparison_preserved',
        'stage_owner_before_count_and_shadow_preserved',
        'zero_completed_publication_commit_syscall_completion_always_zero'):
    assert pmm_contract[field] is True
for field in ('actual_allocate_zero_retain_order_implemented','physical_or_resident_fit_proved',
        'old_native_or_model_qualification_reassigned'):
    assert pmm_contract[field] is False
assert all(pmm_contract[field]==0 for field in ('actual_new_compiler_runs',
    'actual_new_native_gate_calls','actual_new_subject_entries','actual_new_guest_executions'))
transition_reduction=source_binding['transition_stack_restructuring']
assert transition_reduction==source_binding['contract']['stack_restructuring']
assert transition_reduction['new_source_checkpoint']=='e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287'
assert (transition_reduction['unchanged_complete_function_count'],
    transition_reduction['retained_exact_derived_function_count'],
    transition_reduction['changed_public_functions'],transition_reduction['added_complete_functions'])==(47,12,2,16)
assert len(transition_reduction['unchanged_complete_functions'])==47
assert transition_reduction['public_work_base']==dict(prepare=0,validate=524288)
assert transition_reduction['work_bytes']==524288
assert transition_reduction['original_request_call_site_count']==2
assert transition_reduction['expected_original_request_calls_per_admitted_export']==1
assert transition_reduction['original_state_stage_call_site_count']==1
assert transition_reduction['policy_unchanged']==dict(capacity=65536,factor=3,headroom=4096,call=8)
assert transition_reduction['measured_complete_export_bounds'] is None
assert transition_reduction['actual_new_compiler_or_subject_executions']==0
transport=transition_reduction['original_request_transport_inlined_publicly']
assert transport['public_prepare_subview']==[256,127872]
assert transport['public_validate_subview']==[524544,127872]
assert transport['relative_to_work_subview']==[256,127872]
for field in ('full_work_clear_returned_before_request_loan',
        'request_loan_ends_before_every_later_phase',
        'shape_or_preflight_refusals_do_not_borrow_or_clear_work',
        'request_failure_skips_copy_and_observation'):
    assert transport[field] is True
for field in ('all_dynamic_work_loans_end_in_their_own_block',
        'all_original_provider_calls_and_first_refusal_order_retained',
        'original_full_work_compare_unchanged','all_proposal_regions_and_abi_words_unchanged',
        'all_phys_zero_publish_commit_syscall_completion_fields_remain_zero'):
    assert transition_reduction[field] is True
inventory=source_binding['contract']['qualification']['authoring_text_inventory_only']
assert (inventory['functions'],inventory['blocks'],inventory['calls'],
    inventory['external_call_sites'],inventory['loan_values'])==(73,229,314,7,82)
assert source_binding['contract']['graph']['relocations_by_object']==[7,3,3,1,0,0,0,0]
request_source=source_binding['original_request_source_binding']
assert len(request_source['exact_derived_functions'])==4 and len(request_source['new_function_identities'])==26
assert len(request_source['original_semantic_function_identities'])==12
assert request_source['complete_original_four_provider_sources_preserved'] is True
assert source_binding['request_dependency_revision']==source_binding['contract']['request_dependency_revision']
reduction=source_binding['request_stack_reduction']
assert reduction==request_source['stack_reduction_binding']
assert (reduction['unchanged_complete_function_count'],reduction['changed_complete_function_count'],
    reduction['added_complete_function_count'],reduction['removed_private_function_count'])==(28,2,0,1)
assert reduction['actual_current_callers']==sorted(native.request.CALLER_EXPORTS)
assert reduction['current_called_once_on_each_public_admitted_path'] is True
assert reduction['measured_new_stack_bounds'] is None
assert (reduction['real_caller_external_call_sites'],reduction['real_complete_graph_external_call_sites'])==(3,7)
assert reduction['all_original_provider_and_byte_checks_retained'] is True
assert reduction['original_source_reconstruction']==dict(bytes=22688,
    sha256='a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614',
    complete_forward_and_inverse_equal=True)
assert len(reduction['exact_inlined_sequences'])==2
assert all(row['full_forward_and_inverse_equal'] is True for row in reduction['exact_inlined_sequences'])
historical_reduction=reduction['prior_complete_reduction_binding']
assert historical_reduction==source_binding['historical_request_stack_reduction']
assert (historical_reduction['unchanged_complete_function_count'],historical_reduction['changed_complete_function_count'],
    historical_reduction['added_complete_function_count'],historical_reduction['removed_private_function_count'])==(24,3,4,1)
assert historical_reduction['actual_current_callers']==sorted(native.request.CALLER_EXPORTS)
assert historical_reduction['current_called_once_on_each_public_admitted_path'] is True
assert historical_reduction['measured_new_stack_bounds'] is None
assert historical_reduction['inlined_work_loan_sequence']['complete_forward_and_inverse_equal'] is True
assert historical_reduction['inlined_work_loan_sequence']['work_loan_bounds']==[127872,127872]
current_sync=source_binding['current_dependency_synchronization']
assert current_sync==source_binding['contract']['current_dependency_synchronization']
assert current_sync['schema']=='heptakernel.default-task-domain-vm-transition-current-dependencies.v1'
assert current_sync['status']=='SOURCE_ONLY_UNMEASURED'
assert current_sync['previous_transition_package']=='e561fb8bae1fa58f7f427faf9ea50fed21c5aba0'
assert current_sync['state_source_checkpoint']==native.STATE_PACKAGE=='63bff1f081bc382377c802db3092269a0fcb4220'
assert current_sync['request_source_checkpoint']==native.REQUEST_PACKAGE=='ff00c42ada2562968566d5d9471f7334d44a0d3b'
assert current_sync['transition_hia_unchanged'] is current_sync['transition_public_semantics_unchanged'] is True
assert current_sync['transition_source']['sha256']==pmm_reduction['predecessor_source']['sha256']=='c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87'
current_files=source_binding['current_dependency_file_identities']
assert len(current_files)==len(current_sync['complete_dependency_files'])==12
assert [row['path'] for row in current_sync['complete_dependency_files']]==list(native.CURRENT_DEPENDENCY_PATHS)
for row in current_sync['complete_dependency_files']:
    assert native.source_row(row)==current_files[row['path']]
assert current_sync['current_state_graph']==dict(objects=3,records=11,relocations=4,exports=8,metadata_bytes=3616)
assert current_sync['current_request_graph']==dict(objects=5,records=16,relocations=7,exports=11,metadata_bytes=5280)
assert current_sync['current_transition_graph']==dict(objects=8,records=26,relocations=14,exports=15,metadata_bytes=8576)
assert current_sync['independent_compiler_and_gate_counts']==dict(object_compiles=44,original_gates=8)
assert current_sync['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
assert current_sync['new_object_hashes'] is None
assert all(current_sync[field]==0 for field in (
    'new_compiler_runs','new_native_gate_calls','new_subject_entries','new_guest_executions'))
assert source_binding['provider_preservation_basis']==current_sync['preservation_basis']=='complete fresh references at the declared current source revisions'
assert source_binding['fresh_current_references_required'] is True
assert source_binding['historical_f37_provider_object_identity_claimed'] is current_sync['historical_f37_provider_object_identity_claimed'] is False
assert source_binding['old_native_and_model_evidence_reassigned'] is current_sync['old_native_and_model_evidence_reassigned'] is False
assert current_sync['historical_request_dependency_revision_preserved'] is True
assert current_sync['historical_request_31_function_and_state_14_derived_helper_evidence_preserved'] is True
assert (current_sync['current_request_total_functions'],current_sync['current_request_derived_functions'],
    current_sync['current_request_other_functions'])==(30,4,26)
assert (current_sync['current_state_total_functions'],current_sync['current_state_exact_functions'],
    current_sync['current_state_transformed_functions'],current_sync['current_state_other_functions'])==(34,12,2,20)
state_source=request_source['original_state_source_binding']
assert len(state_source['exact_derived_functions'])==12
assert len(state_source['explicitly_transformed_functions'])==2
assert len(state_source['new_function_identities'])==20
assert state_source['source']['sha256']==native.STATE_SOURCE_SHA256
assert state_source['abi']['sha256']==native.STATE_ABI_SHA256
assert source_binding['current_state_builder']['sha256']==native.STATE_BUILDER_SHA256
state_reduction=state_source['check_stage_frame_refactor']
assert state_reduction==source_binding['current_state_stack_reduction']
assert state_reduction['complete_predecessor_reconstructed'] is state_reduction['complete_candidate_reconstructed'] is True
assert (state_reduction['preserved_complete_functions'],state_reduction['changed_complete_functions'],
    state_reduction['removed_private_functions'],state_reduction['added_private_functions'],
    state_reduction['total_functions'],state_reduction['exact_moved_fragments'])==(28,3,2,3,34,9)
assert state_reduction['inherited_complete_functions_unchanged']==14
assert len(state_reduction['init_local_functions_unchanged'])==14
assert state_reduction['original_owner_calls_and_loan_end_order_preserved'] is True
assert state_reduction['full_u64_first_refusal_order_preserved'] is True
assert state_reduction['stage_success_is_commit_authorization'] is False
assert state_reduction['source_refactor_grants_execution_credit'] is False
assert state_source['current_and_candidate_are_alternative_states'] is True
for field in ('stage_success_is_commit_authorization','stage_success_proves_requested_delta',
        'stage_success_proves_physical_zero','config_numbers_prove_actual_pointer_identity',
        'hardware_firmware_provenance_qualified'):
    assert state_source[field] is False
paging_source=state_source['original_paging_source_binding']
assert len(paging_source['derived_functions'])==6
owner_source=paging_source['original_owner_source_binding']
assert len(owner_source['derived_functions'])==18
assert set(owner_source['preserved_old_consumers'])==set(native.owner.PRESERVED_OLD)
assert len(native.owner.PRESERVED_OLD)==6
exclusion=state_source['complete_image_and_receipt_exclusion']
assert set(exclusion)=={'dc_config_extents','dc_config_disjoint'}
assert all((row['actual_image_extent_bytes'],row['receipt_bytes_included'])==(24704,128)
    for row in exclusion.values())
request_reference=built['original_request_reference']
assert native.identity(request_reference['report']['path'])==request_reference['report']
original_request=read(request_reference['report']['path'],native.request.SCHEMA,'COMPILED')
native.request.verify(original_request)
assert original_request['compilers']==built['compilers']
assert original_request['compiler_qualifications']==built['compiler_qualifications']
assert original_request['tools']==built['tools']
assert request_reference['objects']==dict(request=original_request['caller'],
    **{role:original_request[role] for role in ('state','paging','owner','map')})
request_gate=original_request['graph']['prelink']
assert (request_gate['objects'],request_gate['records'],request_gate['relocations'],request_gate['object_capacity'],request_gate['code'])==(5,16,7,24,0)
assert original_request['native_text_binding']['metadata']['bytes']==5280
assert original_request['ordinary_export_count']==11
assert (original_request['component_empty_PATH_compiles'],original_request['reference_empty_PATH_compiles'],
    original_request['total_subject_object_compiles'],original_request['original_native_gate_calls_with_subject_inputs'])==(10,14,24,5)
state_reference=original_request['original_state_reference']
assert native.identity(state_reference['report']['path'])==state_reference['report']
original_state=read(state_reference['report']['path'],native.state.SCHEMA,'COMPILED')
native.state.verify(original_state)
state_gate=original_state['graph']['prelink']
assert (state_gate['objects'],state_gate['records'],state_gate['relocations'],state_gate['object_capacity'],state_gate['code'])==(3,11,4,24,0)
assert original_state['native_text_binding']['metadata']['bytes']==3616
assert original_state['ordinary_export_count']==8
paging_reference=original_state['original_paging_reference']
assert native.identity(paging_reference['report']['path'])==paging_reference['report']
original_paging=read(paging_reference['report']['path'],native.paging.SCHEMA,'COMPILED')
native.paging.verify(original_paging)
paging_gate=original_paging['graph']['prelink']
assert (paging_gate['objects'],paging_gate['records'],paging_gate['relocations'],paging_gate['object_capacity'],paging_gate['code'])==(2,6,1,24,0)
assert original_paging['native_text_binding']['metadata']['bytes']==1984
assert original_paging['ordinary_export_count']==5
owner_reference=original_paging['original_owner_reference']['report']
assert native.identity(owner_reference['path'])==owner_reference
original_owner=read(owner_reference['path'],native.owner.SCHEMA,'COMPILED')
native.owner.verify(original_owner)
owner_gate=original_owner['graph']['prelink']
assert (owner_gate['objects'],owner_gate['records'],owner_gate['relocations'],owner_gate['object_capacity'],owner_gate['code'])==(1,3,0,24,0)
assert original_owner['native_text_binding']['metadata']['bytes']==992
assert original_owner['ordinary_export_count']==3
map_reference=original_request['original_map_reference']
assert native.identity(map_reference['report']['path'])==map_reference['report']
original_map=read(map_reference['report']['path'],native.request.MAP_SCHEMA,'COMPILED')
native.request.verify_map_reference(original_map)
map_gate=original_map['graph']['prelink']
assert (map_gate['objects'],map_gate['records'],map_gate['relocations'],map_gate['object_capacity'],map_gate['code'])==(1,1,0,24,0)
assert original_map['native_text_binding']['metadata']['bytes']==352
assert original_map['total_subject_object_compiles']==2
for original in (original_request,original_state,original_paging,original_owner,original_map):
    assert original['subject_library_loaded'] is False and original['subject_entry_calls']==0
reference_objects=dict(request_reference['objects'])
provider_references=built['original_provider_references'];assert set(provider_references)=={'pages','shadow'}
provider_reports={}
for role in ('pages','shadow'):
    reference=provider_references[role]
    assert native.identity(reference['report']['path'])==reference['report']
    original=read(reference['report']['path'],native.PROVIDER_SCHEMA,'COMPILED')
    native.verify_provider_reference(original)
    assert original['role']==role and reference['object']==original['object']
    assert original['compilers']=={name:built['compilers'][name] for name in ('core','views')}
    assert original['compiler_qualifications']==dict(views=built['compiler_qualifications']['views'])
    assert original['tools']==built['tools'] and reference['source_binding']==original['binding']
    assert original['subject_library_loaded'] is False and original['subject_entry_calls']==0
    assert (original['total_subject_object_compiles'],original['original_native_gate_calls_with_subject_inputs'])==(2,1)
    original_gate=original['graph']['prelink']
    assert (original_gate['objects'],original_gate['records'],original_gate['relocations'],original_gate['object_capacity'],original_gate['code'])==(1,1,0,24,0)
    assert original['native_text_binding']['metadata']['bytes']==352
    reference_objects[role]=original['object'];provider_reports[role]=original
assert provider_reports['pages']['binding']['inverse_complete_original_source_equal'] is True
assert provider_reports['pages']['binding']['only_header_export_and_first_definition_adapted'] is True
assert provider_reports['pages']['binding']['compiled_source_sha256']==native.PMM_ADAPTED_SHA256
assert provider_reports['shadow']['binding']['whole_already_adapted_default_provider_preserved'] is True
assert provider_reports['shadow']['binding']['compiled_source_sha256']==native.SHADOW_SOURCE_SHA256
assert set(reference_objects)==set(native.LINK_ORDER)-{'caller'}
for role,row in reference_objects.items():
    assert built[role]['object_sha256']==row['object_sha256']
    assert Path(built[role]['path']).read_bytes()==Path(row['path']).read_bytes()
assert (built['component_empty_PATH_compiles'],built['reference_empty_PATH_compiles'],
    built['total_subject_object_compiles'],built['original_native_gate_calls_with_subject_inputs'])==(16,28,44,8)
assert built['reference_compile_breakdown']==dict(request=24,pages=2,shadow=2)
assert built['reference_gate_breakdown']==dict(request=5,pages=1,shadow=1,combined=1)
accounting=built['count_inventory'];assert accounting==native.count_inventory(built)
assert accounting['total_fresh_objects']==22 and len(accounting['compiles'])==44 and len(accounting['graphs'])==8
assert len({row['stdout']['path'] for row in accounting['compiles']})==44
assert [row['objects'] for row in accounting['graphs']]==[1,2,3,1,5,1,1,8]
assert [row['records'] for row in accounting['graphs']]==[3,6,11,1,16,1,1,26]
assert [row['relocations'] for row in accounting['graphs']]==[0,1,4,0,7,0,0,14]
assert accounting['excludes_producer_bootstraps_and_native_gate_own_compilation'] is True
assert accounting['subject_library_loads']==accounting['subject_entry_calls']==0
assert all(built[name]['empty_PATH_identical_compiles']==2 for name in native.LINK_ORDER)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(8,26,14,24,0)
assert gate['native_gate']['abi_record_capacity']==1024
assert gate['admitted_object_sha256']==[built[name]['object_sha256'] for name in native.LINK_ORDER]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
linked=built['graph']['linked'];binding=built['native_text_binding']
assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0
assert not {'complete_loaded_text_unchanged','ctypes_result_bits','native_observations'}&set(linked)
assert binding['complete_original_provider_objects_preserved'] is binding['all_declared_exports_preserved'] is True
assert binding['nonoverlapping_whole_texts'] is binding['only_declared_rel32_changed'] is True
assert set(binding['objects'])==set(native.LINK_ORDER) and binding['complete_export_count']==15
for role in native.LINK_ORDER:
    assert set(binding['objects'][role]['exports'])==set(native.ROLE_EXPORTS[role])
    if role!='caller':assert binding['objects'][role]['object_sha256']==reference_objects[role]['object_sha256']
assert binding['linked_file_bytes_only'] is True and binding['subject_library_loaded'] is False
assert binding['metadata']['record_counts']==[8,4,5,3,3,1,1,1] and binding['metadata']['bytes']==8576
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert binding['metadata']['explicit_link_order']==list(native.LINK_ORDER) and binding['metadata']['extra_padding_bytes']==0
bounds=built['stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],bounds['additional_reserve_bytes'],bounds['external_call_return_bytes'])==(65536,3,4096,8)
assert bounds['all_declared_complete_export_graphs_analyzed'] is bounds['standalone_only'] is True
assert bounds['all_declared_export_analyses_attempted'] is bounds['aggregate_rejection_after_all_export_attempts'] is True
assert bounds['full_image_four_stack_proofs_required'] is bounds['physical_bootstrap_stack_not_proved_here'] is True
assert bounds['resident_fit_proved'] is False and bounds['analysis_failures']==bounds['policy_failures']=={}
assert set(bounds['exports'])==set(native.EXPORTS) and len(bounds['exports'])==bounds['complete_export_count']==bounds['export_analysis_attempts']==15
for row in bounds['exports'].values():
    assert row['status']=='PASS' and row['complete_graph_analyzed'] is True and row['policy_passed'] is True
    assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
    assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096
    assert 0<row['required_stack_bytes']<=65536
for name in native.ZERO_SCOPE:assert built[name]==0
for name in native.FALSE_SCOPE:assert built[name] is False
assert built['full_linux_acceptance']=='HOLD'
expected_sources={str(p.relative_to(native.ROOT)):native.identity(p) for p in native.source_paths()}
assert expected_sources==preflight['source_inputs']
all_inputs={**preflight['source_inputs'],**preflight['ci_inputs']}
tree={}
for entry in subprocess.check_output(['git','ls-tree','-r','-z','HEAD']).split(b'\0'):
    if not entry:continue
    header,path=entry.split(b'\t',1);mode,kind,oid=header.split()
    tree[path.decode()]=(mode.decode(),kind.decode(),oid.decode())
source_blobs={}
for name,row in all_inputs.items():
    raw=Path(name).read_bytes();assert native.identity(Path(name).resolve())==row
    snapshot=Path('build/default-task-domain-vm-transition-source-state/inputs')/name
    assert snapshot.read_bytes()==raw
    oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert tree[name][1]=='blob' and tree[name][2]==oid
    source_blobs[name]=dict(git_blob_sha1=oid,bytes=len(raw),sha256=native.sha(raw))
for name,row in preflight['tools'].items():assert native.identity(row['path'])==row
assert all(row==preflight['tools'][name] for name,row in built['tools'].items())
expected_labels=['01-core','02-kernel','03-views','04-subviews','05-disjoint','06-component']
commands=Path('build/default-task-domain-vm-transition-commands')
assert sorted(p.stem for p in commands.glob('*.json'))==expected_labels
command_records={}
for label in expected_labels:
    path=commands/(label+'.json');row=json.loads(path.read_bytes())
    assert row['status']=='PASS' and row['returncode']==0
    assert row['command'][:4]==[sys.executable,'-I','-S','-B']
    for field in ('stdout','stderr'):assert native.identity(row[field]['path'])==row[field]
    command_records[label]=native.identity(path)
subprocess.run(['git','diff','--exit-code'],check=True)
clean=subprocess.check_output(['git','status','--porcelain','--untracked-files=all'])
Path('build/default-task-domain-vm-transition-source-state/after.txt').write_bytes(clean)
assert clean==b'' and subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==source
roots=['build/core-compiler','build/kernel-compiler','build/link-views-compiler',
    'build/link-subviews-compiler','build/link-disjoint-compiler',
    'build/default-task-domain-vm-transition-native','build/default-task-domain-vm-transition-commands',
    'build/default-task-domain-vm-transition-preflight','build/default-task-domain-vm-transition-source-state',
    'build/default-task-domain-vm-transition-environment']
output_files={}
for directory in roots:
    root=Path(directory);assert root.is_dir()
    for path in sorted(root.rglob('*')):
        if path.is_file():output_files[str(path)]=native.identity(path)
assert output_files
for name,row in output_files.items():assert native.identity(Path(name).resolve())==row
out=Path('build/default-task-domain-vm-transition-ci');out.mkdir()
def write(name,value):
    (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
write('source-git-blobs.json',source_blobs)
write('all-output-files.json',output_files)
receipt=dict(schema='heptakernel.default-task-domain-vm-transition-compile-ci.v1',status='COMPILED',
    source_commit=source,preflight_report=native.identity('build/default-task-domain-vm-transition-preflight/report.json'),
    native_report=native.identity('build/default-task-domain-vm-transition-native/report.json'),
    source_inventory=native.identity(out/'source-git-blobs.json'),
    source_input_count=len(preflight['source_inputs']),ci_input_count=len(preflight['ci_inputs']),
    all_source_files_match_HEAD=True,clean_before_and_after=True,
    unchanged_released_producers=producer_reports,producer_count=5,command_records=command_records,
    native_component_object_compiles=16,native_reference_object_compiles=28,total_subject_object_compiles=44,
    fresh_complete_subject_objects=22,compile_count_inventory=accounting,
    compile_count_excludes_producer_bootstraps_and_native_gate_own_compilation=True,
    reference_compile_breakdown=built['reference_compile_breakdown'],
    ordinary_graph=dict(objects=8,records=26,relocations=14,capacity=24,abi_record_capacity=1024),
    new_callers=1,complete_subject_objects_bound=8,original_provider_objects_in_new_graph=7,
    exports=15,preserved_provider_exports=13,complete_metadata_bytes=8576,
    exact_derived_helper_bodies=12,new_caller_function_bodies=61,
    original_request_exact_derived_helper_bodies=4,original_request_new_function_bodies=26,
    original_vm_semantic_functions_bound=12,
    original_state_exact_derived_helper_bodies=12,original_state_transformed_complete_helper_bodies=2,
    original_state_new_function_bodies=20,original_paging_exact_derived_helper_bodies=6,
    original_owner_exact_derived_helper_bodies=18,original_consumer_sources_preserved=6,
    original_request_reference_report=request_reference['report'],original_request_reference_gate=request_gate,
    original_request_builder=source_binding['original_request_builder'],
    request_dependency_revision=source_binding['request_dependency_revision'],
    request_stack_source_reduction=reduction,
    historical_request_stack_source_reduction=historical_reduction,
    current_state_stack_source_reduction=state_reduction,
    current_dependency_synchronization=current_sync,
    current_dependency_file_identities=current_files,
    current_state_builder=source_binding['current_state_builder'],
    current_reference_preservation_basis=source_binding['provider_preservation_basis'],
    current_reference_objects_reproduced=True,
    historical_f37_provider_object_identity_claimed=False,
    old_native_and_model_evidence_reassigned=False,
    transition_stack_source_restructuring=transition_reduction,
    transition_pmm_path_stack_restructuring=pmm_reduction,
    transition_map_path_stack_restructuring=map_reduction,
    transition_source_functions=73,unchanged_transition_complete_functions=70,
    historical_pmm_transition_source_functions=71,historical_pmm_unchanged_complete_functions=62,
    historical_transition_source_functions=66,historical_unchanged_transition_complete_functions=47,
    historical_transition_contract_source=pmm_reduction['predecessor_source'],
    transition_current_source=map_reduction['current_source'],
    historical_pmm_transition_source=pmm_reduction['current_source'],
    transition_static_import_call_sites=7,request_static_import_call_sites_in_transition=2,
    request_calls_per_admitted_transition_export=1,
    original_state_reference_report=state_reference['report'],original_state_reference_gate=state_gate,
    original_map_reference_report=map_reference['report'],original_map_reference_gate=map_gate,
    original_paging_reference_report=paging_reference['report'],original_paging_reference_gate=paging_gate,
    original_owner_reference_report=owner_reference,original_owner_reference_gate=owner_gate,
    independent_pages_reference_report=provider_references['pages']['report'],
    independent_shadow_reference_report=provider_references['shadow']['report'],
    independent_provider_source_bindings=source_binding['standalone_provider_source_bindings'],
    original_provider_complete_object_sha256={name:row['object_sha256'] for name,row in reference_objects.items()},
    complete_image_and_receipt_exclusion=exclusion,
    native_gate_calls_for_component_graph=1,native_gate_calls_for_original_reference_graphs=7,
    total_native_gate_calls_with_subject_inputs=8,native_gate_unchanged=True,
    reference_gate_breakdown=built['reference_gate_breakdown'],
    native_gate_loader_preserved=True,whole_job_zero_CDLL_claim=False,
    sealed_link_input_seals=15,complete_native_gate_output_bytes=256,
    gate_report=gate,static_subject_text_binding=binding,static_stack=bounds,
    all15_complete_export_paths_analyzed=True,aggregate_stack_rejection_after_all_export_attempts=True,
    future_full_image_reservations=dict(boot=65536,fault=16384,syscall=262144,irq=262144),
    current_full_image_stack_qualified=False,hardware_task_provenance_qualified=False,
    exclusive_bootstrap_authority_qualified=False,old_vm_consumers_compatible=False,
    task_activation_qualified=False,cross_task_physical_binding_qualified=False,resident_fit_proved=False,
    complete_current_readonly_bytes=122880,private_owner_bytes=4640,
    private_prepare_bytes=524288,validator_bundle_bytes=1048576,validator_write_interval=[524288,524288],
    validator_compares_every_proposal_byte=524288,validator_input_proposal_preserved=True,
    late_refusal_may_leave_ready_work=True,proposal_publication_is_atomic=False,
    transition_is_actual_syscall_return=False,transition_is_commit_authorization=False,
    transition_proves_physical_zero=False,old_allocate_zero_retain_order_implemented=False,
    stage_admission_is_commit_authorization=False,stage_admission_proves_requested_delta=False,
    stage_admission_proves_physical_zero=False,physical_current_root_verified=False,
    actual_PMM_queries=0,actual_allocations_or_releases=0,actual_shadow_provider_calls=0,
    physical_zero_completions=0,physical_publications=0,live_commits=0,
    whole_original_PMM_map_shadow_objects_retained=True,
    original_provider_functions_deleted_or_sliced=0,original_zero_terminal_called=False,
    all_outputs_inventory=native.identity(out/'all-output-files.json'),
    complete_output_files_reread=len(output_files),
    complete_output_bytes_reread=sum(row['bytes'] for row in output_files.values()),
    all_sources_outputs_and_tools_reread=True,
    subject_library_loaded=False,new_subject_entries=0,original_provider_entries=0,
    physical_page_accesses=0,actual_bootstrap_allocations=0,
    privileged_subject_entries=0,guest_executions=0,
    new_fault_probes=0,new_protected_memory_probes=0,modified_subject_machine_code_executions=0,
    subject_count_scope='all fifteen final exports and every whole reference graph; original producer qualification and native gate execution excluded',
    runtime_qualified=False,full_linux_acceptance='HOLD')
write('report.json',receipt)
assert json.loads((out/'report.json').read_bytes())==receipt
print('HEPTAKERNEL_DEFAULT_TASK_DOMAIN_VM_TRANSITION_COMPILE_RECEIPT_BEGIN')
print(json.dumps(receipt,sort_keys=True))
print('HEPTAKERNEL_DEFAULT_TASK_DOMAIN_VM_TRANSITION_COMPILE_RECEIPT_END')
PYCODE
