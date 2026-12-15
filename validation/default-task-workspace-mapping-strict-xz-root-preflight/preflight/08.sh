python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import default_task_workspace_mapping_build_support as native
import default_task_workspace_mapping_cases as cases
import test_default_task_workspace_mapping as host
source=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
assert source==os.environ['GITHUB_SHA']
compile_path=Path('build/default-task-workspace-mapping-ci/report.json')
compile_receipt=json.loads(compile_path.read_bytes())
assert compile_receipt['schema']=='heptakernel.default-task-workspace-mapping-compile-ci.v1'
assert compile_receipt['status']=='COMPILED' and compile_receipt['source_commit']==source
assert compile_receipt['producer_count']==5
assert (compile_receipt['native_component_object_compiles'],
    compile_receipt['independent_provider_object_compiles'],
    compile_receipt['total_subject_object_compiles'])==(12,16,28)
assert compile_receipt['original_native_gate_calls_with_subject_inputs']==6
assert compile_receipt['ordinary_graph']==dict(objects=6,records=16,relocations=6,capacity=24,metadata_bytes=5312)
assert compile_receipt['exports']==11 and compile_receipt['preserved_exports']==9
assert compile_receipt['complete_original_objects_preserved']==5
assert compile_receipt['new_subject_entries']==0 and compile_receipt['subject_library_loaded'] is False
for field in ('source_inventory','all_outputs_inventory','preflight_report','native_report'):
    row=compile_receipt[field];assert host.identity(row['path'])==row
old_outputs=json.loads(Path(compile_receipt['all_outputs_inventory']['path']).read_bytes())
for row in old_outputs.values():assert host.identity(row['path'])==row
result=host.verify_saved(Path('build/default-task-workspace-mapping-host'))
prepared_path=Path('build/default-task-workspace-mapping-prepared/report.json')
prepared=json.loads(prepared_path.read_bytes())
built=json.loads(Path('build/default-task-workspace-mapping-native/report.json').read_bytes())
assert result['native_report']==compile_receipt['native_report']
assert result['prepared_report']==host.identity(prepared_path)
assert result['schema']==host.SCHEMA and result['status']=='PASS' and result['host_qualified'] is True
assert prepared['schema']==host.PREPARED_SCHEMA and prepared['status']=='PREPARED'
assert prepared['subject_library_loaded'] is False and prepared['actual_subject_calls']==0
assert prepared['compiler_executions']==prepared['guest_executions']==0
assert prepared['actual_completed_model_inventory_rows']==7940
assert prepared['design_is_authored_descriptor_not_execution_receipt'] is True
seed=Path(prepared['seed']['path']).read_bytes()
assert seed==cases.DEFAULT_SEED
_,design=cases.campaign(seed)
assert prepared['design']==result['design']==design
assert design['designed_calls']==7940 and design['designed_entries']==dict(prepare=690,check=7250)
assert design['designed_root_reuses']==528 and design['designed_allocations']==23292
assert design['designed_lifetimes']==7748 and len(design['designed_categories'])==26
assert design['designed_argument_payload_bytes']==4108346662
assert (design['dormant_root_retirements'],design['dormant_retirement_lifetimes'])==(48,48)
assert (design['max_live_roots'],design['max_live_payload_bytes'])==(4,788544)
assert design['retirement_requires_complete_live_readback'] is True
assert design['retired_ids_never_reused'] is design['live_payloads_never_reset'] is True
assert design['all_root_bytes_compared_by_future_host'] is True
assert design['individual_output_word_witnesses']==6144
assert design['all_221696_snapshot_single_bytes_individually_mutated'] is False
assert design['ordinary_refusal_then_reinvoke_is_supplied_data_only'] is True
assert design['runtime_retry_safety_qualified'] is False
assert design['provider_paths_are_model_attribution_only'] is True
assert design['arbitrary_high_provider_statuses_injected'] is False
assert result['actual_subject_calls']==result['attempted_subject_calls']==7940
execution=result['execution'];continuity=execution['continuity']
assert execution['actual_calls']==7940 and execution['actual_by_entry']==dict(prepare=690,check=7250)
assert execution['actual_by_category']==cases.EXPECTED_CATEGORIES
assert execution['actual_return_counts']==prepared['model_only_inventory']['return_counts']
assert sum(execution['actual_return_counts'].values())==7940
assert execution['actual_root_reuses']==528 and execution['allocated_roots']==23292
assert continuity==prepared['model_only_inventory']
assert continuity['root_arguments']==23820 and continuity['completed_lifetimes']==7748
assert continuity['retired_root_ids']==23292
assert (continuity['max_live_roots'],continuity['max_live_payload_bytes'],continuity['max_live_guard_bytes'])==(4,788544,512)
assert (continuity['retired_nonargument_roots'],continuity['lifetimes_with_nonargument_retirement'])==(48,48)
for field in ('all_lifetimes_retired','same_lifetime_complete_byte_continuity',
        'retired_ids_never_reused','payload_history_retained_only_for_active_roots'):
    assert continuity[field] is True
assert execution['original_import_calls_independently_counted'] is False
assert execution['no_fixture_instrumentation_of_original_providers'] is True
assert execution['final_live_root_count']==0
for field in ('all_live_allocation_intervals_nonoverlapping','every_reuse_keeps_exact_actual_address',
        'new_ids_may_reuse_only_retired_allocation_addresses','every_release_after_complete_after_journal_and_validation'):
    assert execution[field] is True
assert execution['complete_payload_bytes']==2*cases.EXPECTED_ARGUMENT_BYTES==8216693324
assert execution['complete_guard_bytes']==6097920
assert execution['complete_dormant_payload_bytes']>0 and execution['complete_dormant_guard_bytes']>0
readback=result['complete_readback']
assert readback['status']=='PASS' and readback['complete_calls']==7940
assert (readback['complete_root_reuses'],readback['complete_distinct_allocations'])==(528,23292)
assert (readback['completed_lifetimes'],readback['retired_root_ids'])==(7748,23292)
assert readback['additional_subject_calls']==readback['additional_guest_executions']==0
assert (readback['retired_nonargument_roots'],readback['lifetimes_with_nonargument_retirement'])==(48,48)
assert (readback['max_live_roots'],readback['max_live_payload_bytes'],readback['max_live_guard_bytes'])==(4,788544,512)
for field in ('full_live_and_dormant_bytes_replayed','no_reset_of_reused_roots',
        'release_after_complete_validation','address_reuse_allowed_only_after_retirement',
        'attempted_returned_and_retirement_journals_fully_replayed'):
    assert readback[field] is True
for field in ('complete_payload_bytes','complete_guard_bytes','complete_dormant_payload_bytes','complete_dormant_guard_bytes'):
    assert readback[field]==execution[field]
assert all(result[name]==value for name,value in host.scope().items())
pins=host.object_pins()
assert result['original_object_pins']==pins
assert {role:built[role]['object_sha256'] for role in native.LINK_ORDER}==pins
assert built['graph']['object_sha256']==[pins[role] for role in native.LINK_ORDER]==result['object_sha256']
assert result['native_text_binding']==built['native_text_binding']==compile_receipt['static_subject_text_binding']
binding=built['native_text_binding']
assert binding['metadata']['bytes']==5312 and binding['metadata']['record_counts']==[4,4,3,3,1,1]
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert binding['metadata']['explicit_link_order']==list(native.LINK_ORDER)
assert binding['complete_export_count']==11 and binding['all_declared_exports_preserved'] is True
assert binding['nonoverlapping_whole_texts'] is binding['complete_original_provider_objects_preserved'] is True
assert binding['only_declared_rel32_changed'] is True
references,objects=native.reference_reports(built)
assert set(objects)==set(native.LINK_ORDER)-{'caller'}
assert set(references)=={'ram','paging'}
assert references['ram']['total_subject_object_compiles']==10
assert (references['paging']['component_empty_PATH_compiles'],references['paging']['reference_empty_PATH_compiles'])==(4,2)
for role,row in objects.items():
    assert row['object_sha256']==built[role]['object_sha256']==pins[role]
    assert Path(row['path']).read_bytes()==Path(built[role]['path']).read_bytes()
counts=native.count_inventory(built)
assert counts==built['count_inventory']==compile_receipt['complete_count_inventory']
assert (counts['total_fresh_objects'],counts['total_subject_object_compiles'],
    counts['original_native_gate_calls_with_subject_inputs'])==(14,28,6)
assert counts['reference_object_compiles']==16 and counts['final_graph_compiles']==12
assert counts['reference_gate_calls']==5
assert [row['label'] for row in counts['graphs']]==[
    'e820-reference','reservation-reference','ram-reference','owner-reference','paging-reference','combined']
assert [len(row['object_paths'])*2 for row in counts['graphs']]==[2,2,6,2,4,12]
assert len(counts['compiles'])==len({row['stdout']['path'] for row in counts['compiles']})==28
bounds=built['stack'];assert result['standalone_stack']==bounds==compile_receipt['static_stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],
    bounds['additional_reserve_bytes'],bounds['external_call_return_bytes'])==(65536,3,4096,8)
assert bounds['required_stack_bytes']<=65536
assert bounds['export_analysis_attempts']==bounds['complete_export_count']==11
assert bounds['all_declared_export_analyses_attempted'] is True
assert bounds['all_declared_complete_export_graphs_analyzed'] is True
assert bounds['aggregate_rejection_after_all_export_attempts'] is True
assert bounds['analysis_failures']==bounds['policy_failures']=={}
for value in bounds['exports'].values():
    assert value['with_one_call_return_bytes']==value['export_stack_bytes']+8
    assert value['required_stack_bytes']==3*value['with_one_call_return_bytes']+4096<=65536
library=result['library']
assert library['subject_library']==built['shared_library']
assert library['subject_library_loaded'] is True and library['linux_memfd_seals']==15
for field in ('all_eleven_exports_bound','complete_six_whole_objects_bound',
        'five_original_provider_objects_preserved','all_nine_original_provider_exports_preserved',
        'no_subject_machine_code_changes','dynamic_calls_limited_to_two_mapping_exports'):
    assert library[field] is True
expected_sources={str(path.relative_to(host.ROOT)):host.identity(path) for path in host.source_paths()}
assert expected_sources==result['source_inputs']==prepared['source_inputs']
model_paths={'tests/'+name+'.py' for name in host.MODEL_SOURCE_SHA256}
assert len(model_paths)==10 and model_paths<set(expected_sources)
assert {str(path.relative_to(host.ROOT)) for path in host.MODEL_DEPENDENCIES}==model_paths
for name,expected_hash in host.MODEL_SOURCE_SHA256.items():
    assert expected_sources['tests/'+name+'.py']['sha256']==expected_hash
model_docs={str(path.relative_to(host.ROOT)) for path in host.MODEL_DOCUMENTS}|{
    str(host.MODEL_DOC.relative_to(host.ROOT)),str(host.DOC.relative_to(host.ROOT))}
assert len(model_docs)==6 and model_docs<set(expected_sources)
tree={}
for item in subprocess.check_output(['git','ls-tree','-r','-z','HEAD']).split(b'\0'):
    if not item:continue
    header,path=item.split(b'\t',1);mode,kind,oid=header.split()
    tree[path.decode()]=(mode.decode(),kind.decode(),oid.decode())
source_rows={}
for name,row in expected_sources.items():
    raw=Path(name).read_bytes();assert host.identity(Path(name).resolve())==row
    assert (Path('build/default-task-workspace-mapping-prepared/inputs')/name).read_bytes()==raw
    assert (Path('build/default-task-workspace-mapping-host/inputs')/name).read_bytes()==raw
    oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert tree[name][1]=='blob' and tree[name][2]==oid
    source_rows[name]=dict(git_blob_sha1=oid,bytes=len(raw),sha256=native.sha(raw))
baseline=host.COMPILE_WORKFLOW.read_text(encoding='utf-8')
behavior=host.WORKFLOW.read_text(encoding='utf-8')
static_names=[
    "Install ordinary compiler and static ELF tools",
    "Require exact clean HEAD and materialize original producer inputs",
    "Freeze complete source and tool identities without subject execution",
    "Reproduce all five unchanged released producers and retain command logs",
    "Reproduce both original reference graphs and bind all six complete objects",
    "Reread every producer and subject artifact and require same-HEAD COMPILED"
]
def step_bytes(text,name):
    needle='      - name: '+name+'\n'
    assert text.count(needle)==1
    begin=text.index(needle);end=text.find('\n      - name:',begin+len(needle))
    return text[begin:len(text) if end<0 else end+1].encode('utf-8')
static_blocks=[]
for name in static_names:
    original=step_bytes(baseline,name);retained=step_bytes(behavior,name)
    assert original==retained,name
    static_blocks.append(dict(name=name,bytes=len(original),sha256=native.sha(original)))
commands=Path('build/default-task-workspace-mapping-behavior-commands')
expected_commands={
    '01-prepare':['tests/test_default_task_workspace_mapping.py','--prepare-only','--output','build/default-task-workspace-mapping-prepared'],
    '02-host':['tests/test_default_task_workspace_mapping.py','--native-report','build/default-task-workspace-mapping-native/report.json',
        '--prepared','build/default-task-workspace-mapping-prepared','--output','build/default-task-workspace-mapping-host']}
assert sorted(path.stem for path in commands.glob('*.json'))==sorted(expected_commands)
command_records={}
for label,arguments in expected_commands.items():
    row=json.loads((commands/(label+'.json')).read_bytes())
    assert row['command']==[sys.executable,'-I','-S','-B',*arguments]
    assert row['status']=='PASS' and row['returncode']==0
    for field in ('stdout','stderr'):assert host.identity(row[field]['path'])==row[field]
    command_records[label]=host.identity(commands/(label+'.json'))
preflight=json.loads(Path(compile_receipt['preflight_report']['path']).read_bytes())
for row in preflight['tools'].values():assert host.identity(row['path'])==row
for role in native.LINK_ORDER:
    row=built[role];assert native.sha(Path(row['path']).read_bytes())==pins[role]
for label,pin in (('core','f33d8da316de8fdf27b504371f1a5310997ff548'),
                  ('kernel','565ee9bb13c06e6aaf748611747617379b76c4c2')):
    directory=Path('.toolchain/hepta-'+label)
    assert subprocess.check_output(['git','-C',str(directory),'rev-parse','HEAD'],text=True).strip()==pin
    assert subprocess.check_output(['git','-C',str(directory),'status','--porcelain','--untracked-files=all'])==b''
subprocess.run(['git','diff','--exit-code'],check=True)
clean=subprocess.check_output(['git','status','--porcelain','--untracked-files=all'])
Path('build/default-task-workspace-mapping-source-state/after-behavior.txt').write_bytes(clean)
assert clean==b'' and subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==source
roots=['core-compiler','kernel-compiler','link-views-compiler','link-subviews-compiler',
    'link-disjoint-compiler','default-task-workspace-mapping-native','default-task-workspace-mapping-commands',
    'default-task-workspace-mapping-preflight','default-task-workspace-mapping-source-state',
    'default-task-workspace-mapping-environment','default-task-workspace-mapping-ci',
    'default-task-workspace-mapping-prepared','default-task-workspace-mapping-host',
    'default-task-workspace-mapping-behavior-commands']
output_files={}
for name in roots:
    directory=Path('build')/name;assert directory.is_dir()
    for path in sorted(directory.rglob('*')):
        if path.is_file():output_files[str(path)]=host.identity(path)
for row in output_files.values():assert host.identity(row['path'])==row
out=Path('build/default-task-workspace-mapping-behavior-ci');out.mkdir()
def write(name,value):
    (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
write('source-git-blobs.json',source_rows)
write('all-output-files.json',output_files)
write('retained-static-blocks.json',static_blocks)
receipt=dict(schema='heptakernel.default-task-workspace-mapping-behavior-ci.v1',status='PASS',
    source_commit=source,compile_receipt=host.identity(compile_path),
    host_report=host.identity('build/default-task-workspace-mapping-host/report.json'),
    prepared_report=host.identity(prepared_path),
    native_source_input_count=len(built['source_inputs']),host_source_input_count=len(result['source_inputs']),
    source_inventory=host.identity(out/'source-git-blobs.json'),
    output_inventory=host.identity(out/'all-output-files.json'),
    retained_static_steps=host.identity(out/'retained-static-blocks.json'),
    retained_static_step_count=6,original_static_steps_byte_identical=True,
    complete_output_files_reread=len(output_files),
    complete_output_bytes_reread=sum(row['bytes'] for row in output_files.values()),
    unchanged_released_producer_count=5,native_component_object_compiles=12,
    native_reference_object_compiles=16,total_native_object_compiles=28,
    total_fresh_complete_objects=14,total_native_gate_calls_with_subject_inputs=6,
    reference_compile_breakdown=built['reference_compile_breakdown'],
    reference_gate_breakdown=built['reference_gate_breakdown'],
    complete_count_inventory=counts,
    ordinary_graph=dict(objects=6,records=16,relocations=6,capacity=24,metadata_bytes=5312),
    complete_external_provider_objects_preserved=5,exports=11,caller_exports=2,
    original_provider_exports_preserved=9,combined_metadata_bytes=5312,
    original_object_sha256=pins,original_component_references=built['original_component_references'],
    original_provider_complete_object_sha256={role:objects[role]['object_sha256'] for role in objects},
    public_root_bytes={entry:list(sizes) for entry,sizes in host.oracle.SIZES.items()},
    model_source_inputs={name:expected_sources[name] for name in sorted(model_paths)},
    model_documents={name:expected_sources[name] for name in sorted(model_docs)},
    model_only_preparation_rows=prepared['actual_completed_model_inventory_rows'],
    design_descriptor_is_not_actual_execution=True,
    direct_subject_entries=result['actual_subject_calls'],actual_by_entry=execution['actual_by_entry'],
    actual_root_reuses=execution['actual_root_reuses'],actual_categories=execution['actual_by_category'],
    actual_distinct_allocations=execution['allocated_roots'],actual_root_arguments=continuity['root_arguments'],
    completed_lifetimes=continuity['completed_lifetimes'],retired_root_ids=continuity['retired_root_ids'],
    max_live_roots=continuity['max_live_roots'],max_live_payload_bytes=continuity['max_live_payload_bytes'],
    max_live_guard_bytes=continuity['max_live_guard_bytes'],
    retired_nonargument_roots=continuity['retired_nonargument_roots'],
    lifetimes_with_nonargument_retirement=continuity['lifetimes_with_nonargument_retirement'],
    complete_actual_return_counts=execution['actual_return_counts'],
    row_protocol=cases.ROW_PROTOCOL,streamed_lifetime_protocol=True,
    global_allocation_address_uniqueness_claim=False,
    retired_ids_never_reused=True,same_lifetime_address_and_bytes_preserved=True,
    all_live_intervals_nonoverlapping=True,dormant_roots_fully_journaled_and_replayed=True,
    complete_payload_bytes=execution['complete_payload_bytes'],
    complete_guard_bytes=execution['complete_guard_bytes'],
    complete_dormant_payload_bytes=execution['complete_dormant_payload_bytes'],
    complete_dormant_guard_bytes=execution['complete_dormant_guard_bytes'],
    original_provider_import_counts_independently_observed=False,
    model_import_path_counts=execution['model_import_path_counts'],
    model_nested_import_path_counts=execution['model_nested_import_path_counts'],
    model_effects_from_complete_root_readback=execution['model_effects_from_complete_root_readback'],
    complete_loaded_subject_text=library,complete_call_readback=readback,standalone_stack=bounds,
    subject_library_loaded_for_behavior=True,preparation_subject_entries=0,
    replay_additional_subject_entries=0,command_records=command_records,
    complete_input_snapshot_bytes=221696,complete_record_bytes=271104,complete_RAM_work_bytes=24576,
    complete_table_words_per_task=3072,individual_output_word_data_cases=6144,
    changed_leaf_words_per_task=256,preserved_original_words_per_task=2816,
    exact_guard_indices=[31,288],all_17_original_initial_patches_preserved=True,
    all_original_parent_values_and_five_loader_aliases_preserved=True,
    all_readonly_inputs_and_allocation_tails_preserved=True,
    complete_supplied_old_record_preserved_on_prepare_refusal=True,
    original_RAM_scratch_partial_effects_preserved=True,
    source_expected_record_effect_words_zero_on_success=True,
    no_A_D_or_permission_normalization=True,
    all_source_files_match_HEAD=True,clean_before_and_after=True,
    all_sources_outputs_and_tools_reread=True,host_qualified=True,
    whole_image_stack_qualified=False,
    future_full_image_reservations=dict(boot=65536,fault=16384,syscall=262144,irq=262144),
    **host.scope())
write('report.json',receipt)
assert json.loads((out/'report.json').read_bytes())==receipt
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MAPPING_BEHAVIOR_RECEIPT_BEGIN')
print(json.dumps(receipt,sort_keys=True))
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MAPPING_BEHAVIOR_RECEIPT_END')
PYCODE
