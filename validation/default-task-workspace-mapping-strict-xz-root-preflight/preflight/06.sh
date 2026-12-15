python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import default_task_workspace_mapping_build_support as native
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
preflight=read('build/default-task-workspace-mapping-preflight/report.json',
    'heptakernel.default-task-workspace-mapping-compile-preflight.v1','PREPARED')
assert source==preflight['source_commit']==Path('build/default-task-workspace-mapping-source-state/source-commit.txt').read_text().strip()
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
built=read('build/default-task-workspace-mapping-native/report.json',native.SCHEMA,'COMPILED')
native.verify(built)
assert built['source_inputs']==preflight['source_inputs'] and built['binding']==preflight['source_binding']
assert built['compilers']['core']==producer_reports['core']['compiler']
assert built['compilers']['views']==producer_reports['views']['compiler']
assert built['compilers']['disjoint']==producer_reports['disjoint']['compiler']
assert (built['native_object_count'],built['preserved_original_objects'],built['new_caller_count'],
    built['ordinary_export_count'],built['preserved_original_exports'])==(6,5,1,11,9)
assert (built['component_empty_PATH_compiles'],built['reference_empty_PATH_compiles'],
    built['total_subject_object_compiles'],built['original_native_gate_calls_with_subject_inputs'])==(12,16,28,6)
assert built['reference_compile_breakdown']==dict(ram=10,paging=6)
assert built['reference_gate_breakdown']==dict(ram=3,paging=2,combined=1)
references,objects=native.reference_reports(built)
assert set(references)=={'ram','paging'}
assert set(objects)==set(native.LINK_ORDER)-{'caller'}
assert (references['ram']['native_object_count'],references['ram']['ordinary_export_count'],
    references['ram']['total_subject_object_compiles'],references['ram']['original_native_gate_calls_with_subject_inputs'])==(3,4,10,3)
assert (references['paging']['native_object_count'],references['paging']['ordinary_export_count'],
    references['paging']['component_empty_PATH_compiles'],references['paging']['reference_empty_PATH_compiles'],
    references['paging']['original_native_gate_calls_with_subject_inputs'])==(2,5,4,2,2)
for role,row in objects.items():
    assert built[role]['object_sha256']==row['object_sha256']
    assert Path(built[role]['path']).read_bytes()==Path(row['path']).read_bytes()
assert all(built[name]['empty_PATH_identical_compiles']==2 for name in native.LINK_ORDER)
counts=built['count_inventory'];assert counts==native.count_inventory(built)
assert (counts['total_fresh_objects'],counts['total_subject_object_compiles'],
    counts['original_native_gate_calls_with_subject_inputs'])==(14,28,6)
assert [row['label'] for row in counts['graphs']]==[
    'e820-reference','reservation-reference','ram-reference','owner-reference','paging-reference','combined']
assert [(row['objects'],row['records'],row['relocations']) for row in counts['graphs']]==[
    (1,1,0),(1,1,0),(3,6,2),(1,3,0),(2,6,1),(6,16,6)]
assert [len(row['exports']) for row in counts['graphs']]==[1,1,4,3,5,11]
assert len(counts['compiles'])==len({row['stdout']['path'] for row in counts['compiles']})==28
assert counts['reference_object_compiles']==16 and counts['reference_gate_calls']==5
assert counts['final_graph_compiles']==12
assert counts['excludes_producer_bootstraps_and_native_gate_own_compilation'] is True
source_binding=built['binding'];contract=source_binding['contract']
assert source_binding['source']['sha256']==native.SOURCE_SHA256=='26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476'
assert source_binding['abi']['sha256']==native.ABI_SHA256=='a300835f578b07d574458bee5e8ae952a80792fc08fe3639b40f22f928bfbf9d'
assert source_binding['source']['bytes']==28913
assert len(source_binding['exact_derived_functions'])==6 and len(source_binding['all_function_identities'])==27
assert len(contract['derivation']['new_functions'])==21
assert all(row['complete_forward_and_inverse_equal'] is True for row in source_binding['exact_derived_functions'])
assert len(source_binding['literal_loans'])==20
assert (source_binding['complete_snapshot_bytes'],source_binding['complete_record_bytes'])==(221696,271104)
assert source_binding['complete_original_provider_sources_preserved'] is True
assert source_binding['whole_reference_object_comparison_required'] is True
assert source_binding['current_native_hashes_not_fabricated'] is True
assert source_binding['original_ram_source_binding']==references['ram']['binding']
assert source_binding['original_paging_source_binding']==references['paging']['binding']
assert source_binding['builder_derivation']==native.builder_derivation_binding()
assert len(source_binding['builder_derivation']['exact_functions'])==16
assert len(source_binding['builder_derivation']['adapted_functions'])==3
assert all(row['exact_complete_body'] is True for row in source_binding['builder_derivation']['exact_functions'])
assert all(row['complete_forward_and_inverse_equal'] is True for row in source_binding['builder_derivation']['adapted_functions'])
assert source_binding['builder_derivation']['gate_algorithm_unchanged'] is True
assert source_binding['builder_derivation']['all_export_aggregate_stack_algorithm_unchanged'] is True
assert source_binding['unchanged_old_boot_storage_alignment_directives']==110
assert source_binding['unchanged_old_layout_assertions']==21
assert source_binding['all_6144_output_table_words_bound'] is source_binding['both_guard_words_preserved'] is True
assert source_binding['all_17_original_patches_preserved'] is source_binding['old_4MiB_disk_snapshot_unchanged'] is True
assert contract['workspace']['global_payload_word_indices']==[1568,1824]
assert contract['workspace']['global_guard_word_indices']==[1567,1824]
assert contract['mapping_relation']['changed_words_per_task']==256
assert contract['mapping_relation']['preserved_words_per_task']==2816
assert contract['mapping_relation']['accessed_dirty_normalization'] is False
assert contract['pair_numeric_admission']['cross_pairs']==16
assert contract['pair_numeric_admission']['per_task_resources']==[
    dict(name='image_with_receipt',config_offset=24,bytes=24704),
    dict(name='copy',config_offset=32,bytes=8192),
    dict(name='private_guard_backing',config_offset=40,bytes=4096),
    dict(name='complete_context',config_offset=48,bytes=122880)]
assert contract['record']['ready_or_install_permission_field_present'] is False
assert all(row['value']=='0' for row in contract['record']['header_words'][24:])
assert contract['order']['imports_after_first_record_write']==0
assert contract['order']['ramwork_can_contain_complete_or_partial_original_RAM_recomputation'] is True
assert len(contract['integration_blockers'])==5
assert source_binding['planned_counts']==dict(subject_object_compiles=28,original_gate_calls=6,
    reference_object_compiles=16,final_graph_object_compiles=12,
    objects=6,records=16,relocations=6,exports=11,metadata_bytes=5312)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(6,16,6,24,0)
assert gate['admitted_object_sha256']==[built[name]['object_sha256'] for name in native.LINK_ORDER]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
linked=built['graph']['linked'];binding=built['native_text_binding']
assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0
assert not {'complete_loaded_text_unchanged','ctypes_result_bits','native_observations'}&set(linked)
assert binding['nonoverlapping_whole_texts'] is binding['complete_original_provider_objects_preserved'] is True
assert binding['all_declared_exports_preserved'] is binding['only_declared_rel32_changed'] is True
assert binding['complete_export_count']==11
assert binding['linked_file_bytes_only'] is True and binding['subject_library_loaded'] is False
assert binding['metadata']['record_counts']==[4,4,3,3,1,1] and binding['metadata']['bytes']==5312
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert binding['metadata']['explicit_link_order']==list(native.LINK_ORDER) and binding['metadata']['extra_padding_bytes']==0
bounds=built['stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],
    bounds['additional_reserve_bytes'],bounds['external_call_return_bytes'])==(65536,3,4096,8)
assert bounds['all_declared_complete_export_graphs_analyzed'] is bounds['standalone_only'] is True
assert bounds['all_declared_export_analyses_attempted'] is bounds['aggregate_rejection_after_all_export_attempts'] is True
assert (bounds['complete_export_count'],bounds['export_analysis_attempts'],bounds['declared_export_count'])==(11,11,11)
assert bounds['analysis_failures']==bounds['policy_failures']=={}
assert bounds['full_image_four_stack_proofs_required'] is bounds['physical_bootstrap_stack_not_proved_here'] is True
assert set(bounds['exports'])==set(native.EXPORTS) and len(bounds['exports'])==11
for row in bounds['exports'].values():
    assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
    assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096
    assert 0<row['required_stack_bytes']<=65536
    assert row['status']=='PASS' and row['complete_graph_analyzed'] is row['policy_passed'] is True
assert all(built[name]==0 for name in native.ZERO_SCOPE)
assert all(built[name] is False for name in native.FALSE_SCOPE)
assert built['original_gate_own_fixed_native_loader_allowed'] is True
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
    snapshot=Path('build/default-task-workspace-mapping-source-state/inputs')/name
    assert snapshot.read_bytes()==raw
    oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert tree[name][1]=='blob' and tree[name][2]==oid
    source_blobs[name]=dict(git_blob_sha1=oid,bytes=len(raw),sha256=native.sha(raw))
for name,row in preflight['tools'].items():assert native.identity(row['path'])==row
assert all(row==preflight['tools'][name] for name,row in built['tools'].items())
expected_labels=['01-core','02-kernel','03-views','04-subviews','05-disjoint','06-component']
commands=Path('build/default-task-workspace-mapping-commands')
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
Path('build/default-task-workspace-mapping-source-state/after.txt').write_bytes(clean)
assert clean==b'' and subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==source
roots=['build/core-compiler','build/kernel-compiler','build/link-views-compiler',
    'build/link-subviews-compiler','build/link-disjoint-compiler',
    'build/default-task-workspace-mapping-native','build/default-task-workspace-mapping-commands',
    'build/default-task-workspace-mapping-preflight','build/default-task-workspace-mapping-source-state',
    'build/default-task-workspace-mapping-environment']
output_files={}
for directory in roots:
    root=Path(directory);assert root.is_dir()
    for path in sorted(root.rglob('*')):
        if path.is_file():output_files[str(path)]=native.identity(path)
assert output_files
for name,row in output_files.items():assert native.identity(Path(name).resolve())==row
out=Path('build/default-task-workspace-mapping-ci');out.mkdir()
def write(name,value):
    (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
write('source-git-blobs.json',source_blobs)
write('all-output-files.json',output_files)
receipt=dict(schema='heptakernel.default-task-workspace-mapping-compile-ci.v1',status='COMPILED',
    source_commit=source,preflight_report=native.identity('build/default-task-workspace-mapping-preflight/report.json'),
    native_report=native.identity('build/default-task-workspace-mapping-native/report.json'),
    source_inventory=native.identity(out/'source-git-blobs.json'),
    source_input_count=len(preflight['source_inputs']),ci_input_count=len(preflight['ci_inputs']),
    all_source_files_match_HEAD=True,clean_before_and_after=True,
    unchanged_released_producers=producer_reports,producer_count=5,command_records=command_records,
    native_component_object_compiles=12,independent_provider_object_compiles=16,total_subject_object_compiles=28,
    ordinary_graph=dict(objects=6,records=16,relocations=6,capacity=24,metadata_bytes=5312),
    new_callers=1,complete_original_objects_preserved=5,exports=11,preserved_exports=9,
    native_gate_calls_for_component_graph=1,independent_provider_gate_calls=5,
    original_native_gate_calls_with_subject_inputs=6,native_gate_unchanged=True,
    complete_count_inventory=counts,original_component_references=built['original_component_references'],
    native_gate_loader_preserved=True,whole_job_zero_CDLL_claim=False,
    sealed_link_input_seals=15,complete_native_gate_output_bytes=256,
    gate_report=gate,static_subject_text_binding=binding,static_stack=bounds,
    source_binding=source_binding,exact_derived_helpers=6,complete_caller_functions=27,
    exact_literal_loans=20,complete_input_snapshot_bytes=221696,complete_record_bytes=271104,
    complete_table_words_bound_in_source=6144,changed_leaf_words_per_task=256,preserved_words_per_task=2816,
    workspace=contract['workspace'],pair_numeric_admission=contract['pair_numeric_admission'],
    original_builder_derivation=source_binding['builder_derivation'],
    old_boot_storage_alignment_directives=110,old_layout_assertions=21,
    old_4MiB_disk_snapshot_unchanged=True,retirement_qualified=False,
    both_actual_CR3_roots_bound=False,hardware_guard_pages_qualified=False,
    task_current_authority_qualified=False,physical_zero_before_retain_qualified=False,
    future_full_image_reservations=dict(boot=65536,fault=16384,syscall=262144,irq=262144),
    current_full_image_stack_qualified=False,hardware_firmware_provenance_qualified=False,
    exclusive_bootstrap_authority_qualified=False,physical_RAM_ownership_qualified=False,
    exclusive_workspace_lease_qualified=False,mapping_activated=False,
    old_vm_consumers_compatible=False,resident_fit_proved=False,
    original_paging_snapshot_retirement_unchanged=True,
    all_outputs_inventory=native.identity(out/'all-output-files.json'),
    complete_output_files_reread=len(output_files),
    complete_output_bytes_reread=sum(row['bytes'] for row in output_files.values()),
    all_sources_outputs_and_tools_reread=True,
    subject_library_loaded=False,new_subject_entries=0,original_provider_entries=0,
    physical_page_accesses=0,physical_zero_completions=0,physical_publications=0,
    actual_cr3_writes=0,actual_tlb_invalidations=0,actual_table_installs=0,
    actual_bootstrap_allocations=0,workspace_leases=0,live_commits=0,syscall_completions=0,
    privileged_subject_entries=0,guest_executions=0,
    new_fault_probes=0,new_protected_memory_probes=0,modified_subject_machine_code_executions=0,
    subject_count_scope='mapping caller and all nine original RAM/paging/owner/E820/reservation exports; producer qualification and original gate excluded',
    ordinary_data_admission_behavior_qualified=False,runtime_qualified=False,full_linux_acceptance='HOLD')
write('report.json',receipt)
assert json.loads((out/'report.json').read_bytes())==receipt
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MAPPING_COMPILE_RECEIPT_BEGIN')
print(json.dumps(receipt,sort_keys=True))
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MAPPING_COMPILE_RECEIPT_END')
PYCODE
