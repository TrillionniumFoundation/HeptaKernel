python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import default_task_workspace_memory_build_support as native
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
preflight=read('build/default-task-workspace-memory-preflight/report.json',
    'heptakernel.default-task-workspace-memory-compile-preflight.v1','PREPARED')
assert source==preflight['source_commit']==Path('build/default-task-workspace-memory-source-state/source-commit.txt').read_text().strip()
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
built=read('build/default-task-workspace-memory-native/report.json',native.SCHEMA,'COMPILED')
native.verify(built)
assert built['source_inputs']==preflight['source_inputs'] and built['binding']==preflight['source_binding']
assert built['compilers']['core']==producer_reports['core']['compiler']
assert built['compilers']['views']==producer_reports['views']['compiler']
assert built['compilers']['disjoint']==producer_reports['disjoint']['compiler']
assert (built['native_object_count'],built['preserved_original_objects'],built['new_caller_count'],
    built['ordinary_export_count'],built['preserved_original_exports'])==(3,2,1,4,2)
assert (built['component_empty_PATH_compiles'],built['reference_empty_PATH_compiles'],
    built['total_subject_object_compiles'],built['original_native_gate_calls_with_subject_inputs'])==(6,4,10,3)
assert built['reference_compile_breakdown']==dict(e820=2,reservation=2)
assert built['reference_gate_breakdown']==dict(e820=1,reservation=1,combined=1)
assert set(built['original_provider_references'])=={'e820','reservation'}
references={}
for role in ('e820','reservation'):
    row=built['original_provider_references'][role]
    reference=native.verify_provider_reference(json.loads(Path(row['report']['path']).read_bytes()))
    assert reference['role']==role and reference['object']==row['object']
    assert (reference['native_object_count'],reference['ordinary_export_count'],
        reference['total_subject_object_compiles'],reference['original_native_gate_calls_with_subject_inputs'])==(1,1,2,1)
    assert row['complete_original_object_sha256']==built[role]['object_sha256']==reference['object']['object_sha256']
    assert Path(built[role]['path']).read_bytes()==Path(reference['object']['path']).read_bytes()
    assert reference['binding']==native.provider_source_binding(role)
    assert reference['binding']['only_header_export_and_first_definition_adapted'] is True
    assert reference['binding']['inverse_complete_original_source_equal'] is True
    assert reference['binding']['complete_original_function_inventory_preserved'] is True
    assert reference['binding']['reference_native_pin']=='PENDING_REPRODUCTION'
    assert reference['subject_library_loaded'] is False and reference['subject_entry_calls']==0
    assert row['report']==native.identity(row['report']['path'])
    references[role]=row
assert all(built[name]['empty_PATH_identical_compiles']==2 for name in native.LINK_ORDER)
counts=built['count_inventory'];assert counts==native.count_inventory(built)
assert (counts['total_fresh_objects'],counts['total_subject_object_compiles'],
    counts['original_native_gate_calls_with_subject_inputs'])==(5,10,3)
assert [row['label'] for row in counts['graphs']]==['e820','reservation','combined']
assert [(row['objects'],row['records'],row['relocations']) for row in counts['graphs']]==[(1,1,0),(1,1,0),(3,6,2)]
assert len(counts['compiles'])==len({row['stdout']['path'] for row in counts['compiles']})==10
assert counts['excludes_producer_bootstraps_and_native_gate_own_compilation'] is True
source_binding=built['binding'];contract=source_binding['contract']
assert source_binding['source']['sha256']==native.SOURCE_SHA256=='5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b'
assert source_binding['abi']['sha256']==native.ABI_SHA256=='0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c'
assert source_binding['source']['bytes']==38130
assert len(source_binding['exact_derived_functions'])==8 and len(source_binding['all_function_identities'])==26
assert all(row['complete_forward_and_inverse_equal'] is True for row in source_binding['exact_derived_functions'])
assert source_binding['original_adaptation_function_preserved'] is True
assert source_binding['original_adaptation_function']==dict(bytes=526,
    sha256='b3302ad1fef5908a60b7a7d9d4091241d4341e4cedb5d976346c24907afb52b7',
    git_blob_sha1='b73bc67d7d19f7a1d6c6c18670858ffa2852b03b')
assert (source_binding['complete_boot_snapshot_bytes'],source_binding['complete_record_bytes'])==(16384,24576)
assert source_binding['complete_original_provider_sources_preserved'] is True
assert source_binding['whole_reference_object_comparison_required'] is True
assert source_binding['current_native_hashes_not_fabricated'] is True
assert source_binding['original_provider_native_hashes_pending_reproduction'] is True
assert contract['fixed_interval']==dict(payload_base=6422528,payload_end=7471104,payload_bytes=1048576,
    reservation_base=6418432,reservation_end=7475200,reservation_bytes=1056768,pages=258,guard_bytes_each=4096,
    source_uses_numbers_only=True,physical_payload_is_not_an_argument_or_dereferenced=True,
    ordinary_roots_do_not_include_the_physical_candidate_range=True)
assert contract['provider_packets']['fixed_sibling_capacities']==dict(e820=3096,reservation=1072,reply=16,unused=16)
assert contract['provider_packets']['exact_length_borrow_in_separate_provider_helper'] is True
assert contract['provider_packets']['dynamic_same_parent_sibling_range_claimed'] is False
assert contract['borrow_refactor']['preserved_complete_functions']==22
assert contract['borrow_refactor']['new_compilation_or_subject_execution']==0
assert contract['qualification']['authoring_only']['functions']==26
assert source_binding['planned_counts']==dict(subject_object_compiles=10,original_gate_calls=3,
    reference_object_compiles=4,final_graph_object_compiles=6,objects=3,records=6,relocations=2,exports=4,metadata_bytes=2016)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,6,2,24,0)
assert gate['admitted_object_sha256']==[built[name]['object_sha256'] for name in native.LINK_ORDER]
assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
linked=built['graph']['linked'];binding=built['native_text_binding']
assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0
assert not {'complete_loaded_text_unchanged','ctypes_result_bits','native_observations'}&set(linked)
assert binding['nonoverlapping_whole_texts'] is binding['complete_original_provider_objects_preserved'] is True
assert binding['all_declared_exports_preserved'] is binding['only_declared_rel32_changed'] is True
assert binding['complete_export_count']==4
assert binding['linked_file_bytes_only'] is True and binding['subject_library_loaded'] is False
assert binding['metadata']['record_counts']==[4,1,1] and binding['metadata']['bytes']==2016
assert binding['metadata']['complete_original_sections_concatenated'] is True
assert binding['metadata']['explicit_link_order']==list(native.LINK_ORDER) and binding['metadata']['extra_padding_bytes']==0
bounds=built['stack']
assert (bounds['fixed_stack_bytes'],bounds['minimum_capacity_multiple'],
    bounds['additional_reserve_bytes'],bounds['external_call_return_bytes'])==(65536,3,4096,8)
assert bounds['all_declared_complete_export_graphs_analyzed'] is bounds['standalone_only'] is True
assert bounds['all_declared_export_analyses_attempted'] is bounds['aggregate_rejection_after_all_export_attempts'] is True
assert (bounds['complete_export_count'],bounds['export_analysis_attempts'],bounds['declared_export_count'])==(4,4,4)
assert bounds['analysis_failures']==bounds['policy_failures']=={}
assert bounds['full_image_four_stack_proofs_required'] is bounds['physical_bootstrap_stack_not_proved_here'] is True
assert set(bounds['exports'])==set(native.EXPORTS) and len(bounds['exports'])==4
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
    snapshot=Path('build/default-task-workspace-memory-source-state/inputs')/name
    assert snapshot.read_bytes()==raw
    oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert tree[name][1]=='blob' and tree[name][2]==oid
    source_blobs[name]=dict(git_blob_sha1=oid,bytes=len(raw),sha256=native.sha(raw))
for name,row in preflight['tools'].items():assert native.identity(row['path'])==row
assert all(row==preflight['tools'][name] for name,row in built['tools'].items())
expected_labels=['01-core','02-kernel','03-views','04-subviews','05-disjoint','06-component']
commands=Path('build/default-task-workspace-memory-commands')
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
Path('build/default-task-workspace-memory-source-state/after.txt').write_bytes(clean)
assert clean==b'' and subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==source
roots=['build/core-compiler','build/kernel-compiler','build/link-views-compiler',
    'build/link-subviews-compiler','build/link-disjoint-compiler',
    'build/default-task-workspace-memory-native','build/default-task-workspace-memory-commands',
    'build/default-task-workspace-memory-preflight','build/default-task-workspace-memory-source-state',
    'build/default-task-workspace-memory-environment']
output_files={}
for directory in roots:
    root=Path(directory);assert root.is_dir()
    for path in sorted(root.rglob('*')):
        if path.is_file():output_files[str(path)]=native.identity(path)
assert output_files
for name,row in output_files.items():assert native.identity(Path(name).resolve())==row
out=Path('build/default-task-workspace-memory-ci');out.mkdir()
def write(name,value):
    (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
write('source-git-blobs.json',source_blobs)
write('all-output-files.json',output_files)
receipt=dict(schema='heptakernel.default-task-workspace-memory-compile-ci.v1',status='COMPILED',
    source_commit=source,preflight_report=native.identity('build/default-task-workspace-memory-preflight/report.json'),
    native_report=native.identity('build/default-task-workspace-memory-native/report.json'),
    source_inventory=native.identity(out/'source-git-blobs.json'),
    source_input_count=len(preflight['source_inputs']),ci_input_count=len(preflight['ci_inputs']),
    all_source_files_match_HEAD=True,clean_before_and_after=True,
    unchanged_released_producers=producer_reports,producer_count=5,command_records=command_records,
    native_component_object_compiles=6,independent_provider_object_compiles=4,total_subject_object_compiles=10,
    ordinary_graph=dict(objects=3,records=6,relocations=2,capacity=24,metadata_bytes=2016),
    new_callers=1,complete_original_objects_preserved=2,exports=4,preserved_exports=2,
    native_gate_calls_for_component_graph=1,independent_provider_gate_calls=2,
    original_native_gate_calls_with_subject_inputs=3,native_gate_unchanged=True,
    complete_count_inventory=counts,original_provider_references=references,
    native_gate_loader_preserved=True,whole_job_zero_CDLL_claim=False,
    sealed_link_input_seals=15,complete_native_gate_output_bytes=256,
    gate_report=gate,static_subject_text_binding=binding,static_stack=bounds,
    source_binding=source_binding,exact_derived_helpers=8,complete_caller_functions=26,
    original_adaptation_function=source_binding['original_adaptation_function'],
    fixed_interval=contract['fixed_interval'],complete_boot_snapshot_bytes=16384,complete_record_bytes=24576,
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
    actual_bootstrap_allocations=0,workspace_leases=0,live_commits=0,syscall_completions=0,
    privileged_subject_entries=0,guest_executions=0,
    new_fault_probes=0,new_protected_memory_probes=0,modified_subject_machine_code_executions=0,
    subject_count_scope='workspace caller and both complete original E820/reservation exports; producer qualification and original gate excluded',
    ordinary_data_admission_behavior_qualified=False,runtime_qualified=False,full_linux_acceptance='HOLD')
write('report.json',receipt)
assert json.loads((out/'report.json').read_bytes())==receipt
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MEMORY_COMPILE_RECEIPT_BEGIN')
print(json.dumps(receipt,sort_keys=True))
print('HEPTAKERNEL_DEFAULT_TASK_WORKSPACE_MEMORY_COMPILE_RECEIPT_END')
PYCODE
