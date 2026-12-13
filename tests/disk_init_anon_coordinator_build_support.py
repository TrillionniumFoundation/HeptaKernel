# SPDX-License-Identifier: GPL-2.0-only
"""Bind the native anonymous owner without executing privileged host paths.

The ordinary provider graphs retain their original native admissions. Contract
three binds the exact VM caller and two narrowly declared privileged terminals;
this file does not claim an ordinary or general mixed-profile native gate.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous coordinator binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import bootstrap_hia_vm_views as vm_compiler
import vm_views_contract as vm_contract
import disk_init_resource_layout as resource_layout
import disk_init_pmm_build_support as pmm_support
import disk_init_anon_model_build_support as model_support
import disk_init_anon_ownership_build_support as ownership_support
import disk_init_anon_privileged_build_support as privileged_support
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

SOURCE = ROOT/'src/disk_init_anon_coordinator.hepta'
ABI = ROOT/'compatibility/disk-init-anon-coordinator-abi.json'
EXPORTS = dict(init='native_disk_init_anon_init', syscall='native_disk_init_anon_syscall')
IMPORTS = {
    'native_disk_init_anon_ownership': ([6,6,6], 1, 10, 2),
    'native_disk_init_pmm_pages': ([6,7,7], 3, 14, 1),
    'native_disk_init_anon_map': ([6,7,7], 3, 14, 2),
    'native_disk_init_anon_shadow': ([6,7,7], 3, 14, 2),
    'native_disk_init_anon_publish': ([6,7,6], 1, 30, 2),
    'native_disk_init_anon_zero': ([6,6,6], 1, 30, 1),
}
EXPORT_SIGNATURES = {name:([6,6,7],1,30,0) for name in EXPORTS.values()}
REGIONS = dict(configuration=[0,256], publication=[256,128], admission_request=[384,64],
    map_reply=[448,32], allocator_request=[480,32], allocator_reply=[512,24],
    publish_request=[544,128], zero_request=[672,64], shadow_reply=[736,16],
    official_metadata=[4096,4096], official_book=[8192,544], transition_request=[9280,544],
    staged_metadata=[12288,4096], staged_book=[16384,544], previous_metadata=[20480,4096],
    shadow_request=[24576,5216], table_a=[32768,4096], table_b=[36864,4096])
RENAMES = dict(um_invoke='ac_pmm_exact', um_read='ac_read', um_write='ac_write',
    um_work_read='ac_work_read', um_empty='ac_empty', um_copy='ac_copy')
ZERO_TERMINAL = {'root_bytes': [64, 4096, 4096], 'request_logical_used_offset': 32, 'logical_used_minimum': 105, 'logical_used_capacity': 4096, 'before_and_after_view_capacity': 4096, 'logical_used_is_not_view_extent': True, 'capacity_tails_are_not_logical_metadata': True}
CAPACITY_ADAPTATION = {'prior_source_sha256': 'd3f77d7a18c1dc2097fce05aa1f7e6d17c9b873b72d03cd0036828e9c9fc70ec', 'function': 'ac_zero_exact', 'instruction': 'ac_zero_exact__v9', 'before': 'int.cast(n) {"mode":"wrap"}', 'after': 'const() {"value":4096}', 'both_metadata_subviews_share_capacity_constant': True, 'all_other_transaction_source_bytes_unchanged': True}
LINEAGE_SHA256 = '5ad41f8733baa66b5d15c734dfbeff1a6f56f463dcdee62de13cbeb8ead3a476'
MPROTECT_POLICY = {'all_owned_pages_require_nx': True, 'allocation_calls': 0, 'allowed_present_write_pairs': [0, 1, 3], 'free_and_live_counts_unchanged': True, 'free_calls': 0, 'hardware_ad_history_preserved': True, 'nonpresent_ad_is_preserved_history_not_new_hardware_update': True, 'number': 10, 'official_metadata_capacity_unchanged': True, 'operation_by_protection': {'0': 5, '1': 3, '2': 4, '3': 4}, 'partial_error': -12, 'partial_error_is_committed_transaction': True, 'partial_error_requires_positive_prefix': True, 'physical_contents_unchanged': True, 'physical_owners_unchanged': True, 'pmm_count_queries': 2, 'preservation_comparison_bytes': 4640, 'preservation_skipped_relative_range': [4112, 4120], 'protection_values': [0, 1, 2, 3], 'same_permissions_still_advance_generation': True, 'shadow_count_equals_protected_prefix': True, 'supported_empty_request_uses_planner_alignment_then_zero_length_order': True, 'unsupported_protection_rejected_before_planner': True, 'unused_flags_fd_offset_ignored': True, 'zero_calls': 0, 'zero_count_has_no_publication': True}
PARTIAL_PROTECT_ERROR = {'active_table_toggles': True, 'all_physical_owners_unchanged': True, 'bounded_prefix_only': True, 'generation_advances_once': True, 'initial_six_frames_retained': True, 'linux_result': -12, 'metadata4096_unchanged': True, 'minimum_published_pages': 1, 'original_errno_published': True, 'physical_contents_unchanged': True, 'publisher_refusal_is_early_refusal_with_result_minus5': True, 'syscall_number': 10}
identity, sha, write_json = model_support.identity, model_support.sha, model_support.write_json


def source_paths():
    paths = {SOURCE, ABI, Path(__file__).resolve(), ROOT/'src/disk_init_user_memory_claim.hepta',
             Path(vm_contract.__file__).resolve(), vm_compiler.LOCK}
    paths.update(vm_compiler.input_paths())
    paths.update(resource_layout.source_paths())
    for component in (pmm_support, model_support, ownership_support, privileged_support):
        paths.update(component.source_paths())
    return sorted(paths)


def _function(raw, name):
    rows = re.findall(rb'^fn '+re.escape(name.encode())+rb'\(.*?^end\n',raw,re.M|re.S)
    assert len(rows) == 1, name
    return rows[0]


def source_lineage(source, lineage):
    """Bind all current functions to the explicit published predecessor/diff."""
    arena_adaptation = resource_layout.adaptation_binding('src/disk_init_anon_coordinator.hepta')
    source = resource_layout.restore_source('src/disk_init_anon_coordinator.hepta', source)
    assert sha(json.dumps(lineage,sort_keys=True,separators=(',',':')).encode()) == LINEAGE_SHA256
    assert lineage['schema'] == 'heptakernel.disk-init-anon-coordinator-source-lineage.v1'
    assert lineage['baseline_commit'] == '2aabe53fd0878abe0168f89abcfe1d18ad98bdfc'
    assert lineage['baseline_source_sha256'] == '06f5fe3f46b3d417631e869d0cb145809fbaf985c54d8a93fbd4dbdc584e368d'
    assert lineage['baseline_abi_sha256'] == '81d9b5018f784aeb4dcd7a1f448ced45c18d645a90ec070a696a9aab1513dd3c'
    assert lineage['historical_capacity_adaptation'] == CAPACITY_ADAPTATION
    assert lineage['historical_capacity_adaptation_applies_to'] == 'published baseline only'
    assert lineage['full4096_zero_helper_retained_byte_for_byte']
    names = [x.decode() for x in re.findall(rb'^fn ([A-Za-z0-9_]+)\(',source,re.M)]
    assert names == lineage['current_function_order'] and len(names) == len(set(names)) == 35
    bodies = {name:_function(source,name) for name in names}
    header = source.split(b'fn ',1)[0]
    assert header + b''.join(bodies.values()) == source
    assert sha(header) == lineage['source_header_sha256']
    baseline = lineage['baseline_function_sha256']
    changed = lineage['changed_functions']; added = lineage['added_functions']
    assert set(changed) == {'native_disk_init_anon_syscall','ac_state','ac_table_matches','ac_transition_exact'}
    assert set(added) == {'ac_protect_preserved'} and len(baseline) == 34
    assert set(names) == set(baseline) | set(added)
    retained = {name:digest for name,digest in baseline.items() if name not in changed}
    assert len(retained) == 30 and retained == lineage['retained_function_sha256']
    for name,digest in retained.items(): assert sha(bodies[name]) == digest
    for name,row in changed.items():
        assert row['before'] == baseline[name] and sha(bodies[name]) == row['after']
    for name,digest in added.items(): assert sha(bodies[name]) == digest
    capacity = b'  ac_zero_exact__v9:usize = const() {"value":4096}\n'
    assert source.count(capacity) == 1 and capacity in bodies['ac_zero_exact']
    assert sha(bodies['ac_zero_exact']) == baseline['ac_zero_exact']
    return dict(baseline_commit=lineage['baseline_commit'],baseline_source_sha256=lineage['baseline_source_sha256'],
        approved_diff_sha256=lineage['approved_diff_sha256'],lineage_sha256=LINEAGE_SHA256,
        changed_functions=sorted(changed),added_functions=sorted(added),retained_functions=30,
        complete_function_and_header_coverage=True,all_retained_function_bytes_bound=True,
        original_capacity_proof_retained_in_published_baseline=True,full4096_zero_helper_retained=True,
        resource_layout_adaptation=arena_adaptation,source_lineage_checked_before_declared_layout_literals=True)


def binding():
    abi = json.loads(ABI.read_bytes()); source = SOURCE.read_bytes()
    assert abi['schema'] == 'heptakernel.disk-init-anon-coordinator-abi.v2'
    assert abi['profile'] == vm_contract.PROFILE
    assert abi['source'] == str(SOURCE.relative_to(ROOT)) and abi['source_sha256'] == sha(source)
    assert abi['exports'] == EXPORTS
    assert abi['arguments'] == ['pool:readbuf','claim:readbuf','context:mutbuf']
    assert abi['root_bytes'] == [12288,12288,40960]
    assert abi['result'] == 'u64' and abi['effect_mask'] == 30 and abi['scalar_register_words'] == 6
    assert abi['zero_terminal'] == ZERO_TERMINAL
    lineage = source_lineage(source,abi['source_lineage'])
    assert abi['mprotect'] == MPROTECT_POLICY
    assert abi['committed_partial_protect_error'] == PARTIAL_PROTECT_ERROR
    assert abi['effects'] == ['privilege','read','write','trap']
    assert source.startswith(b'hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n'
        b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall)\n')
    assert b'x86.' not in source
    metadata = abi['metadata']
    assert (metadata['section'], metadata['magic'], metadata['contract'], metadata['record_bytes'],
            metadata['records'], metadata['external_calls']) == ('.hia.vabi','HIAVMW01',3,320,8,10)
    for group, expected in [('imports',IMPORTS),('exports',EXPORT_SIGNATURES)]:
        assert metadata[group] == {name:dict(parameters=v[0],result=v[1],effects=v[2],call_sites=v[3])
                                   for name,v in expected.items()}
    for name, spec in IMPORTS.items():
        assert source.count(('"function":"'+name+'"').encode()) == spec[3]
    assert abi['context'] == dict(bytes=40960, alignment=4096, regions=REGIONS,
        owner_views=dict(official=[4096,4640],staged=[12288,4640]),
        untouched_ranges=[[536,544],[752,4096],[8736,9280],[9824,12288],[16928,20480],[29792,32768]])
    config = abi['configuration']; state = abi['publication']
    assert (config['bytes'],config['words'],config['magic_ascii'],config['version']) == (256,32,'HKVMC001',1)
    assert config['fields'] == ('magic version kernel_start kernel_end pml4 pdpt kernel_pd user_pd '
        'context_base context_bytes table_a table_b virtual_window window_pages pool_low pool_high '
        'pool_root pool_bytes claim_root claim_bytes metadata_bytes book_bytes page_bytes reserved[9]').split()
    assert config['fixed_words'] == {str(k):v for k,v in [(0,int.from_bytes(b'HKVMC001','little')),
        (8,1),(16,0x100000),(72,40960),(96,0x40200000),(104,64),(112,0xc01000),(120,0x4000000),
        (136,12288),(152,12288),(160,4096),(168,544),(176,4096),*[(i,0) for i in range(184,256,8)]]}
    assert config['literal_image_limit'] == 0x5df000 and config['immutable']
    assert config['declared_roots_disjoint_inside_image'] and config['actual_pointer_identity_bound_by_caller_and_terminal']
    assert (state['bytes'],state['words'],state['magic_ascii'],state['version']) == (128,16,'HKVMR001',1)
    assert state['fields'] == ('magic version generation active_index used_metadata_bytes arena_count '
        'live_pages free_pages last_linux_result last_kind last_first last_pages published_transitions '
        'reserved0 reserved1 reserved2').split()
    assert (state['initial_generation'],state['initial_active_index'],state['initial_live_pages']) == (1,0,0)
    assert all(state[key] for key in ('initial_last_fields_zero','free_pages_equals_claim_free_minus_live',
        'active_index_equals_transitions_modulo_two','published_transitions_equals_generation_minus_one',
        'reserved_zero','magic_written_last','committed_transaction_only','generation_wrap_refused'))
    assert not state['nonnegative_linux_result_required']
    assert state['committed_errno_values'] == [-12] and state['committed_errno_syscall_numbers'] == [10]
    assert state['last_kind_values'] == [9,10,11]
    assert abi['request'] == dict(bytes=64,offset=384,fields=('operation0 normalized_syscall_number '
        'address length protection flags fd offset').split())
    assert abi['syscalls']['virtual_window'] == [0x40200000,0x40240000]
    assert (abi['syscalls']['mmap_number'],abi['syscalls']['munmap_number'],abi['syscalls']['mmap_protection'],
            abi['syscalls']['mmap_flags']) == (9,11,3,34)
    assert abi['syscalls']['mprotect_number'] == 10 and abi['syscalls']['mprotect_protection_values'] == [0,1,2,3]
    assert abi['syscalls']['empty_supported_protect_returns_zero_without_publication']
    assert abi['syscalls']['partial_mprotect_prefix_retained_on_enomem']
    assert abi['syscalls']['errno'] == dict(invalid_shape_or_request=22,internal_ownership_or_primitive_failure=5,
        unsupported_policy=95,unsupported_number=38,generation_overflow=75,insufficient_window_or_frames=12)
    assert abi['init']['errno'] == dict(invalid_roots_or_configuration=22,busy_state_or_book=16,
                                      ownership_or_primitive_failure=5)
    assert abi['original_pool_and_claim_unchanged'] and abi['original_claim_metadata_offset'] == 320
    assert all(abi['early_refusal'].values())
    assert abi['scope']['mprotect'] and abi['scope']['mprotect_nonexecutable_only']
    assert not abi['scope']['mprotect_executable']
    assert not any(abi['scope'][key] for key in ('standalone_contract_qualifies_default_runtime',
        'privileged_host_execution','full_dynamic_vm','brk','fork','scheduler','smp',
        'mixed_profile_native_gate'))
    assert abi['full_linux_acceptance'] == 'HOLD'
    original = (ROOT/'src/disk_init_user_memory_claim.hepta').read_bytes(); retained=[]
    for old,new in RENAMES.items():
        body = _function(original,old); adapted=body
        for a,b in RENAMES.items(): adapted=adapted.replace(a.encode(),b.encode())
        assert _function(source,new) == adapted
        retained.append(dict(source='src/disk_init_user_memory_claim.hepta',source_sha256=sha(original),
            original_function=old,function=new,original_function_sha256=sha(body),
            adapted_function_sha256=sha(adapted),adaptation='private function and local call names only'))
    assert abi['retained_helpers'] == retained
    for name in ('ac_initial_commit','ac_commit'):
        commit = _function(source,name)
        assert b'branch ' not in commit and b'native_disk_init_' not in commit
    return dict(abi=identity(ABI),source=identity(SOURCE),contract=abi,retained_helpers=retained,
                qualified_source_lineage=lineage,
                publication_success_continuations_have_only_bounded_local_commits=True)


def compile_source(output, compiler, source, *, imports=IMPORTS, exports=EXPORT_SIGNATURES,
                   name='coordinator'):
    """Compile and inspect an explicitly authored VM source/signature contract.

    A later frame composition may supply its additional ordinary signatures.
    The locked native compiler still admits only its two exact privileged names.
    This function executes the compiler, never the resulting entrypoints.
    """
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve(); source=bytes(source)
    source_path=output/(name+'.hepta'); source_path.write_bytes(source); runs=[]
    for index in range(2):
        run=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=60)
        (output/f'compile-{index}.stdout').write_bytes(run.stdout)
        (output/f'compile-{index}.stderr').write_bytes(run.stderr)
        assert run.returncode==0 and run.stdout.startswith(b'\x7fELF'),(run.returncode,run.stderr)
        runs.append(run.stdout)
    assert runs[0]==runs[1]
    path=output/(name+'.o'); path.write_bytes(runs[0])
    contract=vm_contract.inspect_object(runs[0],imports=imports,exports=exports)
    return dict(path=str(path),object_sha256=sha(runs[0]),source=identity(source_path),
        source_sha256=sha(source),compiler=identity(compiler),
        empty_PATH_identical_compiles=2,contract=contract,text_bytes=contract['text_bytes'],
        actual_privileged_executions=0)


def linked_object_bindings(payloads, linked):
    """Compare complete text of ordinary, VM and fixed scalar terminal objects."""
    final=elf(Path(linked).read_bytes()); text=final['sections']['.text']; bindings=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    for raw in payloads:
        original=elf(raw)
        exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==1}
        assert exports
        bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
        assert len(bases)==1; base=bases.pop()
        expected=bytearray(original['sections']['.text']['data']); changes=[]
        relocation=original['sections'].get('.rela.text',dict(size=0,data=b''))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(expected)
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            name=original['records'][info>>32]['name']; target=final['symbols'][name]['value']
            displacement=target+addend-(base+offset)
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            changes.append(dict(offset=offset,target=name,displacement=displacement))
        start=base-text['address']; assert start>=0
        assert text['data'][start:start+len(expected)]==expected
        bindings.append(dict(object_sha256=sha(raw),text_bytes=len(expected),
            original_text_sha256=sha(original['sections']['.text']['data']),
            linked_text_sha256=sha(bytes(expected)),base=base,
            only_declared_rel32_calls_changed=True,relocations=changes))
    return bindings


def _kernel_context(original):
    return dict(compiler_identities=dict(kernel=original['compiler_identities']['kernel']),
        toolchains=dict(kernel=original['toolchains']['kernel']),
        tools={key:original['tools'][key] for key in ('ld','nm','objcopy')})


def build(output, args, original, *, base_pmm, models=None, ownership=None, privileged=None):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-anon-coordinator-build.v2',status='COMPILING',
        output=str(output),exports=EXPORTS,runtime_qualified=False,actual_privileged_executions=0,
        unified_mixed_profile_native_gate=False,full_linux_acceptance='HOLD')
    try:
        report['binding']=binding()
        report['source_inputs']={str(path):identity(path) for path in source_paths()}
        report['kernel_build_context']=_kernel_context(original)
        pmm_support.verify(base_pmm); report['base_pmm']=base_pmm
        compiler_dir=Path(args.vm_views_compiler_dir).resolve()
        report['compiler_qualification']=vm_compiler.validate_compiler(compiler_dir)
        compiler=compiler_dir/'compiler-rebuilt-2'; report['compiler']=identity(compiler)
        report['tools']={key:original['tools'][key] for key in ('ld','nm','objcopy')}
        for item in report['tools'].values(): assert identity(item['path'])==item
        models=model_support.build(output/'models',args) if models is None else models
        ownership=ownership_support.build(output/'ownership',args) if ownership is None else ownership
        privileged=privileged_support.build(output/'privileged',args,original) if privileged is None else privileged
        model_support.verify(models); ownership_support.verify(ownership); privileged_support.verify(privileged,original)
        report.update(models=models,ownership=ownership,privileged=privileged)
        row=compile_source(output/'coordinator',compiler,SOURCE.read_bytes()); report['coordinator']=row
        paths=[*models['graph']['object_paths'],*ownership['graph']['object_paths'],
               *privileged['object_paths'],row['path']]
        hashes=[*models['graph']['object_sha256'],*ownership['graph']['object_sha256'],
                *privileged['object_sha256'],row['object_sha256']]
        assert len(paths)==len(hashes)==6
        report.update(object_paths=paths,object_sha256=hashes,new_object_count=6)
        ordinary=[*base_pmm['graph']['object_paths'],*models['graph']['object_paths'],
                  *ownership['graph']['object_paths']]
        records=[record for path in ordinary for record in abi_records(Path(path))]
        names=[record['name'] for record in records if record['kind']==2]
        assert len(names)==len(set(names))
        report['ordinary_import_bindings']=vm_contract.bind_ordinary_providers(row['contract'],records)
        report['independent_ordinary_graph_sizes']=[3,2,1]
        all_paths=[*base_pmm['graph']['object_paths'],*paths]
        all_hashes=[*base_pmm['graph']['object_sha256'],*hashes]
        linked=output/'real-privileged-component.so'
        with sealed_objects(all_paths,all_hashes) as snapshot:
            command=[report['tools']['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                     '-z','noexecstack','-o',str(linked),*map(str,snapshot['paths'])]
            result=subprocess.run(command,capture_output=True,timeout=60,pass_fds=snapshot['descriptors'])
            (output/'link.stdout').write_bytes(result.stdout); (output/'link.stderr').write_bytes(result.stderr)
            assert result.returncode==0,result.stderr
            native=linked_object_bindings(snapshot['payloads'],linked)
            vm_binding=vm_contract.linked_binding(snapshot['payloads'][-1],linked,
                imports=IMPORTS,exports=EXPORT_SIGNATURES)
            verify_originals(all_paths,snapshot['payloads'])
            report['linked']=dict(artifact=identity(linked),object_paths=all_paths,
                object_sha256=all_hashes,bindings=native,vm_binding=vm_binding,
                linux_memfd_seals=snapshot['seals'],immutable_inputs_read_back=True,
                complete_text_bound=True,actual_privileged_executions=0)
        for name,item in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT); target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(name).read_bytes(); assert sha(data)==item['sha256']; target.write_bytes(data)
        report['artifacts']={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
        verify(report)
        report.update(status='COMPILED',every_source_and_tool_reread=True,
                      complete_native_text_bound=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error)); raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify(built, original=None, base_pmm=None):
    assert built['schema']=='heptakernel.disk-init-anon-coordinator-build.v2'
    assert built['status'] in ('COMPILING','COMPILED') and built['binding']==binding()
    assert built['exports']==EXPORTS and built['new_object_count']==6
    if original is not None: assert _kernel_context(original)==built['kernel_build_context']
    if base_pmm is not None: assert base_pmm==built['base_pmm']
    original=built['kernel_build_context']; base_pmm=built['base_pmm']
    pmm_support.verify(base_pmm); model_support.verify(built['models'])
    ownership_support.verify(built['ownership']); privileged_support.verify(built['privileged'],original)
    assert identity(built['compiler']['path'])==built['compiler']
    assert vm_compiler.validate_compiler(Path(built['compiler']['path']).parent)==built['compiler_qualification']
    assert set(built['source_inputs'])==set(map(str,source_paths()))
    output=Path(built['output'])
    for name,item in built['source_inputs'].items():
        assert identity(name)==item
        assert sha((output/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==item['sha256']
    for key,item in built['tools'].items():
        assert item==original['tools'][key] and identity(item['path'])==item
    row=built['coordinator']; raw=Path(row['path']).read_bytes()
    assert row['source_sha256']==sha(SOURCE.read_bytes())
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['compiler']==built['compiler'] and row['object_sha256']==sha(raw)
    assert row['empty_PATH_identical_compiles']==2 and row['actual_privileged_executions']==0
    assert row['contract']==vm_contract.inspect_object(raw,imports=IMPORTS,exports=EXPORT_SIGNATURES)
    assert row['text_bytes']==row['contract']['text_bytes']
    for index in range(2):
        assert (Path(row['path']).parent/f'compile-{index}.stdout').read_bytes()==raw
    paths=[*built['models']['graph']['object_paths'],*built['ownership']['graph']['object_paths'],
           *built['privileged']['object_paths'],row['path']]
    hashes=[*built['models']['graph']['object_sha256'],*built['ownership']['graph']['object_sha256'],
            *built['privileged']['object_sha256'],row['object_sha256']]
    assert built['object_paths']==paths and built['object_sha256']==hashes
    ordinary=[*base_pmm['graph']['object_paths'],*built['models']['graph']['object_paths'],
              *built['ownership']['graph']['object_paths']]
    records=[record for path in ordinary for record in abi_records(Path(path))]
    assert built['ordinary_import_bindings']==vm_contract.bind_ordinary_providers(row['contract'],records)
    assert built['independent_ordinary_graph_sizes']==[3,2,1]
    linked=built['linked']; all_paths=[*base_pmm['graph']['object_paths'],*paths]
    all_hashes=[*base_pmm['graph']['object_sha256'],*hashes]
    assert linked['object_paths']==all_paths and linked['object_sha256']==all_hashes
    assert identity(linked['artifact']['path'])==linked['artifact']
    with sealed_objects(all_paths,all_hashes) as snapshot:
        assert linked['linux_memfd_seals']==snapshot['seals'] and linked['immutable_inputs_read_back']
        assert linked['bindings']==linked_object_bindings(snapshot['payloads'],linked['artifact']['path'])
        assert linked['vm_binding']==vm_contract.linked_binding(snapshot['payloads'][-1],
            linked['artifact']['path'],imports=IMPORTS,exports=EXPORT_SIGNATURES)
        verify_originals(all_paths,snapshot['payloads'])
    assert linked['complete_text_bound'] and linked['actual_privileged_executions']==0
    for name,item in built['artifacts'].items():
        assert Path(item['path'])==output/name and identity(item['path'])==item
    assert built['actual_privileged_executions']==0 and not built['runtime_qualified']
    assert not built['unified_mixed_profile_native_gate'] and built['full_linux_acceptance']=='HOLD'
    return built


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--disjoint-compiler-dir',type=Path,required=True)
    parser.add_argument('--kernel-compiler-dir',type=Path,required=True)
    parser.add_argument('--vm-views-compiler-dir',type=Path,required=True)
    args=parser.parse_args(); runtime=json.loads(args.runtime_report.read_bytes())
    # Re-admit the unchanged provider graph under the current source closure.
    # Historical reports remain immutable when a new toolchain lock is added.
    base_output=args.output.parent/(args.output.name+'-base-pmm')
    base_pmm=pmm_support.build(base_output,args)
    report=build(args.output,args,runtime['native'],base_pmm=base_pmm)
    print(json.dumps(dict(status=report['status'],output=report['output'],
        object_sha256=report['object_sha256']),sort_keys=True))


if __name__=='__main__':
    main()
