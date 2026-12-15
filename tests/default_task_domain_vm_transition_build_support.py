#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh whole VM-transition references, native admission, and file-only stack proofs."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_domain_vm_request_build_support as request
import disk_init_pmm_build_support as original_pmm
from hia_link_views_support import abi_records
foundation=request.foundation
state,paging,owner=request.state,request.paging,request.owner
original_model=request.original_map
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
views=request.views
disjoint,stack,unified=foundation.disjoint,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_domain_vm_transition.hepta'
ABI=ROOT/'compatibility/default-task-domain-vm-transition-abi.json'
DOC=ROOT/'docs/native-default-task-domain-vm-transition.md'
SCHEMA='heptakernel.default-task-domain-vm-transition-native.v1'
PROVIDER_SCHEMA='heptakernel.default-task-domain-vm-transition-provider-reference.v1'
LINK_SCHEMA='heptakernel.default-task-domain-vm-transition-static-link.v1'
SOURCE_SHA256='05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae'
ABI_SHA256='a86ae3ae9f9f628ea314f0f8b4864897426a686ecac4c7f0c4fa6f6450a4f9fd'
REQUEST_BUILDER_SHA256='c0777908744688406260ea56cfebc6f008748792454f73516143e124effdd541'
REQUEST_SOURCE_SHA256='26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9'
REQUEST_ABI_SHA256='d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a'
STATE_SOURCE_SHA256='087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e'
STATE_ABI_SHA256='ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214'
STATE_BUILDER_SHA256='49c246689599c7ca2521ca03c1ad341934596e3fa1cc38f55da9cd4897445913'
STATE_PACKAGE='63bff1f081bc382377c802db3092269a0fcb4220'
REQUEST_PACKAGE='ff00c42ada2562968566d5d9471f7334d44a0d3b'
CURRENT_DEPENDENCY_PATHS=(
    'src/default_task_domain_vm_state.hepta',
    'compatibility/default-task-domain-vm-state-abi.json',
    'docs/native-default-task-domain-vm-state.md',
    'tests/default_task_domain_vm_state_build_support.py',
    '.github/workflows/native-default-task-domain-vm-state-compile.yml',
    'docs/native-default-task-domain-vm-state-compile.md',
    'src/default_task_domain_vm_request.hepta',
    'compatibility/default-task-domain-vm-request-abi.json',
    'docs/native-default-task-domain-vm-request.md',
    'tests/default_task_domain_vm_request_build_support.py',
    '.github/workflows/native-default-task-domain-vm-request-compile.yml',
    'docs/native-default-task-domain-vm-request-compile.md',
)
PMM_SOURCE_SHA256='d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c'
PMM_ADAPTED_SHA256='92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c'
SHADOW_SOURCE_SHA256='ac27706cba785171bcec24c4f8a2face853f54e29e4c5e014b9bdee8e4f5d9ba'
CALLER_EXPORTS=('native_default_task_domain_vm_transition_prepare','native_default_task_domain_vm_transition_validate')
PAGES_EXPORT='native_disk_init_pmm_pages'
SHADOW_EXPORT='native_disk_init_anon_shadow'
IMPORTS=('native_default_task_domain_vm_request_prepare',PAGES_EXPORT,'native_disk_init_anon_map',
    'native_default_task_domain_owner_check',SHADOW_EXPORT,'native_default_task_domain_vm_state_stage_check')
LINK_ORDER=('caller','request','state','paging','owner','map','pages','shadow')
PROVIDER_ORDERS=(('pages',),('shadow',))
ROLE_EXPORTS={'caller':CALLER_EXPORTS,'request':request.CALLER_EXPORTS,'state':state.CALLER_EXPORTS,
    'paging':paging.CALLER_EXPORTS,'owner':owner.EXPORTS,'map':request.ROLE_EXPORTS['map'],
    'pages':(PAGES_EXPORT,),'shadow':(SHADOW_EXPORT,)}
EXPORTS=tuple(name for role in LINK_ORDER for name in ROLE_EXPORTS[role])
ROLE_SOURCES={'caller':SOURCE,'request':request.SOURCE,'state':state.SOURCE,
    'paging':paging.SOURCE,'owner':owner.SOURCE,'map':request.ROLE_SOURCES['map'],
    'pages':ROOT/'src/pmm_multi_arena.hepta','shadow':original_model.SOURCES['shadow']}
ROLE_COMPILERS={role:('views' if role in ('map','pages','shadow') else 'disjoint') for role in LINK_ORDER}
ROLE_IMPORT_SITES={'caller':[IMPORTS[0],*IMPORTS],'request':list(request.ROLE_IMPORT_SITES['caller']),
    **{role:list(request.ROLE_IMPORT_SITES[role]) for role in ('state','paging','owner','map')},
    'pages':[],'shadow':[]}
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6,7],1,14,6,2,1],
 [IMPORTS[1],1,[6,7,7],3,14,6,1,1],
 [IMPORTS[2],1,[6,7,7],3,14,6,1,1],
 [IMPORTS[3],1,[6,6],1,10,4,1,1],
 [IMPORTS[4],1,[6,7,7],3,14,6,1,1],
 [IMPORTS[5],1,[6,6],1,10,4,1,1]]
ROLE_RECORDS={'caller':RECORDS,'request':request.RECORDS,
    **{role:request.ROLE_RECORDS[role] for role in ('state','paging','owner','map')},
    'pages':[[PAGES_EXPORT,2,[6,7,7],3,14,6,0,1]],
    'shadow':[[SHADOW_EXPORT,2,[6,7,7],3,14,6,0,1]]}
FALSE_SCOPE=('runtime_qualified','hardware_task_provenance_qualified','exclusive_bootstrap_authority_qualified',
    'old_vm_consumers_compatible','transition_is_actual_syscall_return','transition_is_commit_authorization',
    'transition_proves_physical_zero','old_allocate_zero_retain_order_implemented',
    'physical_current_root_verified','resident_fit_proved','full_image_four_stack_proofs_done',
    'subject_library_loaded')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','physical_zero_completions','physical_publications','live_commits',
    'privileged_subject_operations','guest_executions','new_deliberate_faults',
    'new_protected_memory_probes','modified_machine_code_executions')

def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER or roles in PROVIDER_ORDERS,roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    n=([8,26,14,15,8576] if roles==LINK_ORDER else [1,1,0,1,352])
    assert len(roles)==n[0] and len(exports)==len(set(exports))==n[3]
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==n[1]
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==n[2]
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==n[4]
    return dict(roles=roles,exports=exports,objects=n[0],records=n[1],relocations=n[2],export_count=n[3],metadata_bytes=n[4])

def source_paths():
    paths={SOURCE,ABI,DOC,Path(__file__).resolve(),
        *(ROOT/path for path in CURRENT_DEPENDENCY_PATHS),
        ROOT/'src/disk_init_vm_frame.hepta',ROOT/'src/default_task_pool_pair.hepta',
        ROOT/'src/disk_init_anon_zero.hepta',
        *request.source_paths(),*original_pmm.source_paths(),*original_model.source_paths(),
        *views.input_paths(),*stack.source_paths(),*disjoint.input_paths(),*unified.prelink_input_paths()}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def function_bytes(raw,name):
    start=re.search(rb'(?m)^fn '+re.escape(name.encode())+rb'\(',raw)
    assert start is not None,name
    end=raw.find(b'\nfn ',start.start()+1)
    return raw[start.start():len(raw) if end<0 else end].rstrip()

def role_source(role):
    assert role in LINK_ORDER
    return original_pmm.adapted_source('pages') if role=='pages' else ROLE_SOURCES[role].read_bytes()

def source_row(row):
    path=ROOT/row['path'];assert path.resolve().is_relative_to(ROOT) and path.is_file()
    raw=path.read_bytes()
    assert (len(raw),sha(raw))==(row['bytes'],row['sha256']),row['path']
    blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert blob==row['git_blob'],row['path']
    return dict(identity(path),git_blob=blob)

def provider_source_binding(role):
    assert role in ('pages','shadow')
    source=ROLE_SOURCES[role].read_bytes();adapted=role_source(role)
    if role=='pages':
        assert (len(source),sha(source))==(64581,PMM_SOURCE_SHA256)
        header,body=source.split(b'\n',1)
        assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
        definition=b'fn pmm_multi_arena(';public=b'fn '+PAGES_EXPORT.encode()+b'('
        assert body.startswith(definition) and body.count(definition)==1
        assert not re.search(rb'"function"\s*:\s*"pmm_multi_arena"',body)
        expected=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+PAGES_EXPORT.encode()+b')\n'+body.replace(definition,public,1)
        assert adapted==expected and (len(adapted),sha(adapted))==(64639,PMM_ADAPTED_SHA256)
        restored=adapted.split(b'\n',2)[2].replace(public,definition,1)
        assert header+b'\n'+restored==source
        assert len(re.findall(rb'(?m)^fn ',source))==len(re.findall(rb'(?m)^fn ',adapted))==14
        return dict(role=role,source=identity(ROLE_SOURCES[role]),adapter=identity(Path(original_pmm.__file__)),
            compiled_source_bytes=len(adapted),compiled_source_sha256=sha(adapted),export=PAGES_EXPORT,
            only_header_export_and_first_definition_adapted=True,inverse_complete_original_source_equal=True,
            original_provider_functions_preserved=14,subject_library_loaded=False,subject_entry_calls=0)
    binding=original_model.binding()
    assert source==adapted==original_model.adapted_source('shadow')
    assert (len(source),sha(source))==(48940,SHADOW_SOURCE_SHA256)
    assert binding['providers']['shadow']['source_sha256']==SHADOW_SOURCE_SHA256
    assert binding['providers']['shadow']['export']==SHADOW_EXPORT
    assert binding['complete_original_to_new_adaptation_verified'] is True
    return dict(role=role,source=identity(ROLE_SOURCES[role]),adapter=identity(Path(original_model.__file__)),
        compiled_source_bytes=len(adapted),compiled_source_sha256=sha(adapted),export=SHADOW_EXPORT,
        original_model_binding=binding,whole_already_adapted_default_provider_preserved=True,
        subject_library_loaded=False,subject_entry_calls=0)

def map_path_restructuring_binding(raw,c):
    """Restore the whole R2 source before checking its retained PMM contract."""
    r=c['map_path_stack_restructuring']
    assert r['schema']=='heptakernel.default-task-domain-vm-transition-map-path-restructuring.v1'
    assert r['status']=='AUTHORED_UNQUALIFIED'
    assert r['predecessor_package']=='eba8e9d4cf5e5ff10b74ca6ebe5066a29e94ce12'
    assert r['current_source_checkpoint']=='5ffb949cb41a4b6f8d3e46ebb758dc4de36554bf'
    assert r['predecessor_source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=79802,
        sha256='0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64',
        git_blob_sha1='0eeb1b7f1de01774806ee3a047d4b377ed686a2b',
        source_checkpoint='047bd18cbb83b63b5d2c706a46269abbc2dfca14')
    assert r['current_source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=80167,
        sha256=SOURCE_SHA256,git_blob_sha1='21db43bee5a9008a680cc31e96055f4e440c6fce')
    assert r['previous_stack_contracts_scope']==(
        'Reconstruct the complete 0b66028 R2 source before applying its unchanged PMM-path contract; '
        'that contract then reconstructs the complete c14e predecessor. '
        'Current source is separately bound by the map-path transformation.')
    def body_identity(body):
        return dict(bytes=len(body),sha256=sha(body),
            git_blob_sha1=hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body).hexdigest())
    def calls(body):
        return [name.decode() for name in re.findall(rb'\{"function":"(\w+)"\}',body)]
    assert (r['preserved_complete_function_count'],r['changed_complete_function_count'],
        r['added_private_function_count'],r['removed_private_function_count'],r['total_functions'])==(70,1,2,0,73)
    assert r['inserted_after']=='vt_map'
    assert [row['name'] for row in r['changed_complete_functions']]==['vt_map']
    assert [row['name'] for row in r['added_private_functions']]==['vt_map_prepare','vt_map_finish']
    row=r['changed_complete_functions'][0]
    before=row['previous_body'].encode();after=function_bytes(raw,'vt_map')
    assert function_bytes(before,'vt_map')==before
    assert body_identity(before)==row['previous_identity']
    assert body_identity(after)==row['current_identity']
    predecessor=raw;added={}
    for item in r['added_private_functions']:
        name=item['name'];body=function_bytes(raw,name)
        assert body_identity(body)=={k:item[k] for k in ('bytes','sha256','git_blob_sha1')}
        assert predecessor.count(body+b'\n')==1
        predecessor=predecessor.replace(body+b'\n',b'',1);added[name]=body
    assert predecessor.count(after)==1
    predecessor=predecessor.replace(after,before,1)
    assert body_identity(predecessor)=={k:r['predecessor_source'][k] for k in ('bytes','sha256','git_blob_sha1')}
    forward=predecessor.replace(before,after+b'\n'+added['vt_map_prepare']+b'\n'+added['vt_map_finish'],1)
    assert forward==raw and body_identity(raw)=={k:r['current_source'][k] for k in ('bytes','sha256','git_blob_sha1')}
    old_names=[name.decode() for name in re.findall(rb'(?m)^fn (\w+)\(',predecessor)]
    new_names=[name.decode() for name in re.findall(rb'(?m)^fn (\w+)\(',raw)]
    assert len(old_names)==len(set(old_names))==71 and len(new_names)==len(set(new_names))==73
    preserved=[name for name in old_names if name!='vt_map']
    assert [item['name'] for item in r['preserved_complete_functions']]==preserved
    for item in r['preserved_complete_functions']:
        body=function_bytes(raw,item['name'])
        assert body==function_bytes(predecessor,item['name'])
        assert body_identity(body)=={k:item[k] for k in ('bytes','sha256','git_blob_sha1')}
    assert set(new_names)==set(old_names)|set(added)
    start=b'block start(p:mutbuf)\n'
    invocation_start=b'  v20:usize = const() {"value":128128}\n'
    finish_start=b'  v24:u64 = int.cast(v23) {"mode":"wrap"}\n'
    assert before.count(start)==before.count(invocation_start)==before.count(finish_start)==1
    header=before[:before.index(start)+len(start)]
    prefix=before[len(header):before.index(invocation_start)]
    invocation=before[before.index(invocation_start):before.index(finish_start)]
    suffix=before[before.index(finish_start):]
    assert prefix.endswith(b'  _ = loan.end(v18)\n')
    assert invocation.endswith(b'  _ = loan.end(v22)\n') and suffix.endswith(b'\nend')
    expected_prepare=(
        b'fn vt_map_prepare(p:mutbuf) -> (u64) effects(read,write,trap) entry(start)\n'
        b'block start(p:mutbuf)\n'+prefix+b'  ret(v19)\nend')
    expected_finish=(
        b'fn vt_map_finish(p:mutbuf,status:u32) -> (u64) effects(read,write,trap) entry(start)\n'
        b'block start(p:mutbuf,status:u32)\n'+re.sub(rb'\bv23\b',b'status',suffix))
    expected_map=(header+
        b'  prepared:u64 = call(p) {"function":"vt_map_prepare"}\n'+invocation+
        b'  result:u64 = call(p,v23) {"function":"vt_map_finish"}\n  ret(result)\nend')
    assert expected_prepare==added['vt_map_prepare'] and expected_finish==added['vt_map_finish']
    assert expected_map==after and header+prefix+invocation+suffix==before
    fragments=r['exact_original_fragments'];assert len(fragments)==3
    assert [item['name'] for item in fragments]==[
        'map_before_call','original_context_borrow_call_end','map_after_call_with_original_branches_and_end']
    for body,item in zip((prefix,invocation,suffix),fragments,strict=True):
        assert body_identity(body)=={k:item[k] for k in ('bytes','sha256','git_blob_sha1')}
    assert [len(prefix),len(invocation),len(suffix)]==[862,189,1254]
    assert r['finish_parameter_rename']=={'v23':'status'}
    assert r['original_full_call_sequence']==calls(after)==['vt_map_prepare','vt_map_run','vt_map_finish']
    assert r['context_subview_unchanged']==[128128,122880]
    assert r['original_inner_request_reply_book_views_unchanged']==[[9280,544],[448,32],[16384,544]]
    assert function_bytes(raw,'vt_map_run')==function_bytes(predecessor,'vt_map_run')
    assert function_bytes(raw,'vt_transition_exact')==function_bytes(predecessor,'vt_transition_exact')
    assert calls(function_bytes(raw,'vt_map_run'))==['vt_transition_exact']
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[2,1,1,1,1,1]
    assert (r['external_imports'],r['caller_external_call_sites'])==(6,7)
    assert r['import_site_counts']==[2,1,1,1,1,1]
    assert r['complete_graph']==dict(objects=8,abi_records=26,relocations=14,exports=15,metadata_bytes=8576)
    assert r['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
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
        assert r[field] is True
    for field in ('actual_allocate_zero_retain_order_implemented','physical_or_resident_fit_proved',
            'old_native_or_model_qualification_reassigned'):
        assert r[field] is False
    for field in ('actual_new_compiler_runs','actual_new_native_gate_calls','actual_new_subject_entries','actual_new_guest_executions'):
        assert r[field]==0
    assert r['current_measured_complete_export_bounds'] is r['current_object_hashes'] is None
    old_inventory=r['predecessor_authoring_inventory']
    assert tuple(old_inventory[k] for k in ('functions','blocks','calls','external_call_sites','loan_values',
        'definitions','block_parameter_definitions','total_expression_and_block_parameter_definitions',
        'instructions','integer_constants_range_checked_from_exact_lexical_decimals',
        'boolean_constants_checked_from_exact_lexical_values','total_constants_checked_from_exact_lexical_values'))==(
            71,227,312,7,82,1332,459,1791,1644,603,10,613)
    assert old_inventory['all71_functions_reachable_without_recursion'] is True
    inventory=c['qualification']['authoring_text_inventory_only']
    assert tuple(inventory[k] for k in ('functions','blocks','calls','external_call_sites','loan_values',
        'definitions','block_parameter_definitions','total_expression_and_block_parameter_definitions',
        'instructions','integer_constants_range_checked_from_exact_lexical_decimals',
        'boolean_constants_checked_from_exact_lexical_values','total_constants_checked_from_exact_lexical_values'))==(
            73,229,314,7,82,1334,462,1796,1648,603,10,613)
    assert inventory['all73_functions_reachable_without_recursion'] is True
    return predecessor,old_inventory,dict(schema=r['schema'],contract=r,
        current_source=body_identity(raw),predecessor_source=body_identity(predecessor),
        complete_predecessor_reconstructed=True,complete_candidate_reconstructed=True,
        preserved_complete_functions=70,changed_complete_functions=1,added_private_functions=2,
        removed_private_functions=0,total_functions=73,exact_moved_fragments=fragments,
        original_provider_call_sites=7,original_context_borrow_call_end_unchanged=True,
        original_full_u32_and_complete_reply_checks_unchanged=True,
        historical_PMM_contract_checked_against_reconstructed_R2=True,
        fresh_complete_all15_stack_analysis_required=True,measured_new_stack_bounds=None,
        current_source_refactor_grants_execution_credit=False)

def pmm_path_restructuring_binding(raw,c):
    """Reconstruct the exact prior HIA and verify the returned PMM phases."""
    r=c['pmm_path_stack_restructuring']
    assert r['schema']=='heptakernel.default-task-domain-vm-transition-pmm-path-restructuring.v1'
    assert r['status']=='AUTHORED_UNQUALIFIED'
    assert r['predecessor_package']=='a74b2159ebc0827d0a80d7e7b4758e3e4b3f9b13'
    assert r['current_source_checkpoint']=='047bd18cbb83b63b5d2c706a46269abbc2dfca14'
    assert r['predecessor_source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=77776,
        sha256='c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87',
        git_blob_sha1='221e8d4365521f66fc56ba2675d550a42ee8eb5b',
        source_checkpoint='e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287')
    assert r['current_source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=79802,
        sha256='0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64',git_blob_sha1='0eeb1b7f1de01774806ee3a047d4b377ed686a2b')
    assert r['previous_stack_restructuring_and_dependency_sync_scope']==(
        'Historical contracts are checked against the complete reconstructed c14e predecessor; '
        'current raw HIA is checked by this additional exact transformation.')
    def body_identity(body):
        return dict(bytes=len(body),sha256=sha(body),
            git_blob_sha1=hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body).hexdigest())
    def calls(body):
        return [name.decode() for name in re.findall(rb'\{"function":"(\w+)"\}',body)]
    changed=list(CALLER_EXPORTS)+['vt_convert_prefix','vt_step']
    added=['vt_query_before_at','vt_operation_at','vt_operation_result','vt_step_prepare','vt_step_finish']
    assert [row['name'] for row in r['changed_complete_functions']]==changed
    assert [row['name'] for row in r['added_private_functions']]==added
    assert (r['preserved_complete_function_count'],r['changed_complete_function_count'],
        r['added_private_function_count'],r['removed_private_function_count'],r['total_functions'])==(62,4,5,0,71)
    assert r['inserted_before']=='vt_phase_needed'
    predecessor=raw;added_bodies={}
    for row in r['added_private_functions']:
        name=row['name'];body=function_bytes(raw,name)
        assert body_identity(body)=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
        assert predecessor.count(body+b'\n')==1
        predecessor=predecessor.replace(body+b'\n',b'',1)
        added_bodies[name]=body
    previous={};current={}
    for row in r['changed_complete_functions']:
        name=row['name'];before=row['previous_body'].encode();after=function_bytes(raw,name)
        assert function_bytes(before,name)==before
        assert body_identity(before)==row['previous_identity']
        assert body_identity(after)==row['current_identity']
        assert predecessor.count(after)==1
        predecessor=predecessor.replace(after,before,1)
        previous[name]=before;current[name]=after
    assert body_identity(predecessor)=={k:r['predecessor_source'][k] for k in ('bytes','sha256','git_blob_sha1')}
    forward=predecessor
    for name in changed:
        assert forward.count(previous[name])==1
        forward=forward.replace(previous[name],current[name],1)
    anchor=b'fn vt_phase_needed('
    assert forward.count(anchor)==1
    forward=forward.replace(anchor,b''.join(added_bodies[name]+b'\n' for name in added)+anchor,1)
    assert forward==raw and body_identity(raw)=={k:r['current_source'][k] for k in ('bytes','sha256','git_blob_sha1')}
    old_names=[name.decode() for name in re.findall(rb'(?m)^fn (\w+)\(',predecessor)]
    new_names=[name.decode() for name in re.findall(rb'(?m)^fn (\w+)\(',raw)]
    assert len(old_names)==len(set(old_names))==66 and len(new_names)==len(set(new_names))==71
    preserved=[name for name in old_names if name not in changed]
    assert [row['name'] for row in r['preserved_complete_functions']]==preserved
    for row in r['preserved_complete_functions']:
        body=function_bytes(raw,row['name'])
        assert body==function_bytes(predecessor,row['name'])
        assert body_identity(body)=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
    assert set(new_names)==set(old_names)|set(added)
    for name,root,base,prior,number in (
            (CALLER_EXPORTS[0],'b3','v4','v10','v11'),
            (CALLER_EXPORTS[1],'b5','v6','v12','v13')):
        old_line=('  '+number+':u64 = call('+root+','+base+','+prior+') {"function":"vt_map_at"}').encode()
        new_lines=(
            '  phase_query:u64 = call('+root+','+base+','+prior+') {"function":"vt_query_before_at"}\n'
            '  phase_operation:u64 = call('+root+','+base+',phase_query) {"function":"vt_operation_at"}\n'
            '  '+number+':u64 = call('+root+','+base+',phase_operation) {"function":"vt_map_at"}').encode()
        assert previous[name].count(old_line)==1
        assert previous[name].replace(old_line,new_lines,1)==current[name]
    prefix=previous['vt_convert_prefix']
    prefix_cut=b'  v26:u64 = call(b24) {"function":"vt_query_before"}\n'
    error_start=b'block bad()\n'
    expected_prefix=(prefix[:prefix.index(prefix_cut)]+
        b'  prefix_success:u64 = const() {"value":0}\n  ret(prefix_success)\n'+
        prefix[prefix.index(error_start):prefix.index(b'block refused(')]+b'end')
    assert expected_prefix==current['vt_convert_prefix']
    result_fragment=prefix[prefix.index(b'block result('):prefix.index(error_start)]
    refusal_fragment=prefix[prefix.index(b'block refused('):]
    expected_result=(
        b'fn vt_operation_result(p:mutbuf,status:u64) -> (u64) effects(read,trap) entry(start)\n'
        b'block start(p:mutbuf,status:u64)\n'
        b'  v0:u64 = const() {"value":0}\n'
        b'  v1:bool = compare.eq(status,v0)\n'
        b'  branch v1 result(p) refused(status)\n'+result_fragment+refusal_fragment)
    assert expected_result==added_bodies['vt_operation_result']
    old_step=previous['vt_step'];new_step=current['vt_step']
    pre_start=b'  v6:usize = const() {"value":12288}\n'
    invoke=b'  v29:u32 = call(b2,b3) {"function":"vt_pmm_invoke"}\n'
    post_start=b'  v30:u64 = call(b2,b3) {"function":"vt_record_after"}\n'
    before=old_step[old_step.index(pre_start):old_step.index(invoke)]
    after=old_step[old_step.index(post_start):old_step.rindex(b'\nend')]
    expected_prepare=(
        b'fn vt_step_prepare(b2:mutbuf,b3:mutbuf,b4:u64,b5:u64) -> (u64) effects(read,write,trap) entry(start)\n'
        b'block start(b2:mutbuf,b3:mutbuf,b4:u64,b5:u64)\n'+before+
        b'  prepared:u64 = const() {"value":0}\n  ret(prepared)\nend')
    expected_finish=(
        b'fn vt_step_finish(b2:mutbuf,b3:mutbuf,b4:u64,v29:u32) -> (u64) effects(read,write,trap) entry(start)\n'
        b'block start(b2:mutbuf,b3:mutbuf,b4:u64,v29:u32)\n'+after+b'\nend')
    assert expected_prepare==added_bodies['vt_step_prepare'] and expected_finish==added_bodies['vt_step_finish']
    expected_step=(old_step[:old_step.index(pre_start)]+
        b'  prepared:u64 = call(b2,b3,b4,b5) {"function":"vt_step_prepare"}\n'+invoke+
        b'  finished:u64 = call(b2,b3,b4,v29) {"function":"vt_step_finish"}\n  ret(finished)\n'+
        old_step[old_step.index(error_start):])
    assert expected_step==new_step
    assert r['split_PMM_step']['call_order']==calls(new_step)==['vt_step_prepare','vt_pmm_invoke','vt_step_finish']
    fragments=r['exact_original_fragments']
    assert len(fragments)==2
    for body,row in zip((before,after),fragments,strict=True):
        assert body_identity(body)=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
    assert r['split_PMM_step']['before_fragment']==fragments[0]
    assert r['split_PMM_step']['after_fragment']==fragments[1]
    assert [len(before),len(after)]==[966,1664]
    common=[IMPORTS[0],'vt_convert_at','vt_query_before_at','vt_operation_at','vt_map_at',
        'vt_reconcile_at','vt_query_after_at','vt_shadow_at','vt_stage_at']
    phase=r['returned_count_and_operation_phases']
    expected_phases=[
        ['vt_prepare_shape','vt_clear_at',*common,'vt_finalize_at'],
        ['vt_validate_admission','vt_clear_at',*common,'vt_validate_finalize']]
    for kind,name,expected in zip(('prepare','validate'),CALLER_EXPORTS,expected_phases,strict=True):
        assert phase[kind]==calls(current[name])==expected
    assert phase['whole_work_bytes']==524288 and phase['bases']==dict(prepare=0,validate=524288)
    assert calls(added_bodies['vt_query_before_at'])==['vt_phase_needed','vt_query_before']
    assert calls(added_bodies['vt_operation_at'])==['vt_phase_needed','vt_operation','vt_operation_result']
    for name in ('vt_query_before_at','vt_operation_at'):
        body=added_bodies[name]
        assert b'  branch v0 run(root,base) skipped(status)\n' in body
        assert b'  v3:usize = const() {"value":524288}\n' in body
        assert b'  v4:mutbuf = borrow.mut_range(b1,b2,v3)\n' in body
        assert body.count(b'loan.end(v4)')==1
    assert (r['retained_exact_derived_functions'],r['retained_complete_provider_objects'],
        r['external_imports'],r['caller_external_call_sites'])==(12,7,6,7)
    assert r['import_site_counts']==[2,1,1,1,1,1]
    assert r['complete_graph']==dict(objects=8,abi_records=26,relocations=14,exports=15,metadata_bytes=8576)
    assert r['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
    for field in ('complete_predecessor_reconstruction_required','complete_candidate_reconstruction_required',
            'original_provider_sources_and_current_dependency_files_unchanged',
            'shape_and_validate_preflight_still_before_any_write',
            'request_borrow_call_and_loan_end_sequences_unchanged',
            'request_failure_still_skips_copy_and_observation',
            'full_u64_first_refusal_and_late_private_effects_preserved',
            'all_whole_4096_records_and_524288_comparison_preserved',
            'stage_owner_before_count_and_shadow_preserved',
            'zero_completed_publication_commit_syscall_completion_always_zero',
            'all15_whole_export_paths_must_be_reanalyzed'):
        assert r[field] is True
    for field in ('actual_allocate_zero_retain_order_implemented','physical_or_resident_fit_proved',
            'old_native_or_model_qualification_reassigned'):
        assert r[field] is False
    for field in ('actual_new_compiler_runs','actual_new_native_gate_calls',
            'actual_new_subject_entries','actual_new_guest_executions'):
        assert r[field]==0
    assert r['current_measured_complete_export_bounds'] is r['current_object_hashes'] is None
    for field in ('guard_op_le_one_unchanged','original_PMM_invoke_and_exact_used_provider_unchanged',
            'original_u32_result_passed_without_conversion','all_request_words_and_attempt_counter_before_PMM',
            'full4096_after_snapshot_before_any_PMM_protocol_refusal',
            'accepted_counter_and_pending_zero_or_release_fields_after_complete_checks',
            'original_64_step_and_hole_skipping_limits_unchanged'):
        assert r['split_PMM_step'][field] is True
    for field in ('query_nonzero_normalized_to_original_EIO','operation_full_u64_refusal_preserved',
            'operation_success_keeps_original_outcome_read'):
        assert phase[field] is True
    inventory=c['qualification']['authoring_text_inventory_only']
    assert tuple(inventory[k] for k in ('functions','blocks','calls','external_call_sites','loan_values',
        'definitions','block_parameter_definitions','total_expression_and_block_parameter_definitions',
        'instructions','integer_constants_range_checked_from_exact_lexical_decimals',
        'boolean_constants_checked_from_exact_lexical_values','total_constants_checked_from_exact_lexical_values'))==(
            71,227,312,7,82,1332,459,1791,1644,603,10,613)
    assert inventory['all71_functions_reachable_without_recursion'] is True
    return predecessor,dict(schema=r['schema'],contract=r,current_source=body_identity(raw),
        predecessor_source=body_identity(predecessor),complete_predecessor_reconstructed=True,
        complete_candidate_reconstructed=True,preserved_complete_functions=62,changed_complete_functions=4,
        added_private_functions=5,removed_private_functions=0,total_functions=71,
        exact_moved_fragments=fragments,original_provider_call_sites=7,
        previous_source_contracts_checked_against_reconstructed_predecessor=True,
        fresh_complete_all15_stack_analysis_required=True,measured_new_stack_bounds=None,
        current_source_refactor_grants_execution_credit=False)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    pmm_raw,pmm_inventory,map_reduction=map_path_restructuring_binding(raw,c)
    pmm_context=dict(c,qualification=dict(c['qualification'],authoring_text_inventory_only=pmm_inventory))
    predecessor_raw,pmm_reduction=pmm_path_restructuring_binding(pmm_raw,pmm_context)
    assert c['schema']=='heptakernel.default-task-domain-vm-transition-abi.v1'
    assert (c['source'],c['source_sha256'],c['source_bytes'],len(raw),c['profile'])==(
        str(SOURCE.relative_to(ROOT)),SOURCE_SHA256,80167,80167,'hepta.hia.program.disjoint.v1')
    assert c['exports']==[
        dict(symbol=CALLER_EXPORTS[0],arguments=['envelope:readbuf','current:readbuf','proposal:mutbuf'],
            root_bytes=[128,122880,524288],result='u64',effects=['read','write','trap'],machine_argument_words=6),
        dict(symbol=CALLER_EXPORTS[1],arguments=['envelope:readbuf','current:readbuf','bundle:mutbuf'],
            root_bytes=[128,122880,1048576],result='u64',effects=['read','write','trap'],machine_argument_words=6)]
    spec=composition(LINK_ORDER);g=c['graph']
    assert [g[k] for k in ('objects','abi_records','relocations','exports','metadata_bytes')]==[8,26,14,15,8576]
    assert g['object_order']==['transition',*LINK_ORDER[1:]]
    assert g['records_by_object']==[8,4,5,3,3,1,1,1] and g['relocations_by_object']==[7,3,3,1,0,0,0,0]
    assert g['exports_by_object']==[2,2,3,2,3,1,1,1] and g['metadata_by_object']==[2592,1312,1632,992,992,352,352,352]
    assert (g['native_gate_object_capacity'],g['native_gate_record_capacity'])==(24,1024)
    assert g['whole_original_request_graph']==dict(objects=5,records=16,relocations=7,exports=11,metadata_bytes=5280)
    assert (g['retained_original_exports'],g['new_exports'],g['privileged_imports'],g['deleted_or_sliced_provider_functions'])==(13,2,0,0)
    assert len(c['imports'])==6
    signatures=[(['readbuf','readbuf','mutbuf'],'u64',['read','write','trap']),
        (['readbuf','mutbuf','mutbuf'],'u32',['read','write','trap']),
        (['readbuf','mutbuf','mutbuf'],'u32',['read','write','trap']),
        (['readbuf','readbuf'],'u64',['read','trap']),
        (['readbuf','mutbuf','mutbuf'],'u32',['read','write','trap']),
        (['readbuf','readbuf'],'u64',['read','trap'])]
    for row,name,signature in zip(c['imports'],IMPORTS,signatures,strict=True):
        assert row['name']==name and (row['args'],row['result'],row['effects'])==signature
        assert row['whole_object_required'] is True and row['external_call_sites']==(2 if name==IMPORTS[0] else 1) and row['object_sha256'] is None
    assert (request.SOURCE_SHA256,request.ABI_SHA256)==(REQUEST_SOURCE_SHA256,REQUEST_ABI_SHA256)
    assert sha(Path(request.__file__).read_bytes())==REQUEST_BUILDER_SHA256
    original_request=request.source_binding()
    assert original_request['source']['sha256']==REQUEST_SOURCE_SHA256 and original_request['abi']['sha256']==REQUEST_ABI_SHA256
    current_sync=c['current_dependency_synchronization']
    assert current_sync['schema']=='heptakernel.default-task-domain-vm-transition-current-dependencies.v1'
    assert current_sync['status']=='SOURCE_ONLY_UNMEASURED'
    assert current_sync['previous_transition_package']=='e561fb8bae1fa58f7f427faf9ea50fed21c5aba0'
    assert current_sync['transition_source_checkpoint']=='e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287'
    assert (current_sync['state_source_checkpoint'],current_sync['request_source_checkpoint'])==(STATE_PACKAGE,REQUEST_PACKAGE)
    assert current_sync['transition_source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=77776,
        sha256='c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87',git_blob='221e8d4365521f66fc56ba2675d550a42ee8eb5b')
    current_rows=current_sync['complete_dependency_files']
    assert [row['path'] for row in current_rows]==list(CURRENT_DEPENDENCY_PATHS)
    assert [row['ref'] for row in current_rows]==[STATE_PACKAGE]*6+[REQUEST_PACKAGE]*6
    current_files={row['path']:source_row(row) for row in current_rows}
    assert len(current_files)==12
    assert (state.SOURCE_SHA256,state.ABI_SHA256)==(STATE_SOURCE_SHA256,STATE_ABI_SHA256)
    assert sha(Path(state.__file__).read_bytes())==STATE_BUILDER_SHA256
    current_state=original_request['original_state_source_binding']
    assert current_state['source']['sha256']==STATE_SOURCE_SHA256
    assert current_state['abi']['sha256']==STATE_ABI_SHA256
    assert current_sync['current_state_graph']==dict(objects=3,records=11,relocations=4,exports=8,metadata_bytes=3616)
    assert current_sync['current_request_graph']==dict(objects=5,records=16,relocations=7,exports=11,metadata_bytes=5280)
    assert current_sync['current_transition_graph']==dict(objects=8,records=26,relocations=14,exports=15,metadata_bytes=8576)
    assert (current_sync['current_caller_relocations'],current_sync['current_request_caller_relocations'])==(7,3)
    assert (current_sync['current_request_total_functions'],current_sync['current_request_derived_functions'],
        current_sync['current_request_other_functions'])==(30,4,26)
    assert (current_sync['current_state_total_functions'],current_sync['current_state_exact_functions'],
        current_sync['current_state_transformed_functions'],current_sync['current_state_other_functions'])==(34,12,2,20)
    assert len(original_request['exact_derived_functions'])==4 and len(original_request['new_function_identities'])==26
    assert len(current_state['exact_derived_functions'])==12 and len(current_state['explicitly_transformed_functions'])==2
    assert len(current_state['new_function_identities'])==20
    assert current_sync['preservation_basis']=='complete fresh references at the declared current source revisions'
    assert current_sync['independent_compiler_and_gate_counts']==dict(object_compiles=44,original_gates=8)
    assert current_sync['fixed_policy']==dict(capacity=65536,factor=3,headroom=4096,call=8)
    for field in ('transition_hia_unchanged','transition_public_semantics_unchanged','metadata_shapes_unchanged',
            'all15_whole_export_stack_paths_required','historical_request_dependency_revision_preserved',
            'historical_request_31_function_and_state_14_derived_helper_evidence_preserved'):
        assert current_sync[field] is True
    for field in ('historical_f37_provider_object_identity_claimed','old_native_and_model_evidence_reassigned',
            'physical_zero_complete','publication_complete','live_commit_authorized','runtime_qualified'):
        assert current_sync[field] is False
    assert current_sync['new_object_hashes'] is None
    assert all(current_sync[field]==0 for field in (
        'new_compiler_runs','new_native_gate_calls','new_subject_entries','new_guest_executions'))
    assert g['parallel_provider_revision_sync']==dict(pending=False,root_owned=True,
        source_identity_synchronized_only=True,state_source_checkpoint=STATE_PACKAGE,
        request_source_checkpoint=REQUEST_PACKAGE,
        reference_pins_in_this_checkpoint='exact state63bff and requestff00 source/ABI/build packages',
        caller_relocations=7,request_graph_relocations=7,expected_combined_relocations=14,
        native_final_graph_confirmation_required=True,measured_new_object_hashes=None)
    dependency=c['request_dependency_revision']
    assert dependency['schema']=='heptakernel.default-task-domain-vm-transition-request-dependency.v1'
    assert dependency['source_candidate']=='bed2a3866fc2cdb3492c8a151a2f79ae2524f94a'
    assert dependency['original_transition_package']=='f96f67010828c8d5c333d931869723dfae08f843'
    assert dependency['request_reference_builder']==dict(bytes=60099,
        sha256='d801d2e4fc53699de7ef326756d5436d8e994096254756bb68ccb09bad69bae2',
        git_blob='ed0269f343365c4375677c1d2bd979eff6979596')
    assert dependency['transition_hia_bytes_unchanged'] is False
    assert dependency['transition_hia_unchanged_at_historical_f37_dependency_update'] is True
    for field in ('six_request_derived_complete_helpers_unchanged',
            'seven_retained_provider_objects_must_be_freshly_reproduced',
            'request_public_abi_and_byte_semantics_preserved','request_actual_current_admission_still_required_once',
            'new_reference_bound_not_claimed_by_this_source_update','transition_complete_all15_export_bounds_unknown',
            'no_threshold_or_capacity_change'):
        assert dependency[field] is True
    assert (dependency['refreshed_dependency_subject_entries'],dependency['new_native_compiler_runs'],
        dependency['new_guest_executions'])==(0,0,0)
    reduction=original_request['stack_reduction_binding']
    assert (reduction['unchanged_complete_function_count'],reduction['changed_complete_function_count'],
        reduction['added_complete_function_count'],reduction['removed_private_function_count'])==(28,2,0,1)
    assert reduction['actual_current_callers']==sorted(request.CALLER_EXPORTS)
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
    assert (historical_reduction['unchanged_complete_function_count'],historical_reduction['changed_complete_function_count'],
        historical_reduction['added_complete_function_count'],historical_reduction['removed_private_function_count'])==(24,3,4,1)
    assert historical_reduction['actual_current_callers']==sorted(request.CALLER_EXPORTS)
    assert historical_reduction['current_called_once_on_each_public_admitted_path'] is True
    assert historical_reduction['measured_new_stack_bounds'] is None
    assert historical_reduction['inlined_work_loan_sequence']['complete_forward_and_inverse_equal'] is True
    assert historical_reduction['inlined_work_loan_sequence']['work_loan_bounds']==[127872,127872]
    state_reduction=current_state['check_stage_frame_refactor']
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
    providers={row['path']:source_row(row) for row in c['provider_source_identities']}
    assert len(providers)==len(c['provider_source_identities'])==12
    pages=provider_source_binding('pages');shadow=provider_source_binding('shadow')
    assert c['pmm_adaptation']['adapted_source_sha256']==pages['compiled_source_sha256']==PMM_ADAPTED_SHA256
    assert c['pmm_adaptation']['inverse_whole_original_source_equal'] is True
    roots=c['roots']
    for name in ('exact_lengths_before_payload','all_declared_lengths_require_real_complete_allocations',
            'mutable_root_exclusive_of_all_other_roots','envelope_and_current_are_readonly_and_unchanged',
            'configured_physical_values_never_dereferenced','ordinary_buffers_not_physical_roots',
            'no_address_extraction','no_implicit_native_stack_storage','all_whole_context_bytes_retained'):
        assert roots[name] is True
    assert roots['resident_fit_proved'] is False
    plan=c['proposal'];assert plan['bytes']==524288
    assert [(r['offset'],r['bytes']) for r in plan['regions']]==[
        (0,256),(256,127872),(128128,122880),(251008,128),(251136,270336),(521472,2816)]
    cursor=0
    for row in plan['regions']:
        assert row['offset']==cursor and row['end']==row['offset']+row['bytes'];cursor=row['end']
    assert cursor==524288 and plan['zero_padding']==[521472,2816]
    header=plan['header']
    assert header['magic_u64']=='3544421229895371592' and header['magic_ascii']=='HKDVTP01' and header['version']==1
    assert [row['offset'] for row in header['words']]==list(range(0,256,8))
    assert header['required_zero_offsets']==[136,144,152,160,248] and header['fixed_words']=={'232':1,'240':524288}
    assert header['magic_written_last'] is True and header['atomicity_or_commit_claim'] is False
    inner=plan['inner_request']
    assert (inner['offset'],inner['bytes'],inner['envelope_snapshot'],inner['current_snapshot'],inner['initial_owner_metadata'])==(
        256,127872,[384,128],[512,122880],[123488,4096])
    context=plan['private_context']
    assert (context['offset'],context['bytes'],context['always_cleared_relative_range'])==(128128,122880,[9072,80])
    assert context['complete_tail_from_domain_unchanged']==[40960,81920]
    assert context['all_unlisted_bytes_equal_original_current'] is True
    assert [(r['offset'],r['bytes']) for r in context['untouched_legacy_packet_ranges']]==[(480,56),(544,128),(672,64)]
    assert [row['offset'] for row in context['diagnostic_words']]==list(range(9072,9152,8))
    counts,steps=plan['count_records'],plan['step_records']
    assert (counts['offset'],counts['count'],counts['stride'])==(251008,2,64)
    assert (steps['offset'],steps['count_capacity'],steps['stride'])==(251136,64,4224)
    assert [(r['offset'],r['bytes']) for r in steps['layout']]==[(0,32),(32,24),(56,8),(64,64),(128,4096)]
    assert steps['whole_after_metadata_copied_even_before_protocol_failure_is_reported'] is steps['unused_records_all_zero'] is True
    validation=c['validate']
    assert (validation['bundle_bytes'],validation['first_half_readonly'],validation['work_half'],validation['compare_all_bytes'])==(
        1048576,[0,524288],[524288,524288],524288)
    assert validation['preflight_no_writes'] is validation['first_half_unchanged'] is True
    assert validation['old_or_work_READY_not_reauthorized_by_nonzero_return'] is True
    d=c['derivation']
    original_sources={row['path']:source_row(row) for row in d['source_identities']}
    assert len(original_sources)==3
    derived=[]
    for row in d['functions']:
        original=(ROOT/row['source']).read_bytes()
        before=function_bytes(original,row['original']);after=function_bytes(raw,row['derived'])
        assert (len(before),sha(before))==(row['source_bytes'],row['source_sha256'])
        rename=row['renames'];assert len(set(rename.values()))==len(rename)
        pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in rename)+rb')\b'
        expected=re.sub(pattern,lambda match:rename[match.group().decode()].encode(),before)
        assert after==expected and (len(after),sha(after))==(row['derived_bytes'],row['derived_sha256'])
        assert {name:len(re.findall(rb'\b'+re.escape(name.encode())+rb'\b',before)) for name in rename}==row['replacement_occurrences']
        inverse={v:k for k,v in rename.items()}
        inverse_pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in inverse)+rb')\b'
        assert re.sub(inverse_pattern,lambda match:inverse[match.group().decode()].encode(),after)==before
        derived.append(dict(source=row['source'],original_function=row['original'],derived_function=row['derived'],
            original_sha256=sha(before),derived_sha256=sha(after),exact_identifier_renames=rename,
            complete_forward_inverse_equal=True))
    new={}
    for row in d['new_functions']:
        body=function_bytes(raw,row['name']);assert (len(body),sha(body))==(row['bytes'],row['sha256'])
        new[row['name']]=dict(bytes=len(body),sha256=sha(body))
    names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(names)==len(set(names))==d['function_count']==73
    assert len(derived)==d['derived_count']==12 and len(new)==d['new_function_count']==61
    assert not (set(new)&{r['derived_function'] for r in derived})
    assert set(new)|{r['derived_function'] for r in derived}=={name.decode() for name in names}
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[2,1,1,1,1,1]
    assert b'"function":"native_disk_init_anon_zero"' not in raw
    assert b'"function":"native_disk_init_anon_publish"' not in raw
    restructuring=c['stack_restructuring']
    assert restructuring['schema']=='heptakernel.default-task-domain-vm-transition-stack-restructuring.v1'
    assert restructuring['predecessor_source_commit']=='f37cafd2a0efbf45219bdc00e879b46dbe684adc'
    assert restructuring['predecessor_source']['sha256']=='ab913b9f3f524518de3795026aadd4fabcb5fc9cc7c5672c9d0937b257ad48a2'
    assert restructuring['new_source_checkpoint']=='e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287'
    assert restructuring['intermediate_source_checkpoint']=='416cb5da35aae2927ed15c383ccddf0b8bf26d97'
    assert (restructuring['unchanged_complete_function_count'],
        restructuring['retained_exact_derived_function_count'],
        restructuring['changed_public_functions'],restructuring['added_complete_functions'])==(47,12,2,16)
    old_names=set()
    for row in restructuring['unchanged_complete_functions']:
        assert row['name'] not in old_names
        old_names.add(row['name']);body=function_bytes(predecessor_raw,row['name'])
        assert (len(body),sha(body))==(row['bytes'],row['sha256'])
        assert hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body).hexdigest()==row['git_blob_sha1']
    assert len(old_names)==47
    removed=['vt_prepare','vt_request','vt_complete','vt_stage_check','vt_recompute']
    assert restructuring['removed_private_functions']==removed
    assert not ({*removed,'vt_begin_at','vt_prepare_admission'}&{name.decode() for name in names})
    assert restructuring['public_work_base']==dict(prepare=0,validate=524288)
    assert restructuring['work_bytes']==524288 and restructuring['private_base_never_public_input'] is True
    assert restructuring['original_request_call_site_count']==2
    assert restructuring['original_state_stage_call_site_count']==1
    assert restructuring['expected_original_request_calls_per_admitted_export']==1
    for field in ('all_dynamic_work_loans_end_in_their_own_block',
            'original_constant_sibling_borrows_preserved','all_six_imports_retained',
            'all_original_provider_calls_and_first_refusal_order_retained',
            'no_new_payload_error_code_or_extra_native_provider_call',
            'original_full_work_compare_unchanged','all_proposal_regions_and_abi_words_unchanged',
            'all_phys_zero_publish_commit_syscall_completion_fields_remain_zero'):
        assert restructuring[field] is True
    assert restructuring['policy_unchanged']==dict(capacity=65536,factor=3,headroom=4096,call=8)
    assert restructuring['actual_new_compiler_or_subject_executions']==0
    assert restructuring['measured_complete_export_bounds'] is None
    transport=restructuring['original_request_transport_inlined_publicly']
    assert transport['shared_wrapper_removed']=='vt_begin_at' and transport['intermediate_wrapper_only'] is True
    assert transport['public_prepare_subview']==[256,127872]
    assert transport['public_validate_subview']==[524544,127872]
    assert transport['relative_to_work_subview']==[256,127872]
    for field in ('full_work_clear_returned_before_request_loan',
            'request_loan_ends_before_every_later_phase',
            'shape_or_preflight_refusals_do_not_borrow_or_clear_work',
            'request_failure_skips_copy_and_observation'):
        assert transport[field] is True
    expected_phase_calls=[
        ['vt_prepare_shape','vt_clear_at',IMPORTS[0],'vt_convert_at','vt_map_at',
            'vt_reconcile_at','vt_query_after_at','vt_shadow_at','vt_stage_at','vt_finalize_at'],
        ['vt_validate_admission','vt_clear_at',IMPORTS[0],'vt_convert_at','vt_map_at',
            'vt_reconcile_at','vt_query_after_at','vt_shadow_at','vt_stage_at','vt_validate_finalize']]
    for name,expected_calls in zip(CALLER_EXPORTS,expected_phase_calls,strict=True):
        body=function_bytes(predecessor_raw,name)
        assert re.findall(rb'\{"function":"(\w+)"\}',body)==[target.encode() for target in expected_calls]
        assert body.count(b'{"function":"'+IMPORTS[0].encode()+b'"}')==1
    assert re.findall(rb'\{"function":"(\w+)"\}',function_bytes(raw,'vt_clear_at'))==[b'vt_clear']
    assert re.findall(rb'\{"function":"(\w+)"\}',function_bytes(raw,'vt_convert_at'))==[
        b'vt_context_copy',b'vt_seed',b'vt_convert_prefix']
    assert re.findall(rb'\{"function":"(\w+)"\}',function_bytes(raw,'vt_stage_at'))==[
        b'vt_phase_needed',IMPORTS[5].encode(),b'vt_write']
    assert re.findall(rb'\{"function":"(\w+)"\}',function_bytes(raw,'vt_finalize_at'))==[
        b'vt_finish_at',b'vt_publish_at']
    assert re.findall(rb'\{"function":"(\w+)"\}',function_bytes(raw,'vt_validate_finalize'))==[
        b'vt_finalize_at',b'vt_validate_result']
    zero=c['physical_zero_scope'];legacy_zero=source_row(zero['legacy_zero_source'])
    assert zero['ordinary_lookup_does_not_execute_or_authenticate_zero'] is True
    assert zero['original_allocate_zero_retain_order_not_implemented'] is True
    assert zero['all_successes_keep_zero_completed_publish_commit_syscall_completion_zero'] is True
    policy=c['planned_strict_builder']
    assert (policy['stack_capacity'],policy['stack_factor'],policy['stack_reserve'],policy['external_call_bytes'])==(65536,3,4096,8)
    assert policy['all15_complete_native_export_bounds_required'] is policy['cap24_unchanged'] is True
    assert policy['subject_libraries_never_CDLL_or_called_in_compile_only'] is True
    assert policy['expected_reference_compile_breakdown']==dict(request_whole_reference=24,
        PMM_pages_whole_reference=2,anon_shadow_whole_reference=2,final_eight_objects_twice=16,total=44)
    assert policy['expected_original_gate_breakdown']==dict(request_whole_reference=5,
        PMM_pages_whole_reference=1,anon_shadow_whole_reference=1,final_eight_objects=1,total=8)
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        original_request_source_binding=original_request,original_request_builder=identity(Path(request.__file__)),
        request_dependency_revision=dependency,request_stack_reduction=reduction,
        current_dependency_synchronization=current_sync,current_dependency_file_identities=current_files,
        historical_request_stack_reduction=historical_reduction,current_state_stack_reduction=state_reduction,
        current_state_builder=identity(Path(state.__file__)),
        provider_preservation_basis=current_sync['preservation_basis'],
        fresh_current_references_required=True,historical_f37_provider_object_identity_claimed=False,
        old_native_and_model_evidence_reassigned=False,
        transition_stack_restructuring=restructuring,
        transition_stack_restructuring_applies_to='complete reconstructed c14e predecessor',
        current_dependency_sync_transition_source_is_historical=True,
        transition_pmm_path_restructuring=pmm_reduction,
        transition_pmm_path_restructuring_applies_to='complete reconstructed 0b66028 predecessor',
        transition_map_path_restructuring=map_reduction,
        provider_source_identities=providers,standalone_provider_source_bindings=dict(pages=pages,shadow=shadow),
        derivation_source_identities=original_sources,exact_derived_functions=derived,new_function_identities=new,
        legacy_zero_source=legacy_zero,complete_original_seven_provider_sources_preserved=True,
        expected_original_object_hashes_not_fabricated=True,full_current_bytes_preserved=122880,
        full_proposal_bytes=524288,full_private_owner_bytes=4640,
        validator_input_proposal_preserved=True,validator_work_half_writable=True,
        old_vm_and_usercopy_sources_unchanged=True,
        transition_is_actual_syscall_return=False,transition_is_commit_authorization=False,
        transition_proves_physical_zero=False,old_allocate_zero_retain_order_implemented=False,
        config_numbers_prove_actual_pointer_identity=False,hardware_task_provenance_qualified=False,
        resident_fit_proved=False,full_image_four_stack_proofs_done=False)

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    if role in ('request','state','paging','owner','map'):
        original=request.inspect_object(row,'caller' if role=='request' else role)
        assert original[0]==raw and original[3]==records
        assert row['source_sha256']==sha(role_source(role))
    else:assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def compile_source(output,compiler,source,*,name='default-task-domain-vm-transition'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'owner','map','pages','shadow'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or eight-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-domain-vm-transition-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def snapshot_sources(output):
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        destination.write_bytes(raw)
    return inputs

def verify_sources(result):
    output=Path(result['output']).resolve()
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']

def output_files(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
        if path.is_file() and path!=output/'report.json'}

def verify_outputs(result):
    output=Path(result['output']).resolve()
    assert set(result['output_files'])=={str(path.relative_to(output)) for path in output.rglob('*')
        if path.is_file() and path!=output/'report.json'}
    for row in result['output_files'].values():assert identity(row['path'])==row

def verify_environment(result,names):
    assert set(result['compilers'])==set(names)
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    qualifications={}
    if 'disjoint' in names:qualifications['disjoint']=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    if 'views' in names:qualifications['views']=views.validate_compiler(Path(result['compilers']['views']['path']).parent)
    assert result['compiler_qualifications']==qualifications

def static_report(schema,output):
    return dict(schema=schema,status='FAIL',output=str(output),
        **{name:False for name in FALSE_SCOPE},**{name:0 for name in ZERO_SCOPE},
        original_gate_own_fixed_native_loader_allowed=True,full_linux_acceptance='HOLD')

def verify_scope(result):
    assert all(result[name] is False for name in FALSE_SCOPE)
    assert all(result[name]==0 for name in ZERO_SCOPE)
    assert result['original_gate_own_fixed_native_loader_allowed'] is True
    assert result['full_linux_acceptance']=='HOLD'

def verify_compiles(rows,roles,compilers):
    spec=composition(roles);assert len(rows)==spec['objects']
    parent=Path(rows[0]['path']).parent
    for role,row in zip(spec['roles'],rows,strict=True):
        inspect_object(row,role)
        expected=role_source(role);path=Path(row['path']);raw=path.read_bytes()
        assert path.parent==parent and row['source_sha256']==sha(expected)
        assert path.with_suffix('.hepta').read_bytes()==expected
        assert row['compiler_sha256']==compilers[ROLE_COMPILERS[role]]['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    return parent

def bind_graph(result,output,rows,roles,core):
    spec=composition(roles);output=Path(output).resolve()
    admission=output/'admission';admission.mkdir()
    graph=admit_and_link_static(core,admission,rows,roles=roles)
    objects=Path(rows[0]['path']).parent
    result.update(graph=dict(object_paths=[row['path'] for row in rows],
        object_sha256=[row['object_sha256'] for row in rows],**graph),
        shared_library=identity(graph['linked']['path']),
        compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
        gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
        native_text_binding=text_bindings(rows,graph['linked']['path'],roles=roles))
    write_json(output/'report.json',result)
    try:
        result['stack']=measure_stack(graph['linked']['path'],roles=roles,receipt_path=output/'standalone-stack.json')
    finally:
        if (output/'standalone-stack.json').is_file():
            result['stack']=json.loads((output/'standalone-stack.json').read_bytes())
            write_json(output/'report.json',result)
    result['declared_composition']=dict(roles=list(spec['roles']),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])

def verify_graph(result,rows,roles):
    spec=composition(roles);roles=spec['roles']
    parent=verify_compiles(rows,roles,result['compilers'])
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(spec['objects'],spec['records'],spec['relocations'],24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    admission=parent.parent/'admission';gate_lock=json.loads(unified.UNIFIED_GATE_LOCK.read_bytes())
    native_gate=gate['native_gate']
    assert native_gate['lock_sha256']==sha(unified.UNIFIED_GATE_LOCK.read_bytes())
    assert native_gate['profile']==gate_lock['profile']==gate['profile']
    assert (native_gate['object_capacity'],native_gate['abi_record_capacity'],native_gate['output_bytes'],native_gate['workspace_bytes'])==(24,1024,256,65536)
    assert native_gate['original_16_object_gate_and_locks_unchanged'] is native_gate['loaded_complete_text_unchanged'] is True
    assert native_gate['compiler_sha256']==result['compilers']['core']['sha256']==gate_lock['compiler_sha256']
    assert (admission/'gate.hepta').read_bytes()==unified.UNIFIED_GATE_SOURCE.read_bytes()
    assert sha((admission/'gate.hepta').read_bytes())==native_gate['source_sha256']==gate_lock['source_sha256']
    gate_object=(admission/'gate.o').read_bytes();assert (admission/'gate.stdout').read_bytes()==gate_object
    assert sha(gate_object)==native_gate['object_sha256']==gate_lock['object_sha256']
    gate_text=elf(gate_object)['sections']['.text']['data']
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert sha(gate_text)==native_gate['loaded_complete_text_sha256']==gate_lock['text_sha256']
    assert (admission/'bundle.bin').read_bytes()==unified.bundle([Path(row['path']).read_bytes() for row in rows])
    answer=(admission/'gate-output.bin').read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(spec['objects'],spec['records'],spec['relocations'])
    assert list(struct.unpack_from('<'+'Q'*spec['objects'],answer,32))==gate['order'] and sorted(gate['order'])==list(range(spec['objects']))
    assert answer[32+8*spec['objects']:]==bytes(256-32-8*spec['objects']) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']==LINK_SCHEMA and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(rows,linked['path'],roles=roles) and result['stack']==measure_stack(linked['path'],roles=roles)
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in spec['roles']]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(spec['exports']) and result['stack']['required_stack_bytes']<=65536
    assert result['stack']['all_declared_complete_export_graphs_analyzed'] is True
    assert result['stack']['complete_export_count']==result['stack']['export_analysis_attempts']==spec['export_count']
    assert result['stack']['all_declared_export_analyses_attempted'] is True
    assert result['stack']['aggregate_rejection_after_all_export_attempts'] is True
    assert result['stack']['analysis_failures']==result['stack']['policy_failures']=={}
    assert result['stack']['external_call_return_bytes']==8
    assert all(row['status']=='PASS' and row['complete_graph_analyzed'] is True and row['policy_passed'] is True
        for row in result['stack']['exports'].values())
    assert result['declared_composition']==dict(roles=list(roles),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])
    assert json.loads((parent.parent/'standalone-stack.json').read_bytes())==result['stack']
    return result

def build_provider_reference(output,*,role,compilers,compiler_qualification,tools):
    """Fresh complete PMM or shadow object; the old component loaders are not invoked."""
    assert role in ('pages','shadow')
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(PROVIDER_SCHEMA,output);result['role']=role;write_json(output/'report.json',result)
    try:
        result.update(binding=provider_source_binding(role),source_inputs=snapshot_sources(output),
            compilers={name:compilers[name] for name in ('core','views')},
            compiler_qualifications=dict(views=compiler_qualification),tools=dict(tools))
        verify_environment(result,('core','views'));write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        row=compile_source(objects,Path(compilers['views']['path']),role_source(role),
            name='domain-vm-transition-'+role+'-reference')
        inspect_object(row,role);result.update(object=row,completed_object_compiles=[row])
        write_json(output/'report.json',result)
        bind_graph(result,output,[row],(role,),Path(compilers['core']['path']))
        result.update(status='COMPILED',native_object_count=1,ordinary_export_count=1,
            component_empty_PATH_compiles=2,reference_empty_PATH_compiles=0,
            total_subject_object_compiles=2,original_native_gate_calls_with_subject_inputs=1)
        result['output_files']=output_files(output);verify_provider_reference(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify_provider_reference(result):
    assert result['schema']==PROVIDER_SCHEMA and result['status']=='COMPILED'
    role=result['role'];assert role in ('pages','shadow')
    assert result['binding']==provider_source_binding(role)
    verify_sources(result);verify_environment(result,('core','views'));verify_scope(result)
    assert (result['native_object_count'],result['ordinary_export_count'])==(1,1)
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(2,0,2,1)
    verify_graph(result,[result['object']],(role,));verify_outputs(result);return result

def count_inventory(result):
    """Enumerate the eight explicit admitted graphs, including all inherited references."""
    output=Path(result['output']).resolve()
    req=json.loads(Path(result['original_request_reference']['report']['path']).read_bytes())
    sta=json.loads(Path(req['original_state_reference']['report']['path']).read_bytes())
    pag=json.loads(Path(sta['original_paging_reference']['report']['path']).read_bytes())
    own=json.loads(Path(pag['original_owner_reference']['report']['path']).read_bytes())
    amap=json.loads(Path(req['original_map_reference']['report']['path']).read_bytes())
    providers={role:json.loads(Path(result['original_provider_references'][role]['report']['path']).read_bytes())
        for role in ('pages','shadow')}
    stages=[('request/state/paging/owner',own,['caller'],(1,3,0)),
        ('request/state/paging',pag,['caller','owner'],(2,6,1)),
        ('request/state',sta,['caller','paging','owner'],(3,11,4)),
        ('request/map',amap,['map'],(1,1,0)),
        ('request',req,list(request.LINK_ORDER),(5,16,7)),
        ('pages',providers['pages'],['object'],(1,1,0)),
        ('shadow',providers['shadow'],['object'],(1,1,0)),
        ('combined',result,list(LINK_ORDER),(8,26,14))]
    graphs=[];compiles=[];object_paths=[]
    for label,report,keys,expected in stages:
        rows=[report[key] for key in keys];gate=report['graph']['prelink']
        assert [row['path'] for row in rows]==report['graph']['object_paths']
        assert (gate['objects'],gate['records'],gate['relocations'])==expected
        assert gate['code']==0 and gate['object_capacity']==24
        assert report['subject_library_loaded'] is False and report['subject_entry_calls']==0
        assert gate['admitted_object_sha256']==[row['object_sha256'] for row in rows]
        graphs.append(dict(label=label,objects=expected[0],records=expected[1],relocations=expected[2],
            object_paths=[row['path'] for row in rows],gate_input=report['gate_files']['bundle.bin'],
            gate_output=report['gate_files']['gate-output.bin'],
            native_gate_object_sha256=gate['native_gate']['object_sha256']))
        for field in ('bundle.bin','gate-output.bin','gate-workspace.bin'):
            evidence=report['gate_files'][field];assert identity(evidence['path'])==evidence
        for row in rows:
            path=Path(row['path']);raw=path.read_bytes();assert sha(raw)==row['object_sha256']
            assert path.is_relative_to(output) and row['empty_PATH_identical_compiles']==2
            source=path.with_suffix('.hepta');assert sha(source.read_bytes())==row['source_sha256']
            object_paths.append(str(path))
            for generation in range(2):
                stdout=path.with_name(f'{path.stem}.compile-{generation}.stdout')
                stderr=path.with_name(f'{path.stem}.compile-{generation}.stderr')
                assert stdout.read_bytes()==raw and stderr.read_bytes()==b''
                compiles.append(dict(graph=label,generation=generation,source=identity(source),
                    object=identity(path),stdout=identity(stdout),stderr=identity(stderr),
                    compiler_sha256=row['compiler_sha256'],environment=dict(PATH='')))
    assert len(graphs)==8 and len(object_paths)==len(set(object_paths))==22
    assert len(compiles)==len({row['stdout']['path'] for row in compiles})==44
    assert len({row['gate_input']['path'] for row in graphs})==8
    assert [len(row['object_paths'])*2 for row in graphs]==[2,4,6,2,10,2,2,16]
    return dict(graphs=graphs,compiles=compiles,total_fresh_objects=22,
        total_subject_object_compiles=44,original_native_gate_calls_with_subject_inputs=8,
        request_reference_compiles=24,independent_pages_reference_compiles=2,
        independent_shadow_reference_compiles=2,final_graph_compiles=16,
        source_of_counts='explicit complete report graph and all forty-four distinct stdout/stderr pairs reread',
        excludes_producer_bootstraps_and_native_gate_own_compilation=True,
        subject_library_loads=0,subject_entry_calls=0)

def build(output,*,core_compiler,disjoint_compiler_dir,views_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(SCHEMA,output);write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs=snapshot_sources(output)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        views_directory=Path(views_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualifications=dict(disjoint=disjoint.validate_compiler(directory),views=views.validate_compiler(views_directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'),
            views=identity(views_directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,tools=tools)
        write_json(output/'report.json',result)
        original=request.build(output/'request-reference',core_compiler=core,
            disjoint_compiler_dir=directory,views_compiler_dir=views_directory)
        request.verify(original)
        reference_path=output/'request-reference/report.json';assert json.loads(reference_path.read_bytes())==original
        refs=dict(request=original['caller'],**{role:original[role] for role in ('state','paging','owner','map')})
        result['original_request_reference']=dict(report=identity(reference_path),objects=dict(refs),
            source_sha256=REQUEST_SOURCE_SHA256,abi_sha256=REQUEST_ABI_SHA256,
            builder=identity(Path(request.__file__)),
            complete_original_object_sha256={role:row['object_sha256'] for role,row in refs.items()},
            subject_entry_calls=0,subject_library_loaded=False,
            whole_object_comparison='fresh double compiles equal every whole original five-object request graph object')
        result['original_provider_references']={};write_json(output/'report.json',result)
        for role in ('pages','shadow'):
            provider=build_provider_reference(output/(role+'-reference'),role=role,compilers=compilers,
                compiler_qualification=qualifications['views'],tools=tools)
            verify_provider_reference(provider)
            path=output/(role+'-reference')/'report.json';assert json.loads(path.read_bytes())==provider
            refs[role]=provider['object']
            result['original_provider_references'][role]=dict(report=identity(path),object=provider['object'],
                source_binding=provider['binding'],compiled_source_sha256=provider['object']['source_sha256'],
                complete_original_object_sha256=provider['object']['object_sha256'],
                subject_entry_calls=0,subject_library_loaded=False)
            write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),role_source(role),
                name='domain-vm-transition-'+role)
            inspect_object(row,role)
            if role!='caller':
                assert row['object_sha256']==refs[role]['object_sha256']
                assert Path(row['path']).read_bytes()==Path(refs[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=8,preserved_original_objects=7,new_caller_count=1,
            ordinary_export_count=15,preserved_original_exports=13,
            component_empty_PATH_compiles=16,reference_empty_PATH_compiles=28,total_subject_object_compiles=44,
            original_native_gate_calls_with_subject_inputs=8,
            reference_compile_breakdown=dict(request=24,pages=2,shadow=2),
            reference_gate_breakdown=dict(request=5,pages=1,shadow=1,combined=1))
        result['count_inventory']=count_inventory(result)
        result['output_files']=output_files(output);verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    verify_sources(result);verify_environment(result,('core','disjoint','views'));verify_scope(result)
    output=Path(result['output']).resolve();reference=result['original_request_reference']
    assert identity(reference['report']['path'])==reference['report']
    original=request.verify(json.loads(Path(reference['report']['path']).read_bytes()))
    assert Path(reference['report']['path'])==output/'request-reference/report.json'
    assert original['compilers']==result['compilers'] and original['compiler_qualifications']==result['compiler_qualifications']
    assert original['tools']==result['tools']
    assert reference['objects']==dict(request=original['caller'],**{r:original[r] for r in ('state','paging','owner','map')})
    assert reference['complete_original_object_sha256']=={name:row['object_sha256'] for name,row in reference['objects'].items()}
    assert (reference['source_sha256'],reference['abi_sha256'])==(REQUEST_SOURCE_SHA256,REQUEST_ABI_SHA256)
    assert reference['builder']==identity(Path(request.__file__)) and reference['builder']['sha256']==REQUEST_BUILDER_SHA256
    assert reference['subject_entry_calls']==0 and reference['subject_library_loaded'] is False
    assert original['subject_library_loaded'] is False and original['subject_entry_calls']==0
    assert (original['native_object_count'],original['ordinary_export_count'])==(5,11)
    assert (original['component_empty_PATH_compiles'],original['reference_empty_PATH_compiles'],
        original['total_subject_object_compiles'],original['original_native_gate_calls_with_subject_inputs'])==(10,14,24,5)
    providers=result['original_provider_references'];assert set(providers)=={'pages','shadow'}
    refs=dict(reference['objects']);provider_reports={}
    for role in ('pages','shadow'):
        ref=providers[role];assert identity(ref['report']['path'])==ref['report']
        other=verify_provider_reference(json.loads(Path(ref['report']['path']).read_bytes()))
        assert other['role']==role and Path(ref['report']['path'])==output/(role+'-reference')/'report.json'
        assert other['compilers']=={name:result['compilers'][name] for name in ('core','views')}
        assert other['compiler_qualifications']==dict(views=result['compiler_qualifications']['views'])
        assert other['tools']==result['tools'] and ref['object']==other['object']
        assert ref['compiled_source_sha256']==sha(role_source(role))==other['object']['source_sha256']
        assert ref['complete_original_object_sha256']==other['object']['object_sha256']
        assert ref['source_binding']==other['binding']
        assert ref['subject_entry_calls']==0 and ref['subject_library_loaded'] is False
        refs[role]=other['object'];provider_reports[role]=other
    assert set(refs)==set(LINK_ORDER)-{'caller'}
    for role,row in refs.items():
        assert result[role]['object_sha256']==row['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(row['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(16,28,44,8)
    assert result['reference_compile_breakdown']==dict(request=24,pages=2,shadow=2)
    assert result['reference_gate_breakdown']==dict(request=5,pages=1,shadow=1,combined=1)
    assert result['reference_empty_PATH_compiles']==original['total_subject_object_compiles']+sum(r['total_subject_object_compiles'] for r in provider_reports.values())
    assert result['total_subject_object_compiles']==2*len(LINK_ORDER)+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==original['original_native_gate_calls_with_subject_inputs']+sum(r['original_native_gate_calls_with_subject_inputs'] for r in provider_reports.values())+1
    verify_graph(result,[result[role] for role in LINK_ORDER],LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],
        result['ordinary_export_count'],result['preserved_original_exports'])==(8,7,1,15,13)
    assert result['count_inventory']==count_inventory(result)
    verify_outputs(result);return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output');parser.add_argument('--core-compiler')
    parser.add_argument('--disjoint-compiler-dir');parser.add_argument('--views-compiler-dir')
    parser.add_argument('--verify-report');args=parser.parse_args()
    builds=(args.output,args.core_compiler,args.disjoint_compiler_dir,args.views_compiler_dir)
    if args.verify_report:
        if any(builds):parser.error('--verify-report cannot be combined with build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not all(builds):parser.error('build requires output, core compiler, disjoint compiler and views compiler')
        result=build(args.output,core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir,views_compiler_dir=args.views_compiler_dir)
    print(json.dumps(dict(schema=result['schema'],status=result['status'],source_sha256=SOURCE_SHA256,
        objects=result['native_object_count'],preserved_original_objects=result['preserved_original_objects'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        object_capacity=result['graph']['prelink']['object_capacity'],complete_exports=result['ordinary_export_count'],
        metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        subject_object_compiles=result['total_subject_object_compiles'],
        original_native_gate_calls=result['original_native_gate_calls_with_subject_inputs'],
        fresh_objects=result['count_inventory']['total_fresh_objects'],
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        all_export_analyses_attempted=result['stack']['all_declared_export_analyses_attempted'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,one_external_call_return_bytes=8,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        transition_is_actual_syscall_return=False,transition_is_commit_authorization=False,
        transition_proves_physical_zero=False,old_allocate_zero_retain_order_implemented=False,
        physical_page_accesses=0,guest_executions=0,resident_fit_proved=False,
        runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
