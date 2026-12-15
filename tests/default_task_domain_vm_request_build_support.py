#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile complete VM-request graphs and inspect files; never load a subject library."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_domain_vm_state_build_support as state
import disk_init_anon_model_build_support as original_map
from hia_link_views_support import abi_records
foundation=state.foundation
paging,owner=state.paging,state.owner
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
views=original_map.views
disjoint,stack,unified=foundation.disjoint,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_domain_vm_request.hepta'
ABI=ROOT/'compatibility/default-task-domain-vm-request-abi.json'
DOC=ROOT/'docs/native-default-task-domain-vm-request.md'
SCHEMA='heptakernel.default-task-domain-vm-request-native.v1'
MAP_SCHEMA='heptakernel.default-task-domain-vm-request-map-reference.v1'
LINK_SCHEMA='heptakernel.default-task-domain-vm-request-static-link.v1'
SOURCE_SHA256='26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9'
ABI_SHA256='d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a'
EXPECTED_STATE_SOURCE_SHA256='087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e'
EXPECTED_STATE_ABI_SHA256='ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214'
EXPECTED_MAP_SOURCE_SHA256='8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a'
ORIGINAL_VM_SOURCE_SHA256='58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774'
CALLER_EXPORTS=('native_default_task_domain_vm_request_prepare','native_default_task_domain_vm_request_validate')
MAP_EXPORT='native_disk_init_anon_map'
IMPORTS=('native_default_task_domain_vm_state_check',MAP_EXPORT)
LINK_ORDER=('caller','state','paging','owner','map')
MAP_ORDER=('map',)
ROLE_EXPORTS={'caller':CALLER_EXPORTS,'state':state.CALLER_EXPORTS,'paging':paging.CALLER_EXPORTS,'owner':owner.EXPORTS,'map':(MAP_EXPORT,)}
EXPORTS=tuple(name for role in LINK_ORDER for name in ROLE_EXPORTS[role])
ROLE_SOURCES={'caller':SOURCE,'state':state.SOURCE,'paging':paging.SOURCE,'owner':owner.SOURCE,'map':original_map.SOURCES['map']}
ROLE_COMPILERS={'caller':'disjoint','state':'disjoint','paging':'disjoint','owner':'disjoint','map':'views'}
ROLE_IMPORT_SITES={'caller':[IMPORTS[0],IMPORTS[0],IMPORTS[1]],'state':list(state.ROLE_IMPORT_SITES['caller']),'paging':list(state.ROLE_IMPORT_SITES['paging']),'owner':[],'map':[]}
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6],1,10,4,2,1],
 [IMPORTS[1],1,[6,7,7],3,14,6,1,1]]
MAP_RECORDS=[[MAP_EXPORT,2,[6,7,7],3,14,6,0,1]]
ROLE_RECORDS={'caller':RECORDS,'state':state.RECORDS,'paging':paging.RECORDS,'owner':owner.RECORDS,'map':MAP_RECORDS}
FALSE_SCOPE=('runtime_qualified','hardware_task_provenance_qualified','exclusive_bootstrap_authority_qualified',
    'old_vm_consumers_compatible','request_admission_is_actual_syscall_return',
    'request_admission_is_commit_authorization','request_admission_proves_physical_zero',
    'physical_current_root_verified','subject_library_loaded')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','privileged_subject_operations','guest_executions',
    'new_deliberate_faults','new_protected_memory_probes','modified_machine_code_executions')

def composition(roles):
    roles=tuple(roles);assert roles in (LINK_ORDER,MAP_ORDER),roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    n=([5,16,7,11,5280] if roles==LINK_ORDER else [1,1,0,1,352])
    assert len(roles)==n[0] and len(exports)==len(set(exports))==n[3]
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==n[1]
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==n[2]
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==n[4]
    return dict(roles=roles,exports=exports,objects=n[0],records=n[1],relocations=n[2],export_count=n[3],metadata_bytes=n[4])

def source_paths():
    paths={SOURCE,ABI,DOC,Path(__file__).resolve(),ROOT/'src/disk_init_vm_frame.hepta',
        *state.source_paths(),*original_map.source_paths(),*views.input_paths(),*stack.source_paths(),
        *disjoint.input_paths(),*unified.prelink_input_paths()}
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

def map_source_binding():
    bound=original_map.binding()
    source=original_map.SOURCES['map'].read_bytes()
    assert source==original_map.adapted_source('map') and sha(source)==EXPECTED_MAP_SOURCE_SHA256
    assert bound['providers']['map']['source_sha256']==EXPECTED_MAP_SOURCE_SHA256
    assert bound['providers']['map']['export']==MAP_EXPORT
    assert bound['complete_original_to_new_adaptation_verified'] is True
    return dict(original_model_binding=bound,source=identity(original_map.SOURCES['map']),
        complete_original_map_source_preserved=True,phase0_extraction_used=False)

def verify_prior_stack_reduction(raw,c):
    """Recheck the original complete reduction against reconstructed exact bed2 bytes."""
    names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    reduction=c['stack_reduction']
    assert reduction['schema']=='heptakernel.default-task-domain-vm-request-stack-reduction.v1'
    assert reduction['status']=='AUTHORED_UNMEASURED' and reduction['native_bound_reduction_claimed'] is False
    assert reduction['target_each_public_complete_export_bound_at_most']==20472
    assert reduction['fixed_policy']==dict(capacity=65536,factor=3,reserve=4096,external_call_bytes=8,all_exports=11)
    assert (reduction['new_compiler_executions'],reduction['new_subject_entries'],reduction['new_guest_executions'])==(0,0,0)
    preserved=reduction['unchanged_complete_functions']
    assert len(preserved)==24 and len({r['name'] for r in preserved})==24
    for row in preserved:
        body=function_bytes(raw,row['name']);assert (len(body),sha(body))==(row['bytes'],row['sha256'])
    changed=reduction['changed_complete_functions'];added=reduction['added_complete_functions']
    assert [r['after']['name'] for r in changed]==[
        CALLER_EXPORTS[0],CALLER_EXPORTS[1],'vr_prepare']
    assert [r['name'] for r in added]==['vr_prepare_shape','vr_validate_admit','vr_materialize','vr_validate_finish']
    for row in [r['after'] for r in changed]+added:
        body=function_bytes(raw,row['name']);assert (len(body),sha(body))==(row['bytes'],row['sha256'])
    segments=[]
    for row in reduction['exact_extracted_segments']:
        body=function_bytes(raw,row['target_function'])
        if row['name']=='prepare_shape_instructions':
            segment=body[body.index(b'  v0:usize'):body.index(b'  ret(v10)')]
        elif row['name']=='validate_shape_instructions':
            segment=body[body.index(b'  v0:usize'):body.index(b'  branch v10')]
        elif row['name']=='materialize_blocks':
            segment=body.split(b'\n',1)[1].rsplit(b'\nend',1)[0]+b'\n'
        else:
            assert row['name']=='validate_finish_after_prepare'
            segment=body[body.index(b'  v15:u64'):body.rindex(b'\nend')]
        assert (len(segment),sha(segment))==(row['bytes'],row['sha256'])
        assert row['exact_original_instruction_bytes'] is True
        segments.append(dict(name=row['name'],bytes=len(segment),sha256=sha(segment)))
    assert len(segments)==4
    removed=reduction['removed_private_functions']
    assert len(removed)==1 and removed[0]['name']=='vr_recompute'
    assert b'vr_recompute' not in names
    inline=reduction['inlined_work_loan']
    assert (inline['original_function'],inline['target_function'])==('vr_recompute','vr_validate_finish')
    before=inline['original_function_text'].encode()
    assert (len(before),sha(before))==(inline['original_function_bytes'],inline['original_function_sha256'])
    assert (len(before),sha(before))==(removed[0]['bytes'],removed[0]['sha256'])
    prior_sequence=before[before.index(b'  v0:usize'):before.index(b'  ret(v3)')]
    target=function_bytes(raw,'vr_validate_finish')
    target_sequence=target[target.index(b'  v0:usize'):target.index(b'  v15:u64')]
    assert (len(prior_sequence),sha(prior_sequence))==(inline['original_sequence_bytes'],inline['original_sequence_sha256'])
    assert (len(target_sequence),sha(target_sequence))==(inline['target_sequence_bytes'],inline['target_sequence_sha256'])
    rename=inline['exact_identifier_renames']
    assert rename==dict(envelope='q2',current='c2',bundle='p2',v3='v14')
    pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in rename)+rb')\b'
    assert re.sub(pattern,lambda match:rename[match.group().decode()].encode(),prior_sequence)==target_sequence
    inverse={v:k for k,v in rename.items()}
    pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in inverse)+rb')\b'
    assert re.sub(pattern,lambda match:inverse[match.group().decode()].encode(),target_sequence)==prior_sequence
    assert (inline['root_offset'],inline['root_bytes'])==(127872,127872)
    for field in ('full_forward_and_inverse_equal','original_return_continues_at_original_full_u64_result_check',
            'loan_end_before_status_branch_and_complete_compare'):
        assert inline[field] is True
    second=reduction['second_reduction']
    assert second['status']=='AUTHORED_UNMEASURED'
    assert second['preceding_source']['commit']=='9ec4739d72aa1a2f7bf71f12f9d19fbb11808990'
    assert second['new_native_bound_unknown'] is second['no_new_subject_or_compiler_execution'] is True
    inline_binding=dict(original_function='vr_recompute',target_function='vr_validate_finish',
        original_sequence_bytes=len(prior_sequence),original_sequence_sha256=sha(prior_sequence),
        target_sequence_bytes=len(target_sequence),target_sequence_sha256=sha(target_sequence),
        exact_identifier_renames=rename,complete_forward_and_inverse_equal=True,
        no_private_wrapper_remaining=True,work_loan_bounds=[127872,127872],
        loan_end_before_result_check_and_full_compare=True)
    call_targets={name.decode():re.findall(rb'"function":"(\w+)"',function_bytes(raw,name.decode())) for name in names}
    actual_callers=lambda target:{name for name,targets in call_targets.items() if target.encode() in targets}
    assert actual_callers('vr_current_admit')==set(CALLER_EXPORTS)
    assert all(call_targets[name].count(b'vr_current_admit')==1 for name in CALLER_EXPORTS)
    assert actual_callers('vr_prepare')=={CALLER_EXPORTS[0],'vr_validate_finish'}
    assert 'vr_recompute' not in call_targets
    assert actual_callers('vr_validate_finish')=={CALLER_EXPORTS[1]}
    assert actual_callers('vr_materialize')=={'vr_prepare'}
    assert reduction['validation_work_loan_opened_after_readonly_current_call'] is True
    assert reduction['loan_reordering_has_no_payload_write_or_observable_byte_effect'] is True
    assert reduction['serialized_stable_roots_precondition_unchanged'] is True
    reduction_binding=dict(contract=reduction,unchanged_complete_function_count=24,
        changed_complete_function_count=3,added_complete_function_count=4,removed_private_function_count=1,
        inlined_work_loan_sequence=inline_binding,exact_extracted_segments=segments,actual_current_callers=sorted(actual_callers('vr_current_admit')),
        current_called_once_on_each_public_admitted_path=True,
        only_internal_control_flow_and_source_pins_changed=True,
        measured_new_stack_bounds=None)
    return reduction_binding

def verify_current_admission_inlining(raw,c):
    """Bind both complete effect sequences and reconstruct the exact old source."""
    reduction=c['stack_reduction']
    assert reduction['schema']=='heptakernel.default-task-domain-vm-request-current-inline.v1'
    assert reduction['status']=='AUTHORED_UNMEASURED' and reduction['native_bound_reduction_claimed'] is False
    assert reduction['target_each_public_complete_export_bound_at_most']==20472
    assert reduction['fixed_policy']==dict(capacity=65536,factor=3,reserve=4096,external_call_bytes=8,all_exports=11)
    assert (reduction['new_compiler_executions'],reduction['new_subject_entries'],reduction['new_guest_executions'])==(0,0,0)
    baseline=reduction['baseline']
    assert (baseline['commit'],baseline['path'],baseline['bytes'],baseline['sha256'],baseline['git_blob'])==(
        'bed2a3866fc2cdb3492c8a151a2f79ae2524f94a','src/default_task_domain_vm_request.hepta',22688,
        'a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614',
        '397ef75af14d994b75ef641499bcd2492f03a166')
    preserved=reduction['unchanged_complete_functions']
    assert len(preserved)==28 and len({row['name'] for row in preserved})==28
    for row in preserved:
        body=function_bytes(raw,row['name'])
        assert (len(body),sha(body))==(row['bytes'],row['sha256'])
    changed=reduction['changed_complete_functions']
    assert [row['after']['name'] for row in changed]==list(CALLER_EXPORTS)
    assert reduction['added_complete_functions']==[]
    removed=reduction['removed_private_functions']
    assert len(removed)==1 and removed[0]['name']=='vr_current_admit'
    helper=reduction['original_helper_text'].encode()
    assert (len(helper),sha(helper))==(374,'8e03528e85dafe034ba1799f13ff7a791eb1964f4593509f8fb21635c685f759')
    assert (len(helper),sha(helper))==(removed[0]['bytes'],removed[0]['sha256'])
    assert helper.startswith(b'fn vr_current_admit(envelope:readbuf,current:readbuf)')
    original=helper[helper.index(b'  v0:usize'):helper.index(b'  ret(v3)\n')]
    assert (len(original),sha(original))==(220,'c823e46edea52c0c550fbc4fc4cb10dbce70512fbd5e47d07668e4282197ead9')
    assert reduction['original_sequence'].encode()==original
    sites=reduction['inlined_sites']
    assert len(sites)==2 and [row['target_function'] for row in sites]==list(CALLER_EXPORTS)
    restored=raw
    sequences=[]
    for symbol,result,following,site,change in zip(CALLER_EXPORTS,('v1','v3'),('v2','v4'),sites,changed,strict=True):
        body=function_bytes(raw,symbol)
        assert (len(body),sha(body))==(change['after']['bytes'],change['after']['sha256'])
        assert site['target_block']=='current_admit'
        begin=body.index(b'  current_offset:usize')
        end=body.index(b'  '+following.encode()+b':u64',begin)
        target=body[begin:end]
        assert target==site['target_sequence'].encode()
        assert (len(target),sha(target))==(site['target_sequence_identity']['bytes'],site['target_sequence_identity']['sha256'])
        assert (len(original),sha(original))==(site['original_sequence_identity']['bytes'],site['original_sequence_identity']['sha256'])
        rename=dict(envelope='q',current='c',v0='current_offset',v1='current_bytes',v2='current_config',v3=result)
        assert site['identifier_renames']==rename
        pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in rename)+rb')\b'
        assert re.sub(pattern,lambda match:rename[match.group().decode()].encode(),original)==target
        inverse={value:key for key,value in rename.items()}
        assert len(inverse)==len(rename)
        pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in inverse)+rb')\b'
        assert re.sub(pattern,lambda match:inverse[match.group().decode()].encode(),target)==original
        assert site['full_forward_and_inverse_equal'] is True
        old_call=b'  '+result.encode()+b':u64 = call(q,c) {"function":"vr_current_admit"}\n'
        assert old_call==site['original_call'].encode()
        assert body.count(target)==1 and restored.count(body)==1
        previous=body.replace(target,old_call,1)
        assert (len(previous),sha(previous))==(change['before']['bytes'],change['before']['sha256'])
        restored=restored.replace(body,previous,1)
        sequences.append(dict(target_function=symbol,original_bytes=len(original),original_sha256=sha(original),
            target_bytes=len(target),target_sha256=sha(target),identifier_renames=rename,
            full_forward_and_inverse_equal=True,original_full_u64_result=result))
    marker=b'\nfn vr_number('
    assert restored.count(marker)==1 and b'fn vr_current_admit(' not in restored
    restored=restored.replace(marker,b'\n'+helper+marker,1)
    assert (len(restored),sha(restored))==(baseline['bytes'],baseline['sha256'])
    assert reduction['full_source_forward_and_inverse_equal'] is True
    forward=restored.replace(helper+b'\n',b'',1)
    for symbol,site in zip(CALLER_EXPORTS,sites,strict=True):
        previous=function_bytes(restored,symbol)
        target=function_bytes(raw,symbol)
        assert previous.count(site['original_call'].encode())==1
        assert previous.replace(site['original_call'].encode(),site['target_sequence'].encode(),1)==target
        assert forward.count(previous)==1
        forward=forward.replace(previous,target,1)
    assert forward==raw
    old_names=re.findall(rb'(?m)^fn (\w+)\(',restored)
    current_names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(old_names)==len(set(old_names))==31
    assert len(current_names)==len(set(current_names))==30
    assert set(old_names)-set(current_names)=={b'vr_current_admit'} and not set(current_names)-set(old_names)
    assert {row['name'] for row in preserved}|set(CALLER_EXPORTS)=={name.decode() for name in current_names}
    for row in preserved:
        assert function_bytes(restored,row['name'])==function_bytes(raw,row['name'])
    historical=c['prior_stack_reduction_history']
    assert len(historical)==1
    prior_source=historical[0]['source']
    assert prior_source['commit']==baseline['commit']
    assert all(prior_source[key]==baseline[key] for key in ('path','bytes','sha256','git_blob'))
    prior_binding=verify_prior_stack_reduction(restored,dict(stack_reduction=historical[0]['contract']))
    call_targets={name.decode():re.findall(rb'"function":"(\w+)"',function_bytes(raw,name.decode())) for name in current_names}
    actual_callers=lambda target:{name for name,targets in call_targets.items() if target.encode() in targets}
    assert actual_callers(IMPORTS[0])==set(CALLER_EXPORTS)
    assert all(call_targets[name].count(IMPORTS[0].encode())==1 for name in CALLER_EXPORTS)
    assert actual_callers(IMPORTS[1])=={'vr_invoke'} and call_targets['vr_invoke'].count(IMPORTS[1].encode())==1
    assert 'vr_current_admit' not in call_targets and not actual_callers('vr_current_admit')
    assert actual_callers('vr_prepare')=={CALLER_EXPORTS[0],'vr_validate_finish'}
    assert actual_callers('vr_validate_finish')=={CALLER_EXPORTS[1]}
    assert actual_callers('vr_materialize')=={'vr_prepare'} and 'vr_recompute' not in call_targets
    assert reduction['static_graph_delta']==dict(whole_objects=[5,5],abi_records=[16,16],
        external_rel32_calls=[6,7],caller_external_calls=[2,3],state_import_call_sites=[1,2],
        map_import_call_sites=[1,1],exports=[11,11],metadata_bytes=[5280,5280],
        actual_provider_calls_on_each_admitted_public_path=[1,1])
    return dict(contract=reduction,unchanged_complete_function_count=28,
        changed_complete_function_count=2,added_complete_function_count=0,removed_private_function_count=1,
        original_source_reconstruction=dict(bytes=len(restored),sha256=sha(restored),complete_forward_and_inverse_equal=True),
        exact_inlined_sequences=sequences,prior_complete_reduction_binding=prior_binding,
        actual_current_callers=sorted(actual_callers(IMPORTS[0])),
        current_called_once_on_each_public_admitted_path=True,
        real_caller_external_call_sites=3,real_complete_graph_external_call_sites=7,
        all_original_provider_and_byte_checks_retained=True,measured_new_stack_bounds=None)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-domain-vm-request-abi.v1'
    assert (c['source'],c['source_sha256'],c['source_bytes'],len(raw),c['profile'])==(
        str(SOURCE.relative_to(ROOT)),SOURCE_SHA256,22785,22785,'hepta.hia.program.disjoint.v1')
    assert c['exports']==[dict(symbol=name,arguments=['readbuf','readbuf','mutbuf'],
        root_bytes=[128,122880,size],result='u64',effects=['read','write','trap'],machine_argument_words=6)
        for name,size in zip(CALLER_EXPORTS,(127872,255744),strict=True)]
    graph=c['graph'];spec=composition(LINK_ORDER)
    assert [graph[name] for name in ('expected_objects','expected_abi_records','expected_external_rel32_calls',
        'expected_export_count','expected_metadata_bytes')]==[5,16,7,11,5280]
    assert (graph['caller_exports'],graph['caller_imports'],graph['caller_external_call_sites'])==(2,2,3)
    assert graph['records_by_object']==[4,5,3,3,1] and graph['relocations_by_object']==[3,3,1,0,0]
    assert graph['metadata_by_object']==[1312,1632,992,992,352]
    assert graph['native_gate_capacity']==24 and graph['privileged_imports']==0 and graph['whole_providers_required'] is True
    assert (state.SOURCE_SHA256,state.ABI_SHA256)==(EXPECTED_STATE_SOURCE_SHA256,EXPECTED_STATE_ABI_SHA256)
    original_state=state.source_binding();original_map_binding=map_source_binding()
    assert original_state['source']['sha256']==EXPECTED_STATE_SOURCE_SHA256
    assert original_state['abi']['sha256']==EXPECTED_STATE_ABI_SHA256
    assert len(c['imports'])==2
    first,second=c['imports']
    assert (first['symbol'],first['arguments'],first['root_bytes'],first['result'],first['effects'])==(
        IMPORTS[0],['readbuf','readbuf'],[64,122880],'u64',['read','trap'])
    assert (first['source_sha256'],first['abi_sha256'])==(EXPECTED_STATE_SOURCE_SHA256,EXPECTED_STATE_ABI_SHA256)
    assert [first[name] for name in ('whole_reference_objects','whole_reference_abi_records',
        'whole_reference_relocations','whole_reference_exports','whole_reference_metadata_bytes')]==[3,11,4,8,3616]
    assert (second['symbol'],second['arguments'],second['root_bytes'],second['result'],second['effects'])==(
        MAP_EXPORT,['readbuf','mutbuf','mutbuf'],[64,32,544],'u32',['read','write','trap'])
    assert second['source_sha256']==EXPECTED_MAP_SOURCE_SHA256 and second['whole_object_required'] is True
    assert [second[name] for name in ('imports','abi_records','external_relocations','metadata_bytes')]==[0,1,0,352]
    assert (first['static_call_sites'],second['static_call_sites'])==(2,1)
    assert first['call_functions']==list(CALLER_EXPORTS) and first['calls_per_admitted_public_path']==1
    assert first['inlined_borrow_is_exact_original_sequence'] is True
    sync=c['current_dependency_synchronization']
    assert sync['status']=='SOURCE_ONLY_UNMEASURED' and sync['request_hia_unchanged'] is True
    assert sync['state_source_checkpoint']==first['source_ref']=='0f8b2e542eb958eb33d24d528136b3b5aff5cc5c'
    assert (sync['after']['source_sha256'],sync['after']['abi_sha256'])==(EXPECTED_STATE_SOURCE_SHA256,EXPECTED_STATE_ABI_SHA256)
    assert sync['after']['source_git_blob']==first['source_git_blob']=='185b4bce5a2c207d92be134c45857be63121bf90'
    assert sync['after']['abi_git_blob']==first['abi_git_blob']=='6dcce536cdcec1aae2a44b860c13639c4e542e80'
    assert sync['state_reference_graph']==dict(objects=3,records=11,relocations=4,exports=8,metadata_bytes=3616)
    assert sync['old_native_and_model_evidence_reassigned'] is False and sync['new_object_hashes'] is None
    assert first['actual_object_sha256'] is second['actual_object_sha256'] is None
    roots=c['roots']
    for name in ('caller_owned_and_fully_allocated','exact_lengths_before_payload','readonly_envelope',
        'readonly_complete_current','current_has_no_write_paths','raw_frame160_not_an_argument',
        'successful_preparation_assigns_every_plan_byte','no_implicit_alias_to_live_context'):
        assert roots[name] is True
    assert roots['user_or_physical_pointer_dereference'] is False
    assert roots['prepare_writable_root']==dict(name='plan',bytes=127872)
    assert roots['validate_writable_root']==dict(name='bundle',bytes=255744)
    assert c['envelope']['bytes']==128 and c['envelope']['raw_number_mask']=='4294967295'
    assert c['envelope']['accepted_canonical_numbers']==[9,10,11]
    plan=c['plan'];assert plan['bytes']==127872
    assert [(r['name'],r['offset'],r['bytes']) for r in plan['regions']]==[
        ('header',0,128),('original_envelope',128,128),('complete_current_snapshot',256,122880),
        ('canonical_request',123136,64),('original_provider_reply',123200,32),('complete_staged_owner',123232,4640)]
    cursor=0
    for row in plan['regions']:assert row['offset']==cursor;cursor+=row['bytes']
    assert cursor==127872 and plan['complete_snapshot_owner']==dict(offset=4352,bytes=4640)
    assert plan['nested_regions']==[dict(name='staged_metadata',offset=123232,bytes=4096),dict(name='staged_book',offset=127328,bytes=544)]
    assert plan['header_magic_u64']=='3544422320817064776' and plan['version']==1
    assert [row['offset'] for row in plan['header_words']]==list(range(0,128,8))
    for name in ('magic_stored_last','magic_write_is_not_atomic_publication','magic_is_not_commit_authority',
        'zero_completed_is_never_inferred_from_count','disposition_is_not_actual_syscall_return'):
        assert plan[name] is True
    prepare=c['prepare'];validation=c['validate']
    assert prepare['preflight_refusal_writes']==[] and prepare['private_write_intervals']==[dict(offset=0,bytes=127872)]
    assert prepare['phase0_complete_owner_preservation_checked'] is prepare['empty_count_precedes_overflow'] is True
    assert prepare['phase0_book_mutation_authorized'] is prepare['post_stage_error_rolls_back_private_plan'] is False
    assert prepare['partial_mprotect_ENOMEM']==dict(canonical_number=10,result_u64='18446744073709551604',
        count_positive=True,continuation_required=True)
    assert validation['bundle_bytes']==255744 and validation['input_plan']==dict(offset=0,bytes=127872,read_only_for_entire_call=True)
    assert validation['work']==validation['recompute_write_interval']==dict(offset=127872,bytes=127872)
    assert validation['early_refusal_preserves_whole_bundle'] is validation['input_plan_never_written'] is True
    assert validation['late_refusal_may_leave_published_work_report'] is validation['work_is_not_a_commit_target'] is True
    original=(ROOT/'src/disk_init_vm_frame.hepta').read_bytes()
    assert sha(original)==ORIGINAL_VM_SOURCE_SHA256==c['original_semantics']['source_sha256']==c['derivation']['source_sha256']
    semantic_functions={}
    for row in c['original_semantics']['source_functions']:
        body=function_bytes(original,row['name']);assert len(body)==row['bytes'] and sha(body)==row['sha256']
        semantic_functions[row['name']]=dict(bytes=len(body),sha256=sha(body))
    d=c['derivation'];rename=d['exact_identifier_renames']
    assert rename==dict(ac_read='vr_read',ac_write='vr_write',ac_work_read='vr_work_read',ac_copy='vr_copy')
    pattern=rb'\b(?:'+b'|'.join(re.escape(name.encode()) for name in rename)+rb')\b'
    derived=[]
    for row in d['inherited_helpers']:
        before=function_bytes(original,row['original']);after=function_bytes(raw,row['derived'])
        assert (len(before),sha(before))==(row['original_bytes'],row['original_sha256'])
        expected=re.sub(pattern,lambda match:rename[match.group().decode()].encode(),before)
        assert after==expected and (len(after),sha(after))==(row['derived_bytes'],row['derived_sha256'])
        derived.append(dict(original_function=row['original'],derived_function=row['derived'],
            original_sha256=sha(before),derived_sha256=sha(after),only_exact_identifier_renames=True))
    assert len(derived)==4
    new={}
    for row in d['new_functions']:
        body=function_bytes(raw,row['name']);assert (len(body),sha(body))==(row['bytes'],row['sha256'])
        new[row['name']]=dict(bytes=len(body),sha256=sha(body))
    names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(names)==len(set(names))==d['complete_function_count']==30
    assert len(new)==d['new_function_count']==26
    assert set(new)|{r['derived_function'] for r in derived}=={name.decode() for name in names}
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[2,1]
    reduction_binding=verify_current_admission_inlining(raw,c)
    q=c['qualification']
    assert q['required_stack']==dict(capacity=65536,safety_factor=3,margin=4096,
        formula='3 * (8 + exact complete native export bound) + 4096 <= 65536',all_exports=11)
    assert q['required_original_gate']==dict(object_capacity=24,whole_objects=True,complete_metadata=True,
        all_external_calls=True,original_limits_unchanged=True)
    design=c['planned_strict_builder']
    assert design['total_required_subject_object_compiles']==24 and design['total_required_native_gates']==5
    assert design['state_reference']['required_subject_object_compiles']==12
    assert design['map_reference']['required_subject_object_compiles']==2
    assert design['combined']['required_subject_object_compiles']==10 and design['combined']['roles']==list(LINK_ORDER)
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        original_state_source_binding=original_state,original_map_source_binding=original_map_binding,
        original_semantic_function_identities=semantic_functions,exact_derived_functions=derived,
        new_function_identities=new,stack_reduction_binding=reduction_binding,complete_original_four_provider_sources_preserved=True,
        provider_preservation_basis='complete fresh references at the declared current source revisions',
        selected_state_source_checkpoint=sync['state_source_checkpoint'],historical_f37_state_object_identity_claimed=False,
        expected_original_object_hashes_not_fabricated=True,full_current_bytes_preserved=122880,
        full_private_owner_bytes=4640,validator_input_plan_preserved=True,validator_work_half_writable=True,
        old_vm_and_usercopy_sources_unchanged=True,request_admission_is_actual_syscall_return=False,
        request_admission_is_commit_authorization=False,request_admission_proves_physical_zero=False,
        config_numbers_prove_actual_pointer_identity=False,hardware_task_provenance_qualified=False)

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
    if role in ('state','paging','owner'):
        original=state.inspect_object(row,'caller' if role=='state' else role)
        assert original[0]==raw and original[3]==records
        assert row['source_sha256']==sha(ROLE_SOURCES[role].read_bytes())
    elif role=='map':assert row['source_sha256']==EXPECTED_MAP_SOURCE_SHA256
    return raw,parsed,exports,records

def compile_source(output,compiler,source,*,name='default-task-domain-vm-request'):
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
    for role in set(roles)&{'owner','map'}:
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
    the explicitly enumerated one- or five-object subjects use this static-only link; no CDLL is constructed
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
    spec=composition(roles)
    library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-domain-vm-request-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,subject_entry_calls=0)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
            bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
            complete=bound['bytes']+8;required=3*complete+4096
            result['exports'][name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
            if receipt_path is not None:write_json(receipt_path,result)
        worst=max(spec['exports'],key=lambda name:result['exports'][name]['required_stack_bytes'])
        result.update(maximum_export=worst,required_stack_bytes=result['exports'][worst]['required_stack_bytes'],
            all_declared_complete_export_graphs_analyzed=True,complete_export_count=spec['export_count'])
        failures={name:row for name,row in result['exports'].items() if row['required_stack_bytes']>65536}
        assert not failures,dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            failing_complete_export_bounds=failures)
        assert identity(library)==before and identity(decoder)==decoder_id
        result['status']='PASS'
        return result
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
        expected=ROLE_SOURCES[role].read_bytes();path=Path(row['path']);raw=path.read_bytes()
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
    result['stack']=measure_stack(graph['linked']['path'],roles=roles,receipt_path=output/'standalone-stack.json')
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
    assert result['stack']['complete_export_count']==spec['export_count']
    assert result['declared_composition']==dict(roles=list(roles),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])
    assert json.loads((parent.parent/'standalone-stack.json').read_bytes())==result['stack']
    return result

def build_map_reference(output,*,compilers,compiler_qualification,tools):
    """Independently compile and admit the complete original map, without its old loader."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(MAP_SCHEMA,output);write_json(output/'report.json',result)
    try:
        result.update(binding=map_source_binding(),source_inputs=snapshot_sources(output),
            compilers={name:compilers[name] for name in ('core','views')},
            compiler_qualifications=dict(views=compiler_qualification),tools=dict(tools))
        verify_environment(result,('core','views'))
        write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        row=compile_source(objects,Path(compilers['views']['path']),original_map.SOURCES['map'].read_bytes(),
            name='domain-vm-request-map-reference')
        inspect_object(row,'map')
        result.update(map=row,completed_object_compiles=[row])
        write_json(output/'report.json',result)
        bind_graph(result,output,[row],MAP_ORDER,Path(compilers['core']['path']))
        result.update(status='COMPILED',native_object_count=1,ordinary_export_count=1,
            component_empty_PATH_compiles=2,reference_empty_PATH_compiles=0,
            total_subject_object_compiles=2,original_native_gate_calls_with_subject_inputs=1)
        result['output_files']=output_files(output)
        verify_map_reference(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify_map_reference(result):
    assert result['schema']==MAP_SCHEMA and result['status']=='COMPILED'
    assert result['binding']==map_source_binding()
    verify_sources(result);verify_environment(result,('core','views'));verify_scope(result)
    assert (result['native_object_count'],result['ordinary_export_count'])==(1,1)
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(2,0,2,1)
    verify_graph(result,[result['map']],MAP_ORDER)
    verify_outputs(result)
    return result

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
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,
            compiler_qualifications=qualifications,tools=tools)
        write_json(output/'report.json',result)
        original=state.build(output/'state-reference',core_compiler=core,disjoint_compiler_dir=directory)
        state.verify(original)
        reference_path=output/'state-reference/report.json'
        assert json.loads(reference_path.read_bytes())==original
        reference_rows=dict(state=original['caller'],paging=original['paging'],owner=original['owner'])
        result['original_state_reference']=dict(report=identity(reference_path),objects=dict(reference_rows),
            state_source_sha256=EXPECTED_STATE_SOURCE_SHA256,state_abi_sha256=EXPECTED_STATE_ABI_SHA256,
            complete_original_object_sha256={name:row['object_sha256'] for name,row in reference_rows.items()},
            original_paging_reference_report=original['original_paging_reference']['report'],
            subject_entry_calls=0,subject_library_loaded=False,
            whole_object_comparison='fresh double compiles must match all three original standalone state graph objects byte-for-byte')
        write_json(output/'report.json',result)
        map_reference=build_map_reference(output/'map-reference',compilers=compilers,
            compiler_qualification=qualifications['views'],tools=tools)
        verify_map_reference(map_reference)
        map_path=output/'map-reference/report.json'
        assert json.loads(map_path.read_bytes())==map_reference
        reference_rows['map']=map_reference['map']
        result['original_map_reference']=dict(report=identity(map_path),object=map_reference['map'],
            source_sha256=EXPECTED_MAP_SOURCE_SHA256,complete_original_object_sha256=map_reference['map']['object_sha256'],
            subject_entry_calls=0,subject_library_loaded=False,
            original_model_source_binding=map_reference['binding'])
        write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),ROLE_SOURCES[role].read_bytes(),
                name='domain-vm-request-'+role)
            inspect_object(row,role)
            if role!='caller':
                assert row['object_sha256']==reference_rows[role]['object_sha256']
                assert Path(row['path']).read_bytes()==Path(reference_rows[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=5,preserved_original_objects=4,new_caller_count=1,
            ordinary_export_count=11,preserved_original_exports=9,
            component_empty_PATH_compiles=10,reference_empty_PATH_compiles=14,total_subject_object_compiles=24,
            original_native_gate_calls_with_subject_inputs=5,
            reference_compile_breakdown=dict(state=12,map=2),
            reference_gate_breakdown=dict(state=3,map=1,combined=1))
        result['output_files']=output_files(output)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    verify_sources(result);verify_environment(result,('core','disjoint','views'));verify_scope(result)
    output=Path(result['output']).resolve()
    reference=result['original_state_reference']
    assert identity(reference['report']['path'])==reference['report']
    original=state.verify(json.loads(Path(reference['report']['path']).read_bytes()))
    assert Path(reference['report']['path'])==output/'state-reference/report.json'
    assert original['compilers']=={name:result['compilers'][name] for name in ('core','disjoint')}
    assert original['compiler_qualifications']==dict(disjoint=result['compiler_qualifications']['disjoint'])
    assert reference['objects']==dict(state=original['caller'],paging=original['paging'],owner=original['owner'])
    assert reference['complete_original_object_sha256']=={name:row['object_sha256'] for name,row in reference['objects'].items()}
    assert (reference['state_source_sha256'],reference['state_abi_sha256'])==(EXPECTED_STATE_SOURCE_SHA256,EXPECTED_STATE_ABI_SHA256)
    assert reference['original_paging_reference_report']==original['original_paging_reference']['report']
    assert reference['subject_entry_calls']==0 and reference['subject_library_loaded'] is False
    assert original['subject_library_loaded'] is False and original['subject_entry_calls']==0
    assert (original['native_object_count'],original['ordinary_export_count'])==(3,8)
    assert (original['component_empty_PATH_compiles'],original['reference_empty_PATH_compiles'],
        original['original_native_gate_calls_with_subject_inputs'])==(6,6,3)
    map_ref=result['original_map_reference']
    assert identity(map_ref['report']['path'])==map_ref['report']
    original_map_report=verify_map_reference(json.loads(Path(map_ref['report']['path']).read_bytes()))
    assert Path(map_ref['report']['path'])==output/'map-reference/report.json'
    assert original_map_report['compilers']=={name:result['compilers'][name] for name in ('core','views')}
    assert original_map_report['compiler_qualifications']==dict(views=result['compiler_qualifications']['views'])
    assert original_map_report['tools']==result['tools']
    assert map_ref['object']==original_map_report['map']
    assert map_ref['source_sha256']==EXPECTED_MAP_SOURCE_SHA256
    assert map_ref['complete_original_object_sha256']==map_ref['object']['object_sha256']
    assert map_ref['original_model_source_binding']==original_map_report['binding']
    assert map_ref['subject_entry_calls']==0 and map_ref['subject_library_loaded'] is False
    refs={**reference['objects'],'map':map_ref['object']}
    assert set(refs)=={'state','paging','owner','map'}
    for role,row in refs.items():
        assert result[role]['object_sha256']==row['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(row['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(10,14,24,5)
    assert result['reference_compile_breakdown']==dict(state=12,map=2)
    assert result['reference_gate_breakdown']==dict(state=3,map=1,combined=1)
    assert result['reference_empty_PATH_compiles']==original['component_empty_PATH_compiles']+original['reference_empty_PATH_compiles']+original_map_report['total_subject_object_compiles']
    assert result['total_subject_object_compiles']==result['component_empty_PATH_compiles']+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==original['original_native_gate_calls_with_subject_inputs']+original_map_report['original_native_gate_calls_with_subject_inputs']+1
    rows=[result[name] for name in LINK_ORDER]
    verify_graph(result,rows,LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],
        result['ordinary_export_count'],result['preserved_original_exports'])==(5,4,1,11,9)
    verify_outputs(result)
    return result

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
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,one_external_call_return_bytes=8,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        request_admission_is_actual_syscall_return=False,request_admission_is_commit_authorization=False,
        request_admission_proves_physical_zero=False,physical_page_accesses=0,guest_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
