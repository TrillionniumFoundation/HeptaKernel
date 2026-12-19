#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the domain VM-state graph and bind complete bytes without loading its library."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_domain_paging_build_support as paging
import disk_init_exec_start_build_support as foundation
from hia_link_views_support import abi_records
owner=paging.owner
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,stack,unified=foundation.disjoint,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_domain_vm_state.hepta'
ABI=ROOT/'compatibility/default-task-domain-vm-state-abi.json'
DOC=ROOT/'docs/native-default-task-domain-vm-state.md'
SCHEMA='heptakernel.default-task-domain-vm-state-native.v1'
SOURCE_SHA256='087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e'
ABI_SHA256='ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214'
CALLER_EXPORTS=('native_default_task_domain_vm_state_init','native_default_task_domain_vm_state_check','native_default_task_domain_vm_state_stage_check')
IMPORTS=('native_default_task_domain_paging_check','native_default_task_domain_owner_check')
EXPORTS=CALLER_EXPORTS+paging.CALLER_EXPORTS+owner.EXPORTS
LINK_ORDER=('caller','paging','owner')
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,6],1,10,4,0,1],
 [CALLER_EXPORTS[2],2,[6,6],1,10,4,0,1],
 [IMPORTS[0],1,[6,6,6],1,10,6,1,1],
 [IMPORTS[1],1,[6,6],1,10,4,2,1]]
ROLE_IMPORT_SITES={'caller':[IMPORTS[0],IMPORTS[1],IMPORTS[1]],'paging':[IMPORTS[1]],'owner':[]}
EXPECTED_PAGING_SOURCE_SHA256='4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f'
EXPECTED_PAGING_ABI_SHA256='1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854'
EXPECTED_OWNER_SOURCE_SHA256='7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415'
EXPECTED_OWNER_ABI_SHA256='cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971'
ORIGINAL_VM_SOURCE_SHA256='58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774'

def source_paths():
    paths={SOURCE,ABI,DOC,Path(__file__).resolve(),ROOT/'src/disk_init_vm_frame.hepta',
        *paging.source_paths(),*stack.source_paths(),*disjoint.input_paths(),*unified.prelink_input_paths()}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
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

def check_stage_frame_refactor(raw,contract):
    """Reconstruct the complete fixed predecessor and every changed HIA body."""
    r=contract['derivation']['check_stage_frame_reduction'];recipe=r['reconstruction']
    assert r['schema']=='heptakernel.default-task-domain-vm-state-check-frame-refactor.v1'
    assert r['predecessor_commit']=='fe3f64cc127fb49acb3c44c65b00292d8ec4cca4'
    assert r['predecessor_source']==dict(bytes=49800,
        sha256='13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e',
        git_blob_sha1='2a3526d838a3e1e5e4c602daa763f8ebef884934')
    changed={'native_default_task_domain_vm_state_check','native_default_task_domain_vm_state_stage_check','dc_admit'}
    removed={'dc_owner_live','dc_owner_stage'}
    added=('dc_check_shape','dc_stage_after_current','dc_stage_relation')
    assert set(recipe['changed_predecessor_bodies'])==changed
    assert set(recipe['removed_predecessor_bodies'])==removed
    order=recipe['original_function_order']
    assert len(order)==len(set(order))==33
    names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(names)==len(set(names))==34
    current={name.decode():function_bytes(raw,name.decode()) for name in names}
    assert set(current)==set(order)-removed|set(added)
    assert raw[:raw.index(b'\nfn ')+1]==recipe['original_header'].encode()
    prior={}
    for name in order:
        if name in changed:prior[name]=recipe['changed_predecessor_bodies'][name].encode()
        elif name in removed:prior[name]=recipe['removed_predecessor_bodies'][name].encode()
        else:prior[name]=current[name]
    predecessor=recipe['original_header'].encode()+b'\n'.join(prior[name] for name in order)+b'\n'
    assert len(predecessor)==49800 and sha(predecessor)==r['predecessor_source']['sha256']
    for name in order:assert function_bytes(predecessor,name)==prior[name]
    def rename(body,mapping):
        return re.sub(rb'\b[A-Za-z_]\w*\b',lambda match:mapping.get(match[0].decode(),match[0].decode()).encode(),body)
    def block(body,name):
        match=re.search(rb'(?m)^block '+name.encode()+rb'\([^\n]*\)\n([\s\S]*?)(?=^block |^end$)',body)
        assert match is not None,name
        return match[1].rstrip()
    def once(body,before,after):
        assert body.count(before)==1
        return body.replace(before,after)
    old_check=prior['native_default_task_domain_vm_state_check']
    old_stage=prior['native_default_task_domain_vm_state_stage_check']
    shape=b'\n'.join(old_check.splitlines()[2:9])
    assert shape==b'\n'.join(old_stage.splitlines()[2:9])
    live=b'\n'.join(prior['dc_owner_live'].splitlines()[2:-2])
    staged=b'\n'.join(prior['dc_owner_stage'].splitlines()[2:-2])
    live_map=dict(v0='v4',v1='admit_domain_at',v2='admit_domain_bytes',v3='admit_domain',
        v4='admit_owner_at',v5='admit_owner_bytes',v6='admit_owner',v7='v5')
    stage_map=dict(v0='v5',v1='v6',v2='v7',v3='v8',v4='v9',v5='v10',v6='v11',v7='v12')
    live_inline=rename(live,live_map);stage_inline=rename(staged,stage_map)
    expected={}
    expected['dc_check_shape']=(b'fn dc_check_shape(v0:readbuf,v1:readbuf) -> (bool) effects() entry(start)\n'
        b'block start(v0:readbuf,v1:readbuf)\n'+shape+b'\n  ret(v8)\nend')
    expected['dc_admit']=once(prior['dc_admit'],
        b'  v5:u64 = call(v4) {"function":"dc_owner_live"}',live_inline)
    expected['native_default_task_domain_vm_state_check']=(
        b'fn native_default_task_domain_vm_state_check(v0:readbuf,v1:readbuf) -> (u64) effects(read,trap) entry(start)\n'
        b'block start(v0:readbuf,v1:readbuf)\n'
        b'  v2:bool = call(v0,v1) {"function":"dc_check_shape"}\n'
        b'  branch v2 admit(v0,v1) shape()\nblock admit(v3:readbuf,v4:readbuf)\n'
        +rename(block(old_check,'admit'),dict(v9='v3',v10='v4',v11='v5'))
        +b'\nblock shape()\n'+rename(block(old_check,'shape'),dict(v12='v6'))+b'\nend')
    expected['native_default_task_domain_vm_state_stage_check']=(
        b'fn native_default_task_domain_vm_state_stage_check(v0:readbuf,v1:readbuf) -> (u64) effects(read,trap) entry(start)\n'
        b'block start(v0:readbuf,v1:readbuf)\n'
        b'  v2:bool = call(v0,v1) {"function":"dc_check_shape"}\n'
        b'  branch v2 admit(v0,v1) shape()\nblock admit(v3:readbuf,v4:readbuf)\n'
        +rename(block(old_stage,'admit'),dict(v9='v3',v10='v4',v11='v5',v12='v6',v13='v7',headroom='stage'))
        +b'\nblock stage(v8:readbuf)\n  v9:u64 = call(v8) {"function":"dc_stage_after_current"}\n  ret(v9)'
        +b'\nblock shape()\n'+rename(block(old_stage,'shape'),dict(v33='v10'))
        +b'\nblock refused(v11:u64)\n'+rename(block(old_stage,'refused'),dict(v37='v11'))+b'\nend')
    headroom=rename(block(old_stage,'headroom'),dict(v14='v0',v15='v1',v16='v2',v17='v3',v18='v4'))
    stage_owner=rename(block(old_stage,'owner'),dict(v19='v5',v20='v12',v21='v13',v22='v14',generation='relation'))
    stage_owner=once(stage_owner,b'  v12:u64 = call(v5) {"function":"dc_owner_stage"}',stage_inline)
    expected['dc_stage_after_current']=(
        b'fn dc_stage_after_current(v0:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(v0:readbuf)\n'
        +headroom+b'\nblock owner(v5:readbuf)\n'+stage_owner
        +b'\nblock relation(v15:readbuf)\n  v16:u64 = call(v15) {"function":"dc_stage_relation"}\n  ret(v16)'
        +b'\nblock overflow()\n'+rename(block(old_stage,'overflow'),dict(v34='v17'))
        +b'\nblock refused(v18:u64)\n'+rename(block(old_stage,'refused'),dict(v37='v18'))+b'\nend')
    generation=rename(block(old_stage,'generation'),dict(v23='v0',v24='v1',v25='v2',v26='v3',v27='v4',v28='v5',v29='v6',v30='v7'))
    table=rename(block(old_stage,'table'),dict(v31='v8',v32='v9'))
    expected['dc_stage_relation']=(
        b'fn dc_stage_relation(v0:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(v0:readbuf)\n'
        +generation+b'\nblock table(v8:readbuf)\n'+table
        +b'\nblock internal()\n'+rename(block(old_stage,'internal'),dict(v35='v10'))
        +b'\nblock ok()\n'+rename(block(old_stage,'ok'),dict(v36='v11'))+b'\nend')
    assert set(expected)==changed|set(added)
    for name,body in expected.items():assert current[name]==body,name
    reconstructed=(recipe['original_header'].encode()
        +b'\n'.join(expected.get(name,prior[name]) for name in order if name not in removed)
        +b'\n'+b'\n'.join(expected[name] for name in added)+b'\n')
    assert reconstructed==raw
    expected_fragments=[
        ('shared exact seven-instruction shape',shape,shape,{}),
        ('inline original current-owner entire borrowed call',live,live_inline,live_map),
        ('inline original candidate-owner entire borrowed call',staged,stage_inline,stage_map),
        ('complete generation headroom including branch',block(old_stage,'headroom'),headroom,
            dict(v14='v0',v15='v1',v16='v2',v17='v3',v18='v4')),
        ('complete next-generation relation including branch',block(old_stage,'generation'),generation,
            dict(v23='v0',v24='v1',v25='v2',v26='v3',v27='v4',v28='v5',v29='v6',v30='v7')),
        ('original opposite-bank checker and selection',block(old_stage,'table'),table,dict(v31='v8',v32='v9')),
        ('original generation overflow',block(old_stage,'overflow'),
            block(current['dc_stage_after_current'],'overflow'),dict(v34='v17')),
        ('original relation mismatch',block(old_stage,'internal'),
            block(current['dc_stage_relation'],'internal'),dict(v35='v10')),
        ('original stage success',block(old_stage,'ok'),
            block(current['dc_stage_relation'],'ok'),dict(v36='v11'))]
    assert len(recipe['exact_fragments'])==len(expected_fragments)==9
    for row,(label,before,after,mapping) in zip(recipe['exact_fragments'],expected_fragments,strict=True):
        assert row['name']==label and row['rename_map']==mapping
        assert row['original'].encode()==before and row['actual'].encode()==after
        assert rename(before,mapping)==after and row['exact_text_reconstructed'] is True
        for field,body in (('original_identity',before),('actual_identity',after)):
            assert row[field]['bytes']==len(body) and row[field]['sha256']==sha(body)
    preserved=set(order)-changed-removed
    assert len(preserved)==28 and all(current[name]==prior[name] for name in preserved)
    assert r['original_function_count']==33 and r['function_count']==34
    assert {row['function'] for row in r['original_complete_functions_preserved']}==preserved
    for row in r['original_complete_functions_preserved']:
        assert row['bytes']==len(current[row['function']]) and row['sha256']==sha(current[row['function']])
    for field,wanted in (('changed_functions',changed),('removed_private_functions',removed)):
        assert {row['name'] for row in r[field]}==wanted
        for row in r[field]:
            assert row['before']==dict(bytes=len(prior[row['name']]),sha256=sha(prior[row['name']]))
            assert row['after']==(None if field=='removed_private_functions' else
                dict(bytes=len(current[row['name']]),sha256=sha(current[row['name']])))
    assert {row['function'] for row in r['added_private_functions']}==set(added)
    for row in r['added_private_functions']:
        assert row['bytes']==len(current[row['function']]) and row['sha256']==sha(current[row['function']])
    inherited={row['function'] for row in contract['derivation']['exact_functions']
        +contract['derivation']['explicitly_changed_functions']}
    assert len(inherited)==14 and inherited<=preserved
    init_closure=set();pending=[CALLER_EXPORTS[0]]
    while pending:
        name=pending.pop()
        if name in init_closure:continue
        init_closure.add(name);assert current[name]==prior[name]
        pending.extend(callee.decode() for callee in re.findall(rb'"function":"(\w+)"',prior[name])
            if callee.decode() in prior)
    assert len(init_closure)==14
    assert raw.count(b'{"function":"dc_stage_after_current"}')==1
    assert raw.count(b'{"function":"dc_stage_relation"}')==1
    assert contract['imports'][1]['call_sites']==['dc_admit','dc_stage_after_current']
    return dict(predecessor_source_sha256=sha(predecessor),predecessor_bytes=len(predecessor),
        complete_predecessor_reconstructed=True,complete_candidate_reconstructed=True,
        preserved_complete_functions=28,changed_complete_functions=3,removed_private_functions=2,
        added_private_functions=3,total_functions=34,exact_moved_fragments=9,
        inherited_complete_functions_unchanged=14,init_local_functions_unchanged=sorted(init_closure),
        original_owner_calls_and_loan_end_order_preserved=True,full_u64_first_refusal_order_preserved=True,
        stage_success_is_commit_authorization=False,source_refactor_grants_execution_credit=False)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-domain-vm-state-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['source_bytes']==len(raw) and c['profile']=='hepta.hia.program.disjoint.v1'
    assert c['exports']=={
        CALLER_EXPORTS[0]:dict(arguments=['config:readbuf','paging:readbuf','context:mutbuf'],root_bytes=[64,24704,122880],result='u64',effects=['read','write','trap'],register_words=6),
        CALLER_EXPORTS[1]:dict(arguments=['config:readbuf','context:readbuf'],root_bytes=[64,122880],result='u64',effects=['read','trap'],register_words=4),
        CALLER_EXPORTS[2]:dict(arguments=['config:readbuf','context:readbuf'],root_bytes=[64,122880],result='u64',effects=['read','trap'],register_words=4)}
    assert c['graph']==dict(objects=3,abi_records=11,external_rel32_calls=4,caller_exports=3,caller_imports=2,
        caller_external_call_sites=3,preserved_provider_exports=5,total_exports=8,records_by_object=[5,3,3],
        relocations_by_object=[3,1,0],metadata_bytes=3616,metadata_by_object=[1632,992,992],
        native_gate_capacity=24,privileged_imports=0,measured=False)
    assert (paging.SOURCE_SHA256,paging.ABI_SHA256)==(EXPECTED_PAGING_SOURCE_SHA256,EXPECTED_PAGING_ABI_SHA256)
    assert (owner.SOURCE_SHA256,owner.ABI_SHA256)==(EXPECTED_OWNER_SOURCE_SHA256,EXPECTED_OWNER_ABI_SHA256)
    original=paging.source_binding()
    assert original['source']['sha256']==EXPECTED_PAGING_SOURCE_SHA256
    assert original['abi']['sha256']==EXPECTED_PAGING_ABI_SHA256
    assert original['original_owner_source_binding']['source']['sha256']==EXPECTED_OWNER_SOURCE_SHA256
    assert original['original_owner_source_binding']['abi']['sha256']==EXPECTED_OWNER_ABI_SHA256
    assert sha((ROOT/'src/disk_init_vm_frame.hepta').read_bytes())==ORIGINAL_VM_SOURCE_SHA256
    assert paging.CALLER_EXPORTS==('native_default_task_domain_paging_init','native_default_task_domain_paging_check')
    assert owner.EXPORTS==('native_default_task_domain_owner_init','native_default_task_domain_owner_check','native_default_task_pair_owner_check')
    assert len(c['imports'])==2
    for index,(symbol,source_sha,abi_sha,roots,exports) in enumerate((
            (IMPORTS[0],EXPECTED_PAGING_SOURCE_SHA256,EXPECTED_PAGING_ABI_SHA256,[64,65600,24704],paging.CALLER_EXPORTS),
            (IMPORTS[1],EXPECTED_OWNER_SOURCE_SHA256,EXPECTED_OWNER_ABI_SHA256,[16384,4640],owner.EXPORTS))):
        row=c['imports'][index]
        assert (row['symbol'],row['arguments'],row['root_bytes'],row['result'],row['effects'])==(symbol,['readbuf']*len(roots),roots,'u64',['read','trap'])
        assert row['source_sha256']==source_sha and row['abi_sha256']==abi_sha
        assert row['whole_object_required'] is True and row['retained_exports']==list(exports)
        assert row['static_call_sites']==index+1 and row['object_sha256'] is None
    assert (c['context']['bytes'],c['context']['vm_prefix_bytes'],c['context']['vfs_start'])==(122880,40960,65600)
    regions={row['name']:[row['offset'],row['bytes']] for row in c['context']['regions']}
    assert {name:regions[name] for name in ('configuration','logical_state','live_owner','staged_owner',
        'anonymous_bank0','anonymous_bank1','immutable_domain','complete_preserved_vfs_and_extended_context')}=={
        'configuration':[0,256],'logical_state':[256,128],'live_owner':[4096,4640],
        'staged_owner':[12288,4640],'anonymous_bank0':[32768,4096],'anonymous_bank1':[36864,4096],
        'immutable_domain':[40960,16384],'complete_preserved_vfs_and_extended_context':[65600,57280]}
    assert c['context']['old_pool12288_or_claim12288_interpretation_allowed'] is False
    assert c['context']['domain_roles']==['code','stack','data0','data1','data2','data3']
    assert c['config']['all_eight_words_checked'] is c['config']['receipt_included_in_exclusions'] is True
    assert c['config']['complete_paging_image_extent_bytes']==24704
    assert c['header']['magic_u64']=='3544406906179439432' and c['state']['magic_u64']=='3544424498365483848'
    assert len(c['header']['all_fields'])==32 and len(c['state']['words'])==16
    assert c['initialization']['write_ranges']==[[12288,4640],[8,248],[264,120],[256,8],[0,8]]
    assert c['initialization']['preserved_ranges']==[[384,11904],[16928,105952]]
    assert c['initialization']['all_refusals_before_first_write'] is True
    assert c['initialization']['provider_calls_after_first_write']==0
    assert c['initialization']['publishes_hardware_pde_or_cr3'] is False
    stage=c['staged_check']
    for name in ('all_roots_unchanged','expected_next_generation_only','initial_copied_stage_not_ready',
        'current_and_staged_are_alternative_states_of_one_domain','external_transaction_owner_must_bind_requested_delta_freshness_and_completion'):
        assert stage[name] is True
    for name in ('two_simultaneous_live_allocation_grants','success_is_request_transition_validation',
        'success_is_zero_completion_proof','success_is_commit_or_publish_authorization','success_is_hardware_activation_proof'):
        assert stage[name] is False
    assert stage['owner_borrow']==[12288,4640] and stage['book_borrow']==[16384,544]
    assert stage['table_selection']==dict(current_zero=[36864,4096],current_one=[32768,4096])
    assert c['qualification']['stack_policy']==dict(bytes=65536,multiplier=3,reserve=4096,
        formula='3*(8+complete native export transitive bound)+4096 <= 65536')
    derived=[];d=c['derivation']
    for item in d['exact_functions']:
        source=(ROOT/item['source']).read_bytes();assert sha(source)==item['source_sha256']
        before=function_bytes(source,item['original_function']);after=function_bytes(raw,item['function'])
        assert sha(before)==item['original_function_sha256']
        expected=before.replace(b'fn '+item['original_function'].encode()+b'(',b'fn '+item['function'].encode()+b'(',1)
        rename=d['exact_rename_maps']['paging' if item['source']==str(paging.SOURCE.relative_to(ROOT)) else 'vm']
        for old,new in rename.items():
            expected=expected.replace(b'"function":"'+old.encode()+b'"',b'"function":"'+new.encode()+b'"')
        assert after==expected and sha(after)==item['derived_function_sha256']
        derived.append(dict(original_function=item['original_function'],derived_function=item['function'],
            original_sha256=sha(before),derived_sha256=sha(after),only_exact_definition_and_call_renames=True))
    assert len(derived)==12
    transformed=[]
    for item in d['explicitly_changed_functions']:
        source=(ROOT/item['source']).read_bytes();assert sha(source)==item['source_sha256']==ORIGINAL_VM_SOURCE_SHA256
        before=function_bytes(source,item['original_function']);after=function_bytes(raw,item['function'])
        assert sha(before)==item['original_function_sha256'];expected=before
        for replacement in item['exact_replacements']:
            old=replacement['before'].encode();new=replacement['after'].encode()
            assert expected.count(old)==1;expected=expected.replace(old,new)
        for old,new in item.get('call_root_replacements',[]):
            assert old.encode() in expected;expected=expected.replace(old.encode(),new.encode())
        if 'global_type_replacement' in item:
            row=item['global_type_replacement'];assert row['before'].encode() in expected
            expected=expected.replace(row['before'].encode(),row['after'].encode())
        for old,new in item['call_rename_map'].items():
            expected=expected.replace(b'"function":"'+old.encode()+b'"',b'"function":"'+new.encode()+b'"')
        assert after==expected and sha(after)==item['derived_function_sha256']
        transformed.append(dict(original_function=item['original_function'],derived_function=item['function'],
            original_sha256=sha(before),derived_sha256=sha(after),complete_explicit_transformation_reconstructed=True))
    assert [row['derived_function'] for row in transformed]==['dc_state','dc_live_table']
    names=re.findall(rb'(?m)^fn (\w+)\(',raw);assert len(names)==len(set(names))==34
    inherited={r['derived_function'] for r in derived+transformed}
    new={}
    for row in d['new_functions']:
        body=function_bytes(raw,row['function'])
        assert len(body)==row['bytes'] and sha(body)==row['sha256']
        new[row['function']]=dict(bytes=len(body),sha256=sha(body))
    assert len(new)==20 and set(new)|inherited=={name.decode() for name in names}
    exclusion={}
    for name in ('dc_config_extents','dc_config_disjoint'):
        body=function_bytes(raw,name)
        assert body.count(b'{"value":24704}')==1 and b'{"value":24576}' not in body
        exclusion[name]=dict(function_sha256=sha(body),actual_image_extent_bytes=24704,receipt_bytes_included=128)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[1,2]
    frame_revision=check_stage_frame_refactor(raw,c)
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        original_paging_source_binding=original,exact_derived_functions=derived,
        explicitly_transformed_functions=transformed,new_function_identities=new,
        complete_image_and_receipt_exclusion=exclusion,check_stage_frame_refactor=frame_revision,
        complete_original_paging_and_owner_sources_preserved=True,
        expected_original_object_hashes_not_fabricated=True,old_consumer_sources_unchanged=True,
        current_and_candidate_are_alternative_states=True,stage_success_is_commit_authorization=False,
        stage_success_proves_requested_delta=False,stage_success_proves_physical_zero=False,
        config_numbers_prove_actual_pointer_identity=False,hardware_firmware_provenance_qualified=False)

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports={'caller':CALLER_EXPORTS,'paging':paging.CALLER_EXPORTS,'owner':owner.EXPORTS}[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected={'caller':RECORDS,'paging':paging.RECORDS,'owner':owner.RECORDS}[role]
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
    if role!='caller':
        original=paging.inspect_object(row,'caller' if role=='paging' else 'owner')
        assert original[0]==raw and original[3]==records
        assert row['source_sha256']==(EXPECTED_PAGING_SOURCE_SHA256 if role=='paging' else EXPECTED_OWNER_SOURCE_SHA256)
    return raw,parsed,exports,records

def compile_source(output,compiler,source,*,name='default-task-domain-vm-state'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def text_bindings(caller,paging_row,owner_row,library):
    rows=(caller,paging_row,owner_row)
    inspected=[inspect_object(row,role) for role,row in zip(LINK_ORDER,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(EXPORTS)
    for role,row,(raw,parsed,exports,records) in zip(LINK_ORDER,rows,inspected,strict=True):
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
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,3616)
    assert section['data']==b''.join(metadata)
    assert results['owner']['original_text_sha256']==results['owner']['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==4
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_five_original_provider_exports_preserved=True,only_declared_rel32_changed=True,
        metadata=dict(bytes=3616,sha256=sha(section['data']),alignment=8,explicit_link_order=list(LINK_ORDER),
            record_counts=[5,3,3],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the three subject objects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==3
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema='heptakernel.default-task-domain-vm-state-static-link.v1',status='FAIL',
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
            assert struct.unpack_from('<3Q',answer,8)==(3,len(records),relocations)==(3,11,4)
            order=list(struct.unpack_from('<3Q',answer,32));assert sorted(order)==[0,1,2]
            assert len(answer)==256 and answer[56:]==bytes(200)
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(CALLER_EXPORTS[0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(*rows,shared)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in LINK_ORDER])
            prelink=dict(code=code,objects=3,records=11,relocations=4,order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,receipt_path=None):
    library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-domain-vm-state-stack.v1',status='FAIL',library=before,exports={},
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
        for name in EXPORTS:
            analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
            bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
            complete=bound['bytes']+8;required=3*complete+4096
            result['exports'][name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
            if receipt_path is not None:write_json(receipt_path,result)
        worst=max(EXPORTS,key=lambda name:result['exports'][name]['required_stack_bytes'])
        result.update(maximum_export=worst,required_stack_bytes=result['exports'][worst]['required_stack_bytes'],
            all_eight_complete_export_graphs_analyzed=True)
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

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        hardware_firmware_provenance_qualified=False,exclusive_bootstrap_authority_qualified=False,
        cross_task_physical_binding_qualified=False,old_vm_consumers_compatible=False,task_activation_qualified=False,
        stage_admission_is_commit_authorization=False,stage_admission_proves_requested_delta=False,
        stage_admission_proves_physical_zero=False,physical_current_root_verified=False,
        component_entry_calls=0,original_provider_entry_calls=0,
        physical_page_accesses=0,privileged_subject_operations=0,guest_executions=0,
        subject_library_loaded=False,subject_entry_calls=0,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualifications=dict(disjoint=disjoint.validate_compiler(directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,tools=tools)
        write_json(output/'report.json',result)
        original=paging.build(output/'paging-reference',core_compiler=core,disjoint_compiler_dir=directory)
        paging.verify(original)
        reference_path=output/'paging-reference/report.json'
        assert json.loads(reference_path.read_bytes())==original
        reference_rows=dict(paging=original['caller'],owner=original['owner'])
        result['original_paging_reference']=dict(report=identity(reference_path),objects=reference_rows,
            paging_source_sha256=EXPECTED_PAGING_SOURCE_SHA256,paging_abi_sha256=EXPECTED_PAGING_ABI_SHA256,
            owner_source_sha256=EXPECTED_OWNER_SOURCE_SHA256,owner_abi_sha256=EXPECTED_OWNER_ABI_SHA256,
            complete_original_object_sha256={name:row['object_sha256'] for name,row in reference_rows.items()},
            original_owner_reference_report=original['original_owner_reference']['report'],
            subject_entry_calls=0,
            whole_object_comparison='fresh double compiles compared byte-for-byte against the strict standalone paging graph')
        write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            source={'caller':SOURCE,'paging':paging.SOURCE,'owner':owner.SOURCE}[role].read_bytes()
            row=compile_source(objects,directory/'compiler-rebuilt-2',source,name='domain-vm-state-'+role)
            inspect_object(row,role)
            if role!='caller':
                assert Path(row['path']).read_bytes()==Path(reference_rows[role]['path']).read_bytes()
                assert row['object_sha256']==reference_rows[role]['object_sha256']
            rows.append(row);result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        caller,paging_row,owner_row=rows
        admission=output/'admission';admission.mkdir()
        paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        graph=admit_and_link_static(core,admission,rows)
        result.update(status='COMPILED',caller=caller,paging=paging_row,owner=owner_row,
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=3,preserved_original_objects=2,new_caller_count=1,
            ordinary_export_count=8,preserved_original_exports=5,
            component_empty_PATH_compiles=6,reference_empty_PATH_compiles=6,
            original_native_gate_calls_with_subject_inputs=3,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
            native_text_binding=text_bindings(*rows,graph['linked']['path']))
        result['stack']=measure_stack(graph['linked']['path'],receipt_path=output/'standalone-stack.json')
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    output=Path(result['output']).resolve()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualifications']==dict(
        disjoint=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent))
    reference=result['original_paging_reference'];assert identity(reference['report']['path'])==reference['report']
    original=paging.verify(json.loads(Path(reference['report']['path']).read_bytes()))
    assert Path(reference['report']['path'])==output/'paging-reference/report.json'
    assert original['compilers']==result['compilers'] and original['compiler_qualifications']==result['compiler_qualifications']
    assert reference['objects']==dict(paging=original['caller'],owner=original['owner'])
    assert reference['complete_original_object_sha256']=={name:row['object_sha256'] for name,row in reference['objects'].items()}
    assert (reference['paging_source_sha256'],reference['paging_abi_sha256'])==(EXPECTED_PAGING_SOURCE_SHA256,EXPECTED_PAGING_ABI_SHA256)
    assert (reference['owner_source_sha256'],reference['owner_abi_sha256'])==(EXPECTED_OWNER_SOURCE_SHA256,EXPECTED_OWNER_ABI_SHA256)
    assert reference['subject_entry_calls']==0 and reference['original_owner_reference_report']==original['original_owner_reference']['report']
    assert original['subject_library_loaded'] is False and original['subject_entry_calls']==0
    assert (original['native_object_count'],original['ordinary_export_count'])==(2,5)
    for role in ('paging','owner'):
        assert result[role]['object_sha256']==reference['objects'][role]['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(reference['objects'][role]['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(6,6,3)
    assert result['reference_empty_PATH_compiles']==original['component_empty_PATH_compiles']+original['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==original['original_native_gate_calls_with_subject_inputs']+1
    rows=[result[name] for name in LINK_ORDER];parent=Path(rows[0]['path']).parent
    for role,row in zip(LINK_ORDER,rows,strict=True):
        inspect_object(row,role)
        expected={'caller':SOURCE,'paging':paging.SOURCE,'owner':owner.SOURCE}[role].read_bytes()
        path=Path(row['path']);raw=path.read_bytes();assert path.parent==parent
        assert row['source_sha256']==sha(expected) and path.with_suffix('.hepta').read_bytes()==expected
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256'] and row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,11,4,24,0)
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
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(3,11,4)
    assert list(struct.unpack_from('<3Q',answer,32))==gate['order'] and sorted(gate['order'])==[0,1,2]
    assert answer[56:]==bytes(200) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']=='heptakernel.default-task-domain-vm-state-static-link.v1' and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(*rows,linked['path']) and result['stack']==measure_stack(linked['path'])
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in LINK_ORDER]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(EXPORTS) and result['stack']['required_stack_bytes']<=65536
    assert result['stack']['all_eight_complete_export_graphs_analyzed'] is True
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],result['ordinary_export_count'],result['preserved_original_exports'])==(3,2,1,8,5)
    for name in ('runtime_qualified','hardware_firmware_provenance_qualified','exclusive_bootstrap_authority_qualified',
        'old_vm_consumers_compatible','task_activation_qualified','cross_task_physical_binding_qualified',
        'stage_admission_is_commit_authorization','stage_admission_proves_requested_delta',
        'stage_admission_proves_physical_zero','physical_current_root_verified'):
        assert result[name] is False
    for name in ('component_entry_calls','original_provider_entry_calls','physical_page_accesses','privileged_subject_operations','guest_executions'):
        assert result[name]==0
    assert result['subject_library_loaded'] is False and result['subject_entry_calls']==0
    assert result['full_linux_acceptance']=='HOLD'
    assert json.loads((output/'standalone-stack.json').read_bytes())==result['stack']
    assert set(result['output_files'])=={str(path.relative_to(output)) for path in output.rglob('*') if path.is_file() and path!=output/'report.json'}
    for row in result['output_files'].values():assert identity(row['path'])==row
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output')
    parser.add_argument('--core-compiler')
    parser.add_argument('--disjoint-compiler-dir')
    parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        if any((args.output,args.core_compiler,args.disjoint_compiler_dir)):
            parser.error('--verify-report cannot be combined with build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not all((args.output,args.core_compiler,args.disjoint_compiler_dir)):
            parser.error('build requires output, core compiler and disjoint compiler')
        result=build(args.output,core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(schema=result['schema'],status=result['status'],
        source_sha256=SOURCE_SHA256,objects=result['native_object_count'],
        preserved_original_objects=result['preserved_original_objects'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        object_capacity=result['graph']['prelink']['object_capacity'],
        complete_exports=result['ordinary_export_count'],metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        stage_admission_is_commit_authorization=False,stage_admission_proves_requested_delta=False,
        physical_page_accesses=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
