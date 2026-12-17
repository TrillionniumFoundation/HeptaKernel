#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the explicit 103-object TLS runtime without broadening a native gate.

Every original object, complete text, permitted rel32 and complete metadata
section is bound. The five-object TLS gate, source/compiler custody, physical
authority and stack proof remain independent obligations. The active-GS kernel
leaf is a separate sixth object without invented ordinary or typed metadata.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_tls_frame as author
import kernel_buffer_contract as snapshot_contract
import kernel_tls_contract as set_contract
import tlscall_contract as caller_contract
from hia_link_scalar_support import elf as object_elf
from virtio_blk_legacy_support import elf as image_elf
TLS_FRAME_KIND='disk-init-stop-activation-paging-boot-observe-tls-set-v1'
SCHEMA='heptakernel.disk-init-tls-runtime-inventory.v1'
ROLES=('coordinator','owner','planner','snapshot','set','active_gs')
ACTIVE_GS='native_disk_init_tls_active_gs'
SNAPSHOT='native_x86_tls_snapshot'
SET='native_x86_tls_set_commit'
VALIDATE='native_disk_init_arch_prctl_validate'
PLAN='native_disk_init_arch_prctl_plan'
OWNER_EXPORTS=tuple('native_disk_init_tls_'+name for name in
    ('initialize','begin','validate','complete','accept_user_snapshot'))
OWNER_SIGNATURES={name:([6,6,6] if name.endswith('_validate') else [6,6,7],
    1,10 if name.endswith('_validate') else 14,0) for name in OWNER_EXPORTS}
OWNER_IMPORTS={VALIDATE:([6,6,6],1,10,1)}
PLANNER_SIGNATURES={PLAN:([6,6,7],1,14,0),VALIDATE:([6,6,6],1,10,0)}
LEAF_ORIGINAL_SHA='ff6cd85746304058e5d604d654ab46e70e720c46f7c730426160e316c14e9070'
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def source_paths():
    return {Path(__file__).resolve(),Path(author.__file__).resolve(),
        Path(author.original.__file__).resolve(),author.ORIGINAL_SOURCE,author.SOURCE,author.ABI,
        Path(snapshot_contract.__file__).resolve(),Path(set_contract.__file__).resolve(),
        Path(caller_contract.__file__).resolve(),ROOT/'tests/hia_link_scalar_support.py',
        ROOT/'tests/virtio_blk_legacy_support.py'}


def _identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def _ordinary(raw,*,imports,exports):
    """Require independently authored contract-one signatures and symbols."""
    parsed=object_elf(raw);sections=parsed['sections'];text=sections['.text']
    assert set(sections)=={'','.text','.symtab','.strtab','.shstrtab',
        '.note.GNU-stack','.rela.text','.hia.abi'}
    metadata=sections['.hia.abi'];data=metadata['data'];expected={**exports,**imports}
    assert (metadata['type'],metadata['flags'],metadata['alignment'])==(1,0,8)
    assert not set(exports)&set(imports) and data[:8]==b'HIALVW01'
    assert struct.unpack_from('<3Q',data,8)==(1,len(expected),320)
    assert len(data)==metadata['size']==32+320*len(expected)
    assert len(parsed['records'])==len(expected)+2
    rows=[]
    for index,name in enumerate(expected):
        at=32+index*320;kind,length,arity,result,effects=struct.unpack_from('<5Q',data,at)
        params=struct.unpack_from('<16Q',data,at+40)
        assert 0<length<=128 and arity<=6 and not any(params[arity:])
        names=data[at+168:at+296]
        assert names[:length].decode()==name and not any(names[length:])
        symbol_index,calls,contract=struct.unpack_from('<3Q',data,at+296)
        assert contract==1 and symbol_index<len(parsed['records'])
        assert (list(params[:arity]),result,effects,calls)==expected[name]
        words=sum(2 if p in (6,7) else 1 for p in params[:arity]);assert words<=6
        symbol=parsed['records'][symbol_index]
        assert (symbol['name'],symbol['info'],symbol['other'])==(name,18,0)
        if name in exports:
            assert kind==2 and calls==0 and symbol['section']==text['index']
            assert 0<=symbol['value']<symbol['value']+symbol['size']<=text['size']
        else:assert kind==1 and symbol['section']==symbol['value']==symbol['size']==0
        rows.append(dict(name=name,kind=kind,parameters=list(params[:arity]),result=result,
            effects=effects,calls=calls,contract=1,symbol=symbol_index,register_words=words))
    assert set(parsed['symbols'])==set(expected)
    return dict(records=rows,metadata_section='.hia.abi',contract=1)


def _typed_contracts(raws,part):
    observed={
        'coordinator':caller_contract.inspect_object(raws[0],imports=author.IMPORTS,exports=author.EXPORT_RECORDS),
        'owner':_ordinary(raws[1],imports=OWNER_IMPORTS,exports=OWNER_SIGNATURES),
        'planner':_ordinary(raws[2],imports={},exports=PLANNER_SIGNATURES),
        'snapshot':snapshot_contract.inspect_object(raws[3],exports={SNAPSHOT:([7],1,28,0)}),
        'set':set_contract.inspect_object(raws[4],exports={SET:([6,7,3,1],1,62,0)}),
    }
    assert observed['coordinator']==part['coordinator']['contract']
    assert [len(observed[role]['records']) for role in ROLES[:5]]==[12,6,2,1,1]
    exported={}
    for role in ROLES[:5]:
        for row in observed[role]['records']:
            if row['kind']==2:
                assert row['name'] not in exported;exported[row['name']]=(role,row)
    calls=[]
    for role in ROLES[:5]:
        for row in observed[role]['records']:
            if row['kind']!=1:continue
            target_role,target=exported[row['name']]
            for field in ('parameters','result','effects','register_words'):assert row[field]==target[field]
            if role=='coordinator':
                assert row['contract']==9
                if row['name']==SNAPSHOT:assert target_role=='snapshot' and target['contract']==7
                elif row['name']==SET:assert target_role=='set' and target['contract']==8
                else:assert target_role in ('owner','planner') and target['contract']==1 and not row['effects']&48
            else:
                assert role=='owner' and row['name']==VALIDATE and target_role=='planner'
                assert row['contract']==target['contract']==1
            assert row['calls']==1
            calls.append(dict(caller_role=role,name=row['name'],provider_role=target_role,
                caller_contract=row['contract'],provider_contract=target['contract'],
                parameters=row['parameters'],result=row['result'],effects=row['effects'],calls=1))
    assert len(calls)==9
    leaf=object_elf(raws[5]);original_id=part['active_gs']['original_object']
    original=Path(original_id['path']).read_bytes();assert _identity(original_id['path'])==original_id
    assert len(original)==776 and sha(original)==LEAF_ORIGINAL_SHA
    before=object_elf(original)
    assert set(leaf['sections'])==set(before['sections'])-{'.rela.text'}
    assert before['sections']['.rela.text']['data']==b''
    assert set(leaf['symbols'])=={ACTIVE_GS} and set(before['symbols'])=={'f0'}
    assert leaf['sections']['.text']['data']==before['sections']['.text']['data']
    assert len(leaf['sections']['.text']['data'])==124
    assert (leaf['symbols'][ACTIVE_GS]['value'],leaf['symbols'][ACTIVE_GS]['size'])==(85,39)
    assert not any(name.startswith('.hia.') for name in leaf['sections'])
    return observed,calls


def _bind_text(path,digest,original,final,definitions):
    text=original['sections']['.text'];loaded=final['sections']['.text']
    exports={name:row for name,row in original['symbols'].items()
        if row['info']==18 and row['section']==text['index']}
    assert exports;bases=set()
    for name,before in exports.items():
        after=final['symbols'][name];assert definitions[name]==path
        assert (after['info'],after['other'],after['size'])==(before['info'],before['other'],before['size'])
        assert after['section']==loaded['index']
        assert 0<=before['value']<before['value']+before['size']<=text['size']
        bases.add(after['value']-before['value'])
    assert len(bases)==1;base=bases.pop();start=base-loaded['address']
    assert 0<=start and start+text['size']<=len(loaded['data'])
    expected=bytearray(text['data']);relocations=[]
    for name,row in original['sections'].items():
        if row['type'] not in (4,9):continue
        assert row['type']==4 and name=='.rela.text'
        assert (row['stride'],row['info'])==(24,text['index'])
        assert len(row['data'])==row['size'] and row['size']%24==0
        for offset,info,addend in struct.iter_unpack('<QQq',row['data']):
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(expected)
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            symbol=original['records'][info>>32]
            assert symbol['section']==0 and symbol['info']==18 and symbol['other']==0
            target=symbol['name'];assert target in definitions
            address=final['symbols'][target]['value'];displacement=address+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            relocations.append(dict(offset=offset,target=target,address=address,displacement=displacement))
    assert len({row['offset'] for row in relocations})==len(relocations)
    undefined={name for name,row in original['symbols'].items() if row['section']==0}
    assert undefined=={row['target'] for row in relocations}
    assert loaded['data'][start:start+len(expected)]==expected
    containing=[row for row in final['segments'] if row['type']==1 and row['flags']&1 and
        row['address']<=base and base+len(expected)<=row['address']+row['file_bytes']]
    assert len(containing)==1;segment=containing[0]
    assert segment['physical']==segment['address']
    assert segment['offset']+base-segment['address']==loaded['offset']+start
    return dict(path=path,object_sha256=digest,text_base=base,text_bytes=len(expected),
        original_text_sha256=sha(text['data']),loaded_text_sha256=sha(expected),
        exports={name:final['symbols'][name]['value'] for name in exports},relocations=relocations)


def bind_inventory(final,inventory):
    """Bind exactly the declared original97 prefix plus six named TLS objects."""
    assert set(inventory)=={'kind','object_paths','object_sha256','callers','tls_frame'}
    assert inventory['kind']==TLS_FRAME_KIND
    paths,digests,part=inventory['object_paths'],inventory['object_sha256'],inventory['tls_frame']
    assert len(paths)==len(digests)==len(set(paths))==len(set(digests))==103
    assert part['schema']=='heptakernel.disk-init-tls-frame-native.v1' and part['status']=='COMPILED'
    assert part['object_roles']==list(ROLES) and set(part['objects'])==set(ROLES)
    assert part['mixed_graph_roles']==list(ROLES[:5]) and part['native_object_count']==6
    assert part['active_gs_leaf_outside_mixed_gate'] is True and part['tlscall_import_allowlist_unchanged'] is True
    assert paths[97:]==[part['objects'][role]['path'] for role in ROLES]
    assert digests[97:]==[part['objects'][role]['sha256'] for role in ROLES]
    assert len(inventory['callers'])==3
    assert [entry['row']['path'] for entry in inventory['callers']]==paths[93:96]
    if isinstance(final,(str,Path)):final=image_elf(Path(final).read_bytes())
    elif isinstance(final,bytes):final=image_elf(final)
    assert (final['bits'],final['machine']) in ((64,62),(32,3)) and final['kind']==2
    assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4,9))
    assert not any(row['section']==0 for row in final['symbols'].values())
    originals=[];raws=[];definitions={};metadata={};members={}
    for index,(path,digest) in enumerate(zip(paths,digests,strict=True)):
        assert isinstance(path,str) and str(Path(path).resolve())==path
        assert isinstance(digest,str) and len(digest)==64
        raw=Path(path).read_bytes();assert sha(raw)==digest
        original=object_elf(raw);assert struct.unpack_from('<HHI',raw,16)==(1,62,1)
        text=original['sections']['.text'];assert text['size']>0 and text['flags']==6
        for name,row in original['symbols'].items():
            if row['info']==18 and row['section']==text['index']:
                assert name not in definitions;definitions[name]=path
        for name,row in original['sections'].items():
            if not name.startswith('.hia.'):continue
            assert (row['type'],row['flags'],row['alignment'])==(1,0,8)
            assert row['size']==len(row['data']) and row['size']%8==0
            prior=metadata.setdefault(name,bytearray());member=members.setdefault(name,[])
            member.append(dict(object_index=index,path=path,object_sha256=digest,
                offset=len(prior),bytes=row['size'],sha256=sha(row['data'])))
            prior.extend(row['data'])
        if index>=97:assert part['objects'][ROLES[index-97]]==_identity(path)
        originals.append(original);raws.append(raw)
    assert {name for name,row in final['symbols'].items() if row['info']==18}==set(definitions)
    assert {name for name in final['sections'] if name.startswith('.hia.')}==set(metadata)
    assert [row['object_index'] for row in members['.hia.babi']]==[93,94,95]
    assert [row['offset'] for row in members['.hia.babi']]==[0,672,1664]
    assert [row['bytes'] for row in members['.hia.babi']]==[672,992,992]
    assert len(metadata['.hia.babi'])==2656
    for section,indices in (('.hia.tcabi',[97]),('.hia.kbuf',[100]),('.hia.ktls',[101])):
        assert [row['object_index'] for row in members[section]]==indices
    assert [row['object_index'] for row in members['.hia.abi'] if row['object_index']>=97]==[98,99]
    role_sections=(['.hia.tcabi'],['.hia.abi'],['.hia.abi'],['.hia.kbuf'],['.hia.ktls'],[])
    for original,expected in zip(originals[97:],role_sections,strict=True):
        assert [name for name in original['sections'] if name.startswith('.hia.')]==expected
    metadata_rows={}
    for name,data in metadata.items():
        actual=final['sections'][name]
        assert (actual['type'],actual['flags'],actual['alignment'])==(1,0,8)
        assert actual['size']==len(data) and actual['data']==data
        metadata_rows[name]=dict(bytes=len(data),sha256=sha(data),members=members[name],
            complete_ordered_raw_concatenation=True,unknown_tail_rejected=True)
    typed,calls=_typed_contracts(raws[97:],part)
    rows=[_bind_text(path,digest,original,final,definitions)
        for path,digest,original in zip(paths,digests,originals,strict=True)]
    intervals=sorted((row['text_base'],row['text_base']+row['text_bytes']) for row in rows)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    expected_calls={role:{r['name']:r['calls'] for r in typed[role]['records'] if r['kind']==1}
        for role in ROLES[:5]}
    for role,row in zip(ROLES,rows[97:],strict=True):
        actual={name:sum(r['target']==name for r in row['relocations'])
            for name in {r['target'] for r in row['relocations']}}
        assert actual==expected_calls.get(role,{})
    assert sum(len(row['relocations']) for row in rows[97:])==9
    for path,raw in zip(paths,raws,strict=True):assert Path(path).read_bytes()==raw
    return dict(schema=SCHEMA,kind=TLS_FRAME_KIND,native_object_count=103,
        original_runtime_object_count=97,added_native_object_count=6,object_roles=list(ROLES),
        objects=rows[97:],metadata_inventory=dict(schema='heptakernel.disk-init-complete-runtime-metadata.v1',
            kind=TLS_FRAME_KIND,native_object_count=103,sections=metadata_rows,
            bootcall_owner_object_indices=[93,94,95],bootcall_metadata_bytes=2656,
            tls_object_indices=list(range(97,103)),all_complete_sections_bound=True),
        typed_contracts=typed,typed_call_bindings=calls,typed_object_count=5,typed_record_count=22,
        typed_external_relocations=9,independent_active_gs_leaf_count=1,
        all_103_raw_objects_reread=True,all_103_complete_original_texts_bound=True,
        unique_export_ledger_bound=True,complete_metadata_sections_bound=True,
        only_declared_rel32_fields_changed=True,all_native_text_resides_in_executable_load=True,
        original_tls_gate_whole_runtime_observer_executed=False,
        original_tls_gate_qualified_only_for_five_object_subgraph=True,
        active_gs_leaf_has_no_typed_metadata=True,tlscall_import_allowlist_unchanged=True,
        source_and_compiler_admission_separately_required=True,physical_authority_proved=False,
        native_executions=0,privileged_host_executions=0,guest_executions=0)
