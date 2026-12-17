#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the explicit 103-object SET and 104-object GET TLS runtime inventories.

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
import userviews_contract as user_contract
import disk_init_usercopy_frame_build_support as original_user_frame
from hia_link_scalar_support import elf as object_elf
from virtio_blk_legacy_support import elf as image_elf
TLS_FRAME_KIND='disk-init-stop-activation-paging-boot-observe-tls-set-v1'
TLS_GET_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-v1'
NONBLOCK_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1'
FIONBIO_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1'
FIONBIO_EXPORTS={
 'native_disk_init_fionbio_frame':([7,7,7],3,30,0),
 'native_disk_init_fionbio_preflight':([6,7],1,10,0),
 'native_disk_init_fionbio_commit':([6,7,1,3],1,14,0)}
FIONBIO_IMPORTS={
 'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
 'native_disk_init_usercopy':([6,6,7],1,30,1)}
FIONBIO_SOURCE=ROOT/'src/disk_init_fionbio.hepta'
FIONBIO_ABI=ROOT/'compatibility/disk-init-fionbio-abi.json'
FIONBIO_SOURCE_SHA='3f3590de18753c6da098afccc6248eaceaf4a33a78f41625353af8f1ad16aa63'
FIONBIO_ABI_SHA='0f27e38d1615d6c1d5892c1fcd2ad76a0c8ff77d3111d574cd862054ffcd8d03'
NONBLOCK_EXPORTS={
 'native_disk_init_nonblock_begin':([7,7],1,14,0),
 'native_disk_init_nonblock_end':([7,7,3],1,14,0)}
NONBLOCK_SOURCE=ROOT/'src/disk_init_nonblock.hepta'
NONBLOCK_ABI=ROOT/'compatibility/disk-init-nonblock-abi.json'
NONBLOCK_SOURCE_SHA='bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6'
NONBLOCK_ABI_SHA='6b3fa385517027ab67932e12a89e5fd561a4e0ea9ae6def0e19deac77290baac'
GET_EXPORT='native_disk_init_tls_get_copyout'
GET_IMPORTS={
 'native_disk_init_arch_prctl_validate':([6,6,6],1,10,1),
 'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
 'native_disk_init_usercopy':([6,6,7],1,30,1)}
GET_EXPORTS={GET_EXPORT:([7,7,7],1,30,0)}
GET_ROLES=('caller','arch_plan','usercopy_plan','ownership','transfer')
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


def source_paths(*,fionbio=False):
    assert type(fionbio) is bool
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),
        Path(author.original.__file__).resolve(),author.ORIGINAL_SOURCE,author.SOURCE,author.ABI,
        Path(snapshot_contract.__file__).resolve(),Path(set_contract.__file__).resolve(),
        Path(caller_contract.__file__).resolve(),Path(user_contract.__file__).resolve(),
        Path(original_user_frame.__file__).resolve(),ROOT/'tests/hia_link_scalar_support.py',
        ROOT/'tests/virtio_blk_legacy_support.py',NONBLOCK_SOURCE,NONBLOCK_ABI}
    if fionbio:
        import disk_init_fionbio_inventory_codec as codec
        paths.update({FIONBIO_SOURCE,FIONBIO_ABI,Path(codec.__file__).resolve(),
            Path(codec.predecessor.__file__).resolve()})
    return paths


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


def _get_contracts(originals,raws,rows,metadata,part,*,fionbio=False):
    assert type(fionbio) is bool
    """Bind two exact User-view callers and the complete GET provider closure."""
    assert part['schema']=='heptakernel.disk-init-tls-get-copyout-native.v1'
    assert part['status']=='COMPILED' and set(part['objects'])==set(GET_ROLES)
    caller=part['native']
    assert caller['path']==rows[103]['path'] and caller['object_sha256']==rows[103]['object_sha256']
    new=user_contract.inspect_object(raws[103],imports=GET_IMPORTS,exports=GET_EXPORTS)
    old=user_contract.inspect_object(raws[75],imports=original_user_frame.IMPORTS,exports=original_user_frame.EXPORTS)
    assert new==caller['contract'] and len(new['records'])==4 and len(new['relocations'])==3
    assert len(old['records'])==20 and len(old['relocations'])==35
    assert new['text_bytes']==caller['text_bytes'] and new['text_sha256']==caller['text_sha256']
    assert (user_contract.SECTION,user_contract.MAGIC,user_contract.CONTRACT)==('.hia.uabi',b'HIAUVW01',4)
    members=metadata['.hia.uabi']['members']
    if fionbio:
        assert len(originals)==len(raws)==len(rows)==106
        assert [x['object_index'] for x in members]==[75,103,105]
        assert [x['offset'] for x in members]==[0,6432,7744]
        assert [x['bytes'] for x in members]==[6432,1312,1632] and metadata['.hia.uabi']['bytes']==9376
    else:
        assert [x['object_index'] for x in members]==[75,103]
        assert [x['offset'] for x in members]==[0,6432]
        assert [x['bytes'] for x in members]==[6432,1312] and metadata['.hia.uabi']['bytes']==7744
    ledger={name:i for i,row in enumerate(rows) for name in row['exports']}
    indices={'caller':103,'arch_plan':99,
        'usercopy_plan':ledger['native_disk_init_usercopy_plan'],
        'ownership':ledger['native_disk_init_anon_ownership'],'transfer':76}
    assert ledger['native_disk_init_usercopy']==76
    assert len(set(indices.values()))==5
    assert indices['usercopy_plan']<75 and indices['ownership']<64
    for role,index in indices.items():
        actual=part['objects'][role]
        assert _identity(actual['path'])==actual
        assert actual['bytes']==len(raws[index]) and actual['sha256']==sha(raws[index])
        assert Path(actual['path']).read_bytes()==raws[index]
    ordinary={
        'arch_plan':_ordinary(raws[99],imports={},exports=PLANNER_SIGNATURES),
        'usercopy_plan':_ordinary(raws[indices['usercopy_plan']],
            imports={'native_disk_init_anon_ownership':([6,6,6],1,10,1)},
            exports={'native_disk_init_usercopy_plan':([6,6,7],1,14,0)}),
        'ownership':_ordinary(raws[indices['ownership']],imports={},
            exports={'native_disk_init_anon_ownership':([6,6,6],1,10,0)}),
    }
    assert set(rows[76]['exports'])=={'native_disk_init_usercopy'} and not rows[76]['relocations']
    assert not any(name.startswith('.hia.') for name in originals[76]['sections'])
    imports={row['name']:row for row in new['records'] if row['kind']==1}
    for role,name in (('arch_plan',VALIDATE),('usercopy_plan','native_disk_init_usercopy_plan')):
        exported=[row for row in ordinary[role]['records'] if row['name']==name and row['kind']==2]
        assert len(exported)==1
        for key in ('parameters','result','effects','register_words'):
            assert exported[0][key]==imports[name][key]
    assert user_contract.TERMINALS['native_disk_init_usercopy']==GET_IMPORTS['native_disk_init_usercopy'][:3]
    expected_targets={'caller':list(GET_IMPORTS),'arch_plan':[],
        'usercopy_plan':['native_disk_init_anon_ownership'],'ownership':[],'transfer':[]}
    calls=[]
    for role,index in indices.items():
        rels=rows[index]['relocations']
        assert sorted(r['target'] for r in rels)==sorted(expected_targets[role])
        for rel in rels:
            target=ledger[rel['target']]
            assert target in indices.values()
            assert rel['address']==rows[target]['exports'][rel['target']]
            calls.append(dict(caller_role=role,provider_object_index=target,**rel))
    assert len(calls)==4
    def caller_row(index,contract,offset):
        row=rows[index]
        return dict(base=row['text_base'],object_sha256=row['object_sha256'],bytes=row['text_bytes'],
            linked_text_sha256=row['loaded_text_sha256'],only_declared_calls_relocated=True,
            original_privilege_metadata_preserved=True,metadata_section='.hia.uabi',
            metadata_offset=offset,metadata_bytes=32+320*len(contract['records']),
            single_whole_section_observer_executed=False,explicit_two_caller_inventory=True)
    return dict(schema='heptakernel.disk-init-tls-get-userviews-inventory.v1',
        kind=TLS_GET_KIND,native_object_count=104,owner_object_indices=[75,103],
        metadata_bytes=7744,metadata_offsets=[0,6432],metadata_member_bytes=[6432,1312],
        caller_count=2,record_counts=[20,4],caller_external_call_counts=[35,3],
        original_caller=caller_row(75,old,0),get_caller=caller_row(103,new,6432),
        get_object_indices=indices,get_provider_bindings={role:rows[index] for role,index in indices.items()},
        get_external_call_bindings=calls,get_external_call_count=4,get_caller_direct_import_count=3,
        complete_section_ordered_raw_concatenation=True,unknown_tail_rejected=True,
        caller_and_provider_complete_texts_bound=True,ordinary_signatures_exactly_bound=True,
        kernel_usercopy_six_scalar_transport_preserved=True,kernel_usercopy_typed_metadata_invented=False,
        original_single_whole_section_observer_executed=False,mixed_profile_native_gate_claimed=False,
        component_source_and_provider_admission_separately_required=True,physical_authority_proved=False)


def _nonblock_contracts(originals,raws,rows,metadata,part,*,fionbio=False):
    """Authenticate the unchanged ordinary owner in explicit105 or106."""
    assert type(fionbio) is bool
    assert len(originals)==len(raws)==len(rows)==(106 if fionbio else 105)
    assert part['schema']=='heptakernel.disk-init-nonblock-native.v1' and part['status']=='COMPILED'
    assert part['native_object_count']==1 and part['external_provider_count']==0
    assert part['binding']['source']==_identity(NONBLOCK_SOURCE)
    assert part['binding']['abi']==_identity(NONBLOCK_ABI)
    assert sha(NONBLOCK_SOURCE.read_bytes())==NONBLOCK_SOURCE_SHA
    assert sha(NONBLOCK_ABI.read_bytes())==NONBLOCK_ABI_SHA
    caller=part['caller'];row=rows[104]
    assert caller['path']==row['path'] and caller['object_sha256']==row['object_sha256']==sha(raws[104])
    assert Path(caller['path']).read_bytes()==raws[104]
    observed=_ordinary(raws[104],imports={},exports=NONBLOCK_EXPORTS)
    assert len(observed['records'])==2 and [r['register_words'] for r in observed['records']]==[4,5]
    assert {r['name'] for r in observed['records']}==set(NONBLOCK_EXPORTS)
    assert set(row['exports'])==set(NONBLOCK_EXPORTS) and row['relocations']==[]
    assert all(not section['size'] for section in originals[104]['sections'].values() if section['type'] in (4,9))
    assert [name for name in originals[104]['sections'] if name.startswith('.hia.')]==['.hia.abi']
    members=metadata['.hia.abi']['members']
    assert [member['object_index'] for member in members if member['object_index']>=97]==[98,99,104]
    member=members[-1];raw_metadata=originals[104]['sections']['.hia.abi']['data']
    assert member['object_index']==104 and member['path']==caller['path']
    assert member['bytes']==len(raw_metadata)==672 and member['sha256']==sha(raw_metadata)
    assert member['offset']+672==metadata['.hia.abi']['bytes']
    assert not set(row['exports'])&{name for prior in rows[:104] for name in prior['exports']}
    return dict(object=row,object_index=104,metadata_member=member,contract=observed,
        source=_identity(NONBLOCK_SOURCE),abi=_identity(NONBLOCK_ABI),
        original_prefix_objects=104,added_native_objects=1,added_ordinary_records=2,
        added_external_relocations=0,only_declared_ordinary_suffix=True,
        full105_metadata_and_export_ledger_required=True,
        ordinary_subgraph_gate_separately_required=True,whole_runtime_gate_claimed=False)


def _fionbio_contracts(originals,raws,rows,metadata,part):
    """Bind the exact third User-view caller inside the complete106 image."""
    assert len(originals)==len(raws)==len(rows)==106
    assert part['schema']=='heptakernel.disk-init-fionbio-native-build.v1' and part['status']=='COMPILED'
    assert part['exports']==list(FIONBIO_EXPORTS) and part['imports']==list(FIONBIO_IMPORTS)
    assert part['binding']['source']==_identity(FIONBIO_SOURCE)
    assert part['binding']['abi']==_identity(FIONBIO_ABI)
    assert sha(FIONBIO_SOURCE.read_bytes())==FIONBIO_SOURCE_SHA
    assert sha(FIONBIO_ABI.read_bytes())==FIONBIO_ABI_SHA
    caller=part['native'];row=rows[105]
    assert caller['path']==row['path'] and caller['object_sha256']==row['object_sha256']==sha(raws[105])
    assert Path(caller['path']).read_bytes()==raws[105]
    assert caller['original_source']==_identity(FIONBIO_SOURCE)
    assert caller['source']==_identity(caller['source']['path'])
    assert Path(caller['source']['path']).read_bytes()==FIONBIO_SOURCE.read_bytes()
    observed=user_contract.inspect_object(raws[105],imports=FIONBIO_IMPORTS,exports=FIONBIO_EXPORTS)
    assert observed==caller['contract'] and len(observed['records'])==5 and len(observed['relocations'])==2
    assert observed['text_bytes']==caller['text_bytes'] and observed['text_sha256']==caller['text_sha256']
    assert set(row['exports'])==set(FIONBIO_EXPORTS)
    assert sorted(r['target'] for r in row['relocations'])==sorted(FIONBIO_IMPORTS)
    assert [name for name in originals[105]['sections'] if name.startswith('.hia.')]==['.hia.uabi']
    members=metadata['.hia.uabi']['members']
    assert [member['object_index'] for member in members]==[75,103,105]
    assert [member['offset'] for member in members]==[0,6432,7744]
    assert [member['bytes'] for member in members]==[6432,1312,1632]
    assert metadata['.hia.uabi']['bytes']==9376
    member=members[2];raw_metadata=originals[105]['sections']['.hia.uabi']['data']
    assert member['path']==caller['path'] and member['object_sha256']==caller['object_sha256']
    assert member['bytes']==len(raw_metadata)==1632 and member['sha256']==sha(raw_metadata)
    assert member['offset']+1632==metadata['.hia.uabi']['bytes']
    ledger={name:index for index,item in enumerate(rows) for name in item['exports']}
    indices={'caller':105,'usercopy_plan':ledger['native_disk_init_usercopy_plan'],
        'ownership':ledger['native_disk_init_anon_ownership'],'transfer':76}
    assert ledger['native_disk_init_usercopy']==76 and len(set(indices.values()))==4
    assert indices['usercopy_plan']<75 and indices['ownership']<64
    ordinary={
        'usercopy_plan':_ordinary(raws[indices['usercopy_plan']],
            imports={'native_disk_init_anon_ownership':([6,6,6],1,10,1)},
            exports={'native_disk_init_usercopy_plan':([6,6,7],1,14,0)}),
        'ownership':_ordinary(raws[indices['ownership']],imports={},
            exports={'native_disk_init_anon_ownership':([6,6,6],1,10,0)}),
    }
    ordinary_bindings=user_contract.bind_ordinary_providers(observed,ordinary['usercopy_plan']['records'])
    assert ordinary_bindings==[dict(name='native_disk_init_usercopy_plan',caller_contract=4,
        provider_contract=1,parameters=[6,6,7],result=1,effects=14)]
    owner=next(record for record in ordinary['ownership']['records'] if record['kind']==2)
    planner_import=next(record for record in ordinary['usercopy_plan']['records'] if record['kind']==1)
    for field in ('name','parameters','result','effects','register_words'):
        assert planner_import[field]==owner[field]
    assert user_contract.TERMINALS['native_disk_init_usercopy']==FIONBIO_IMPORTS['native_disk_init_usercopy'][:3]
    assert set(rows[76]['exports'])=={'native_disk_init_usercopy'} and not rows[76]['relocations']
    assert not any(name.startswith('.hia.') for name in originals[76]['sections'])
    expected_targets={'caller':list(FIONBIO_IMPORTS),'usercopy_plan':['native_disk_init_anon_ownership'],
        'ownership':[],'transfer':[]}
    calls=[]
    for role,index in indices.items():
        actual=rows[index]['relocations']
        assert sorted(rel['target'] for rel in actual)==sorted(expected_targets[role])
        for rel in actual:
            target=ledger[rel['target']];assert target in indices.values()
            assert rel['address']==rows[target]['exports'][rel['target']]
            calls.append(dict(caller_role=role,provider_object_index=target,**rel))
    assert len(calls)==3
    return dict(schema='heptakernel.disk-init-fionbio-userviews-binding.v1',kind=FIONBIO_KIND,
        object=row,object_index=105,metadata_member=member,contract=observed,
        source=_identity(FIONBIO_SOURCE),abi=_identity(FIONBIO_ABI),
        original_prefix_objects=105,added_native_objects=1,added_userviews_records=5,
        added_userviews_exports=3,added_direct_external_relocations=2,
        provider_object_indices=indices,provider_bindings={role:rows[index] for role,index in indices.items()},
        external_call_bindings=calls,external_call_count=3,ordinary_provider_bindings=ordinary_bindings,
        original_usercopy_terminal_object_index=76,kernel_usercopy_six_scalar_transport_preserved=True,
        kernel_usercopy_typed_metadata_invented=False,full106_metadata_and_export_ledger_required=True,
        full106_complete_texts_required=True,ordinary_contract_one_promotion=False,
        component_source_and_provider_admission_separately_required=True,
        mixed_profile_native_gate_claimed=False,physical_authority_proved=False)


def _fionbio_userviews_binding(get_binding,fionbio_binding):
    """Publish the complete three-member result after full106 authentication."""
    row=fionbio_binding['object']
    caller=dict(base=row['text_base'],object_sha256=row['object_sha256'],bytes=row['text_bytes'],
        linked_text_sha256=row['loaded_text_sha256'],only_declared_calls_relocated=True,
        original_privilege_metadata_preserved=True,metadata_section='.hia.uabi',
        metadata_offset=7744,metadata_bytes=1632,single_whole_section_observer_executed=False,
        explicit_three_caller_inventory=True)
    return dict(get_binding,schema='heptakernel.disk-init-fionbio-userviews-inventory.v1',
        kind=FIONBIO_KIND,native_object_count=106,owner_object_indices=[75,103,105],
        metadata_bytes=9376,metadata_offsets=[0,6432,7744],metadata_member_bytes=[6432,1312,1632],
        caller_count=3,record_counts=[20,4,5],caller_external_call_counts=[35,3,2],
        original_caller=dict(get_binding['original_caller'],explicit_two_caller_inventory=False,
            explicit_three_caller_inventory=True),
        get_caller=dict(get_binding['get_caller'],explicit_two_caller_inventory=False,
            explicit_three_caller_inventory=True),
        fionbio_caller=caller,fionbio_binding=fionbio_binding,added_FIONBIO_caller_object_index=105,
        retained_NONBLOCK_prefix_object_count=105,explicit_three_caller_inventory=True)


def bind_inventory(final,inventory):
    """Bind only explicit103/104/105/106 inventories; reject all unknown tails."""
    assert inventory['kind'] in (TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND)
    is_fionbio=inventory['kind']==FIONBIO_KIND
    is_nonblock=inventory['kind'] in (NONBLOCK_KIND,FIONBIO_KIND)
    is_get=inventory['kind'] in (TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND)
    keys={'kind','object_paths','object_sha256','callers','tls_frame'}
    if is_get:keys.add('tls_get_copyout')
    if is_nonblock:keys.add('nonblock')
    if is_fionbio:keys.add('fionbio')
    assert set(inventory)==keys
    count=106 if is_fionbio else (105 if is_nonblock else (104 if is_get else 103))
    paths,digests,part=inventory['object_paths'],inventory['object_sha256'],inventory['tls_frame']
    assert len(paths)==len(digests)==len(set(paths))==len(set(digests))==count
    assert part['schema']=='heptakernel.disk-init-tls-frame-native.v1' and part['status']=='COMPILED'
    assert part['object_roles']==list(ROLES) and set(part['objects'])==set(ROLES)
    assert part['mixed_graph_roles']==list(ROLES[:5]) and part['native_object_count']==6
    assert part['active_gs_leaf_outside_mixed_gate'] is True and part['tlscall_import_allowlist_unchanged'] is True
    assert paths[97:103]==[part['objects'][role]['path'] for role in ROLES]
    assert digests[97:103]==[part['objects'][role]['sha256'] for role in ROLES]
    if is_get:
        get=inventory['tls_get_copyout'];assert get['native']['path']==paths[103]
        assert get['native']['object_sha256']==digests[103]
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
        if 97<=index<103:assert part['objects'][ROLES[index-97]]==_identity(path)
        originals.append(original);raws.append(raw)
    assert {name for name,row in final['symbols'].items() if row['info']==18}==set(definitions)
    assert {name for name in final['sections'] if name.startswith('.hia.')}==set(metadata)
    assert [row['object_index'] for row in members['.hia.babi']]==[93,94,95]
    assert [row['offset'] for row in members['.hia.babi']]==[0,672,1664]
    assert [row['bytes'] for row in members['.hia.babi']]==[672,992,992]
    assert len(metadata['.hia.babi'])==2656
    for section,indices in (('.hia.tcabi',[97]),('.hia.kbuf',[100]),('.hia.ktls',[101])):
        assert [row['object_index'] for row in members[section]]==indices
    assert [row['object_index'] for row in members['.hia.abi'] if row['object_index']>=97]==([98,99,104] if is_nonblock else [98,99])
    role_sections=(['.hia.tcabi'],['.hia.abi'],['.hia.abi'],['.hia.kbuf'],['.hia.ktls'],[])
    for original,expected in zip(originals[97:103],role_sections,strict=True):
        assert [name for name in original['sections'] if name.startswith('.hia.')]==expected
    assert [row['object_index'] for row in members['.hia.uabi']]==([75,103,105] if is_fionbio else ([75,103] if is_get else [75]))
    if is_get:
        assert [name for name in originals[103]['sections'] if name.startswith('.hia.')]==['.hia.uabi']
    metadata_rows={}
    for name,data in metadata.items():
        actual=final['sections'][name]
        assert (actual['type'],actual['flags'],actual['alignment'])==(1,0,8)
        assert actual['size']==len(data) and actual['data']==data
        metadata_rows[name]=dict(bytes=len(data),sha256=sha(data),members=members[name],
            complete_ordered_raw_concatenation=True,unknown_tail_rejected=True)
    typed,calls=_typed_contracts(raws[97:103],part)
    rows=[_bind_text(path,digest,original,final,definitions)
        for path,digest,original in zip(paths,digests,originals,strict=True)]
    intervals=sorted((row['text_base'],row['text_base']+row['text_bytes']) for row in rows)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    expected_calls={role:{r['name']:r['calls'] for r in typed[role]['records'] if r['kind']==1}
        for role in ROLES[:5]}
    for role,row in zip(ROLES,rows[97:103],strict=True):
        actual={name:sum(r['target']==name for r in row['relocations'])
            for name in {r['target'] for r in row['relocations']}}
        assert actual==expected_calls.get(role,{})
    assert sum(len(row['relocations']) for row in rows[97:103])==9
    get_binding=_get_contracts(originals,raws,rows,metadata_rows,get,fionbio=is_fionbio) if is_get else None
    nonblock_binding=_nonblock_contracts(originals,raws,rows,metadata_rows,inventory['nonblock'],fionbio=is_fionbio) if is_nonblock else None
    fionbio_binding=_fionbio_contracts(originals,raws,rows,metadata_rows,inventory['fionbio']) if is_fionbio else None
    if is_nonblock:
        get_binding=dict(get_binding,kind=NONBLOCK_KIND,native_object_count=105,
            retained_GET_prefix_object_count=104,ordinary_extension_object_index=104)
    if is_fionbio:get_binding=_fionbio_userviews_binding(get_binding,fionbio_binding)
    for path,raw in zip(paths,raws,strict=True):assert Path(path).read_bytes()==raw
    return dict(schema=SCHEMA,kind=inventory['kind'],native_object_count=count,
        original_runtime_object_count=97,added_native_object_count=6,object_roles=list(ROLES),
        objects=rows[97:103],metadata_inventory=dict(schema='heptakernel.disk-init-complete-runtime-metadata.v1',
            kind=inventory['kind'],native_object_count=count,sections=metadata_rows,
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
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        **(dict(get_copyout_object=rows[103],userviews_binding=get_binding,
            current_tls_coordinator_object_index=97,tls_coordinator_changed_for_GET=True,
            historical103_objects_all_unchanged_claimed=False,unchanged_historical_role_count=102,
            added_GET_caller_object_index=103,all_104_raw_objects_reread=True,
            all_104_complete_original_texts_bound=True) if is_get else {}),
        **(dict(nonblock=nonblock_binding,nonblock_object=rows[104],
            retained_current_104_objects=True,all_105_raw_objects_reread=True,
            all_105_complete_original_texts_bound=True) if is_nonblock else {}),
        **(dict(fionbio_object=rows[105],fionbio_binding=fionbio_binding,
            retained_current_105_objects=True,all_106_raw_objects_reread=True,
            all_106_complete_original_texts_bound=True,
            userviews_owner_object_indices=[75,103,105],userviews_metadata_bytes=9376,
            userviews_metadata_offsets=[0,6432,7744],userviews_metadata_member_bytes=[6432,1312,1632])
            if is_fionbio else {}))


def bind_userviews_inventory(final,inventory):
    """Return the exact admitted two- or three-header User-view inventory."""
    assert inventory['kind'] in (TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND)
    return bind_inventory(final,inventory)['userviews_binding']
