#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the exact stop/activation bootcall pair in the 95-object runtime.

This separate structural observer does not weaken bootcall_contract's original
whole-section API. Source/compiler admission and physical authority remain
obligations of the component and runtime builders. No privileged code executes.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Bootcall runtime inventory requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootcall_contract as contract
from virtio_blk_legacy_support import elf as image_elf

KIND='disk-init-stop-activation-bootcall-v1'
STOP='native_disk_init_stop_start'
ACTIVATION='native_disk_init_activation_start'
REPORT='native_disk_init_stop_report'
IDT='native_disk_init_idt_activate'
TSS='native_disk_init_tss_activate'
SPECS=(
    (STOP,672,{REPORT:([1,1],1,24,1)},{STOP:([7,7,1],1,30,0)}),
    (ACTIVATION,992,{IDT:([1],1,26,1),TSS:([10],1,24,1)},{ACTIVATION:([7,1,10],1,30,0)}),
)
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def source_paths():
    return {Path(__file__).resolve(),Path(contract.__file__).resolve(),
        ROOT/'tests/virtio_blk_legacy_support.py',ROOT/'tests/hia_link_scalar_support.py'}


def _text_at(final,address,size):
    section=final['sections']['.text']
    start=address-section['address']
    assert 0<=start and start+size<=len(section['data'])
    return section['data'][start:start+size]


def _export_binding(original,final,expected):
    text=original['sections']['.text']
    exports={name:row for name,row in original['symbols'].items()
        if row['info']==18 and row['section']==text['index']}
    assert set(exports)==set(expected)
    bases=set()
    for name,before in exports.items():
        after=final['symbols'][name]
        assert (after['info'],after['other'],after['size'])==(before['info'],before['other'],before['size'])
        assert after['section']==final['sections']['.text']['index']
        bases.add(after['value']-before['value'])
    assert len(bases)==1
    return bases.pop(),{name:final['symbols'][name]['value'] for name in exports}


def bind_inventory(final,inventory):
    """Reread all 95 objects; bind two complete metadata blocks and five texts.

    Inventory declarations are authored by the caller, not inferred from the
    inspected image. This fixed layout requires stop at offset0, activation at
    offset672, exactly1664 metadata bytes, and one original provider per import.
    Both ELF representations are inspected independently by the runtime.
    """
    assert set(inventory)=={'object_paths','object_sha256','callers'}
    paths,digests,declared=inventory['object_paths'],inventory['object_sha256'],inventory['callers']
    assert len(paths)==len(digests)==len(set(paths))==95
    assert len(declared)==2
    assert final['bits'] in (32,64) and final['kind'] in (2,3)
    objects,definitions,metadata_paths={}, {}, []
    for path,digest in zip(paths,digests,strict=True):
        assert isinstance(path,str) and str(Path(path).resolve())==path
        assert isinstance(digest,str) and len(digest)==64
        raw=Path(path).read_bytes()
        assert sha(raw)==digest
        original=image_elf(raw)
        assert (original['bits'],original['kind'],original['machine'])==(64,1,62)
        text=original['sections']['.text']
        assert text['size']>0
        objects[path]=(raw,original,digest)
        if contract.SECTION in original['sections']:
            metadata_paths.append(path)
        for name,row in original['symbols'].items():
            if row['info']==18 and row['section']==text['index']:
                definitions.setdefault(name,[]).append(path)
    caller_paths=[]
    contracts={}
    expected_metadata=bytearray()
    members=[]
    for index,(entry,spec) in enumerate(zip(declared,SPECS,strict=True)):
        assert set(entry)=={'row','imports','exports'}
        name,size,imports,exports=spec
        assert entry['imports']==imports and entry['exports']==exports
        row=entry['row'];path=row['path']
        assert path==paths[93+index] and path not in caller_paths
        assert paths.count(path)==digests.count(row['object_sha256'])==1
        raw,original,digest=objects[path]
        assert digest==row['object_sha256']
        observed=contract.inspect_object(raw,imports=imports,exports=exports)
        assert observed==row['contract']
        assert observed['text_bytes']==row['text_bytes'] and observed['text_sha256']==row['text_sha256']
        assert definitions[name]==[path]
        metadata=original['sections'][contract.SECTION]
        assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,size)
        assert len(metadata['data'])==size and size%8==0
        offset=len(expected_metadata)
        assert offset==(0 if index==0 else 672)
        members.append(dict(name=name,path=path,object_sha256=digest,metadata_offset=offset,
            metadata_bytes=size,metadata_sha256=sha(metadata['data']),
            record_count=len(observed['records']),declared_imports=list(imports),
            declared_exports=list(exports),contract=6))
        caller_paths.append(path);contracts[name]=observed
        expected_metadata.extend(metadata['data'])
    assert caller_paths==metadata_paths==paths[93:]
    assert len(expected_metadata)==1664
    loaded=final['sections'][contract.SECTION]
    assert (loaded['type'],loaded['flags'],loaded['alignment'],loaded['size'])==(1,0,8,1664)
    assert loaded['data']==bytes(expected_metadata)
    assert (contract.SECTION,contract.MAGIC,contract.CONTRACT)==('.hia.babi',b'HIABCW01',6)

    callers={}
    all_imports={}
    for entry,spec,member in zip(declared,SPECS,members,strict=True):
        name,size,imports,exports=spec
        row=entry['row'];raw,original,digest=objects[row['path']]
        address,linked_exports=_export_binding(original,final,exports)
        wanted=bytearray(original['sections']['.text']['data'])
        relocations=[]
        for relocation in contracts[name]['relocations']:
            at,target,addend=relocation['offset'],relocation['target'],relocation['addend']
            assert target in imports and target in contract.TERMINALS
            assert imports[target][:3]==contract.TERMINALS[target]
            target_paths=definitions[target]
            assert len(target_paths)==1 and target_paths[0] not in caller_paths
            target_digest=objects[target_paths[0]][2]
            assert digests.count(target_digest)==1
            destination=final['symbols'][target]['value']
            displacement=destination+addend-address-at
            assert addend==-4 and -(1<<31)<=displacement<(1<<31)
            assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
            struct.pack_into('<i',wanted,at,displacement)
            relocations.append(dict(offset=at,target=target,address=destination,displacement=displacement))
            if target in all_imports:assert all_imports[target]==target_paths[0]
            all_imports[target]=target_paths[0]
        assert _text_at(final,address,len(wanted))==wanted
        callers[name]=dict(path=row['path'],object_sha256=digest,text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(original['sections']['.text']['data']),loaded_text_sha256=sha(wanted),
            exports=linked_exports,relocations=relocations,metadata_section=contract.SECTION,
            metadata_offset=member['metadata_offset'],metadata_sha256=member['metadata_sha256'],
            metadata_bytes=size,contract=6)
    assert set(all_imports)=={REPORT,IDT,TSS}
    assert len(set(all_imports.values()))==3
    providers={}
    for name in (REPORT,IDT,TSS):
        path=all_imports[name]
        raw,original,digest=objects[path]
        assert contract.SECTION not in original['sections']
        assert all(not row['size'] for row in original['sections'].values() if row['type'] in (4,9))
        text=original['sections']['.text']
        address,exports=_export_binding(original,final,{name})
        assert _text_at(final,address,text['size'])==text['data']
        providers[name]=dict(path=path,object_sha256=digest,text_base=address,text_bytes=text['size'],
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(text['data']),
            exports=exports,relocations=[])
    regions=sorted((row['text_base'],row['text_base']+row['text_bytes'])
                   for row in (*callers.values(),*providers.values()))
    assert all(first[1]<=second[0] for first,second in zip(regions,regions[1:]))
    for caller in callers.values():
        for relocation in caller['relocations']:
            assert relocation['address']==providers[relocation['target']]['exports'][relocation['target']]
    return dict(schema='heptakernel.disk-init-bootcall-runtime-inventory.v1',kind=KIND,
        metadata_section=contract.SECTION,metadata_magic=contract.MAGIC.decode(),metadata_contract=6,
        metadata_bytes=1664,metadata_sha256=sha(bytes(expected_metadata)),metadata_members=members,
        caller_count=2,provider_count=3,native_object_count=95,
        metadata_offsets=[0,672],metadata_member_bytes=[672,992],
        callers=callers,providers=providers,whole_metadata_section_bound=True,
        unknown_metadata_tail_rejected=True,only_declared_metadata_owners=True,
        unique_raw_object_paths=True,unique_callers_and_providers=True,
        whole_original_caller_texts_bound=True,whole_original_provider_texts_bound=True,
        only_declared_import_calls_relocated=True,all_95_raw_objects_reread=True,
        original_whole_section_observer_executed=False,
        ordinary_native_prelink=False,mixed_profile_native_prelink_gate_claimed=False,
        component_source_and_compiler_admission_required=True,physical_authority_proved=False,
        native_executions=0,privileged_host_executions=0,guest_executions=0)
