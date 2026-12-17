#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the authored bootcall inventories, including the explicit ordinary tail.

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
PAGING_KIND='disk-init-stop-activation-paging-bootcall-v1'
BOOT_OBSERVE_KIND='disk-init-stop-activation-paging-boot-observe-v1'
TLS_FRAME_KIND='disk-init-stop-activation-paging-boot-observe-tls-set-v1'
TLS_GET_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-v1'
NONBLOCK_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1'
FIONBIO_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1'
BOOT_OBSERVE='native_disk_init_boot_observe'
PAGING='native_disk_init_paging_activate'
RELOAD='native_disk_init_cr3_reload'
PIC='native_disk_init_pic_mask_all'
SPECS=(
    (STOP,672,{REPORT:([1,1],1,24,1)},{STOP:([7,7,1],1,30,0)}),
    (ACTIVATION,992,{IDT:([1],1,26,1),TSS:([10],1,24,1)},{ACTIVATION:([7,1,10],1,30,0)}),
)
PAGING_SPEC=(PAGING,992,{RELOAD:([1,1,1],1,24,1),PIC:([],1,16,1)},
    {PAGING:([7,1,1,1],1,30,0)})
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def source_paths(*,fionbio=False):
    assert type(fionbio) is bool
    import disk_init_tls_runtime_binding_support as tls_support
    return tls_support.source_paths(fionbio=fionbio) | {Path(__file__).resolve(),Path(contract.__file__).resolve(),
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
    """Bind strict95, explicit paging96, or explicit ordinary-observer97.

    Omitted kind preserves the original two-caller, 1664-byte contract.
    Paging96 requires 96 objects and three metadata owners at indices93:96.
    Observer97 appends exactly the declared ordinary export at index96, with
    no bootcall metadata or ELF relocations; the three blocks remain2656 bytes.
    No inventory shape or signature is inferred from the inspected image.
    The ordinary source, compiler and closed-graph gate are separate obligations.
    """
    tls_binding=None
    if 'kind' in inventory:
        assert inventory['kind'] in (PAGING_KIND,BOOT_OBSERVE_KIND,TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND)
        kind=inventory['kind']
        expected_keys={'kind','object_paths','object_sha256','callers'}
        if kind in (TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):expected_keys.add('tls_frame')
        if kind in (TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):expected_keys.add('tls_get_copyout')
        if kind in (NONBLOCK_KIND,FIONBIO_KIND):expected_keys.add('nonblock')
        if kind==FIONBIO_KIND:expected_keys.add('fionbio')
        assert set(inventory)==expected_keys
        specs,object_count,metadata_size=SPECS+(PAGING_SPEC,),{PAGING_KIND:96,BOOT_OBSERVE_KIND:97,TLS_FRAME_KIND:103,TLS_GET_KIND:104,NONBLOCK_KIND:105,FIONBIO_KIND:106}[kind],2656
        if kind in (TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):
            import disk_init_tls_runtime_binding_support as tls_support
            assert tls_support.TLS_FRAME_KIND==TLS_FRAME_KIND and tls_support.TLS_GET_KIND==TLS_GET_KIND
            assert tls_support.NONBLOCK_KIND==NONBLOCK_KIND
            if kind==FIONBIO_KIND:assert tls_support.FIONBIO_KIND==FIONBIO_KIND
            tls_binding=tls_support.bind_inventory(final,inventory)
        offsets=[0,672,1664];provider_names=(REPORT,IDT,TSS,RELOAD,PIC)
    else:
        assert set(inventory)=={'object_paths','object_sha256','callers'}
        kind,specs,object_count,metadata_size=KIND,SPECS,95,1664
        offsets=[0,672];provider_names=(REPORT,IDT,TSS)
    paths,digests,declared=inventory['object_paths'],inventory['object_sha256'],inventory['callers']
    assert len(paths)==len(digests)==len(set(paths))==object_count
    assert len(declared)==len(specs)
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
    # Every historic mode covers the entire actual function-export ledger.
    # Unchanged bootcall metadata cannot hide appended TLS or arbitrary code.
    assert all(len(owners)==1 for owners in definitions.values())
    assert {name for name,row in final['symbols'].items() if row['info']==18}==set(definitions)
    if kind not in (BOOT_OBSERVE_KIND,TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):
        # The97 section has the same2656 bytes; its known ordinary tail must
        # never be silently admitted through the old96 default inventory.
        assert BOOT_OBSERVE not in definitions and BOOT_OBSERVE not in final['symbols']
    caller_paths=[]
    contracts={}
    expected_metadata=bytearray()
    members=[]
    for index,(entry,spec) in enumerate(zip(declared,specs,strict=True)):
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
        assert offset==offsets[index]
        members.append(dict(name=name,path=path,object_sha256=digest,metadata_offset=offset,
            metadata_bytes=size,metadata_sha256=sha(metadata['data']),
            record_count=len(observed['records']),declared_imports=list(imports),
            declared_exports=list(exports),contract=6))
        caller_paths.append(path);contracts[name]=observed
        expected_metadata.extend(metadata['data'])
    assert caller_paths==metadata_paths==paths[93:93+len(specs)]
    if kind in (BOOT_OBSERVE_KIND,TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):
        assert len(paths)==object_count and paths[96] not in caller_paths
    else:
        assert caller_paths==paths[93:]
    assert len(expected_metadata)==metadata_size
    loaded=final['sections'][contract.SECTION]
    assert (loaded['type'],loaded['flags'],loaded['alignment'],loaded['size'])==(1,0,8,metadata_size)
    assert loaded['data']==bytes(expected_metadata)
    assert (contract.SECTION,contract.MAGIC,contract.CONTRACT)==('.hia.babi',b'HIABCW01',6)

    callers={}
    all_imports={}
    for entry,spec,member in zip(declared,specs,members,strict=True):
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
    assert set(all_imports)==set(provider_names)
    assert len(set(all_imports.values()))==len(provider_names)
    providers={}
    for name in provider_names:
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
    ordinary_tail=None
    if kind in (BOOT_OBSERVE_KIND,TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND):
        path=paths[96];raw,original,digest=objects[path]
        assert definitions[BOOT_OBSERVE]==[path]
        assert contract.SECTION not in original['sections']
        assert all(not row['size'] for row in original['sections'].values() if row['type'] in (4,9))
        text=original['sections']['.text']
        address,exports=_export_binding(original,final,{BOOT_OBSERVE})
        assert _text_at(final,address,text['size'])==text['data']
        ordinary_tail=dict(path=path,object_sha256=digest,text_base=address,text_bytes=text['size'],
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(text['data']),
            exports=exports,relocations=[])
    regions=sorted((row['text_base'],row['text_base']+row['text_bytes'])
                   for row in (*callers.values(),*providers.values(),*([ordinary_tail] if ordinary_tail else [])))
    assert all(first[1]<=second[0] for first,second in zip(regions,regions[1:]))
    for caller in callers.values():
        for relocation in caller['relocations']:
            assert relocation['address']==providers[relocation['target']]['exports'][relocation['target']]
    return dict(schema='heptakernel.disk-init-bootcall-runtime-inventory.v1',kind=kind,
        metadata_section=contract.SECTION,metadata_magic=contract.MAGIC.decode(),metadata_contract=6,
        metadata_bytes=metadata_size,metadata_sha256=sha(bytes(expected_metadata)),metadata_members=members,
        caller_count=len(specs),provider_count=len(provider_names),native_object_count=object_count,
        metadata_offsets=offsets,metadata_member_bytes=[spec[1] for spec in specs],
        callers=callers,providers=providers,whole_metadata_section_bound=True,
        unknown_metadata_tail_rejected=True,only_declared_metadata_owners=True,
        unique_raw_object_paths=True,unique_callers_and_providers=True,
        whole_original_caller_texts_bound=True,whole_original_provider_texts_bound=True,
        only_declared_import_calls_relocated=True,all_95_raw_objects_reread=True,
        original_whole_section_observer_executed=False,
        ordinary_native_prelink=False,mixed_profile_native_prelink_gate_claimed=False,
        component_source_and_compiler_admission_required=True,physical_authority_proved=False,
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        **(dict(all_96_raw_objects_reread=True) if object_count>=96 else {}),
        **(dict(all_97_raw_objects_reread=True,metadata_owner_object_indices=[93,94,95],
            ordinary_tail_object_indices=[96],ordinary_tail_export=BOOT_OBSERVE,
            ordinary_tail_binding=ordinary_tail,ordinary_tail_has_no_bootcall_metadata=True,
            ordinary_tail_has_no_elf_relocations=True,ordinary_tail_whole_text_bound=True,
            ordinary_tail_prelink_gate_claimed=False) if kind in (BOOT_OBSERVE_KIND,TLS_FRAME_KIND,TLS_GET_KIND,NONBLOCK_KIND,FIONBIO_KIND) else {}),
        **(dict(all_103_raw_objects_reread=True,tls_object_indices=list(range(97,103)),
            complete_runtime_metadata_inventory=tls_binding['metadata_inventory'],
            tls_typed_record_count=22,tls_typed_external_relocations=9,
            tls_original_whole_runtime_native_gate_claimed=False) if tls_binding else {}),
        **(dict(all_106_raw_objects_reread=True,all_106_complete_original_texts_bound=True,
            fionbio_object=tls_binding['fionbio_object'],fionbio_binding=tls_binding['fionbio_binding'],
            userviews_binding=tls_binding['userviews_binding'],
            userviews_owner_object_indices=[75,103,105],userviews_metadata_bytes=9376,
            userviews_metadata_offsets=[0,6432,7744],userviews_metadata_member_bytes=[6432,1312,1632])
            if kind==FIONBIO_KIND else {}))

