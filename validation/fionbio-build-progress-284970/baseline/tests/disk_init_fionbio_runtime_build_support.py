#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the FIONBIO User-view caller to the complete 105-object runtime."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_nonblock_runtime_build_support as base
import disk_init_fionbio_build_support as component
import disk_init_fionbio_usercopy_closure as closure
import disk_init_tls_runtime_binding_support as inventory_support
import disk_init_fionbio_inventory_codec as inventory_codec
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
EXPORTS={**base.EXPORTS,'fionbio_frame':'native_disk_init_fionbio_frame',
    'fionbio_preflight':'native_disk_init_fionbio_preflight',
    'fionbio_commit':'native_disk_init_fionbio_commit'}
SCHEMA='heptakernel.disk-init-fionbio-runtime-native-build.v1'


def own_source_paths():
    return set(closure.source_paths())|{Path(__file__).resolve(),Path(inventory_support.__file__).resolve(),
        Path(inventory_codec.__file__).resolve(),
        ROOT/'docs/native-disk-init-fionbio-runtime.md'}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|set(inventory_support.source_paths(fionbio=True))|own_source_paths())


def component_sources(part):
    assert set(part['source_inputs'])=={str(p) for p in component.source_paths()}
    return dict(part['source_inputs'])


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert original['linked_object_count']==105
    component.verify(part)
    assert part['schema']=='heptakernel.disk-init-fionbio-native-build.v1' and part['status']=='COMPILED'
    assert part['compiler']==original['compiler_identities']['user_views']
    caller=part['native']
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    raw=Path(caller['path']).read_bytes()
    assert sha(raw)==caller['object_sha256']
    observed=object_elf(raw)
    assert '.hia.uabi' in observed['sections'] and '.hia.tcabi' not in observed['sections']
    assert len(observed['sections']['.hia.uabi']['data'])==1632
    assert len(caller['contract']['records'])==5 and len(caller['contract']['relocations'])==2
    assert set(component.EXPORTS)=={
        'native_disk_init_fionbio_frame','native_disk_init_fionbio_preflight','native_disk_init_fionbio_commit'}
    assert set(component.IMPORTS)=={'native_disk_init_usercopy_plan','native_disk_init_usercopy'}
    return caller


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),guest_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        original=base.build(output/'nonblock-runtime',args)
        original_receipt=identity(output/'nonblock-runtime/report.json')
        part=component.build(output/'fionbio-component',args)
        caller=verify_component(part,original)
        closed=closure.build(output/'fionbio-usercopy-closure',original,part)
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            fionbio_predecessor_storage='sha256-bound-json-report',
            preserved_fionbio_runtime_report=original_receipt,
            fionbio=part,fionbio_report=identity(output/'fionbio-component/report.json'),
            fionbio_usercopy_closure=closed,
            fionbio_usercopy_closure_report=identity(output/'fionbio-usercopy-closure/report.json'),
            fionbio_closed_provider_object_count=4,fionbio_new_mixed_native_gate_executed=False,
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'],
            base_native_object_count=105,new_native_object_count=1,linked_object_count=106,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            fionbio_retained_current_prefix_objects=105,fionbio_owner_object_index=105,
            fionbio_entry_exports=list(component.EXPORTS),fionbio_root_bytes=[160,8192,122880],
            fionbio_sidecar=[119040,119200],fionbio_bridge_status_bits=32,
            fionbio_syscall_result_bits=64,fionbio_shared_status_update_owned_by_hia=True,
            fionbio_original_fifteen_provider_sources_unchanged=True,
            fionbio_original_nonblock_owner_unchanged=True,
            fionbio_full_callback_proof_separately_required=True,
            fionbio_legacy_range=[0x600000,0x602000],fionbio_private_decline_u32=0xffffffa1,
            fionbio_argument_bytes=4,fionbio_syscall_number=16,fionbio_command=21537,
            fionbio_user_view_contract=4,fionbio_metadata_records=5,fionbio_external_provider_count=2,
            fionbio_native_subgraph_gate_required=True,
            fionbio_whole_runtime_gate_claimed=False,runtime_qualified=False,
            guest_executions=0,full_linux_acceptance='HOLD')
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def read_preserved_runtime(built):
    assert built['fionbio_predecessor_storage']=='sha256-bound-json-report'
    receipt=built['preserved_fionbio_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'nonblock-runtime/report.json').resolve()
    raw=path.read_bytes();assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==105
    return original


def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);base.verify_build(original)
    part=built['fionbio'];caller=verify_component(part,original)
    assert identity(built['fionbio_report']['path'])==built['fionbio_report']
    assert json.loads(Path(built['fionbio_report']['path']).read_bytes())==part
    assert identity(built['fionbio_usercopy_closure_report']['path'])==built['fionbio_usercopy_closure_report']
    assert json.loads(Path(built['fionbio_usercopy_closure_report']['path']).read_bytes())==built['fionbio_usercopy_closure']
    closure.verify(built['fionbio_usercopy_closure'],original,part)
    assert built['fionbio_closed_provider_object_count']==4
    assert built['fionbio_new_mixed_native_gate_executed'] is False
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==106
    assert built['exports']==EXPORTS
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['base_native_object_count'],built['new_native_object_count'])==(105,1)
    assert built['new_object_paths']==[caller['path']]
    assert built['new_object_sha256']==[caller['object_sha256']]
    assert built['fionbio_retained_current_prefix_objects']==built['fionbio_owner_object_index']==105
    assert built['fionbio_entry_exports']==list(component.EXPORTS)
    assert built['fionbio_root_bytes']==[160,8192,122880] and built['fionbio_sidecar']==[119040,119200]
    assert (built['fionbio_bridge_status_bits'],built['fionbio_syscall_result_bits'])==(32,64)
    for name in ('fionbio_shared_status_update_owned_by_hia',
            'fionbio_original_fifteen_provider_sources_unchanged',
            'fionbio_original_nonblock_owner_unchanged','fionbio_full_callback_proof_separately_required'):
        assert built[name] is True
    assert built['fionbio_legacy_range']==[0x600000,0x602000]
    assert (built['fionbio_private_decline_u32'],built['fionbio_argument_bytes'])==(0xffffffa1,4)
    assert (built['fionbio_syscall_number'],built['fionbio_command'])==(16,21537)
    assert (built['fionbio_user_view_contract'],built['fionbio_metadata_records'],
        built['fionbio_external_provider_count'])==(4,5,2)
    assert built['fionbio_native_subgraph_gate_required'] is True
    assert built['fionbio_whole_runtime_gate_claimed'] is built['runtime_qualified'] is False
    assert built['guest_executions']==0 and built['full_linux_acceptance']=='HOLD'
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256','runtime_qualified','guest_executions','full_linux_acceptance'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built


def metadata_inventory(built):
    assert built['linked_object_count']==106
    original=read_preserved_runtime(built);old=base.metadata_inventory(original)
    assert old['kind']==inventory_support.NONBLOCK_KIND
    assert built['object_paths'][:105]==original['object_paths']
    assert built['object_sha256'][:105]==original['object_sha256']
    return dict(old,kind=inventory_support.FIONBIO_KIND,
        object_paths=built['object_paths'],object_sha256=built['object_sha256'],fionbio=built['fionbio'])


def decode_metadata_inventory(raw):
    """Restore wire signatures; the caller separately checks the raw identity."""
    return inventory_codec.loads_inventory(raw)


def read_metadata_inventory(path):
    return decode_metadata_inventory(Path(path).read_bytes())


def linked_binding(built,linked,image):
    verify_build(built);inventory=metadata_inventory(built)
    original=read_preserved_runtime(built)
    previous=base.linked_binding(original,linked,image,fionbio_inventory=inventory)
    images=[];proofs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        proof=inventory_support.bind_inventory(final,inventory)
        assert proof['kind']==inventory_support.FIONBIO_KIND and proof['native_object_count']==106
        row=proof['fionbio_object']
        assert row['path']==built['object_paths'][105] and row['object_sha256']==built['object_sha256'][105]
        assert len(retained['native'])==105
        assert [r['path'] for r in retained['native']]==built['object_paths'][:105]
        assert [r['object_sha256'] for r in retained['native']]==built['object_sha256'][:105]
        intervals=sorted((entry['text_base'],entry['text_base']+entry['text_bytes'])
            for entry in retained['native']+[row])
        assert len(intervals)==106 and all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        proofs.append(proof);images.append({**retained,'native':retained['native']+[row]})
    assert proofs[0]==proofs[1] and all(len(entry['native'])==106 for entry in images)
    return dict(previous,images=images,base_native_object_count=105,new_native_object_count=1,
        total_native_object_count=106,fionbio_retained_current_prefix_objects=105,
        fionbio_complete_added_text_bound=True,fionbio_complete_added_metadata_bound=True,
        fionbio_owner_native_text=proofs[0]['fionbio_object'],
        fionbio_binding=proofs[0]['fionbio_binding'],fionbio_complete_metadata_inventory=proofs[0]['metadata_inventory'],
        fionbio_whole_runtime_gate_claimed=False)


def link_native(output,observer,linker,built):
    verify_build(built);output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    observer,linker=Path(observer).resolve(),Path(linker).resolve()
    observer_id,linker_id=identity(observer),identity(linker)
    linked,image=output/'guest.elf',output/'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer],[observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'],built['object_sha256']) as objects:
        _run(output,'link',[built['tools']['ld']['path'],'-nostdlib','-z','noexecstack',
            '-z','max-page-size=0x1000','-T',linker,'-o',linked,*boot['paths'],*objects['paths']],
            pass_fds=boot['descriptors']+objects['descriptors'])
        verify_originals([observer],boot['payloads']);verify_originals(built['object_paths'],objects['payloads'])
        sealing=dict(objects=106,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    inventory_path=output/'fionbio-metadata-inventory.json'
    write_json(inventory_path,inventory_codec.to_json_inventory(metadata_inventory(built)))
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,
        fionbio_metadata_inventory=identity(inventory_path),image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
