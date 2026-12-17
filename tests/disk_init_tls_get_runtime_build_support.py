#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link the TLS GET copyout caller against the current 103-object TLS layer.

The predecessor is rebuilt from the current source closure. Its coordinator
contains the GET dispatch extension; it is not labelled as an unchanged copy
of the earlier published 103-object runtime.
"""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS GET runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_tls_frame_runtime_build_support as base
import disk_init_tls_get_copyout_build_support as component
import disk_init_tls_runtime_binding_support as tls_binding
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
EXPORTS={**base.EXPORTS,'tls_get_copyout':component.EXPORT}
SCHEMA='heptakernel.disk-init-tls-get-runtime-native-build.v1'

def own_source_paths():
    return {Path(__file__).resolve(),ROOT/'docs/native-disk-init-tls-get-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_component(part,original,original_receipt):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==103
    component.verify(part)
    assert part['schema']==component.SCHEMA and part['status']=='COMPILED'
    assert part['providers_runtime_report']==original_receipt
    assert identity(original_receipt['path'])==original_receipt
    assert json.loads(Path(original_receipt['path']).read_bytes())==original
    assert part['compiler']==original['compiler_identities']['user_views']
    caller=part['objects']['caller']
    assert identity(caller['path'])==caller and caller['path'] not in original['object_paths']
    assert '.hia.uabi' in object_elf(Path(caller['path']).read_bytes())['sections']
    assert '.hia.tcabi' not in object_elf(Path(caller['path']).read_bytes())['sections']
    return caller

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'tls-frame-runtime',args)
        original_receipt=identity(output/'tls-frame-runtime/report.json')
        part=component.build(output/'tls-get-copyout',
            user_views_compiler_dir=args.user_views_compiler_dir,
            providers_runtime_report=output/'tls-frame-runtime/report.json')
        caller=verify_component(part,original,original_receipt)
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        # Keep the verified report closures independent of the importing test.
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            tls_get_predecessor_storage='sha256-bound-json-report',
            tls_get_predecessor_source='current-source-build',
            tls_get_original_103_object_identity_claimed=False,
            preserved_tls_frame_runtime_report=original_receipt,
            tls_get_copyout=part,tls_get_copyout_report=identity(output/'tls-get-copyout/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['sha256']],
            base_native_object_count=103,new_native_object_count=1,linked_object_count=104,
            new_object_paths=[caller['path']],new_object_sha256=[caller['sha256']],
            tls_get_added_object_count=1,tls_get_provider_object_count=4,
            tls_get_retained_current_prefix_objects=103,tls_get_coordinator_role_index=97,
            tls_get_copyout_role_index=103,tls_get_syscall_owned_by_hia=True,
            tls_get_options=[4099,4100],tls_get_options_not_integrated=[],
            tls_get_copyout_bytes=8,tls_get_one_shot_mode_required=True,
            tls_get_complete_range_admission_before_write=True,
            tls_get_legacy_window=[0x600000,0x602000],
            tls_get_native_subgraph_gate_required=True,tls_get_whole_runtime_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    assert built['tls_get_predecessor_storage']=='sha256-bound-json-report'
    receipt=built['preserved_tls_frame_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'tls-frame-runtime/report.json').resolve()
    raw=path.read_bytes();assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==103
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);base.verify_build(original)
    part=built['tls_get_copyout']
    caller=verify_component(part,original,built['preserved_tls_frame_runtime_report'])
    assert identity(built['tls_get_copyout_report']['path'])==built['tls_get_copyout_report']
    assert json.loads(Path(built['tls_get_copyout_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),**{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==104
    assert built['exports']==EXPORTS
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert built['tls_get_predecessor_source']=='current-source-build'
    assert built['tls_get_original_103_object_identity_claimed'] is False
    assert (built['base_native_object_count'],built['new_native_object_count'])==(103,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['sha256']]
    assert (built['tls_get_added_object_count'],built['tls_get_provider_object_count'])==(1,4)
    assert built['tls_get_retained_current_prefix_objects']==103
    assert (built['tls_get_coordinator_role_index'],built['tls_get_copyout_role_index'])==(97,103)
    assert built['tls_get_options']==[4099,4100] and built['tls_get_options_not_integrated']==[]
    assert built['tls_get_copyout_bytes']==8 and built['tls_get_legacy_window']==[0x600000,0x602000]
    for name in ('tls_get_syscall_owned_by_hia','tls_get_one_shot_mode_required',
            'tls_get_complete_range_admission_before_write','tls_get_native_subgraph_gate_required'):
        assert built[name] is True
    assert built['tls_get_whole_runtime_gate_claimed'] is False
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','base_native_object_count','new_native_object_count','new_object_paths',
        'new_object_sha256','tls_get_options_not_integrated'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def metadata_inventory(built):
    assert built['linked_object_count']==104
    original=read_preserved_runtime(built);old=base.metadata_inventory(original)
    assert built['object_paths'][:103]==original['object_paths']
    assert built['object_sha256'][:103]==original['object_sha256']
    assert old['kind']==tls_binding.TLS_FRAME_KIND
    return dict(kind=tls_binding.TLS_GET_KIND,object_paths=built['object_paths'],
        object_sha256=built['object_sha256'],callers=old['callers'],
        tls_frame=built['tls_frame'],tls_get_copyout=built['tls_get_copyout'])

def linked_binding(built,linked,image,*,nonblock_inventory=None,fionbio_inventory=None):
    verify_build(built);inventory=metadata_inventory(built)
    assert nonblock_inventory is None or fionbio_inventory is None
    if fionbio_inventory is not None:
        extended=fionbio_inventory
        assert extended['kind']==tls_binding.FIONBIO_KIND
        assert set(extended)==set(inventory)|{'nonblock','fionbio'}
        assert len(extended['object_paths'])==len(extended['object_sha256'])==106
        assert extended['object_paths'][:104]==built['object_paths']
        assert extended['object_sha256'][:104]==built['object_sha256']
        for key in ('callers','tls_frame','tls_get_copyout'):assert extended[key]==inventory[key]
        inventory=extended
    if nonblock_inventory is not None:
        extended=nonblock_inventory
        assert extended['kind']==tls_binding.NONBLOCK_KIND
        assert set(extended)==set(inventory)|{'nonblock'}
        assert len(extended['object_paths'])==len(extended['object_sha256'])==105
        assert extended['object_paths'][:104]==built['object_paths']
        assert extended['object_sha256'][:104]==built['object_sha256']
        for key in ('callers','tls_frame','tls_get_copyout'):assert extended[key]==inventory[key]
        inventory=extended
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_inventory=inventory)
    images=[];proofs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        proof=tls_binding.bind_inventory(final,inventory)
        row=proof['get_copyout_object']
        assert row['path']==built['object_paths'][103] and row['object_sha256']==built['object_sha256'][103]
        assert len(proof['objects'])==6 and len(retained['native'])==103
        intervals=sorted((entry['text_base'],entry['text_base']+entry['text_bytes']) for entry in retained['native']+[row])
        assert len(intervals)==104 and all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        proofs.append(proof);images.append({**retained,'native':retained['native']+[row]})
    assert proofs[0]==proofs[1] and all(len(entry['native'])==104 for entry in images)
    return dict(previous,images=images,base_native_object_count=103,new_native_object_count=1,total_native_object_count=104,
        tls_get_retained_current_prefix_objects=103,tls_get_complete_added_text_bound=True,
        tls_get_complete_added_metadata_bound=True,tls_get_copyout_native_text=proofs[0]['get_copyout_object'],
        tls_get_binding=proofs[0],tls_get_complete_metadata_inventory=proofs[0]['metadata_inventory'],
        tls_get_whole_runtime_gate_claimed=False)

def link_native(output,observer,linker,built):
    verify_build(built);output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    observer,linker=Path(observer).resolve(),Path(linker).resolve()
    observer_id,linker_id=identity(observer),identity(linker)
    linked,image=output/'guest.elf',output/'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer],[observer_id['sha256']]) as boot, sealed_objects(built['object_paths'],built['object_sha256']) as objects:
        _run(output,'link',[built['tools']['ld']['path'],'-nostdlib','-z','noexecstack',
            '-z','max-page-size=0x1000','-T',linker,'-o',linked,*boot['paths'],*objects['paths']],
            pass_fds=boot['descriptors']+objects['descriptors'])
        verify_originals([observer],boot['payloads']);verify_originals(built['object_paths'],objects['payloads'])
        sealing=dict(objects=104,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
