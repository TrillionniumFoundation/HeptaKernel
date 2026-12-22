# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the import-free device-preparation owner to the exact 95-object prefix."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_descriptor_start_runtime_build_support as base
import disk_init_device_prepare_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
PROFILE=component.PROFILE
EXPORTS={**base.EXPORTS,'device_prepare':EXPORT}
SCHEMA='heptakernel.disk-init-device-prepare-runtime-native-build.v1'


def own_source_paths():
    return component.own_source_paths()|bootcall.source_paths()|{Path(__file__).resolve(),ROOT/'docs/native-disk-init-device-prepare-runtime.md'}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())


def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==95
    component.verify(part)
    assert part['native_object_count']==1 and part['external_provider_count']==0 and part['providers']=={}
    assert part['binding']['contract']['profile']==PROFILE
    for name in ('core','disjoint'):
        assert part['compilers'][name]==original['compiler_identities'][name]
    assert part['compiler_qualifications']==dict(disjoint=original['toolchains']['disjoint'])
    caller=part['caller']
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    assert len(original['object_paths'])==len(set(original['object_paths']))==95
    gate=part['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==[caller['object_sha256']]
    assert part['graph']['object_paths']==[caller['path']]
    assert part['graph']['object_sha256']==[caller['object_sha256']]
    return part


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'descriptor-start-runtime',args)
        assert original['linked_object_count']==95
        part=component.build(output/'device-prepare',core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
        verify_component(part,original)
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        caller=part['caller'];report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            device_prepare_predecessor_storage='sha256-bound-json-report',
            preserved_descriptor_start_runtime_report=identity(output/'descriptor-start-runtime/report.json'),
            device_prepare=part,device_prepare_report=identity(output/'device-prepare/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=95,new_native_object_count=1,linked_object_count=96,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[1],
            device_prepare_added_object_count=1,device_prepare_existing_objects_unchanged=95,
            device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
            assembly_device_prepare_publications=False,device_prepare_compiler_profile=PROFILE,
            device_prepare_new_closed_ordinary_graph=True,device_prepare_closed_graph_objects=1,
            device_prepare_closed_graph_abi_records=1,device_prepare_closed_graph_relocations=0,
            device_prepare_gate_capacity=24,device_prepare_external_provider_count=0,
            device_prepare_bootcall_metadata_unchanged=True,device_prepare_bootcall_metadata_bytes=2656,
            device_prepare_bootcall_metadata_blocks=3,device_prepare_mixed_native_prelink_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def read_preserved_runtime(built):
    assert built['device_prepare_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_descriptor_start_runtime_native' not in built
    receipt=built['preserved_descriptor_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'descriptor-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==95
    return original


def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_device_prepare_runtime_build_support', built);part=built['device_prepare']
    _v2.verify_child('disk_init_descriptor_start_runtime_build_support', original);verify_component(part,original)
    receipt=built['device_prepare_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'device-prepare/report.json').resolve()
    assert Path(part['output']).resolve()==path.parent
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw)) and json.loads(raw)==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(path):identity(path) for path in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==96
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[1]
    assert (built['base_native_object_count'],built['new_native_object_count'])==(95,1)
    assert (built['device_prepare_existing_objects_unchanged'],built['device_prepare_added_object_count'])==(95,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['device_prepare_compiler_profile']==PROFILE
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    for key in ('device_preparation_owned_by_hia','device_prepare_new_closed_ordinary_graph',
            'device_prepare_bootcall_metadata_unchanged'):
        assert built[key] is True
    for key in ('assembly_device_context_zeroing','assembly_device_prepare_publications',
            'device_prepare_mixed_native_prelink_gate_claimed'):
        assert built[key] is False
    assert (built['device_prepare_closed_graph_objects'],built['device_prepare_closed_graph_abi_records'],
        built['device_prepare_closed_graph_relocations'],built['device_prepare_gate_capacity'],
        built['device_prepare_external_provider_count'])==(1,1,0,24,0)
    assert (built['device_prepare_bootcall_metadata_blocks'],built['device_prepare_bootcall_metadata_bytes'])==(3,2656)
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==96 and inputs['callers']==previous['callers']
    assert [row['path'] for row in inputs['callers']]==built['object_paths'][91:94]
    assert '.hia.babi' not in object_elf(Path(caller['path']).read_bytes())['sections']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built


def device_prepare_text_binding(built,final):
    row=built['device_prepare']['caller'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256']
    parsed=object_elf(raw);section=parsed['sections']['.text']
    assert '.hia.babi' not in parsed['sections']
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    address=final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    assert disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(path=row['path'],object_sha256=row['object_sha256'],text_base=address,
        text_bytes=section['size'],original_text_sha256=sha(section['data']),
        loaded_text_sha256=sha(section['data']),exports={EXPORT:final['symbols'][EXPORT]['value']},
        relocations=[])


def _resolved_bootcall_inputs(built,supplied):
    expected=bootcall_inputs(built)
    return expected if supplied is None else bootcall.require_extension(expected,supplied)


def linked_binding(built,linked,image,*,bootcall_inputs=None, _v2):
    _v2.require_qualified('disk_init_device_prepare_runtime_build_support', built);inputs=_resolved_bootcall_inputs(built,bootcall_inputs)
    previous=_v2.bind_child('disk_init_descriptor_start_runtime_build_support', _v2.predecessor('disk_init_device_prepare_runtime_build_support', built),linked,image,bootcall_inputs=inputs)
    images=[];rows=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==95
        row=device_prepare_text_binding(built,final);aggregate=bootcall.bind_image(inputs,final)
        assert aggregate==previous['bootcall_aggregate']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(len(inputs['object_paths']),3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        rows.append(row);aggregates.append(aggregate)
        images.append({**retained,'native':retained['native']+[row]})
    assert [image['bits'] for image in images]==[64,32]
    assert rows[0]==rows[1] and aggregates[0]==aggregates[1] and all(len(image['native'])==96 for image in images)
    return dict(previous,images=images,base_native_object_count=95,new_native_object_count=1,total_native_object_count=96,
        device_prepare_existing_objects_unchanged=95,device_prepare_complete_added_native_text_bound=True,
        device_prepare_native_text=rows[0],device_prepare_binding=built['device_prepare']['binding'],
        device_prepare_closed_graph_objects=1,device_prepare_closed_graph_abi_records=1,
        device_prepare_closed_graph_relocations=0,device_prepare_gate_capacity=24,
        device_prepare_new_closed_ordinary_graph=True,device_prepare_external_provider_count=0,
        device_prepare_bootcall_metadata_unchanged=True,
        device_prepare_mixed_native_prelink_gate_claimed=False,bootcall_aggregate=aggregates[0])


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
        sealing=dict(objects=96,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
