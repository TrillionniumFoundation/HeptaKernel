#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 97-object predecessor with ordinary callback-dispatch ownership."""
from __future__ import annotations
import json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_import_prepare_runtime_build_support as base
import disk_init_callback_dispatch_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
PROVIDER=component.PROVIDER
PROFILE='hepta.hia.program.disjoint.v1'
EXPORTS={**base.EXPORTS,'callback_dispatch':EXPORT}
SCHEMA='heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|bootcall.source_paths()|{Path(__file__).resolve(),ROOT/'docs/native-disk-init-callback-dispatch-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==97
    component.verify(part)
    assert part['native_object_count']==2 and part['original_provider_count']==1
    assert part['binding']['contract']['profile']==PROFILE
    for name in ('core','disjoint'):
        assert part['compilers'][name]==original['compiler_identities'][name]
    assert part['compiler_qualification']==original['toolchains']['disjoint']
    retained=original['callback_finish']['caller']
    provider=part['providers'][PROVIDER]
    inventory=dict(zip(original['object_paths'],original['object_sha256'],strict=True))
    assert len(inventory)==len(original['object_paths'])==97
    assert part['original_provider_build']==original['callback_finish']
    assert part['original_provider_report']==original['callback_finish_report']
    assert set(part['providers'])=={PROVIDER} and provider==retained
    assert original['object_paths'].count(provider['path'])==1
    assert original['object_sha256'].count(provider['object_sha256'])==1
    assert part['caller']['path'] not in inventory
    assert part['caller']['object_sha256'] not in original['object_sha256']
    assert inventory[provider['path']]==provider['object_sha256']
    assert Path(provider['path']).with_suffix('.hepta').read_bytes()==component.finish.SOURCE.read_bytes()
    assert original['exports']['callback_finish']==PROVIDER
    gate=part['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
    assert gate['admitted_object_sha256']==[part['caller']['object_sha256'],provider['object_sha256']]
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'import-prepare-runtime',args)
        assert original['linked_object_count']==97
        part=component.build(output/'callback-dispatch',
            core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,
            original_provider_build=original['callback_finish'])
        verify_coordinator(part,original)
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        caller=part['caller']
        report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            callback_dispatch_predecessor_storage='sha256-bound-json-report',
            preserved_import_prepare_runtime_report=identity(output/'import-prepare-runtime/report.json'),
            callback_dispatch=part,callback_dispatch_report=identity(output/'callback-dispatch/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=97,new_native_object_count=1,linked_object_count=98,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[2],
            callback_dispatch_added_object_count=1,callback_dispatch_existing_objects_unchanged=97,
            callback_dispatch_owned_by_hia=True,
            assembly_callback_finish_provider_calls=0,assembly_callback_result_classification=False,
            callback_dispatch_compiler_profile=PROFILE,callback_dispatch_new_closed_ordinary_graph=True,
            callback_dispatch_closed_graph_objects=2,callback_dispatch_closed_graph_abi_records=3,
            callback_dispatch_closed_graph_relocations=1,callback_dispatch_gate_capacity=24,
            callback_dispatch_original_provider_shared=True,callback_dispatch_bootcall_metadata_unchanged=True,
            callback_dispatch_bootcall_metadata_bytes=2656,callback_dispatch_bootcall_metadata_blocks=3,
            callback_dispatch_mixed_native_prelink_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    """Parse only the exact byte buffer whose complete receipt was checked."""
    assert built['callback_dispatch_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_import_prepare_runtime_native' not in built
    receipt=built['preserved_import_prepare_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'import-prepare-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==97
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['callback_dispatch']
    base.verify_build(original);verify_coordinator(part,original)
    receipt=built['callback_dispatch_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'callback-dispatch/report.json').resolve()
    assert Path(part['output']).resolve()==path.parent
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    assert json.loads(raw)==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==98
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[2]
    assert (built['callback_dispatch_added_object_count'],built['callback_dispatch_existing_objects_unchanged'])==(1,97)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(97,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['callback_dispatch_owned_by_hia'] is True
    assert built['assembly_callback_finish_provider_calls']==0
    assert built['assembly_callback_result_classification'] is False
    assert built['callback_dispatch_compiler_profile']==PROFILE
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    for name in ('callback_dispatch_new_closed_ordinary_graph','callback_dispatch_original_provider_shared',
            'callback_dispatch_bootcall_metadata_unchanged'):
        assert built[name] is True
    assert built['callback_dispatch_mixed_native_prelink_gate_claimed'] is False
    assert (built['callback_dispatch_closed_graph_objects'],built['callback_dispatch_closed_graph_abi_records'],
        built['callback_dispatch_closed_graph_relocations'],built['callback_dispatch_gate_capacity'])==(2,3,1,24)
    assert (built['callback_dispatch_bootcall_metadata_bytes'],built['callback_dispatch_bootcall_metadata_blocks'])==(2656,3)
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==98 and inputs['callers']==previous['callers']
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

def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def callback_dispatch_graph_text_binding(built,final):
    """Bind all two actual objects in each final ELF encoding."""
    part=built['callback_dispatch'];rows={EXPORT:part['caller'],PROVIDER:part['providers'][PROVIDER]}
    result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=object_elf(raw);section=parsed['sections']['.text']
        assert '.hia.babi' not in parsed['sections']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)=={name}
        address=final['symbols'][name]['value']-exports[name]['value']
        wanted=bytearray(section['data']);calls=[]
        relocations=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocations['size']==24*len(component.CALL_TARGETS[name])
        assert all(not v['size'] or n=='.rela.text' for n,v in parsed['sections'].items() if v['type'] in (4,9))
        for offset in range(0,relocations['size'],24):
            at,info,addend=struct.unpack_from('<QQq',relocations['data'],offset)
            assert info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=len(wanted)
            assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in component.CALL_TARGETS[name]
            destination=final['symbols'][target]['value'];displacement=destination+addend-address-at
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,at,displacement)
            calls.append(dict(offset=at,target=target,address=destination,displacement=displacement))
        assert [r['target'] for r in calls]==component.CALL_TARGETS[name]
        assert disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        records=component.abi_records(Path(row['path']))
        assert records==row['abi'] and len(records)==(2 if name==EXPORT else 1)
        metadata=parsed['sections']['.hia.abi'];loaded=final['sections']['.hia.abi']
        offset=native_metadata_offset(built,row['path'])
        assert loaded['type']==1 and loaded['flags']==0 and loaded['alignment']==8
        assert loaded['data'][offset:offset+metadata['size']]==metadata['data']
        result[name]=dict(path=row['path'],object_sha256=row['object_sha256'],text_base=address,
            text_bytes=len(wanted),original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            exports={name:final['symbols'][name]['value']},relocations=calls,
            metadata_section='.hia.abi',metadata_offset=offset,metadata_bytes=metadata['size'],
            metadata_sha256=sha(metadata['data']),abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result

def _resolved_bootcall_inputs(built,supplied):
    expected=bootcall_inputs(built)
    return expected if supplied is None else bootcall.require_extension(expected,supplied)


def linked_binding(built,linked,image,*,bootcall_inputs=None):
    verify_build(built)
    inputs=_resolved_bootcall_inputs(built,bootcall_inputs)
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_inputs=inputs)
    images=[];graphs=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==97
        graph=callback_dispatch_graph_text_binding(built,final);row=graph[EXPORT]
        assert [old for old in retained['native'] if PROVIDER in old['exports']]==[graph[PROVIDER]]
        aggregate=bootcall.bind_image(inputs,final)
        assert aggregate==previous['bootcall_aggregate']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(len(inputs['object_paths']),3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        aggregates.append(aggregate)
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        graphs.append(graph);images.append({**retained,'native':retained['native']+[row]})
    assert [i['bits'] for i in images]==[64,32]
    assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1] and all(len(i['native'])==98 for i in images)
    return dict(previous,images=images,base_native_object_count=97,new_native_object_count=1,total_native_object_count=98,
        callback_dispatch_existing_objects_unchanged=97,callback_dispatch_complete_added_native_text_bound=True,
        callback_dispatch_closed_graph_objects=2,callback_dispatch_provider_objects_preserved=True,
        callback_dispatch_graph_native_text=graphs[0],callback_dispatch_binding=built['callback_dispatch']['binding'],
        callback_dispatch_closed_graph_abi_records=3,callback_dispatch_closed_graph_relocations=1,
        callback_dispatch_gate_capacity=24,callback_dispatch_new_closed_ordinary_graph=True,
        callback_dispatch_bootcall_metadata_unchanged=True,callback_dispatch_original_provider_shared=True,
        callback_dispatch_mixed_native_prelink_gate_claimed=False,bootcall_aggregate=aggregates[0])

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
        sealing=dict(objects=98,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
