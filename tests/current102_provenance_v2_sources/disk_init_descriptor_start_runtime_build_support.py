# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 94-object predecessor with ordinary descriptor-start ownership."""
from __future__ import annotations
import json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_paging_activate_runtime_build_support as base
import disk_init_descriptor_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
PROVIDER=component.PROVIDER
PROFILE='hepta.hia.program.disjoint.v1'
EXPORTS={**base.EXPORTS,'descriptor_start':EXPORT}
SCHEMA='heptakernel.disk-init-descriptor-start-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|bootcall.source_paths()|{Path(__file__).resolve(),ROOT/'docs/native-disk-init-descriptor-start-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==94
    component.verify(part)
    assert part['native_object_count']==2 and part['original_provider_count']==1
    assert part['binding']['contract']['profile']==PROFILE
    for name in ('core','views','disjoint'):
        assert part['compilers'][name]==original['compiler_identities'][name]
    for name in ('views','disjoint'):
        assert part['compiler_qualifications'][name]==original['toolchains'][name]
    retained=original['boot_policy']['descriptor_native']
    provider=part['providers'][component.PROVIDER]
    inventory=dict(zip(original['object_paths'],original['object_sha256'],strict=True))
    assert len(inventory)==len(original['object_paths'])==94
    assert set(part['providers'])=={PROVIDER}
    assert original['object_paths'].count(retained['path'])==1
    assert original['object_sha256'].count(retained['object_sha256'])==1
    assert part['caller']['path'] not in inventory and provider['path'] not in inventory
    assert part['caller']['object_sha256'] not in original['object_sha256']
    assert inventory[retained['path']]==retained['object_sha256']==provider['object_sha256']
    assert Path(retained['path']).read_bytes()==Path(provider['path']).read_bytes()
    source=component.PROVIDER_SOURCE.read_bytes()
    assert Path(retained['path']).with_suffix('.hepta').read_bytes()==source
    assert Path(provider['path']).with_suffix('.hepta').read_bytes()==source
    assert retained['source_sha256']==provider['source_sha256']==sha(source)
    assert retained['compiler_sha256']==provider['compiler_sha256']==original['compiler_identities']['views']['sha256']
    assert original['exports']['descriptors']==PROVIDER
    gate=part['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
    assert gate['admitted_object_sha256']==[part['caller']['object_sha256'],provider['object_sha256']]
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'paging-activate-runtime',args)
        assert original['linked_object_count']==94
        part=component.build(output/'descriptor-start',
            core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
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
            descriptor_start_predecessor_storage='sha256-bound-json-report',
            preserved_paging_activate_runtime_report=identity(output/'paging-activate-runtime/report.json'),
            descriptor_start=part,descriptor_start_report=identity(output/'descriptor-start/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=94,new_native_object_count=1,linked_object_count=95,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[2],
            descriptor_start_added_object_count=1,descriptor_start_existing_objects_unchanged=94,
            descriptor_observations_owned_by_hia=True,
            assembly_descriptor_provider_calls=0,assembly_descriptor_observation_publications=False,
            descriptor_start_compiler_profile=PROFILE,descriptor_start_new_closed_ordinary_graph=True,
            descriptor_start_closed_graph_objects=2,descriptor_start_closed_graph_abi_records=3,
            descriptor_start_closed_graph_relocations=1,descriptor_start_gate_capacity=24,
            descriptor_start_original_provider_shared=True,descriptor_start_bootcall_metadata_unchanged=True,
            descriptor_start_bootcall_metadata_bytes=2656,descriptor_start_bootcall_metadata_blocks=3,
            descriptor_start_mixed_native_prelink_gate_claimed=False)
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
    assert built['descriptor_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_paging_activate_runtime_native' not in built
    receipt=built['preserved_paging_activate_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'paging-activate-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==94
    return original

def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_descriptor_start_runtime_build_support', built);part=built['descriptor_start']
    _v2.verify_child('disk_init_paging_activate_runtime_build_support', original);verify_coordinator(part,original)
    receipt=built['descriptor_start_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'descriptor-start/report.json').resolve()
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
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==95
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[2]
    assert (built['descriptor_start_added_object_count'],built['descriptor_start_existing_objects_unchanged'])==(1,94)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(94,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['descriptor_observations_owned_by_hia'] is True
    assert built['assembly_descriptor_provider_calls']==0
    assert built['assembly_descriptor_observation_publications'] is False
    assert built['descriptor_start_compiler_profile']==PROFILE
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    for name in ('descriptor_start_new_closed_ordinary_graph','descriptor_start_original_provider_shared',
            'descriptor_start_bootcall_metadata_unchanged'):
        assert built[name] is True
    assert built['descriptor_start_mixed_native_prelink_gate_claimed'] is False
    assert (built['descriptor_start_closed_graph_objects'],built['descriptor_start_closed_graph_abi_records'],
        built['descriptor_start_closed_graph_relocations'],built['descriptor_start_gate_capacity'])==(2,3,1,24)
    assert (built['descriptor_start_bootcall_metadata_bytes'],built['descriptor_start_bootcall_metadata_blocks'])==(2656,3)
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==95 and inputs['callers']==previous['callers']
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


def descriptor_start_graph_text_binding(built,final):
    """Bind all two actual objects in each final ELF encoding."""
    part=built['descriptor_start'];rows={EXPORT:part['caller'],PROVIDER:built['boot_policy']['descriptor_native']}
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
        result[name]=dict(path=row['path'],object_sha256=row['object_sha256'],text_base=address,
            text_bytes=len(wanted),original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            exports={name:final['symbols'][name]['value']},relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result

def _resolved_bootcall_inputs(built,supplied):
    expected=bootcall_inputs(built)
    return expected if supplied is None else bootcall.require_extension(expected,supplied)


def linked_binding(built,linked,image,*,bootcall_inputs=None, _v2):
    _v2.require_qualified('disk_init_descriptor_start_runtime_build_support', built)
    inputs=_resolved_bootcall_inputs(built,bootcall_inputs)
    previous=_v2.bind_child('disk_init_paging_activate_runtime_build_support', _v2.predecessor('disk_init_descriptor_start_runtime_build_support', built),linked,image,bootcall_inputs=inputs)
    images=[];graphs=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==94
        graph=descriptor_start_graph_text_binding(built,final);row=graph[EXPORT]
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
    assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1] and all(len(i['native'])==95 for i in images)
    return dict(previous,images=images,base_native_object_count=94,new_native_object_count=1,total_native_object_count=95,
        descriptor_start_existing_objects_unchanged=94,descriptor_start_complete_added_native_text_bound=True,
        descriptor_start_closed_graph_objects=2,descriptor_start_provider_objects_preserved=True,
        descriptor_start_graph_native_text=graphs[0],descriptor_start_binding=built['descriptor_start']['binding'],
        descriptor_start_closed_graph_abi_records=3,descriptor_start_closed_graph_relocations=1,
        descriptor_start_gate_capacity=24,descriptor_start_new_closed_ordinary_graph=True,
        descriptor_start_bootcall_metadata_unchanged=True,descriptor_start_original_provider_shared=True,
        descriptor_start_mixed_native_prelink_gate_claimed=False,bootcall_aggregate=aggregates[0])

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
        sealing=dict(objects=95,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
