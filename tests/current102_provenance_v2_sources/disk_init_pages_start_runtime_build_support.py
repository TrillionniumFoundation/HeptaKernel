# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 84-object predecessor with ordinary pages-start ownership."""
from __future__ import annotations
import json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Pages-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_context_start_runtime_build_support as base
import disk_init_pages_start_build_support as component
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'pages_start':EXPORT}
SCHEMA='heptakernel.disk-init-pages-start-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|{Path(__file__).resolve()}

def source_paths():
    return sorted(set(base.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['linked_object_count']==84
    component.verify(part)
    inventory=dict(zip(original['object_paths'],original['object_sha256'],strict=True))
    historical=original['init_pages']['graph']
    fill=part['providers'][component.FILL]
    selected=[dict(path=path,object_sha256=digest) for path,digest in
        zip(historical['object_paths'],historical['object_sha256'],strict=True)
        if digest==fill['object_sha256']]
    assert len(selected)==1
    retained={component.PROVIDER:original['init_pages']['native'],component.FILL:selected[0]}
    for name,row in retained.items():
        provider=part['providers'][name]
        assert inventory[row['path']]==row['object_sha256']==provider['object_sha256']
        assert Path(row['path']).read_bytes()==Path(provider['path']).read_bytes()
        assert Path(row['path']).with_suffix('.hepta').read_bytes()==component.provider_source(name)
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'context-start-runtime',args)
        assert original['linked_object_count']==84
        part=component.build(output/'pages-start',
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
            pages_start_predecessor_storage='sha256-bound-json-report',
            preserved_context_start_runtime_report=identity(output/'context-start-runtime/report.json'),
            pages_start=part,pages_start_report=identity(output/'pages-start/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=84,new_native_object_count=1,linked_object_count=85,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[3],
            pages_start_added_object_count=1,pages_start_existing_objects_unchanged=84,
            initial_pages_coordination_owned_by_hia=True,
            assembly_pages_provider_calls=0)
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
    assert built['pages_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_context_start_runtime_native' not in built
    receipt=built['preserved_context_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'context-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==84
    return original

def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_pages_start_runtime_build_support', built);part=built['pages_start']
    _v2.verify_child('disk_init_context_start_runtime_build_support', original);verify_coordinator(part,original)
    assert identity(built['pages_start_report']['path'])==built['pages_start_report']
    assert json.loads(Path(built['pages_start_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==85
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[3]
    assert (built['pages_start_added_object_count'],built['pages_start_existing_objects_unchanged'])==(1,84)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(84,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['initial_pages_coordination_owned_by_hia'] is True
    assert built['assembly_pages_provider_calls']==0
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def pages_start_graph_text_binding(built,final):
    """Bind all three actual objects in each final ELF encoding."""
    part=built['pages_start'];rows={EXPORT:part['caller'],**part['providers']}
    result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=object_elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)==set(component.OBJECT_EXPORTS[name])
        address=final['symbols'][name]['value']-exports[name]['value']
        assert all(final['symbols'][symbol]['value']==address+entry['value'] for symbol,entry in exports.items())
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
            exports={symbol:final['symbols'][symbol]['value'] for symbol in component.OBJECT_EXPORTS[name]},relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result

def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_pages_start_runtime_build_support', built)
    previous=_v2.bind_child('disk_init_context_start_runtime_build_support', _v2.predecessor('disk_init_pages_start_runtime_build_support', built),linked,image)
    images=[];graphs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        graph=pages_start_graph_text_binding(built,final);row=graph[EXPORT]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        graphs.append(graph);images.append({**retained,'native':retained['native']+[row]})
    assert graphs[0]==graphs[1] and all(len(i['native'])==85 for i in images)
    return dict(previous,images=images,base_native_object_count=84,new_native_object_count=1,total_native_object_count=85,
        pages_start_existing_objects_unchanged=84,pages_start_complete_added_native_text_bound=True,
        pages_start_closed_graph_objects=3,pages_start_provider_objects_preserved=True,
        pages_start_graph_native_text=graphs[0],pages_start_binding=built['pages_start']['binding'])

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
        sealing=dict(objects=85,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
