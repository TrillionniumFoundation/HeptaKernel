# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 87-object runtime with the original HIA fault publisher."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-publication runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_paging_start_runtime_build_support as base
import disk_init_fault_publish_build_support as component
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'fault_publish':EXPORT}
SCHEMA='heptakernel.disk-init-fault-publish-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|{Path(__file__).resolve(),
        ROOT/'compatibility/disk-init-fault-publish-runtime-abi.json',
        ROOT/'docs/native-disk-init-fault-publish-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['linked_object_count']==87
    component.verify(part)
    assert part['native_object_count']==1 and part['external_provider_count']==0
    assert part['caller']['path'] not in original['object_paths']
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'paging-start-runtime',args)
        assert original['linked_object_count']==87
        part=component.build(output/'fault-publish',
            core_compiler=args.core_compiler,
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
            fault_publish_predecessor_storage='sha256-bound-json-report',
            preserved_paging_start_runtime_report=identity(output/'paging-start-runtime/report.json'),
            fault_publish=part,fault_publish_report=identity(output/'fault-publish/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=87,new_native_object_count=1,linked_object_count=88,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[1],
            fault_publish_added_object_count=1,fault_publish_existing_objects_unchanged=87,
            fault_record_publication_owned_by_hia=True,
            assembly_fault_record_publication=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    """Parse only the exact predecessor bytes whose complete receipt was checked."""
    assert built['fault_publish_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_paging_start_runtime_native' not in built
    receipt=built['preserved_paging_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'paging-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==87
    return original

def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_fault_publish_runtime_build_support', built);part=built['fault_publish']
    _v2.verify_child('disk_init_paging_start_runtime_build_support', original);verify_coordinator(part,original)
    assert identity(built['fault_publish_report']['path'])==built['fault_publish_report']
    assert json.loads(Path(built['fault_publish_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==88
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[1]
    assert (built['fault_publish_added_object_count'],built['fault_publish_existing_objects_unchanged'])==(1,87)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(87,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['fault_record_publication_owned_by_hia'] is True
    assert built['assembly_fault_record_publication'] is False
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def native_metadata_offset(built,object_path):
    """Locate one ABI payload in the complete sealed native object order."""
    offset=0
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        metadata=object_elf(raw)['sections'].get('.hia.abi')
        if metadata is not None:
            alignment=max(1,metadata['alignment'])
            assert alignment&(alignment-1)==0
            offset=(offset+alignment-1)&-alignment
            if path==object_path:return offset
            offset+=metadata['size']
        else:assert path!=object_path
    raise AssertionError(('native ABI object not retained',object_path))

def fault_publish_graph_text_binding(built,final):
    """Bind the complete unmodified object text and ABI in a final ELF image."""
    row=built['fault_publish']['caller']
    raw,parsed,exports,records=component.inspect_caller(row)
    section=parsed['sections']['.text'];export=exports[EXPORT]
    symbol=final['symbols'][EXPORT]
    assert symbol['info']==18 and symbol['other']==0 and symbol['section']==final['sections']['.text']['index']
    address=symbol['value']-export['value']
    assert disk.block.section_bytes_at(final,address,section['size'])==section['data']
    metadata=parsed['sections']['.hia.abi'];loaded=final['sections']['.hia.abi']
    offset=native_metadata_offset(built,row['path'])
    assert loaded['type']==1 and loaded['flags']==0 and loaded['alignment']==8
    assert offset+metadata['size']<=loaded['size']
    assert loaded['data'][offset:offset+metadata['size']]==metadata['data']
    return {EXPORT:dict(path=row['path'],object_sha256=sha(raw),text_base=address,
        text_bytes=section['size'],original_text_sha256=sha(section['data']),
        loaded_text_sha256=sha(section['data']),exports={EXPORT:symbol['value']},relocations=[],
        metadata_section='.hia.abi',metadata_offset=offset,metadata_bytes=metadata['size'],
        metadata_sha256=sha(metadata['data']),abi_records=records)}

def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_fault_publish_runtime_build_support', built)
    previous=_v2.bind_child('disk_init_paging_start_runtime_build_support', _v2.predecessor('disk_init_fault_publish_runtime_build_support', built),linked,image)
    images=[];graphs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        graph=fault_publish_graph_text_binding(built,final);row=graph[EXPORT]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        graphs.append(graph);images.append({**retained,'native':retained['native']+[row]})
    assert graphs[0]==graphs[1] and all(len(i['native'])==88 for i in images)
    return dict(previous,images=images,base_native_object_count=87,new_native_object_count=1,total_native_object_count=88,
        fault_publish_existing_objects_unchanged=87,fault_publish_complete_added_native_text_bound=True,
        fault_publish_complete_added_metadata_bound=True,fault_publish_closed_graph_objects=1,
        fault_publish_graph_native_text=graphs[0],fault_publish_binding=built['fault_publish']['binding'])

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
        sealing=dict(objects=88,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
