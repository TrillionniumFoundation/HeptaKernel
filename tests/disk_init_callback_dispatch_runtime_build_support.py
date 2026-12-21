#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one dispatcher to runtime100, sharing its original finish provider.

The ordinary graph has two objects, three ABI records and one relocation.
Bootcall authenticates 101 objects; timercall keeps its fixed 99 proof.
The historical loader100 inventory extension is retained unchanged.
"""
from __future__ import annotations
import json
import struct
import sys
import time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_loader_alias_start_runtime_build_support as base
import disk_init_callback_dispatch_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import author_disk_init_callback_dispatch_boot as boot_author
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
timercall=base.timercall
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
PROFILE='hepta.hia.program.disjoint.v1'
PROVIDER=component.PROVIDER
EXPORTS={**base.EXPORTS,'callback_dispatch':EXPORT}
SCHEMA='heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'
INVENTORY_SCHEMA='heptakernel.disk-init-callback-dispatch-inventory-extension.v1'


def own_source_paths():
    return {Path(__file__).resolve(),Path(boot_author.__file__).resolve(),
        boot_author.ORIGINAL,boot_author.TARGET,
        ROOT/'docs/native-disk-init-callback-dispatch-runtime.md'}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())


def original_provider(original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==100
    part=original['callback_finish'];component.finish.verify(part)
    receipt=original['callback_finish_report']
    assert receipt==identity(receipt['path'])
    assert Path(receipt['path']).resolve()==(Path(part['output'])/'report.json').resolve()
    assert json.loads(Path(receipt['path']).read_bytes())==part
    row=part['caller']
    assert original['object_paths'].count(row['path'])==1
    assert original['object_paths'].index(row['path'])==90
    assert original['object_sha256'][90]==row['object_sha256']
    assert row['source_sha256']==sha(component.finish.SOURCE.read_bytes())
    assert part['binding']==component.finish.source_binding()
    assert part['compilers']['core']==original['compiler_identities']['core']
    assert part['compilers']['disjoint']==original['compiler_identities']['disjoint']
    return part


def dispatch_object(caller):
    """Require the precise ordinary ABI and its single finish import."""
    raw=Path(caller['path']).read_bytes()
    assert sha(raw)==caller['object_sha256']
    parsed=object_elf(raw);sections=parsed['sections']
    required={'','.text','.hia.abi','.rela.text','.symtab','.strtab','.shstrtab','.note.GNU-stack'}
    assert set(sections)==required,'callback-dispatch object sections'
    text=sections['.text'];metadata=sections['.hia.abi'];relocations=sections['.rela.text']
    assert text['size']>0 and metadata['size']>0
    assert metadata['type']==1 and metadata['flags']==0 and metadata['alignment']==8
    exports={name:row for name,row in parsed['symbols'].items()
        if row['info']==18 and row['section']==text['index']}
    assert set(exports)=={EXPORT}
    undefined=[row for row in parsed['records'] if row['name'] and row['section']==0]
    assert len(undefined)==1 and undefined[0]['name']==PROVIDER
    assert relocations['size']==24 and relocations['type']==4
    assert all(not row['size'] or name=='.rela.text'
        for name,row in sections.items() if row['type'] in (4,9))
    at,info,addend=struct.unpack('<QQq',relocations['data'])
    assert info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=text['size']
    assert parsed['records'][info>>32]['name']==PROVIDER
    assert text['data'][at-1]==0xe8 and text['data'][at:at+4]==bytes(4)
    records=component.abi_records(Path(caller['path']))
    assert records==caller['abi'] and len(records)==2
    expected=[dict(kind=2,name=EXPORT,parameters=[6,7,1,1],result=1,effects=14,register_words=6,calls=0,contract=1),
        dict(kind=1,name=PROVIDER,parameters=[6,7,1],result=1,effects=14,register_words=5,calls=1,contract=1)]
    assert [{key:row[key] for key in wanted} for row,wanted in zip(records,expected,strict=True)]==expected
    return parsed


def build_component(output,original):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=component.SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=component.source_binding()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in component.source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        retained=original_provider(original)
        core=Path(retained['compilers']['core']['path'])
        compiler=Path(retained['compilers']['disjoint']['path'])
        objects=output/'objects';objects.mkdir()
        caller=unified.strict.compile_twice(compiler,objects,'callback-dispatch',SOURCE.read_bytes())
        provider=retained['caller']
        rows=[caller,provider];paths=[r['path'] for r in rows];hashes=[r['object_sha256'] for r in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            providers={PROVIDER:provider},original_provider_build=retained,
            original_provider_report=original['callback_finish_report'],
            compilers=retained['compilers'],compiler_qualification=retained['compiler_qualification'],
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=2,
            original_provider_count=1,provider_object_shared_without_recompilation=True,
            shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=component.text_bindings({EXPORT:caller,PROVIDER:provider},graph['linked']['path']),
            stack=component.measure_stack(graph['linked']['path']))
        verify_component(result,original)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==100
    retained=original_provider(original);component.verify(part)
    assert part['binding']['contract']['profile']==PROFILE
    assert part['native_object_count']==2 and part['original_provider_count']==1
    assert part['original_provider_build']==retained
    assert part['original_provider_report']==original['callback_finish_report']
    assert part['providers']=={PROVIDER:retained['caller']}
    assert part['compilers']==retained['compilers']
    assert part['compiler_qualification']==retained['compiler_qualification']
    caller=part['caller'];provider=retained['caller'];dispatch_object(caller)
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    assert part['graph']['object_paths']==[caller['path'],provider['path']]
    assert part['graph']['object_sha256']==[caller['object_sha256'],provider['object_sha256']]
    gate=part['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
    assert part['provider_object_shared_without_recompilation'] is True
    assert part['stack']['required_stack_bytes']<=part['stack']['fixed_stack_bytes']==65536
    boot_author.check()
    return part


def component_sources(part):
    result={}
    for relative,row in part['source_inputs'].items():
        path=(ROOT/relative).resolve()
        assert not Path(relative).is_absolute() and path.is_relative_to(ROOT)
        assert relative==str(path.relative_to(ROOT)) and row==identity(path)
        result[str(path)]=row
    return result


def merged_sources(original,part):
    result=dict(original['source_inputs'])
    for additions in (component_sources(part),
                      {str(path):identity(path) for path in own_source_paths()}):
        for name,row in additions.items():
            assert name not in result or result[name]==row,('conflicting source identity',name)
            result[name]=row
    return result


def read_preserved_runtime(built):
    assert built['schema']==SCHEMA
    assert built['callback_dispatch_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_loader_alias_start_runtime_native' not in built
    receipt=built['preserved_loader_alias_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'loader-alias-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==100
    return original


def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def timercall_inputs(built):
    # Never pad, rename or relax the certified fixed-99 timercall inventory.
    return base.timercall_inputs(read_preserved_runtime(built))


def inventory_extension(built):
    original=read_preserved_runtime(built)
    caller=built['callback_dispatch']['caller'];provider=original_provider(original)['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==101
    assert built['linked_object_count']==101
    parsed=dispatch_object(caller)
    assert built['object_paths'].count(provider['path'])==1 and built['object_paths'].index(provider['path'])==90
    assert built['callback_dispatch']['providers']=={PROVIDER:provider}
    loader_receipt=original['loader_alias_start_inventory_extension_file']
    assert built['loader_alias_start_inventory_extension_file']==loader_receipt==identity(loader_receipt['path'])
    assert json.loads(Path(loader_receipt['path']).read_bytes())==base.inventory_extension(original)
    timer_inputs=timercall_inputs(built);timercall.validate_inputs(timer_inputs)
    assert timer_inputs['object_paths']==original['object_paths'][:99]
    assert timer_inputs['object_sha256']==original['object_sha256'][:99]
    prefix=dict(object_paths=original['object_paths'],object_sha256=original['object_sha256'])
    current=dict(object_paths=built['object_paths'],object_sha256=built['object_sha256'])
    fingerprint=lambda value:sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())
    for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return dict(schema=INVENTORY_SCHEMA,certified_prefix_count=100,current_inventory_count=101,
        appended_object_index=100,appended_object=identity(caller['path']),
        appended_export=EXPORT,appended_sections=sorted(parsed['sections']),
        shared_provider_index=90,shared_provider_export=PROVIDER,
        shared_provider_object=identity(provider['path']),
        prefix_inventory_sha256=fingerprint(prefix),current_inventory_sha256=fingerprint(current),
        timercall_input_sha256=fingerprint(timer_inputs),
        timercall_inventory_scope='authenticated-99-object-prefix',
        bootcall_inventory_scope='current-101-object-inventory',
        preserved_loader_alias_start_inventory_extension_file=loader_receipt,
        exact_prefix_order_and_digests_preserved=True,
        shared_provider_reused_without_recompilation=True,
        appended_bootcall_metadata_absent=True,appended_timercall_metadata_absent=True,
        appended_ordinary_abi_records=2,closed_graph_abi_records=3,
        appended_external_imports=1,appended_relocations=1,
        ordinary_graphs_added=1,ordinary_graph_objects=2,
        fixed_timercall_validator_unchanged=True,mixed_native_prelink_gate_claimed=False,
        runtime_qualified=False,guest_executions=0)


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'loader-alias-start-runtime',args)
        part=build_component(output/'callback-dispatch',original)
        verify_component(part,original)
        caller=part['caller'];sources=merged_sources(original,part);report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            callback_dispatch_predecessor_storage='sha256-bound-json-report',
            preserved_loader_alias_start_runtime_report=identity(output/'loader-alias-start-runtime/report.json'),
            callback_dispatch=part,callback_dispatch_report=identity(output/'callback-dispatch/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=100,new_native_object_count=1,linked_object_count=101,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[2],
            callback_dispatch_added_object_count=1,callback_dispatch_existing_objects_unchanged=100,
            callback_dispatch_owned_by_hia=True,
            assembly_callback_bridge_result_classification=False,
            assembly_direct_callback_finish_calls=0,
            callback_dispatch_compiler_profile=PROFILE,
            callback_dispatch_original_provider_object_retained=True,
            callback_dispatch_provider_recompiled=False,
            callback_dispatch_bootcall_metadata_unchanged=True,
            callback_dispatch_timercall_metadata_unchanged=True,
            callback_dispatch_bootcall_metadata_bytes=2656,
            callback_dispatch_timercall_metadata_bytes=672,
            callback_dispatch_mixed_native_prelink_gate_claimed=False)
        extension=inventory_extension(report)
        write_json(output/'inventory-extension.json',extension)
        report['callback_dispatch_inventory_extension_file']=identity(output/'inventory-extension.json')
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['callback_dispatch']
    base.verify_build(original);verify_component(part,original)
    receipt=built['callback_dispatch_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'callback-dispatch/report.json').resolve()
    assert Path(part['output']).resolve()==path.parent
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw)) and json.loads(raw)==part
    sources=merged_sources(original,part)
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        copied=(Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()
        assert len(copied)==row['bytes'] and sha(copied)==row['sha256']
    caller=part['caller'];provider=original_provider(original)['caller']
    extension=inventory_extension(built)
    receipt=built['callback_dispatch_inventory_extension_file'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'inventory-extension.json').resolve()
    assert receipt==identity(path) and json.loads(path.read_bytes())==extension
    assert built['object_paths'].count(provider['path'])==1
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[2]
    assert (built['base_native_object_count'],built['new_native_object_count'])==(100,1)
    assert (built['callback_dispatch_existing_objects_unchanged'],built['callback_dispatch_added_object_count'])==(100,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    assert built['callback_dispatch_compiler_profile']==PROFILE
    for key in ('callback_dispatch_owned_by_hia','callback_dispatch_original_provider_object_retained',
            'callback_dispatch_bootcall_metadata_unchanged','callback_dispatch_timercall_metadata_unchanged'):
        assert built[key] is True
    for key in ('assembly_callback_bridge_result_classification','callback_dispatch_provider_recompiled',
            'callback_dispatch_mixed_native_prelink_gate_claimed'):
        assert built[key] is False
    assert built['assembly_direct_callback_finish_calls']==0
    assert (built['callback_dispatch_bootcall_metadata_bytes'],built['callback_dispatch_timercall_metadata_bytes'])==(2656,672)
    previous=base.bootcall_inputs(original)
    inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==101 and inputs['callers']==previous['callers']
    assert [row['path'] for row in inputs['callers']]==built['object_paths'][91:94]
    timer_inputs=timercall_inputs(built)
    assert timer_inputs==base.timercall_inputs(original)
    receipt=built['timercall_runtime_inputs_file']
    assert receipt==original['timercall_runtime_inputs_file']==identity(receipt['path'])
    assert json.loads(Path(receipt['path']).read_bytes())==timer_inputs
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    return built


def callback_dispatch_graph_text_binding(built,final):
    """Bind both complete objects, their relocation and exact ABI bytes."""
    part=built['callback_dispatch'];rows={EXPORT:part['caller'],**part['providers']}
    result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=object_elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)=={name}
        symbol=final['symbols'][name]
        assert (symbol['info'],symbol['other'],symbol['size'])==(exports[name]['info'],exports[name]['other'],exports[name]['size'])
        assert symbol['section']==final['sections']['.text']['index']
        address=symbol['value']-exports[name]['value']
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
        records=component.abi_records(Path(row['path']))
        assert records==row['abi'] and len(records)==(2 if name==EXPORT else 1)
        metadata=parsed['sections']['.hia.abi'];loaded=final['sections']['.hia.abi']
        at=native_metadata_offset(built,row['path'])
        assert loaded['type']==1 and loaded['flags']==0 and loaded['alignment']==8
        assert at+metadata['size']<=loaded['size']
        if name==EXPORT:assert at+metadata['size']==loaded['size']
        assert loaded['data'][at:at+metadata['size']]==metadata['data']
        result[name].update(metadata_section='.hia.abi',metadata_offset=at,
            metadata_bytes=metadata['size'],metadata_sha256=sha(metadata['data']),abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result


def linked_binding(built,linked,image):
    verify_build(built)
    original=read_preserved_runtime(built)
    previous=base.linked_binding(original,linked,image)
    boot_inputs=bootcall_inputs(built);extension=inventory_extension(built)
    images=[];graphs=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==100
        graph=callback_dispatch_graph_text_binding(built,final);row=graph[EXPORT]
        assert graph[PROVIDER]==retained['native'][90]
        aggregate=bootcall.bind_image(boot_inputs,final);prior=previous['bootcall_aggregate']
        assert set(aggregate)==set(prior)
        assert all(aggregate[key]==prior[key] for key in prior
                   if key not in ('object_inventory_count','input_sha256'))
        assert prior['object_inventory_count']==100 and aggregate['input_sha256']!=prior['input_sha256']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(101,3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        graphs.append(graph);aggregates.append(aggregate)
        images.append({**retained,'native':retained['native']+[row]})
    assert [item['bits'] for item in images]==[64,32]
    assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1]
    assert all(len(item['native'])==101 for item in images)
    assert previous['timercall_aggregate']['object_inventory_count']==99
    assert previous['timercall_aggregate']['input_sha256']==extension['timercall_input_sha256']
    return dict(previous,images=images,base_native_object_count=100,new_native_object_count=1,total_native_object_count=101,
        callback_dispatch_existing_objects_unchanged=100,
        callback_dispatch_complete_added_native_text_bound=True,
        callback_dispatch_complete_added_metadata_bound=True,
        callback_dispatch_closed_graph_objects=2,callback_dispatch_original_provider_object_retained=True,
        callback_dispatch_provider_recompiled=False,
        callback_dispatch_graph_native_text=graphs[0],callback_dispatch_binding=built['callback_dispatch']['binding'],
        callback_dispatch_bootcall_metadata_unchanged=True,
        callback_dispatch_timercall_metadata_unchanged=True,
        callback_dispatch_mixed_native_prelink_gate_claimed=False,
        callback_dispatch_inventory_extension=extension,bootcall_aggregate=aggregates[0])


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
        sealing=dict(objects=101,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
