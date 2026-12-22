# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append a closed loader coordinator to the authenticated runtime99 prefix.

The fixed timercall proof still describes exactly its original 99 objects.
The current 100-object inventory has a separately authenticated extension whose
sole new object has no ABI metadata, imports or relocations. The old provider
object remains in the prefix; the coordinator embeds its complete private body.
"""
from __future__ import annotations
import json
import sys
import time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_timer_activate_runtime_build_support as base
import disk_init_loader_alias_retire_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import author_disk_init_loader_alias_start_boot as boot_author
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
timercall=base.timercall
SOURCE,ABI,EXPORT,PROFILE=component.SOURCE,component.ABI,component.EXPORT,component.PROFILE
PROVIDER=base.EXPORTS['loader_alias_retire']
EXPORTS={**base.EXPORTS,'loader_alias_start':EXPORT}
SCHEMA='heptakernel.disk-init-loader-alias-start-runtime-native-build.v1'
INVENTORY_SCHEMA='heptakernel.disk-init-loader-alias-start-inventory-extension.v1'


def own_source_paths():
    return {Path(__file__).resolve(),Path(boot_author.__file__).resolve(),
            boot_author.ORIGINAL,boot_author.TARGET}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())


def closed_object(raw):
    parsed=component.common.object_shape(raw,EXPORT)
    sections=parsed['sections']
    required={'','.text','.symtab','.strtab','.shstrtab','.note.GNU-stack'}
    assert required<=set(sections)<=required|{'.rela.text'},'closed loader object sections'
    assert '.hia.babi' not in sections and '.hia.tabi' not in sections
    assert all(row['size']==0 and row['data']==b''
               for row in sections.values() if row['type'] in (4,9))
    assert not any(row['name'] and row['section']==0 for row in parsed['records'])
    return parsed


def original_provider(original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==99
    row=original['loader_alias_retire']['standalone']['loader_alias_retire']
    assert row['export']==PROVIDER
    assert row['original_source_relative']==component.author.ORIGINAL
    assert row['original_source']==identity(ROOT/component.author.ORIGINAL)
    assert row['source_body_unchanged'] is True
    assert row['compiler']==original['compiler_identities']['kernel']
    assert original['object_paths'].count(row['path'])==1
    index=original['object_paths'].index(row['path'])
    assert 0<=index<99 and original['object_sha256'][index]==row['object_sha256']
    return row


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==99
    component.verify(part)
    assert part['binding']['contract']['profile']==PROFILE
    assert part['native_object_count']==1 and part['external_imports']==0
    assert part['compiler']==original['compiler_identities']['kernel']
    assert part['compiler_qualification']==original['toolchains']['kernel']
    assert all(part['tools'][name]==original['tools'][name] for name in ('ld','nm','objcopy'))
    provider=original_provider(original)
    raw=Path(provider['native']['path']).read_bytes()
    assert identity(provider['native']['path'])==provider['native']
    assert raw==Path(part['provider']['path']).read_bytes()
    assert raw==Path(part['provider']['raw_object']['path']).read_bytes()
    assert sha(raw)==part['provider']['object_sha256']
    # The original prefix observer authenticates its complete renamed object.
    # Equal raw producer bytes above bridge to the embedded-body comparison.
    assert part['provider']['source_sha256']==provider['original_source']['sha256']
    caller=part['caller'];closed_object(Path(caller['path']).read_bytes())
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    assert len(original['object_paths'])==len(set(original['object_paths']))==99
    assert part['object_paths']==[caller['path']]
    assert part['object_sha256']==[caller['object_sha256']]
    assert part['stack']['required_reservation_bytes']<=65536
    assert part['stack']['admitted_reservation_bytes']==65536
    assert part['retained_machine_bodies']['provider']['exact_all_internal_function_bytes'] is True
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
    assert built['loader_alias_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_timer_activate_runtime_native' not in built
    receipt=built['preserved_timer_activate_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'timer-activate-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==99
    return original


def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def timercall_inputs(built):
    # Never pad, rename or relax the certified fixed-99 timercall inventory.
    return base.timercall_inputs(read_preserved_runtime(built))


def inventory_extension(built):
    original=read_preserved_runtime(built);caller=built['loader_alias_start']['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==100
    assert built['linked_object_count']==100
    raw=Path(caller['path']).read_bytes()
    assert sha(raw)==caller['object_sha256']
    parsed=closed_object(raw)
    assert part_provider_path(built) not in built['object_paths']
    timer_inputs=timercall_inputs(built);timercall.validate_inputs(timer_inputs)
    assert timer_inputs['object_paths']==original['object_paths']
    assert timer_inputs['object_sha256']==original['object_sha256']
    prefix={'object_paths':original['object_paths'],'object_sha256':original['object_sha256']}
    current={'object_paths':built['object_paths'],'object_sha256':built['object_sha256']}
    fingerprint=lambda value:sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())
    for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return dict(schema=INVENTORY_SCHEMA,certified_prefix_count=99,current_inventory_count=100,
        appended_object_index=99,appended_object=identity(caller['path']),
        appended_export=EXPORT,appended_sections=sorted(parsed['sections']),
        prefix_inventory_sha256=fingerprint(prefix),current_inventory_sha256=fingerprint(current),
        timercall_input_sha256=fingerprint(timer_inputs),
        timercall_inventory_scope='authenticated-99-object-prefix',
        bootcall_inventory_scope='current-100-object-inventory',
        exact_prefix_order_and_digests_preserved=True,
        appended_bootcall_metadata_absent=True,appended_timercall_metadata_absent=True,
        appended_other_abi_metadata_absent=True,appended_external_imports=0,
        appended_relocations=0,ordinary_graphs_added=0,
        fixed_timercall_validator_unchanged=True,mixed_native_prelink_gate_claimed=False,
        runtime_qualified=False,guest_executions=0)


def part_provider_path(built):
    return built['loader_alias_start']['provider']['path']


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'timer-activate-runtime',args)
        part=component.build(output/'loader-alias-start',args.kernel_compiler_dir)
        verify_component(part,original)
        caller=part['caller'];sources=merged_sources(original,part);report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            loader_alias_start_predecessor_storage='sha256-bound-json-report',
            preserved_timer_activate_runtime_report=identity(output/'timer-activate-runtime/report.json'),
            loader_alias_start=part,loader_alias_start_report=identity(output/'loader-alias-start/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=99,new_native_object_count=1,linked_object_count=100,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'],
            loader_alias_start_added_object_count=1,loader_alias_start_existing_objects_unchanged=99,
            loader_alias_retirement_coordination_owned_by_hia=True,
            assembly_direct_loader_alias_retire_calls=0,
            assembly_loader_alias_retirement_publications=False,
            loader_alias_start_compiler_profile=PROFILE,
            loader_alias_start_original_provider_object_retained=True,
            loader_alias_start_complete_private_provider_body_retained=True,
            loader_alias_start_ordinary_graphs_unchanged=True,
            loader_alias_start_bootcall_metadata_unchanged=True,
            loader_alias_start_timercall_metadata_unchanged=True,
            loader_alias_start_bootcall_metadata_bytes=2656,
            loader_alias_start_timercall_metadata_bytes=672,
            loader_alias_start_mixed_native_prelink_gate_claimed=False)
        extension=inventory_extension(report)
        write_json(output/'inventory-extension.json',extension)
        report['loader_alias_start_inventory_extension_file']=identity(output/'inventory-extension.json')
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_loader_alias_start_runtime_build_support', built);part=built['loader_alias_start']
    _v2.verify_child('disk_init_timer_activate_runtime_build_support', original);verify_component(part,original)
    receipt=built['loader_alias_start_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'loader-alias-start/report.json').resolve()
    assert Path(part['output']).resolve()==path.parent
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw)) and json.loads(raw)==part
    sources=merged_sources(original,part)
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        copied=(Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()
        assert len(copied)==row['bytes'] and sha(copied)==row['sha256']
    caller=part['caller'];provider=original_provider(original)
    extension=inventory_extension(built)
    receipt=built['loader_alias_start_inventory_extension_file'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'inventory-extension.json').resolve()
    assert receipt==identity(path) and json.loads(path.read_bytes())==extension
    assert built['object_paths'].count(provider['path'])==1
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['base_native_object_count'],built['new_native_object_count'])==(99,1)
    assert (built['loader_alias_start_existing_objects_unchanged'],built['loader_alias_start_added_object_count'])==(99,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    assert built['loader_alias_start_compiler_profile']==PROFILE
    for key in ('loader_alias_retirement_coordination_owned_by_hia',
            'loader_alias_start_original_provider_object_retained',
            'loader_alias_start_complete_private_provider_body_retained',
            'loader_alias_start_ordinary_graphs_unchanged',
            'loader_alias_start_bootcall_metadata_unchanged',
            'loader_alias_start_timercall_metadata_unchanged'):
        assert built[key] is True
    assert built['assembly_loader_alias_retirement_publications'] is False
    assert built['assembly_direct_loader_alias_retire_calls']==0
    assert built['loader_alias_start_mixed_native_prelink_gate_claimed'] is False
    assert (built['loader_alias_start_bootcall_metadata_bytes'],built['loader_alias_start_timercall_metadata_bytes'])==(2656,672)
    previous=base.bootcall_inputs(original)
    inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==100 and inputs['callers']==previous['callers']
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


def loader_alias_start_text_binding(built,final):
    caller=built['loader_alias_start']['caller'];raw=Path(caller['path']).read_bytes()
    assert sha(raw)==caller['object_sha256']
    parsed=closed_object(raw)
    symbol=parsed['symbols'][EXPORT];loaded=final['symbols'][EXPORT];text=final['sections']['.text']
    assert (loaded['info'],loaded['other'],loaded['size'])==(symbol['info'],symbol['other'],symbol['size'])
    assert loaded['section']==text['index']
    address=loaded['value']-symbol['value'];body=parsed['sections']['.text']['data']
    offset=address-text['address']
    assert offset>=0 and text['data'][offset:offset+len(body)]==body
    return dict(path=caller['path'],object_sha256=caller['object_sha256'],
        text_base=address,text_bytes=len(body),original_text_sha256=sha(body),
        loaded_text_sha256=sha(body),exports={EXPORT:loaded['value']},relocations=[])


def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_loader_alias_start_runtime_build_support', built)
    original=_v2.predecessor('disk_init_loader_alias_start_runtime_build_support', built)
    previous=_v2.bind_child('disk_init_timer_activate_runtime_build_support', original,linked,image)
    boot_inputs=bootcall_inputs(built);extension=inventory_extension(built)
    images=[];rows=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==99
        row=loader_alias_start_text_binding(built,final)
        aggregate=bootcall.bind_image(boot_inputs,final);prior=previous['bootcall_aggregate']
        assert set(aggregate)==set(prior)
        assert all(aggregate[key]==prior[key] for key in prior
                   if key not in ('object_inventory_count','input_sha256'))
        assert prior['object_inventory_count']==99 and aggregate['input_sha256']!=prior['input_sha256']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(100,3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        rows.append(row);aggregates.append(aggregate)
        images.append({**retained,'native':retained['native']+[row]})
    assert [item['bits'] for item in images]==[64,32]
    assert rows[0]==rows[1] and aggregates[0]==aggregates[1]
    assert all(len(item['native'])==100 for item in images)
    assert previous['timercall_aggregate']['object_inventory_count']==99
    assert previous['timercall_aggregate']['input_sha256']==extension['timercall_input_sha256']
    return dict(previous,images=images,base_native_object_count=99,new_native_object_count=1,total_native_object_count=100,
        loader_alias_start_existing_objects_unchanged=99,loader_alias_start_complete_added_native_text_bound=True,
        loader_alias_start_native_text=rows[0],loader_alias_start_binding=built['loader_alias_start']['binding'],
        loader_alias_start_original_provider_object_retained=True,
        loader_alias_start_complete_private_provider_body_retained=True,
        loader_alias_start_ordinary_graphs_unchanged=True,
        loader_alias_start_bootcall_metadata_unchanged=True,
        loader_alias_start_timercall_metadata_unchanged=True,
        loader_alias_start_mixed_native_prelink_gate_claimed=False,
        loader_alias_start_inventory_extension=extension,bootcall_aggregate=aggregates[0])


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
        sealing=dict(objects=100,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
