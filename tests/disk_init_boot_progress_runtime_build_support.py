#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 98-object runtime with the original HIA boot progress owner."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-progress runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_callback_dispatch_runtime_build_support as base
import disk_init_boot_progress_build_support as component
import disk_init_import_prepare_build_support as phase4
import disk_init_bootcall_runtime_binding as bootcall
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'boot_progress':EXPORT}
SCHEMA='heptakernel.disk-init-boot-progress-runtime-native-build.v2'
RUNTIME_ABI=ROOT/'compatibility/disk-init-boot-progress-runtime-abi.json'

def own_source_paths():
    return component.own_source_paths()|bootcall.source_paths()|{Path(__file__).resolve(),RUNTIME_ABI,
        ROOT/'docs/native-disk-init-boot-progress-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}


def integration_binding():
    """Explicit v2 extension: retain the original four-event component contract."""
    contract=json.loads(RUNTIME_ABI.read_bytes())
    expected={
        "schema": "heptakernel.disk-init-boot-progress-runtime-abi.v2",
        "component_abi": "compatibility/disk-init-boot-progress-abi.json",
        "component_source_sha256": "1f07bce2686a1ce1e1149a57bf22afa7ab8a14c0600ba70b6581a62f19b2e148",
        "legacy_component_events": [
            2,
            4,
            11,
            14
        ],
        "component_production_events": [
            2,
            11,
            14
        ],
        "component_production_calls": 3,
        "legacy_four_call_runtime_contract_claimed": False,
        "all_four_original_boot_boundaries_require_binding": True,
        "original_component_contract_unchanged": True,
        "component_runtime_qualified": False,
        "retained_phase4_owner": "native_disk_init_import_prepare",
        "retained_phase4_source": "src/disk_init_import_prepare.hepta",
        "retained_phase4_source_sha256": "d3303260b5ef288f3b7566e902bca10cb4d377a139d81e87b71b715fe21f9957",
        "retained_phase4_calls": 1,
        "new_phase4_progress_calls": 0,
        "phase4_compatibility": {
            "root_bytes": 512,
            "phase_offset": 16,
            "phase": 4,
            "counter_offset": 56,
            "counter_bits": 64,
            "publication_order": [
                "publish_phase4",
                "wrapped_import_count"
            ],
            "preserved_runtime_bytes": 496,
            "preserved_regions": [
                [
                    0,
                    16
                ],
                [
                    24,
                    32
                ],
                [
                    64,
                    448
                ]
            ],
            "result": 0,
            "shape_refusal": -22,
            "shape_refusal_preserves_complete_root": True,
            "exact_shape_check_before_payload_access": True,
            "call_boundary": [
                "snapshot_full_u64_zero",
                "retained_import_prepare_full_u64_zero",
                "original_import_arguments_and_call"
            ]
        },
        "preserved_native_objects": 98,
        "total_native_objects": 99,
        "ordinary_closed_graph": {
            "objects": 1,
            "abi_records": 1,
            "relocations": 0,
            "native_gate_capacity": 24
        },
        "new_compiler_profiles": 0,
        "new_resident_roots": 0,
        "bootcall_metadata": {
            "blocks": 3,
            "bytes": 2656,
            "records": 8,
            "external_calls": 5
        },
        "stack_capacity_bytes": 65536,
        "minimum_capacity_multiple": 3,
        "additional_reserve_bytes": 4096,
        "full_runtime_stack_proof_required": True,
        "full_linux_acceptance": "HOLD"
    }
    assert contract==expected
    progress=component.source_binding();retained=phase4.source_binding()
    old,current=progress['contract'],retained['contract']
    event=old['events']['4'];compatibility=contract['phase4_compatibility']
    assert old['all_four_actual_boot_boundaries_require_binding'] is True
    assert old['runtime_qualified'] is current['runtime_qualified'] is False
    assert old['exact_root_bytes']==current['exact_root_bytes']==[compatibility['root_bytes']]
    assert old['runtime_fields']['phase']==current['runtime_fields']['phase']==compatibility['phase_offset']
    assert old['runtime_fields']['import_calls']==current['runtime_fields']['import_count']==compatibility['counter_offset']
    assert event['phase']==current['import_phase']==compatibility['phase']==4
    assert event['counter_offset']==56 and current['counter_bits']==64 and current['counter_wrap'] is True
    assert old['phase_before_selected_counter'] is old['selected_counter_wraps_u64'] is True
    assert event['result']==current['success']==compatibility['result']==0
    assert old['invalid_shape_or_event']==current['shape_refusal']==compatibility['shape_refusal']==-22
    assert old['shape_and_event_refusal_before_any_payload_read_or_write'] is True
    assert current['shape_refusal_before_any_content_read_or_write'] is True
    assert old['refusal_preserves_complete_root'] is current['invalid_shapes_preserve_runtime'] is True
    assert event['preserved_runtime_bytes']==current['preserved_runtime_bytes']==compatibility['preserved_runtime_bytes']
    assert event['preserved_regions']==current['runtime_preserved_regions']==compatibility['preserved_regions']
    assert current['publication_order']==compatibility['publication_order']
    assert current['call_order']==['unchanged_native_vfs_snapshot_zero','import_prepare_zero',
        'unchanged_ext2_vfs_import','ext2_vfs_import_zero','unchanged_native_disk_init_exec_start']
    assert progress['source']['sha256']==contract['component_source_sha256']
    assert retained['source']['sha256']==contract['retained_phase4_source_sha256']
    return dict(contract=contract,contract_file=identity(RUNTIME_ABI),
        component_source=progress['source'],component_abi=progress['abi'],
        retained_phase4_source=retained['source'],retained_phase4_abi=retained['abi'],
        comparison='exact-source-bound-event4-publication-and-refusal-contract',
        actual_all_four_boundary_instruction_binding_required=True,
        legacy_four_progress_call_runtime_claimed=False,component_runtime_qualified=False)

def verify_coordinator(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==98
    component.verify(part)
    integration=integration_binding()
    assert original['import_prepare']['binding']==phase4.source_binding()
    assert part['binding']['source']==integration['component_source']
    for name in ('core','disjoint'):
        assert part['compilers'][name]==original['compiler_identities'][name]
    assert part['compiler_qualification']==original['toolchains']['disjoint']
    assert part['binding']['contract']['profile']=='hepta.hia.program.disjoint.v1'
    assert part['native_object_count']==1 and part['external_provider_count']==0
    assert part['caller']['path'] not in original['object_paths']
    assert part['caller']['object_sha256'] not in original['object_sha256']
    gate=part['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'callback-dispatch-runtime',args)
        assert original['linked_object_count']==98
        part=component.build(output/'boot-progress',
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
            boot_progress_predecessor_storage='sha256-bound-json-report',
            preserved_callback_dispatch_runtime_report=identity(output/'callback-dispatch-runtime/report.json'),
            boot_progress=part,boot_progress_report=identity(output/'boot-progress/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=98,new_native_object_count=1,linked_object_count=99,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[1],
            boot_progress_added_object_count=1,boot_progress_existing_objects_unchanged=98,
            boot_progress_owned_by_hia=True,
            assembly_boot_progress_publications=False,
            boot_progress_integration_binding=integration_binding(),
            boot_progress_production_events=[2,11,14],boot_progress_production_call_sites=3,
            boot_progress_phase4_owner=base.EXPORTS['import_prepare'],boot_progress_phase4_added_calls=0,
            boot_progress_bootcall_metadata_unchanged=True)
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
    assert built['boot_progress_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_callback_dispatch_runtime_native' not in built
    receipt=built['preserved_callback_dispatch_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'callback-dispatch-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==98
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['boot_progress']
    base.verify_build(original);verify_coordinator(part,original)
    receipt=built['boot_progress_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'boot-progress/report.json').resolve()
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
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==99
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[1]
    assert (built['boot_progress_added_object_count'],built['boot_progress_existing_objects_unchanged'])==(1,98)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(98,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['boot_progress_owned_by_hia'] is True
    assert built['assembly_boot_progress_publications'] is False
    assert built['boot_progress_integration_binding']==integration_binding()
    assert built['boot_progress_production_events']==[2,11,14]
    assert built['boot_progress_production_call_sites']==3 and built['boot_progress_phase4_added_calls']==0
    assert built['boot_progress_phase4_owner']==base.EXPORTS['import_prepare']
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    assert built['boot_progress_bootcall_metadata_unchanged'] is True
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==99 and inputs['callers']==previous['callers']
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


def boot_progress_graph_text_binding(built,final):
    """Bind the complete unmodified object text and ABI in a final ELF image."""
    row=built['boot_progress']['caller']
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=object_elf(raw);section=parsed['sections']['.text']
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    records=component.abi_records(Path(row['path']))
    assert records==row['abi'] and len(records)==1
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
        assert len(retained['native'])==98
        graph=boot_progress_graph_text_binding(built,final);row=graph[EXPORT]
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
    assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1] and all(len(i['native'])==99 for i in images)
    return dict(previous,images=images,base_native_object_count=98,new_native_object_count=1,total_native_object_count=99,
        boot_progress_existing_objects_unchanged=98,boot_progress_complete_added_native_text_bound=True,
        boot_progress_complete_added_metadata_bound=True,boot_progress_closed_graph_objects=1,
        boot_progress_graph_native_text=graphs[0],boot_progress_binding=built['boot_progress']['binding'],
        boot_progress_integration_binding=built['boot_progress_integration_binding'],
        boot_progress_production_events=[2,11,14],boot_progress_production_call_sites=3,
        boot_progress_phase4_owner=base.EXPORTS['import_prepare'],boot_progress_phase4_added_calls=0,
        boot_progress_bootcall_metadata_unchanged=True,bootcall_aggregate=aggregates[0])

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
        sealing=dict(objects=99,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
