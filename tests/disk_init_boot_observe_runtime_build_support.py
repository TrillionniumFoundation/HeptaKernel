#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 99-object runtime with the original HIA boot observation owner."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observe runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_progress_runtime_build_support as base
import disk_init_boot_observe_build_support as component
import disk_init_descriptor_start_build_support as retained_descriptor
import disk_init_bootcall_runtime_binding as bootcall
import disk_init_ordinary_runtime_binding as ordinary_metadata
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'boot_observe':EXPORT}
SCHEMA='heptakernel.disk-init-boot-observe-runtime-native-build.v2'
RUNTIME_ABI=ROOT/'compatibility/disk-init-boot-observe-runtime-abi.json'

def own_source_paths():
    return component.own_source_paths()|bootcall.source_paths()|ordinary_metadata.source_paths()|{Path(__file__).resolve(),RUNTIME_ABI,
        ROOT/'docs/native-disk-init-boot-observe-runtime.md',
        ROOT/'tests/disk_init_boot_observe_transport_binding.py'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}


def integration_binding():
    """Bind five observation calls and the retained descriptor publication owner.

    The original seven-boundary component contract is retained. The descriptor
    coordinator's stronger three-root admission and provider loan are unchanged;
    only the selected count/status publication semantics are compared here.
    """
    contract=json.loads(RUNTIME_ABI.read_bytes())
    expected={'schema': 'heptakernel.disk-init-boot-observe-runtime-abi.v2',
 'component_abi': 'compatibility/disk-init-boot-observe-abi.json',
 'component_source_sha256': '389fdcea37e8d7c82efc9898f1101659bf9bd1c59ccdf52fd4969957c4dce38d',
 'original_component_contract_unchanged': True,
 'all_seven_original_boot_boundaries_require_binding': True,
 'original_boot_boundaries': ['descriptor_count',
                              'descriptor_status',
                              'memory_rsp',
                              'loader_alias_retire_count',
                              'loader_alias_retire_status',
                              'timer_start_count',
                              'timer_start_status'],
 'component_production_boundaries': ['memory_rsp',
                                     'loader_alias_retire_count',
                                     'loader_alias_retire_status',
                                     'timer_start_count',
                                     'timer_start_status'],
 'component_production_calls': 5,
 'legacy_seven_observer_call_runtime_contract_claimed': False,
 'component_runtime_qualified': False,
 'retained_descriptor_owner': 'native_disk_init_descriptor_start',
 'retained_descriptor_source': 'src/disk_init_descriptor_start.hepta',
 'retained_descriptor_source_sha256': 'e072aee336f4618b47fb8ffedd76d5419ead48bbe343999d9c4a4d9d78656892',
 'retained_descriptor_boundaries': ['descriptor_count', 'descriptor_status'],
 'retained_descriptor_owner_calls': 1,
 'new_descriptor_observe_calls': 0,
 'descriptor_compatibility': {'aggregate_root_bytes': 4216,
                              'aggregate_observation_region': [4200, 16],
                              'observation_root_bytes': 16,
                              'count_offset': 0,
                              'status_offset': 8,
                              'counter_bits': 64,
                              'counter_wrap': True,
                              'begin_preserves_prior_status': True,
                              'status_preserves_prior_count': True,
                              'provider_result': 'u32 zero-extended to u64 without remapping',
                              'full_status_forwarded': True,
                              'shape_refusal': -22,
                              'retained_exact_root_bytes': [2128, 4216, 72],
                              'retained_three_root_shape_gates_unchanged': True,
                              'publication_comparison_does_not_equate_distinct_shape_abis': True,
                              'provider_loan_ends_before_status_publication': True,
                              'no_added_descriptor_counter_or_status_publications': True},
 'preserved_native_objects': 99,
 'total_native_objects': 100,
 'ordinary_closed_graph': {'objects': 1, 'abi_records': 1, 'relocations': 0, 'native_gate_capacity': 24},
 'new_compiler_profiles': 0,
 'new_resident_roots': 0,
 'bootcall_metadata': {'blocks': 3, 'bytes': 2656, 'records': 8, 'external_calls': 5},
 'stack_capacity_bytes': 65536,
 'minimum_capacity_multiple': 3,
 'additional_reserve_bytes': 4096,
 'full_runtime_stack_proof_required': True,
 'full_linux_acceptance': 'HOLD'}
    assert contract==expected
    observed=component.source_binding();retained=retained_descriptor.source_binding()
    old,current=observed['contract'],retained['contract'];compat=contract['descriptor_compatibility']
    assert old['all_seven_actual_boot_boundaries_require_binding'] is True
    assert old['runtime_qualified'] is current['runtime_qualified'] is False
    assert old['events']['0']['root_bytes']==old['events']['1']['root_bytes']==compat['observation_root_bytes']==16
    assert old['events']['0']['counter_offset']==compat['count_offset']==0
    assert old['events']['1']['status_offset']==compat['status_offset']==8
    assert old['events']['0']['preserved_regions']==[[8,8]] and old['events']['1']['preserved_regions']==[[0,8]]
    assert old['selected_counter_wraps_u64'] is old['begin_preserves_prior_status'] is old['status_preserves_prior_count'] is True
    assert old['complete_status_value_forwarded'] is True and old['events']['1']['result']=='input_value_u64'
    assert current['exact_root_bytes']==compat['retained_exact_root_bytes']==[2128,4216,72]
    assert current['aggregate_regions']==dict(tables=[0,4200],observation=compat['aggregate_observation_region'])
    assert current['counter_fields']==dict(calls=4200,status=4208)
    assert current['counter_increment']=='u64 wrap immediately before provider'
    assert current['previous_status_preserved_until_provider_returns'] is True
    assert current['provider_result']==compat['provider_result']=='u32 zero-extended to u64 without remapping'
    assert current['shape_refusal']==compat['shape_refusal']==-22
    assert current['shape_refusal_before_any_read_write_or_import'] is True
    assert current['provider_loan_ends_before_status_publication'] is True
    assert current['no_outer_zeroing_or_rollback'] is current['original_provider_body_unchanged'] is True
    assert observed['source']['sha256']==contract['component_source_sha256']
    assert retained['source']['sha256']==contract['retained_descriptor_source_sha256']
    return dict(contract=contract,contract_file=identity(RUNTIME_ABI),
        component_source=observed['source'],component_abi=observed['abi'],
        retained_descriptor_source=retained['source'],retained_descriptor_abi=retained['abi'],
        comparison='source-bound-selected-publications-with-distinct-original-shape-gates',
        actual_all_seven_boundary_binding_required=True,
        legacy_seven_observer_call_runtime_claimed=False,component_runtime_qualified=False)

def verify_coordinator(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==99
    component.verify(part)
    integration=integration_binding()
    assert original['descriptor_start']['binding']==retained_descriptor.source_binding()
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
        original=base.build(output/'boot-progress-runtime',args)
        assert original['linked_object_count']==99
        part=component.build(output/'boot-observe',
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
            boot_observe_predecessor_storage='sha256-bound-json-report',
            preserved_boot_progress_runtime_report=identity(output/'boot-progress-runtime/report.json'),
            boot_observe=part,boot_observe_report=identity(output/'boot-observe/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=99,new_native_object_count=1,linked_object_count=100,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[1],
            boot_observe_added_object_count=1,boot_observe_existing_objects_unchanged=99,
            boot_observe_owned_by_hia=True,
            assembly_boot_observation_publications=False,
            boot_observe_integration_binding=integration_binding(),
            boot_observe_production_events=[0,1,2],boot_observe_production_call_sites=5,
            boot_observe_descriptor_owner=base.EXPORTS['descriptor_start'],boot_observe_descriptor_added_calls=0,
            boot_observe_bootcall_metadata_unchanged=True)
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
    assert built['boot_observe_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_boot_progress_runtime_native' not in built
    receipt=built['preserved_boot_progress_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'boot-progress-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==99
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['boot_observe']
    base.verify_build(original);verify_coordinator(part,original)
    receipt=built['boot_observe_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'boot-observe/report.json').resolve()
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
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==100
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[1]
    assert (built['boot_observe_added_object_count'],built['boot_observe_existing_objects_unchanged'])==(1,99)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(99,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['boot_observe_owned_by_hia'] is True
    assert built['assembly_boot_observation_publications'] is False
    assert built['boot_observe_integration_binding']==integration_binding()
    assert built['boot_observe_production_events']==[0,1,2]
    assert built['boot_observe_production_call_sites']==5 and built['boot_observe_descriptor_added_calls']==0
    assert built['boot_observe_descriptor_owner']==base.EXPORTS['descriptor_start']
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    assert built['boot_observe_bootcall_metadata_unchanged'] is True
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==100 and inputs['callers']==previous['callers']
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
    assert built['linked_object_count']==len(built['object_paths'])==len(built['object_sha256'])==100
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    current=bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])
    return bootcall.require_extension(previous,current)


def boot_observe_graph_text_binding(built,final,*,object_inputs=None):
    """Bind the complete unmodified object text and ABI in a final ELF image."""
    assert built['linked_object_count']==100
    row=built['boot_observe']['caller']
    assert built['object_paths'][99:]==[row['path']]
    assert built['object_sha256'][99:]==[row['object_sha256']]
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=object_elf(raw);section=parsed['sections']['.text']
    assert '.hia.babi' not in parsed['sections']
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    records=component.abi_records(Path(row['path']))
    assert records==row['abi'] and len(records)==1
    expected=dict(kind=2,name=EXPORT,parameters=[7,1,1],result=1,effects=14,
                  register_words=4,calls=0,contract=1)
    assert {key:records[0][key] for key in expected}==expected
    section=parsed['sections']['.text'];export=exports[EXPORT]
    symbol=final['symbols'][EXPORT]
    assert (symbol['info'],symbol['other'],symbol['size'])==(export['info'],export['other'],export['size'])
    assert symbol['info']==18 and symbol['other']==0 and symbol['section']==final['sections']['.text']['index']
    address=symbol['value']-export['value']
    assert disk.block.section_bytes_at(final,address,section['size'])==section['data']
    metadata=parsed['sections']['.hia.abi'];loaded=final['sections']['.hia.abi']
    offset=native_metadata_offset(built,row['path'])
    assert loaded['type']==1 and loaded['flags']==0 and loaded['alignment']==8
    inputs=bootcall_inputs(built) if object_inputs is None else bootcall.require_extension(bootcall_inputs(built),object_inputs)
    aggregate=ordinary_metadata.bind_image(inputs['object_paths'],inputs['object_sha256'],final)
    blocks=[block for block in aggregate['metadata_blocks'] if block['path']==row['path']]
    assert len(blocks)==1 and blocks[0]['offset']==offset and blocks[0]['bytes']==metadata['size']
    if len(inputs['object_paths'])==100:assert offset+metadata['size']==loaded['size']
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
        assert len(retained['native'])==99
        graph=boot_observe_graph_text_binding(built,final,object_inputs=inputs);row=graph[EXPORT]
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
    assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1] and all(len(i['native'])==100 for i in images)
    return dict(previous,images=images,base_native_object_count=99,new_native_object_count=1,total_native_object_count=100,
        boot_observe_existing_objects_unchanged=99,boot_observe_complete_added_native_text_bound=True,
        boot_observe_complete_added_metadata_bound=True,boot_observe_closed_graph_objects=1,
        boot_observe_graph_native_text=graphs[0],boot_observe_binding=built['boot_observe']['binding'],
        boot_observe_integration_binding=built['boot_observe_integration_binding'],
        boot_observe_production_events=[0,1,2],boot_observe_production_call_sites=5,
        boot_observe_descriptor_owner=base.EXPORTS['descriptor_start'],boot_observe_descriptor_added_calls=0,
        boot_observe_bootcall_metadata_unchanged=True,bootcall_aggregate=aggregates[0])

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
