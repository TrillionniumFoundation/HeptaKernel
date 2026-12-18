#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one closed ordinary observation owner to the exact 96-object runtime.

The seven boot publications share one bounded ordinary ABI. Existing privileged
providers and all three bootcall callers remain original objects; this layer adds
one separately admitted ordinary graph and explicitly inventories its presence.
"""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observe runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_paging_activate_runtime_build_support as base
import disk_init_boot_observe_build_support as component
import disk_init_bootcall_runtime_binding_support as bootcall_support
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'boot_observe':EXPORT}
SCHEMA='heptakernel.disk-init-boot-observe-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|{Path(__file__).resolve(),
        ROOT/'docs/native-disk-init-boot-observe-runtime.md',*bootcall_support.source_paths()}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['linked_object_count']==96
    component.verify(part)
    assert part['native_object_count']==1 and part['external_provider_count']==0
    assert part['caller']['path'] not in original['object_paths']
    parsed=object_elf(Path(part['caller']['path']).read_bytes())
    assert '.hia.babi' not in parsed['sections']
    assert part['caller']['compiler_sha256']==original['compiler_identities']['disjoint']['sha256']
    assert part['compilers']['core']==original['compiler_identities']['core']
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'paging-activate-runtime',args)
        assert original['linked_object_count']==96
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
            preserved_paging_activate_runtime_report=identity(output/'paging-activate-runtime/report.json'),
            boot_observe=part,boot_observe_report=identity(output/'boot-observe/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=96,new_native_object_count=1,linked_object_count=97,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[1],
            boot_observe_added_object_count=1,boot_observe_existing_objects_unchanged=96,
            boot_observation_publication_owned_by_hia=True,
            assembly_boot_observation_publications=False,
            boot_observe_ordinary_graphs_added=1,boot_observe_new_closed_ordinary_graph=True,
            boot_observe_mixed_native_prelink_gate_claimed=False)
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
    assert 'preserved_paging_activate_runtime_native' not in built
    receipt=built['preserved_paging_activate_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'paging-activate-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==96
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['boot_observe']
    base.verify_build(original);verify_coordinator(part,original)
    assert identity(built['boot_observe_report']['path'])==built['boot_observe_report']
    assert json.loads(Path(built['boot_observe_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==97
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']+[1]
    assert (built['boot_observe_added_object_count'],built['boot_observe_existing_objects_unchanged'])==(1,96)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(96,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['boot_observation_publication_owned_by_hia'] is True
    assert built['assembly_boot_observation_publications'] is False
    assert built['boot_observe_ordinary_graphs_added']==1
    assert built['boot_observe_new_closed_ordinary_graph'] is True
    assert built['boot_observe_mixed_native_prelink_gate_claimed'] is False
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def metadata_inventory(built):
    """Authorize the unchanged bootcall trio alongside one ordinary observer."""
    assert built['linked_object_count']==97
    original=read_preserved_runtime(built)
    assert built['object_paths'][:96]==original['object_paths']
    assert built['object_sha256'][:96]==original['object_sha256']
    old=base.metadata_inventory(original)
    assert old['kind']==bootcall_support.PAGING_KIND
    assert old['object_paths']==original['object_paths']
    assert old['object_sha256']==original['object_sha256']
    assert built['object_paths'][96:]==[built['boot_observe']['caller']['path']]
    return dict(kind=bootcall_support.BOOT_OBSERVE_KIND,
        object_paths=built['object_paths'],object_sha256=built['object_sha256'],
        callers=old['callers'])

def select_inventory(built,bootcall_inventory=None):
    authored=metadata_inventory(built)
    if bootcall_inventory is None:return authored
    kind=bootcall_inventory['kind']
    if kind==bootcall_support.FIONBIO_KIND:
        assert set(bootcall_inventory)=={'kind','object_paths','object_sha256','callers',
            'tls_frame','tls_get_copyout','nonblock','fionbio'}
        assert len(bootcall_inventory['object_paths'])==len(bootcall_inventory['object_sha256'])==106
        assert len(set(bootcall_inventory['object_paths']))==106
        assert bootcall_inventory['object_paths'][:97]==authored['object_paths']
        assert bootcall_inventory['object_sha256'][:97]==authored['object_sha256']
        assert bootcall_inventory['callers']==authored['callers']
        return bootcall_inventory
    assert kind in (bootcall_support.TLS_FRAME_KIND,bootcall_support.TLS_GET_KIND,bootcall_support.NONBLOCK_KIND)
    keys={'kind','object_paths','object_sha256','callers','tls_frame'}
    if kind in (bootcall_support.TLS_GET_KIND,bootcall_support.NONBLOCK_KIND):keys.add('tls_get_copyout')
    if kind==bootcall_support.NONBLOCK_KIND:keys.add('nonblock')
    assert set(bootcall_inventory)==keys
    count={bootcall_support.TLS_FRAME_KIND:103,bootcall_support.TLS_GET_KIND:104,bootcall_support.NONBLOCK_KIND:105}[kind]
    assert len(bootcall_inventory['object_paths'])==len(bootcall_inventory['object_sha256'])==count
    assert bootcall_inventory['object_paths'][:97]==authored['object_paths']
    assert bootcall_inventory['object_sha256'][:97]==authored['object_sha256']
    assert bootcall_inventory['callers']==authored['callers']
    return bootcall_inventory

def boot_observe_graph_text_binding(built,final,*,bootcall_inventory=None):
    """Bind the complete unmodified object text and ABI in a final ELF image."""
    assert built['linked_object_count']==97
    row=built['boot_observe']['caller']
    assert built['object_paths'][96:]==[row['path']]
    assert built['object_sha256'][96:]==[row['object_sha256']]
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
    if bootcall_inventory is None:
        assert offset+metadata['size']==loaded['size']
    else:
        inventory=select_inventory(built,bootcall_inventory)
        complete=bootcall_support.bind_inventory(final,inventory)
        assert complete['kind'] in (bootcall_support.TLS_FRAME_KIND,bootcall_support.TLS_GET_KIND,
            bootcall_support.NONBLOCK_KIND,bootcall_support.FIONBIO_KIND)
        members=complete['complete_runtime_metadata_inventory']['sections']['.hia.abi']['members']
        own=[member for member in members if member['object_index']==96]
        assert len(own)==1 and own[0]['path']==row['path'] and own[0]['offset']==offset
        assert own[0]['bytes']==metadata['size'] and own[0]['sha256']==sha(metadata['data'])
        expected_suffix=[98,99,104] if inventory['kind'] in (
            bootcall_support.NONBLOCK_KIND,bootcall_support.FIONBIO_KIND) else [98,99]
        assert [member['object_index'] for member in members if member['object_index']>96]==expected_suffix
    assert loaded['data'][offset:offset+metadata['size']]==metadata['data']
    return {EXPORT:dict(path=row['path'],object_sha256=sha(raw),text_base=address,
        text_bytes=section['size'],original_text_sha256=sha(section['data']),
        loaded_text_sha256=sha(section['data']),exports={EXPORT:symbol['value']},relocations=[],
        metadata_section='.hia.abi',metadata_offset=offset,metadata_bytes=metadata['size'],
        metadata_sha256=sha(metadata['data']),abi_records=records)}

def linked_binding(built,linked,image,*,bootcall_inventory=None):
    verify_build(built)
    inventory=select_inventory(built,bootcall_inventory)
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_inventory=inventory)
    images=[];graphs=[];inventories=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        observed=bootcall_support.bind_inventory(final,inventory)
        assert observed['kind']==inventory['kind']
        assert observed['native_object_count']==len(inventory['object_paths']) and observed['metadata_bytes']==2656
        assert observed['caller_count']==3 and observed['provider_count']==5
        assert observed['metadata_offsets']==[0,672,1664]
        inventories.append(observed)
        graph=boot_observe_graph_text_binding(built,final,bootcall_inventory=bootcall_inventory);row=graph[EXPORT]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        graphs.append(graph);images.append({**retained,'native':retained['native']+[row]})
    assert graphs[0]==graphs[1] and inventories[0]==inventories[1]
    assert all(len(i['native'])==97 for i in images)
    return dict(previous,images=images,base_native_object_count=96,new_native_object_count=1,total_native_object_count=97,
        boot_observe_existing_objects_unchanged=96,boot_observe_complete_added_native_text_bound=True,
        boot_observe_complete_added_metadata_bound=True,boot_observe_closed_graph_objects=1,
        boot_observe_graph_native_text=graphs[0],boot_observe_binding=built['boot_observe']['binding'],
        boot_observe_ordinary_graphs_added=1,boot_observe_new_closed_ordinary_graph=True,
        boot_observe_mixed_native_prelink_gate_claimed=False,
        boot_observe_explicit_three_caller_plus_ordinary_inventory=True,
        boot_observe_strict97_object_inventory=bootcall_inventory is None,
        boot_observe_metadata_inventory_kind=inventories[0]['kind'],
        bootcall_metadata_inventory=inventories[0])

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
        sealing=dict(objects=97,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result

