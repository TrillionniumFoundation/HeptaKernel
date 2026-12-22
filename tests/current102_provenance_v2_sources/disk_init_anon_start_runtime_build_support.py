# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one contract-five caller to the complete 85-object runtime.

Every original ordinary graph and the complete 64-object VM dependency layer
stays verified. Exact cross-contract binding is explicit; no new mixed native
prelink gate or host execution of the privileged provider is claimed.
"""
from __future__ import annotations
import json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anon-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_pages_start_runtime_build_support as base
import disk_init_anon_start_build_support as component
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'anon_start':EXPORT}
SCHEMA='heptakernel.disk-init-anon-start-runtime-native-build.v1'

def own_source_paths():
    return component.own_source_paths()|{Path(__file__).resolve()}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    component.verify(part)
    assert original['linked_object_count']==85
    retained=original['preserved_vm_runtime_native']
    assert retained['schema']=='heptakernel.disk-init-vm-runtime-native-build.v1'
    assert retained['linked_object_count']==64 and retained['ordinary_graph_sizes']==[32,8,4,2,1]
    assert original['object_paths'][:64]==retained['object_paths']
    assert original['object_sha256'][:64]==retained['object_sha256']
    frame=original['vm_frame'];assert frame==retained['vm_frame']
    component.vm_owner.verify(frame)
    provider=frame['native']
    inventory=dict(zip(original['object_paths'],original['object_sha256'],strict=True))
    assert inventory[provider['path']]==provider['object_sha256']
    assert original['object_paths'].count(provider['path'])==1
    assert Path(provider['source']['path']).read_bytes()==component.vm_owner.SOURCE.read_bytes()
    binding=component.bind_provider(part['caller'],provider)
    assert not original['unified_mixed_profile_gate_claimed'] and not original['mixed_profile_prelink_claimed']
    return binding

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'pages-start-runtime',args)
        part=component.build(output/'anon-start',anoncall_compiler_dir=args.anoncall_compiler_dir)
        provider_binding=verify_coordinator(part,original)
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
            anon_start_predecessor_storage='sha256-bound-json-report',
            preserved_pages_start_runtime_report=identity(output/'pages-start-runtime/report.json'),
            anon_start=part,anon_start_report=identity(output/'anon-start/report.json'),
            anon_start_privileged_import_binding=provider_binding,
            source_inputs=sources,exports=EXPORTS,
            compiler_identities={**original['compiler_identities'],'anoncall':part['compiler']},
            toolchains={**original['toolchains'],'anoncall':part['compiler_qualification']},
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=85,new_native_object_count=1,linked_object_count=86,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            anon_start_added_object_count=1,anon_start_existing_objects_unchanged=85,
            anon_start_preserved_vm_dependency_objects=64,
            anon_start_compiler_profile=component.contract.PROFILE,
            initial_anon_coordination_owned_by_hia=True,assembly_anon_provider_calls=0,
            anon_start_new_closed_ordinary_graph=False,
            anon_start_mixed_native_prelink_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    """Parse only the exact predecessor bytes whose complete receipt was checked."""
    assert built['anon_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_pages_start_runtime_native' not in built
    receipt=built['preserved_pages_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'pages-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==85
    return original

def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_anon_start_runtime_build_support', built);part=built['anon_start']
    _v2.verify_child('disk_init_pages_start_runtime_build_support', original)
    assert verify_coordinator(part,original)==built['anon_start_privileged_import_binding']
    assert identity(built['anon_start_report']['path'])==built['anon_start_report']
    assert json.loads(Path(built['anon_start_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),**{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==86
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert built['compiler_identities']=={**original['compiler_identities'],'anoncall':part['compiler']}
    assert built['toolchains']=={**original['toolchains'],'anoncall':part['compiler_qualification']}
    assert (built['anon_start_added_object_count'],built['anon_start_existing_objects_unchanged'])==(1,85)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(85,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['anon_start_preserved_vm_dependency_objects']==64
    assert built['anon_start_compiler_profile']==component.contract.PROFILE
    assert built['initial_anon_coordination_owned_by_hia'] and built['assembly_anon_provider_calls']==0
    assert not built['anon_start_new_closed_ordinary_graph'] and not built['anon_start_mixed_native_prelink_gate_claimed']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256','compiler_identities','toolchains'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed'] and built['actual_privileged_calls']==built['guest_executions']==0
    return built

def _text_binding(row,final,contract,imports,exports):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    observed=contract.inspect_object(raw,imports=imports,exports=exports)
    assert observed==row['contract']
    parsed=object_elf(raw);section=parsed['sections']['.text']
    symbols={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
    assert set(symbols)==set(exports)
    bases={final['symbols'][name]['value']-entry['value'] for name,entry in symbols.items()}
    assert len(bases)==1;address=bases.pop()
    metadata=parsed['sections'][contract.SECTION]['data']
    final_metadata=final['sections'][contract.SECTION]
    assert final_metadata['data']==metadata and final_metadata['flags']==0 and final_metadata['type']==1
    wanted=bytearray(section['data']);calls=[]
    for relocation in observed['relocations']:
        at,target,addend=relocation['offset'],relocation['target'],relocation['addend']
        destination=final['symbols'][target]['value'];displacement=destination+addend-address-at
        assert -(1<<31)<=displacement<(1<<31)
        assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
        struct.pack_into('<i',wanted,at,displacement)
        calls.append(dict(offset=at,target=target,address=destination,displacement=displacement))
    assert disk.block.section_bytes_at(final,address,len(wanted))==wanted
    return dict(path=row['path'],object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
        exports={symbol:final['symbols'][symbol]['value'] for symbol in symbols},relocations=calls,
        metadata_section=contract.SECTION,metadata_sha256=sha(metadata),metadata_bytes=len(metadata),
        contract=contract.CONTRACT)

def anon_start_text_binding(built,final):
    """Bind caller and the complete original VM object, including both metadata."""
    result={EXPORT:_text_binding(built['anon_start']['caller'],final,
        component.contract,component.IMPORTS,component.EXPORTS),
        component.PROVIDER:_text_binding(built['vm_frame']['native'],final,
        component.vm_contract,component.vm_owner.IMPORTS,component.vm_owner.EXPORTS)}
    caller,provider=result[EXPORT],result[component.PROVIDER]
    assert caller['text_base']+caller['text_bytes']<=provider['text_base'] or provider['text_base']+provider['text_bytes']<=caller['text_base']
    assert len(caller['relocations'])==1 and caller['relocations'][0]['target']==component.PROVIDER
    assert caller['relocations'][0]['address']==provider['exports'][component.PROVIDER]
    assert len(provider['exports'])==3 and len(provider['relocations'])==11
    return result

def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_anon_start_runtime_build_support', built)
    previous=_v2.bind_child('disk_init_pages_start_runtime_build_support', _v2.predecessor('disk_init_anon_start_runtime_build_support', built),linked,image)
    images=[];bindings=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        binding=anon_start_text_binding(built,final);caller=binding[EXPORT];provider=binding[component.PROVIDER]
        old_providers=[r for r in retained['native'] if r['object_sha256']==provider['object_sha256']]
        assert len(old_providers)==1
        for field in ('path','object_sha256','text_base','text_bytes','original_text_sha256',
            'loaded_text_sha256','exports','relocations'):
            assert old_providers[0][field]==provider[field]
        for old in retained['native']:
            assert caller['text_base']+caller['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=caller['text_base']
        bindings.append(binding);images.append({**retained,'native':retained['native']+[caller]})
    assert bindings[0]==bindings[1] and all(len(row['native'])==86 for row in images)
    return dict(previous,images=images,base_native_object_count=85,new_native_object_count=1,total_native_object_count=86,
        anon_start_existing_objects_unchanged=85,anon_start_preserved_vm_dependency_objects=64,
        anon_start_complete_added_native_text_bound=True,anon_start_whole_provider_object_preserved=True,
        anon_start_text=bindings[0],anon_start_binding=built['anon_start']['binding'],
        anon_start_privileged_import_binding=built['anon_start_privileged_import_binding'],
        anon_start_ordinary_gate_groups_unchanged=True,anon_start_new_closed_ordinary_graph=False,
        anon_start_mixed_native_prelink_gate_claimed=False)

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
        sealing=dict(objects=86,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
