#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the original contract-six stop caller to the exact 93-object runtime.

The complete original stop-report object is reused once. Bootcall metadata is
bound separately from the unchanged ordinary native graphs. No privileged body
runs on the host and no general mixed-profile prelink gate is claimed.
"""
from __future__ import annotations
import json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_progress_runtime_build_support as base
import disk_init_stop_start_build_support as component
import disk_init_bootcall_runtime_binding_support as bootcall_support
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
REPORT=component.REPORT
EXPORTS={**base.EXPORTS,'stop_start':EXPORT}
SCHEMA='heptakernel.disk-init-stop-start-runtime-native-build.v1'

def own_source_paths():
    return {Path(__file__).resolve(),ROOT/'docs/native-disk-init-stop-start-runtime.md',
        *bootcall_support.source_paths()}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    """Require one complete, byte-identical original reporter in the predecessor."""
    component.verify(part)
    assert original['linked_object_count']==93
    assert original['exports']['stop_report']==REPORT
    assert part['new_native_object_count']==1 and part['component_native_object_count']==2
    assert part['ordinary_graphs_added']==0 and set(part['terminals'])=={REPORT}
    assert part['caller']['path'] not in original['object_paths']
    assert part['compilers']['kernel']==original['compiler_identities']['kernel']
    assert part['compiler_qualifications']['kernel']==original['toolchains']['kernel']
    for name,row in part['tools'].items():
        assert row==original['tools'][name]
    terminal=part['terminals'][REPORT]
    retained=original['standalone']['stop_report']
    assert retained==original['activation']['standalone']['stop_report']
    assert retained['export']==terminal['export']==REPORT
    assert retained['object_sha256']==terminal['object_sha256']
    inventory=list(zip(original['object_paths'],original['object_sha256'],strict=True))
    matches=[path for path,digest in inventory if digest==terminal['object_sha256']]
    assert matches==[retained['path']]
    original_raw=Path(retained['path']).read_bytes()
    terminal_raw=Path(terminal['path']).read_bytes()
    assert original_raw==terminal_raw and sha(original_raw)==retained['object_sha256']
    assert identity(retained['original_source']['path'])==retained['original_source']==terminal['source']
    assert Path(retained['source']['path']).read_bytes()==component.terminal_source(REPORT).read_bytes()
    assert Path(retained['native']['path']).read_bytes()==Path(terminal['native']['path']).read_bytes()
    parsed=object_elf(original_raw);text=parsed['sections']['.text']
    exports={name for name,row in parsed['symbols'].items()
        if row['info']==18 and row['section']==text['index']}
    assert exports=={REPORT}
    assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
    assert not original['unified_mixed_profile_gate_claimed'] and not original['mixed_profile_prelink_claimed']
    return dict(symbol=REPORT,caller_contract=component.contract.CONTRACT,
        provider_profile='hepta.hia.program.kernel-tlb.v1',
        parameters=component.IMPORTS[REPORT][0],result=component.IMPORTS[REPORT][1],
        effects=component.IMPORTS[REPORT][2],caller_path=part['caller']['path'],
        provider_path=retained['path'],component_provider_path=terminal['path'],
        object_sha256=retained['object_sha256'],source_sha256=terminal['source_sha256'],
        text_bytes=text['size'],text_sha256=sha(text['data']),
        complete_object_bytes_identical=True,unique_retained_provider=True,
        whole_original_text_preserved=True,public_symbol_rename_only=True)

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'boot-progress-runtime',args)
        part=component.build(output/'stop-start',bootcall_compiler_dir=args.bootcall_compiler_dir,
            kernel_compiler_dir=args.kernel_compiler_dir)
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
            stop_start_predecessor_storage='sha256-bound-json-report',
            preserved_boot_progress_runtime_report=identity(output/'boot-progress-runtime/report.json'),
            stop_start=part,stop_start_report=identity(output/'stop-start/report.json'),
            stop_start_privileged_import_binding=provider_binding,
            source_inputs=sources,exports=EXPORTS,
            compiler_identities={**original['compiler_identities'],'bootcall':part['compiler']},
            toolchains={**original['toolchains'],'bootcall':part['compiler_qualification']},
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=93,new_native_object_count=1,linked_object_count=94,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            stop_start_added_object_count=1,stop_start_existing_objects_unchanged=93,
            stop_start_compiler_profile=component.contract.PROFILE,
            stop_start_owned_by_hia=True,assembly_stop_state_publications=False,
            stop_start_original_reporter_reused=True,stop_start_original_reporter_instances=1,
            stop_start_new_closed_ordinary_graph=False,stop_start_ordinary_graphs_added=0,
            stop_start_mixed_native_prelink_gate_claimed=False)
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
    assert built['stop_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_boot_progress_runtime_native' not in built
    receipt=built['preserved_boot_progress_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'boot-progress-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==93
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['stop_start']
    base.verify_build(original)
    assert verify_coordinator(part,original)==built['stop_start_privileged_import_binding']
    assert identity(built['stop_start_report']['path'])==built['stop_start_report']
    assert json.loads(Path(built['stop_start_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        retained=(Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()
        assert len(retained)==row['bytes'] and sha(retained)==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==94
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert built['compiler_identities']=={**original['compiler_identities'],'bootcall':part['compiler']}
    assert built['toolchains']=={**original['toolchains'],'bootcall':part['compiler_qualification']}
    assert (built['stop_start_added_object_count'],built['stop_start_existing_objects_unchanged'])==(1,93)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(93,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['stop_start_compiler_profile']==component.contract.PROFILE
    assert built['stop_start_owned_by_hia'] and not built['assembly_stop_state_publications']
    assert built['stop_start_original_reporter_reused'] and built['stop_start_original_reporter_instances']==1
    assert not built['stop_start_new_closed_ordinary_graph'] and built['stop_start_ordinary_graphs_added']==0
    assert not built['stop_start_mixed_native_prelink_gate_claimed']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256','compiler_identities','toolchains'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed']
    assert built['actual_privileged_calls']==built['guest_executions']==0
    return built

def _export_binding(parsed,final,expected):
    text=parsed['sections']['.text']
    exports={name:row for name,row in parsed['symbols'].items()
        if row['info']==18 and row['section']==text['index']}
    assert set(exports)==set(expected)
    bases=set()
    for name,before in exports.items():
        after=final['symbols'][name]
        assert (after['info'],after['other'],after['size'])==(before['info'],before['other'],before['size'])
        assert after['section']==final['sections']['.text']['index']
        bases.add(after['value']-before['value'])
    assert len(bases)==1
    return bases.pop(),{name:final['symbols'][name]['value'] for name in exports}

def stop_start_text_binding(built,final,*,bootcall_inventory=None):
    """Bind the whole caller, its unique .hia.babi, and the unchanged reporter."""
    part=built['stop_start'];row=part['caller']
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    observed=component.contract.inspect_object(raw,imports=component.IMPORTS,exports=component.EXPORTS)
    assert observed==row['contract']
    parsed=object_elf(raw);text=parsed['sections']['.text']
    address,exports=_export_binding(parsed,final,{EXPORT})
    metadata=parsed['sections'][component.contract.SECTION]
    loaded=final['sections'][component.contract.SECTION]
    assert (loaded['type'],loaded['flags'],loaded['alignment'])==(1,0,8)
    inventory_binding=None
    if bootcall_inventory is None:
        assert loaded['size']==metadata['size'] and loaded['data']==metadata['data']
    else:
        assert len(built['object_paths'])==len(built['object_sha256'])==94
        assert bootcall_inventory['object_paths'][:94]==built['object_paths']
        assert bootcall_inventory['object_sha256'][:94]==built['object_sha256']
        assert bootcall_inventory['callers'][0]['row']==row
        inventory_binding=bootcall_support.bind_inventory(final,bootcall_inventory)
        assert inventory_binding['kind'] in (bootcall_support.KIND,bootcall_support.PAGING_KIND,
            bootcall_support.BOOT_OBSERVE_KIND,bootcall_support.TLS_FRAME_KIND,bootcall_support.TLS_GET_KIND,
            bootcall_support.NONBLOCK_KIND,bootcall_support.FIONBIO_KIND)
        assert inventory_binding['callers'][EXPORT]['metadata_offset']==0
        assert loaded['data'][:metadata['size']]==metadata['data']
    wanted=bytearray(text['data']);relocations=[]
    for relocation in observed['relocations']:
        at,target,addend=relocation['offset'],relocation['target'],relocation['addend']
        destination=final['symbols'][target]['value']
        displacement=destination+addend-address-at
        assert addend==-4 and -(1<<31)<=displacement<(1<<31)
        assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
        struct.pack_into('<i',wanted,at,displacement)
        relocations.append(dict(offset=at,target=target,address=destination,displacement=displacement))
    assert len(relocations)==1 and relocations[0]['target']==REPORT
    assert disk.block.section_bytes_at(final,address,len(wanted))==wanted
    caller=dict(path=row['path'],object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
        original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
        exports=exports,relocations=relocations,metadata_section=component.contract.SECTION,
        metadata_offset=0,metadata_sha256=sha(metadata['data']),metadata_bytes=metadata['size'],
        contract=component.contract.CONTRACT)
    retained=built['standalone']['stop_report'];terminal=part['terminals'][REPORT]
    provider_raw=Path(retained['path']).read_bytes()
    assert sha(provider_raw)==retained['object_sha256']==terminal['object_sha256']
    assert provider_raw==Path(terminal['path']).read_bytes()
    inventory=list(zip(built['object_paths'],built['object_sha256'],strict=True))
    assert [path for path,digest in inventory if digest==retained['object_sha256']]==[retained['path']]
    original=object_elf(provider_raw);provider_text=original['sections']['.text']
    assert all(not row['size'] for row in original['sections'].values() if row['type'] in (4,9))
    provider_address,provider_exports=_export_binding(original,final,{REPORT})
    assert disk.block.section_bytes_at(final,provider_address,provider_text['size'])==provider_text['data']
    provider=dict(path=retained['path'],object_sha256=sha(provider_raw),text_base=provider_address,
        text_bytes=provider_text['size'],original_text_sha256=sha(provider_text['data']),
        loaded_text_sha256=sha(provider_text['data']),exports=provider_exports,relocations=[])
    assert caller['text_base']+caller['text_bytes']<=provider['text_base'] or provider['text_base']+provider['text_bytes']<=caller['text_base']
    assert caller['relocations'][0]['address']==provider['exports'][REPORT]
    result={EXPORT:caller,REPORT:provider}
    if inventory_binding is not None:
        assert result=={EXPORT:inventory_binding['callers'][EXPORT],
                        REPORT:inventory_binding['providers'][REPORT]}
    return result

def linked_binding(built,linked,image,*,bootcall_inventory=None):
    verify_build(built)
    userviews_inventory=bootcall_inventory if bootcall_inventory is not None and \
        bootcall_inventory.get('kind') in (bootcall_support.TLS_GET_KIND,
            bootcall_support.NONBLOCK_KIND,bootcall_support.FIONBIO_KIND) else None
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,
        userviews_inventory=userviews_inventory)
    images=[];bindings=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        binding=stop_start_text_binding(built,final,bootcall_inventory=bootcall_inventory)
        caller=binding[EXPORT];provider=binding[REPORT]
        old_providers=[row for row in retained['native'] if row['object_sha256']==provider['object_sha256']]
        assert old_providers==[provider]
        for old in retained['native']:
            assert caller['text_base']+caller['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=caller['text_base']
        bindings.append(binding);images.append({**retained,'native':retained['native']+[caller]})
    assert bindings[0]==bindings[1] and all(len(row['native'])==94 for row in images)
    caller=bindings[0][EXPORT]
    original_observer=None;inventory_binding=None
    if bootcall_inventory is None:
        # Preserve the original strict whole-section ELF64 observer. Its API
        # and the independent ELF32 equality check remain unchanged.
        original_observer=component.contract.linked_binding(Path(built['stop_start']['caller']['path']).read_bytes(),
            linked,imports=component.IMPORTS,exports=component.EXPORTS)
        assert original_observer==dict(base=caller['text_base'],object_sha256=caller['object_sha256'],
            bytes=caller['text_bytes'],linked_text_sha256=caller['loaded_text_sha256'],
            only_declared_calls_relocated=True,original_privilege_metadata_preserved=True)
        metadata_kind='original-strict-whole-section-v1'
    else:
        # The original single-caller observer is deliberately not invoked on
        # an aggregate section. Bind the complete explicit inventory instead.
        inventory_bindings=[bootcall_support.bind_inventory(image_elf(Path(path).read_bytes()),
            bootcall_inventory) for path in (linked,image)]
        assert inventory_bindings[0]==inventory_bindings[1]
        inventory_binding=inventory_bindings[0]
        assert inventory_binding['callers'][EXPORT]==caller
        metadata_kind=inventory_binding['kind']
    return dict(previous,images=images,base_native_object_count=93,new_native_object_count=1,total_native_object_count=94,
        stop_start_existing_objects_unchanged=93,stop_start_complete_added_native_text_bound=True,
        stop_start_complete_added_metadata_bound=True,stop_start_whole_provider_object_preserved=True,
        stop_start_strict_single_caller_metadata_preserved=bootcall_inventory is None,stop_start_text=bindings[0],
        stop_start_binding=built['stop_start']['binding'],
        stop_start_contract_binding=original_observer,stop_start_contract_binding_kind=metadata_kind,
        stop_start_metadata_inventory_binding=inventory_binding,
        stop_start_original_whole_section_observer_executed=bootcall_inventory is None,
        stop_start_privileged_import_binding=built['stop_start_privileged_import_binding'],
        stop_start_ordinary_gate_groups_unchanged=True,stop_start_new_closed_ordinary_graph=False,
        stop_start_mixed_native_prelink_gate_claimed=False)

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
        sealing=dict(objects=94,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result

