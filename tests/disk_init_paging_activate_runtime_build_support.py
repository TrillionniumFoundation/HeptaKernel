#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one original paging-activation caller to the exact 95-object runtime.

The two complete original CR3/PIC objects are reused once each. All three authored
bootcall callers and their metadata are explicitly inventoried; ordinary native
graphs and their prelink contracts remain unchanged. Privileged instructions
are inspected as bytes only, and actual paging activation requires guest observation.
"""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Paging-activate runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_activation_start_runtime_build_support as base
import disk_init_paging_activate_build_support as component
import disk_init_bootcall_runtime_binding_support as bootcall_support
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
RELOAD,PIC=component.RELOAD,component.PIC
EXPORTS={**base.EXPORTS,'paging_activate':EXPORT}
SCHEMA='heptakernel.disk-init-paging-activate-runtime-native-build.v1'

def own_source_paths():
    return {Path(__file__).resolve(),ROOT/'docs/native-disk-init-paging-activate-runtime.md',
        *bootcall_support.source_paths()}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    """Bind each whole original privileged provider to its unique prior object."""
    component.verify(part)
    assert original['linked_object_count']==95
    assert part['new_native_object_count']==1 and part['component_native_object_count']==3
    assert part['ordinary_graphs_added']==0 and set(part['terminals'])=={RELOAD,PIC}
    assert part['caller']['path'] not in original['object_paths']
    for name in ('bootcall','kernel'):
        assert part['compilers'][name]==original['compiler_identities'][name]
        assert part['compiler_qualifications'][name]==original['toolchains'][name]
    for name,row in part['tools'].items():
        assert row==original['tools'][name]
    inventory=list(zip(original['object_paths'],original['object_sha256'],strict=True))
    bindings={}
    for key,name in (('paging_reload',RELOAD),('pic_mask',PIC)):
        assert original['exports'][key]==name
        terminal=part['terminals'][name]
        retained=original['standalone'][key]
        assert retained==original['activation']['standalone'][key]
        assert retained['export']==terminal['export']==name
        assert retained['object_sha256']==terminal['object_sha256']
        matches=[path for path,digest in inventory if digest==terminal['object_sha256']]
        assert matches==[retained['path']]
        original_raw=Path(retained['path']).read_bytes()
        terminal_raw=Path(terminal['path']).read_bytes()
        assert original_raw==terminal_raw and sha(original_raw)==retained['object_sha256']
        assert identity(retained['original_source']['path'])==retained['original_source']==terminal['source']
        assert Path(retained['source']['path']).read_bytes()==component.terminal_source(name).read_bytes()
        assert Path(retained['native']['path']).read_bytes()==Path(terminal['native']['path']).read_bytes()
        parsed=object_elf(original_raw);text=parsed['sections']['.text']
        exports={symbol for symbol,row in parsed['symbols'].items()
            if row['info']==18 and row['section']==text['index']}
        assert exports=={name}
        assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
        bindings[name]=dict(symbol=name,caller_contract=component.contract.CONTRACT,
            provider_profile='hepta.hia.program.kernel-tlb.v1',
            parameters=component.IMPORTS[name][0],result=component.IMPORTS[name][1],
            effects=component.IMPORTS[name][2],caller_path=part['caller']['path'],
            provider_path=retained['path'],component_provider_path=terminal['path'],
            object_sha256=retained['object_sha256'],source_sha256=terminal['source_sha256'],
            text_bytes=text['size'],text_sha256=sha(text['data']),
            complete_object_bytes_identical=True,unique_retained_provider=True,
            whole_original_text_preserved=True,public_symbol_rename_only=True)
    assert bindings[RELOAD]['provider_path']!=bindings[PIC]['provider_path']
    assert not original['unified_mixed_profile_gate_claimed'] and not original['mixed_profile_prelink_claimed']
    return bindings

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'activation-start-runtime',args)
        part=component.build(output/'paging-activate',bootcall_compiler_dir=args.bootcall_compiler_dir,
            kernel_compiler_dir=args.kernel_compiler_dir)
        provider_bindings=verify_coordinator(part,original)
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
            paging_activate_predecessor_storage='sha256-bound-json-report',
            preserved_activation_start_runtime_report=identity(output/'activation-start-runtime/report.json'),
            paging_activate=part,paging_activate_report=identity(output/'paging-activate/report.json'),
            paging_activate_privileged_import_binding=provider_bindings,
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=95,new_native_object_count=1,linked_object_count=96,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            paging_activate_added_object_count=1,paging_activate_existing_objects_unchanged=95,
            paging_activate_compiler_profile=component.contract.PROFILE,
            paging_activate_owned_by_hia=True,assembly_paging_activation_state_publications=False,
            paging_activate_original_providers_reused=True,paging_activate_original_provider_instances=2,
            paging_activate_new_closed_ordinary_graph=False,paging_activate_ordinary_graphs_added=0,
            paging_activate_mixed_native_prelink_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    """Parse only the exact predecessor bytes named in the retained receipt."""
    assert built['paging_activate_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_activation_start_runtime_native' not in built
    receipt=built['preserved_activation_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'activation-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==95
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['paging_activate']
    base.verify_build(original)
    assert verify_coordinator(part,original)==built['paging_activate_privileged_import_binding']
    assert identity(built['paging_activate_report']['path'])==built['paging_activate_report']
    assert json.loads(Path(built['paging_activate_report']['path']).read_bytes())==part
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
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==96
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    assert set(built['compiler_identities'])==set(original['compiler_identities'])
    assert (built['paging_activate_added_object_count'],built['paging_activate_existing_objects_unchanged'])==(1,95)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(95,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['paging_activate_compiler_profile']==component.contract.PROFILE
    assert built['paging_activate_owned_by_hia'] and not built['assembly_paging_activation_state_publications']
    assert built['paging_activate_original_providers_reused'] and built['paging_activate_original_provider_instances']==2
    assert not built['paging_activate_new_closed_ordinary_graph'] and built['paging_activate_ordinary_graphs_added']==0
    assert not built['paging_activate_mixed_native_prelink_gate_claimed']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed']
    assert built['actual_privileged_calls']==built['guest_executions']==0
    return built

def metadata_inventory(built):
    """Authorize the stop/activation/paging trio with an explicit third mode."""
    assert built['linked_object_count']==96
    return dict(kind=bootcall_support.PAGING_KIND,
        object_paths=built['object_paths'],object_sha256=built['object_sha256'],
        callers=[dict(row=built['stop_start']['caller'],imports=base.base.component.IMPORTS,exports=base.base.component.EXPORTS),
                 dict(row=built['activation_start']['caller'],imports=base.component.IMPORTS,exports=base.component.EXPORTS),
                 dict(row=built['paging_activate']['caller'],imports=component.IMPORTS,exports=component.EXPORTS)])

def select_inventory(built,bootcall_inventory=None):
    """Default to strict96; observer97 preserves the entire authored prefix."""
    authored=metadata_inventory(built)
    if bootcall_inventory is None:return authored
    kind=bootcall_inventory['kind']
    if kind==bootcall_support.FIONBIO_KIND:
        assert set(bootcall_inventory)=={'kind','object_paths','object_sha256','callers',
            'tls_frame','tls_get_copyout','nonblock','fionbio'}
        assert len(bootcall_inventory['object_paths'])==len(bootcall_inventory['object_sha256'])==106
        assert len(set(bootcall_inventory['object_paths']))==106
        assert bootcall_inventory['object_paths'][:96]==authored['object_paths']
        assert bootcall_inventory['object_sha256'][:96]==authored['object_sha256']
        assert bootcall_inventory['callers']==authored['callers']
        return bootcall_inventory
    assert kind in (bootcall_support.BOOT_OBSERVE_KIND,bootcall_support.TLS_FRAME_KIND,bootcall_support.TLS_GET_KIND,bootcall_support.NONBLOCK_KIND)
    keys={'kind','object_paths','object_sha256','callers'}
    if kind in (bootcall_support.TLS_FRAME_KIND,bootcall_support.TLS_GET_KIND,bootcall_support.NONBLOCK_KIND):keys.add('tls_frame')
    if kind in (bootcall_support.TLS_GET_KIND,bootcall_support.NONBLOCK_KIND):keys.add('tls_get_copyout')
    if kind==bootcall_support.NONBLOCK_KIND:keys.add('nonblock')
    assert set(bootcall_inventory)==keys
    count={bootcall_support.BOOT_OBSERVE_KIND:97,bootcall_support.TLS_FRAME_KIND:103,bootcall_support.TLS_GET_KIND:104,bootcall_support.NONBLOCK_KIND:105}[kind]
    assert len(bootcall_inventory['object_paths'])==len(bootcall_inventory['object_sha256'])==count
    assert bootcall_inventory['object_paths'][:96]==authored['object_paths']
    assert bootcall_inventory['object_sha256'][:96]==authored['object_sha256']
    assert bootcall_inventory['callers']==authored['callers']
    return bootcall_inventory


def paging_activate_text_binding(built,final,*,bootcall_inventory=None):
    """Bind the strict96 trio or its explicitly authorized ordinary97 tail."""
    inventory=select_inventory(built,bootcall_inventory)
    observed=bootcall_support.bind_inventory(final,inventory)
    assert observed['kind']==inventory['kind']
    assert observed['native_object_count']==len(inventory['object_paths']) and observed['metadata_bytes']==2656
    assert observed['caller_count']==3 and observed['provider_count']==5
    assert observed['metadata_offsets']==[0,672,1664]
    caller=observed['callers'][EXPORT]
    providers={name:observed['providers'][name] for name in (RELOAD,PIC)}
    assert caller['object_sha256']==built['paging_activate']['caller']['object_sha256']
    assert caller['metadata_offset']==1664 and caller['metadata_bytes']==992
    for key,name in (('paging_reload',RELOAD),('pic_mask',PIC)):
        provider=providers[name];retained=built['standalone'][key]
        terminal=built['paging_activate']['terminals'][name]
        assert provider['path']==retained['path']
        assert provider['object_sha256']==retained['object_sha256']==terminal['object_sha256']
        assert Path(retained['path']).read_bytes()==Path(terminal['path']).read_bytes()
    return {EXPORT:caller,**providers}

def linked_binding(built,linked,image,*,bootcall_inventory=None):
    verify_build(built)
    inventory=select_inventory(built,bootcall_inventory)
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_inventory=inventory)
    images=[];bindings=[];inventories=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        observed=bootcall_support.bind_inventory(final,inventory)
        binding=paging_activate_text_binding(built,final,bootcall_inventory=bootcall_inventory);caller=binding[EXPORT]
        for name in (RELOAD,PIC):
            provider=binding[name]
            old_providers=[row for row in retained['native'] if row['object_sha256']==provider['object_sha256']]
            assert old_providers==[provider]
        for old in retained['native']:
            assert caller['text_base']+caller['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=caller['text_base']
        inventories.append(observed);bindings.append(binding)
        images.append({**retained,'native':retained['native']+[caller]})
    assert bindings[0]==bindings[1] and inventories[0]==inventories[1]
    assert all(len(row['native'])==96 for row in images)
    return dict(previous,images=images,base_native_object_count=95,new_native_object_count=1,total_native_object_count=96,
        paging_activate_existing_objects_unchanged=95,paging_activate_complete_added_native_text_bound=True,
        paging_activate_complete_added_metadata_bound=True,paging_activate_whole_provider_objects_preserved=True,
        paging_activate_explicit_three_caller_metadata_inventory=True,
        paging_activate_strict96_object_inventory=bootcall_inventory is None,
        paging_activate_preserved96_object_prefix_bound=True,
        paging_activate_metadata_inventory_kind=inventories[0]['kind'],paging_activate_text=bindings[0],
        paging_activate_binding=built['paging_activate']['binding'],
        paging_activate_privileged_import_binding=built['paging_activate_privileged_import_binding'],
        bootcall_metadata_inventory=inventories[0],
        paging_activate_ordinary_gate_groups_unchanged=True,paging_activate_new_closed_ordinary_graph=False,
        paging_activate_mixed_native_prelink_gate_claimed=False)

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
        sealing=dict(objects=96,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result

