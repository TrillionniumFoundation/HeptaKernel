#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the complete 92-object runtime with the bounded stop-reporting owner."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_paging_activate_runtime_build_support as base
import disk_init_stop_start_build_support as component
import disk_init_bootcall_image_binding as composition
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
EXPORTS={**base.EXPORTS,'stop_start':EXPORT}
SCHEMA='heptakernel.disk-init-stop-start-runtime-native-build.v1'
TERMINAL_KEYS={component.REPORT:'stop_report'}

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),*composition.source_paths()}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def bootcall_object(part):
    caller=part['caller']
    return composition.specification(caller['path'],caller['object_sha256'],
        imports=component.IMPORTS,exports=component.EXPORTS)

def verify_coordinator(part,original):
    assert original['linked_object_count']==92
    component.verify(part)
    assert part['compiler']==original['paging_activate']['compiler']
    assert part['compiler_qualification']==original['paging_activate']['compiler_qualification']
    assert part['compilers']['kernel']==original['compiler_identities']['kernel']
    assert part['compiler_qualifications']['kernel']==original['toolchains']['kernel']
    rows={}
    for name,key in TERMINAL_KEYS.items():
        retained=original['activation']['standalone'][key];provider=part['terminals'][name]
        assert original['object_paths'].count(retained['path'])==1
        index=original['object_paths'].index(retained['path'])
        assert original['object_sha256'][index]==retained['object_sha256']==provider['object_sha256']
        raw=Path(retained['path']).read_bytes()
        assert raw==Path(provider['path']).read_bytes()
        assert not any(section.startswith('.hia.') for section in object_elf(raw)['sections'])
        signature=component.IMPORTS[name]
        rows[name]=dict(original_path=retained['path'],object_sha256=sha(raw),
            source_sha256=provider['source_sha256'],caller_contract=6,
            provider_profile='hepta.hia.program.kernel-tlb.v1',
            provider_native_abi_metadata_present=False,parameters=signature[0],
            result=signature[1],effects=signature[2],public_symbol_rename_only=True,
            whole_original_object_preserved=True)
    return rows

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'paging-activate-runtime',args)
        assert original['linked_object_count']==92
        part=component.build(output/'stop-start',
            bootcall_compiler_dir=args.bootcall_compiler_dir,kernel_compiler_dir=args.kernel_compiler_dir)
        terminals=verify_coordinator(part,original)
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        caller=part['caller']
        paths=original['object_paths']+[caller['path']]
        hashes=original['object_sha256']+[caller['object_sha256']]
        inventory=composition.inventory(paths,hashes,original['bootcall_image_inventory']['bootcall_objects']+[bootcall_object(part)])
        report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            stop_start_predecessor_storage='sha256-bound-json-report',
            preserved_paging_activate_runtime_report=identity(output/'paging-activate-runtime/report.json'),
            stop_start=part,stop_start_report=identity(output/'stop-start/report.json'),
            stop_start_terminal_bindings=terminals,bootcall_image_inventory=inventory,
            source_inputs=sources,exports=EXPORTS,object_paths=paths,object_sha256=hashes,
            base_native_object_count=92,new_native_object_count=1,linked_object_count=93,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            stop_start_added_object_count=1,stop_start_existing_objects_unchanged=92,
            stop_coordination_owned_by_hia=True,assembly_stop_report_calls=0,
            assembly_fatal_diagnostic_publications=False,
            stop_start_ordinary_graphs_added=0,
            stop_start_mixed_profile_native_gate_claimed=False,
            original_stop_terminal_native_metadata_present=False)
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
    assert built['stop_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_paging_activate_runtime_native' not in built
    receipt=built['preserved_paging_activate_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'paging-activate-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==92
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['stop_start']
    base.verify_build(original)
    assert built['stop_start_terminal_bindings']==verify_coordinator(part,original)
    assert identity(built['stop_start_report']['path'])==built['stop_start_report']
    assert json.loads(Path(built['stop_start_report']['path']).read_bytes())==part
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==93
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['stop_start_added_object_count'],built['stop_start_existing_objects_unchanged'])==(1,92)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(92,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['stop_coordination_owned_by_hia'] is True and built['assembly_stop_report_calls']==0
    assert built['assembly_fatal_diagnostic_publications'] is False
    assert built['stop_start_ordinary_graphs_added']==0
    assert built['stop_start_mixed_profile_native_gate_claimed'] is False
    assert built['original_stop_terminal_native_metadata_present'] is False
    assert built['bootcall_image_inventory']==composition.inventory(
        built['object_paths'],built['object_sha256'],original['bootcall_image_inventory']['bootcall_objects']+[bootcall_object(part)])
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256','bootcall_image_inventory'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def image_inventory(built,bootcall_objects=None):
    """An enclosing owner must verify its complete top-level native inventory."""
    selected=built['bootcall_image_inventory'] if bootcall_objects is None else bootcall_objects
    composition.verify_inventory(selected)
    prefix=[dict(path=path,object_sha256=digest) for path,digest in
        zip(built['object_paths'],built['object_sha256'],strict=True)]
    assert selected['native_objects'][:len(prefix)]==prefix
    own=bootcall_object(built['stop_start'])
    assert [row for row in selected['bootcall_objects'] if row['path']==own['path']]==[own]
    if bootcall_objects is None:
        assert selected==built['bootcall_image_inventory'] and selected['native_objects']==prefix
    return selected


def linked_binding(built,linked,image,bootcall_objects=None):
    verify_build(built)
    selected=image_inventory(built,bootcall_objects)
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_objects=selected)
    images=[];proofs=[];caller_path=built['stop_start']['caller']['path']
    for path,retained in zip((linked,image),previous['images'],strict=True):
        proof=composition.linked_binding(selected,path,image_parser=image_elf)
        assert proof['image_bits']==retained['bits']
        rows=[row for row in proof['native_text'] if row['path']==caller_path]
        assert len(rows)==1;row=rows[0]
        assert set(row['exports'])=={EXPORT}
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        proofs.append(proof);images.append({**retained,'native':retained['native']+[row]})
    assert {k:v for k,v in proofs[0].items() if k!='image_bits'}=={k:v for k,v in proofs[1].items() if k!='image_bits'}
    assert all(len(row['native'])==93 for row in images)
    terminals={}
    for name in TERMINAL_KEYS:
        rows=[row for row in proofs[0]['native_text'] if name in row['exports']]
        assert len(rows)==1
        assert rows[0]['object_sha256']==built['stop_start_terminal_bindings'][name]['object_sha256']
        terminals[name]=rows[0]
    return dict(previous,images=images,base_native_object_count=92,new_native_object_count=1,total_native_object_count=93,
        stop_start_existing_objects_unchanged=92,stop_start_complete_added_native_text_bound=True,
        stop_start_ordinary_graphs_added=0,stop_start_mixed_profile_native_gate_claimed=False,
        stop_start_component_native_objects=2,stop_start_original_terminal_native_metadata_present=False,
        stop_start_terminal_text=terminals,stop_start_binding=built['stop_start']['binding'],
        bootcall_image_inventory=selected,bootcall_image_composition=proofs,
        explicit_image_native_object_count=len(selected['native_objects']),
        explicit_image_bootcall_object_count=len(selected['bootcall_objects']))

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
        sealing=dict(objects=93,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
