#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the native TLS SET graph and active-GS leaf to the exact boot runtime."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_observe_runtime_build_support as base
import disk_init_tls_frame_build_support as component
import disk_init_tls_owner_build_support as owner
import x86_tls_snapshot_build_support as snapshot
import x86_tls_set_commit_build_support as terminal
import disk_init_tls_runtime_binding_support as tls_binding
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
EXPORTS={**base.EXPORTS,'tls_authorize':'native_disk_init_tls_authorize',
    'tls_frame':'native_disk_init_tls_frame','tls_active_gs':'native_disk_init_tls_active_gs'}
SCHEMA='heptakernel.disk-init-tls-frame-runtime-native-build.v1'
ROLES=('coordinator','owner','planner','snapshot','set','active_gs')

def own_source_paths():
    return {Path(__file__).resolve(),Path(tls_binding.__file__).resolve(),
        ROOT/'docs/native-disk-init-tls-frame-runtime.md'}

def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|set(owner.source_paths())|
        set(snapshot.source_paths())|set(terminal.source_paths())|own_source_paths())

def component_sources(part):
    return {str(ROOT/name):row for name,row in part['source_inputs'].items()}

def verify_coordinator(part,original):
    assert original['linked_object_count']==97
    component.verify(part)
    assert part['schema']=='heptakernel.disk-init-tls-frame-native.v1' and part['status']=='COMPILED'
    assert part['object_roles']==list(ROLES) and set(part['objects'])==set(ROLES)
    paths=[part['objects'][role]['path'] for role in ROLES]
    assert len(set(paths))==6 and not set(paths)&set(original['object_paths'])
    for role in ROLES:
        row=part['objects'][role];assert identity(row['path'])==row
        assert '.hia.babi' not in object_elf(Path(row['path']).read_bytes())['sections']
    return part

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'boot-observe-runtime',args)
        assert original['linked_object_count']==97
        owned=owner.build(output/'tls-owner',core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir)
        sampled=snapshot.build(output/'tls-snapshot',compiler=args.tls_snapshot_compiler)
        applied=terminal.build(output/'tls-set-terminal',compiler_report=args.kernel_tls_compiler_report)
        part=component.build(output/'tls-frame',
            owner_native_report=output/'tls-owner/report.json',
            snapshot_native_report=output/'tls-snapshot/report.json',
            set_native_report=output/'tls-set-terminal/report.json',
            tlscall_compiler_dir=args.tlscall_compiler_dir,core_compiler=args.core_compiler,
            kernel_compiler_dir=args.kernel_compiler_dir)
        verify_coordinator(part,original)
        assert owned['compilers']['core']==original['compiler_identities']['core']
        assert owned['compilers']['disjoint']==original['compiler_identities']['disjoint']
        sources=dict(original['source_inputs'])
        for name,row in component_sources(part).items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        # The verified predecessor and component reports retain their complete
        # source closures. Add only this wrapper's declared inputs here;
        # inherited source_paths() also collects the caller's sys.modules.
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        rows=[part['objects'][role] for role in ROLES]
        compiler_inputs=dict(snapshot=identity(args.tls_snapshot_compiler),
            kernel_tls_report=identity(args.kernel_tls_compiler_report),
            tlscall=part['compiler'],
            active_gs=part['active_gs']['compiler'])
        assert identity(compiler_inputs['active_gs']['path'])==compiler_inputs['active_gs']
        assert {k:compiler_inputs['active_gs'][k] for k in ('bytes','sha256')}=={
            k:original['compiler_identities']['kernel'][k] for k in ('bytes','sha256')}
        report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            tls_frame_predecessor_storage='sha256-bound-json-report',
            preserved_boot_observe_runtime_report=identity(output/'boot-observe-runtime/report.json'),
            tls_frame=part,tls_frame_report=identity(output/'tls-frame/report.json'),
            tls_provider_reports={name:identity(output/directory/'report.json') for name,directory in
                (('owner','tls-owner'),('snapshot','tls-snapshot'),('set','tls-set-terminal'))},
            tls_compiler_inputs=compiler_inputs,source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[row['path'] for row in rows],
            object_sha256=original['object_sha256']+[row['sha256'] for row in rows],
            base_native_object_count=97,new_native_object_count=6,linked_object_count=103,
            new_object_paths=[row['path'] for row in rows],new_object_sha256=[row['sha256'] for row in rows],
            tls_frame_added_object_count=6,tls_frame_existing_objects_unchanged=97,
            tls_frame_mixed_graph_object_count=5,tls_frame_independent_scalar_leaf_count=1,
            tls_frame_subgraph_native_prelink_gate_required=True,
            tls_frame_whole_runtime_prelink_gate_claimed=False,
            tls_set_syscall_owned_by_hia=True,tls_active_gs_sample_owned_by_hia=True,
            tls_user_snapshot_acceptance_owned_by_hia=True,
            tls_set_syscall_number=158,tls_set_options=[4097,4098],
            tls_get_options_not_integrated=[4099,4100],
            tls_context_bytes=1024,tls_actual_task_authority_required=True)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def read_preserved_runtime(built):
    assert built['tls_frame_predecessor_storage']=='sha256-bound-json-report'
    receipt=built['preserved_boot_observe_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'boot-observe-runtime/report.json').resolve()
    raw=path.read_bytes();assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==97
    return original

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=read_preserved_runtime(built);part=built['tls_frame']
    base.verify_build(original);verify_coordinator(part,original)
    assert identity(built['tls_frame_report']['path'])==built['tls_frame_report']
    assert json.loads(Path(built['tls_frame_report']['path']).read_bytes())==part
    expected_reports={name:identity(Path(built['output'])/directory/'report.json') for name,directory in
        (('owner','tls-owner'),('snapshot','tls-snapshot'),('set','tls-set-terminal'))}
    assert built['tls_provider_reports']==expected_reports
    owned=owner.verify(json.loads(Path(expected_reports['owner']['path']).read_bytes()))
    snapshot.verify(expected_reports['snapshot']['path']);terminal.verify(expected_reports['set']['path'])
    assert owned['compilers']['core']==original['compiler_identities']['core']
    assert owned['compilers']['disjoint']==original['compiler_identities']['disjoint']
    for row in built['tls_compiler_inputs'].values():assert identity(row['path'])==row
    assert built['tls_compiler_inputs']['active_gs']==part['active_gs']['compiler']
    assert {k:built['tls_compiler_inputs']['active_gs'][k] for k in ('bytes','sha256')}=={
        k:original['compiler_identities']['kernel'][k] for k in ('bytes','sha256')}
    sources={**original['source_inputs'],**component_sources(part),
        **{str(p):identity(p) for p in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    rows=[part['objects'][role] for role in ROLES]
    assert built['object_paths']==original['object_paths']+[row['path'] for row in rows]
    assert built['object_sha256']==original['object_sha256']+[row['sha256'] for row in rows]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==103
    assert built['exports']==EXPORTS
    assert built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['tls_frame_added_object_count'],built['tls_frame_existing_objects_unchanged'])==(6,97)
    assert (built['base_native_object_count'],built['new_native_object_count'])==(97,6)
    assert built['new_object_paths']==[row['path'] for row in rows]
    assert built['new_object_sha256']==[row['sha256'] for row in rows]
    assert built['tls_frame_mixed_graph_object_count']==5 and built['tls_frame_independent_scalar_leaf_count']==1
    assert built['tls_frame_subgraph_native_prelink_gate_required'] is True
    assert built['tls_frame_whole_runtime_prelink_gate_claimed'] is False
    for name in ('tls_set_syscall_owned_by_hia','tls_active_gs_sample_owned_by_hia',
        'tls_user_snapshot_acceptance_owned_by_hia','tls_actual_task_authority_required'):
        assert built[name] is True
    assert built['tls_set_syscall_number']==158 and built['tls_set_options']==[4097,4098]
    assert built['tls_get_options_not_integrated']==[4099,4100] and built['tls_context_bytes']==1024
    assert built['compiler_identities']==original['compiler_identities']
    assert built['toolchains']==original['toolchains']
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','base_native_object_count','new_native_object_count','new_object_paths','new_object_sha256'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built

def metadata_inventory(built):
    assert built['linked_object_count']==103
    original=read_preserved_runtime(built);old=base.metadata_inventory(original)
    assert built['object_paths'][:97]==original['object_paths']
    assert built['object_sha256'][:97]==original['object_sha256']
    assert old['kind']=='disk-init-stop-activation-paging-boot-observe-v1'
    return dict(kind=tls_binding.TLS_FRAME_KIND,object_paths=built['object_paths'],
        object_sha256=built['object_sha256'],callers=old['callers'],tls_frame=built['tls_frame'])

def linked_binding(built,linked,image,*,bootcall_inventory=None):
    verify_build(built)
    inventory=metadata_inventory(built) if bootcall_inventory is None else bootcall_inventory
    if bootcall_inventory is not None:
        if inventory['kind']==tls_binding.FIONBIO_KIND:
            expected_count=106
            assert set(inventory)=={'kind','object_paths','object_sha256','callers',
                'tls_frame','tls_get_copyout','nonblock','fionbio'}
        else:
            assert inventory['kind'] in (tls_binding.TLS_GET_KIND,tls_binding.NONBLOCK_KIND)
            expected_count=105 if inventory['kind']==tls_binding.NONBLOCK_KIND else 104
        assert len(inventory['object_paths'])==len(inventory['object_sha256'])==expected_count
        assert inventory['object_paths'][:103]==built['object_paths']
        assert inventory['object_sha256'][:103]==built['object_sha256']
        assert inventory['tls_frame']==built['tls_frame']
        assert inventory['callers']==metadata_inventory(built)['callers']
    previous=base.linked_binding(read_preserved_runtime(built),linked,image,bootcall_inventory=inventory)
    images=[];proofs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        proof=tls_binding.bind_inventory(final,inventory)
        assert len(proof['objects'])==6
        rows=proof['objects']
        assert [row['path'] for row in rows]==built['object_paths'][97:]
        assert [row['object_sha256'] for row in rows]==built['object_sha256'][97:]
        intervals=sorted((row['text_base'],row['text_base']+row['text_bytes']) for row in retained['native']+rows)
        assert len(intervals)==103 and all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        proofs.append(proof);images.append({**retained,'native':retained['native']+rows})
    assert proofs[0]==proofs[1] and all(len(i['native'])==103 for i in images)
    return dict(previous,images=images,base_native_object_count=97,new_native_object_count=6,total_native_object_count=103,
        tls_frame_existing_objects_unchanged=97,tls_frame_complete_added_native_text_bound=True,
        tls_frame_complete_added_metadata_bound=True,tls_frame_graph_native_text=proofs[0]['objects'],
        tls_frame_binding=proofs[0],tls_frame_mixed_graph_object_count=5,
        tls_frame_independent_scalar_leaf_count=1,tls_frame_whole_runtime_prelink_gate_claimed=False,
        tls_complete_metadata_inventory=proofs[0]['metadata_inventory'],
        bootcall_metadata_inventory=previous['bootcall_metadata_inventory'])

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
        sealing=dict(objects=103,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result

