# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the closed GS/SYSCALL coordinator to the exact 97-object prefix."""
from __future__ import annotations
import json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_import_prepare_runtime_build_support as base
import disk_init_syscall_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import author_disk_init_syscall_start_boot as boot_author
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT=component.SOURCE,component.ABI,component.EXPORT
PROFILE=component.PROFILE
EXPORTS={**base.EXPORTS,'syscall_start':EXPORT}
SCHEMA='heptakernel.disk-init-syscall-start-runtime-native-build.v1'


def own_source_paths():
    return {Path(__file__).resolve(),Path(boot_author.__file__).resolve(),
            boot_author.ORIGINAL,boot_author.TARGET}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==97
    component.verify(part)
    assert part['native_object_count']==1 and part['external_imports']==0
    assert part['binding']['contract']['profile']==PROFILE
    assert part['compiler']==original['compiler_identities']['kernel']
    assert part['compiler_qualification']==original['toolchains']['kernel']
    caller=part['caller']
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    assert len(original['object_paths'])==len(set(original['object_paths']))==97
    assert part['object_paths']==[caller['path']]
    assert part['object_sha256']==[caller['object_sha256']]
    assert part['stack']['required_reservation_bytes']<=65536
    boot_author.check()
    return part


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'import-prepare-runtime',args)
        assert original['linked_object_count']==97
        part=component.build(output/'syscall-start',kernel_compiler_dir=args.kernel_compiler_dir)
        verify_component(part,original)
        sources=dict(original['source_inputs'])
        for name,row in part['source_inputs'].items():
            assert name not in sources or sources[name]==row
            sources[name]=row
        for path in own_source_paths():
            name=str(path);row=identity(path)
            assert name not in sources or sources[name]==row
            sources[name]=row
        caller=part['caller'];report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            syscall_start_predecessor_storage='sha256-bound-json-report',
            preserved_import_prepare_runtime_report=identity(output/'import-prepare-runtime/report.json'),
            syscall_start=part,syscall_start_report=identity(output/'syscall-start/report.json'),
            source_inputs=sources,exports=EXPORTS,
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=97,new_native_object_count=1,linked_object_count=98,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'],
            syscall_start_added_object_count=1,syscall_start_existing_objects_unchanged=97,
            syscall_start_coordination_owned_by_hia=True,assembly_direct_gs_setup_calls=0,
            assembly_syscall_setup_arguments=False,syscall_start_compiler_profile=PROFILE,
            syscall_start_closed_kernel_object=True,syscall_start_external_provider_count=0,
            syscall_start_ordinary_graphs_unchanged=True,
            syscall_start_bootcall_metadata_unchanged=True,syscall_start_bootcall_metadata_bytes=2656,
            syscall_start_bootcall_metadata_blocks=3,syscall_start_mixed_native_prelink_gate_claimed=False)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def read_preserved_runtime(built):
    assert built['syscall_start_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_import_prepare_runtime_native' not in built
    receipt=built['preserved_import_prepare_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'import-prepare-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==97
    return original


def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_syscall_start_runtime_build_support', built);part=built['syscall_start']
    _v2.verify_child('disk_init_import_prepare_runtime_build_support', original);verify_component(part,original)
    receipt=built['syscall_start_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'syscall-start/report.json').resolve()
    assert Path(part['output']).resolve()==path.parent
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw)) and json.loads(raw)==part
    sources={**original['source_inputs'],**part['source_inputs'],
        **{str(path):identity(path) for path in own_source_paths()}}
    assert built['source_inputs']==sources
    for name,row in sources.items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=part['caller']
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==98
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['base_native_object_count'],built['new_native_object_count'])==(97,1)
    assert (built['syscall_start_existing_objects_unchanged'],built['syscall_start_added_object_count'])==(97,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['syscall_start_compiler_profile']==PROFILE
    assert built['compiler_identities']==original['compiler_identities'] and built['toolchains']==original['toolchains']
    for key in ('syscall_start_coordination_owned_by_hia','syscall_start_closed_kernel_object',
            'syscall_start_ordinary_graphs_unchanged','syscall_start_bootcall_metadata_unchanged'):
        assert built[key] is True
    for key in ('assembly_syscall_setup_arguments','syscall_start_mixed_native_prelink_gate_claimed'):
        assert built[key] is False
    assert built['assembly_direct_gs_setup_calls']==0 and built['syscall_start_external_provider_count']==0
    assert (built['syscall_start_bootcall_metadata_blocks'],built['syscall_start_bootcall_metadata_bytes'])==(3,2656)
    previous=base.bootcall_inputs(original);inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==98 and inputs['callers']==previous['callers']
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


def syscall_start_text_binding(built,final):
    row=built['syscall_start']['caller'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256']
    parsed=component.object_shape(raw,EXPORT);section=parsed['sections']['.text']
    before=parsed['symbols'][EXPORT];after=final['symbols'][EXPORT]
    assert (after['info'],after['other'],after['size'])==(before['info'],before['other'],before['size'])
    assert after['section']==final['sections']['.text']['index']
    address=after['value']-before['value']
    assert disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(path=row['path'],object_sha256=row['object_sha256'],text_base=address,
        text_bytes=section['size'],original_text_sha256=sha(section['data']),
        loaded_text_sha256=sha(section['data']),exports={EXPORT:after['value']},relocations=[])


def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_syscall_start_runtime_build_support', built);inputs=bootcall_inputs(built)
    previous=_v2.bind_child('disk_init_import_prepare_runtime_build_support', _v2.predecessor('disk_init_syscall_start_runtime_build_support', built),linked,image)
    images=[];rows=[];aggregates=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==97
        row=syscall_start_text_binding(built,final);aggregate=bootcall.bind_image(inputs,final)
        prior=previous['bootcall_aggregate']
        assert set(aggregate)==set(prior)
        assert all(aggregate[key]==prior[key] for key in prior
                   if key not in ('object_inventory_count','input_sha256'))
        assert prior['object_inventory_count']==97 and aggregate['input_sha256']!=prior['input_sha256']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(98,3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        rows.append(row);aggregates.append(aggregate)
        images.append({**retained,'native':retained['native']+[row]})
    assert [image['bits'] for image in images]==[64,32]
    assert rows[0]==rows[1] and aggregates[0]==aggregates[1] and all(len(image['native'])==98 for image in images)
    return dict(previous,images=images,base_native_object_count=97,new_native_object_count=1,total_native_object_count=98,
        syscall_start_existing_objects_unchanged=97,syscall_start_complete_added_native_text_bound=True,
        syscall_start_native_text=rows[0],syscall_start_binding=built['syscall_start']['binding'],
        syscall_start_closed_kernel_object=True,syscall_start_external_provider_count=0,
        syscall_start_ordinary_graphs_unchanged=True,syscall_start_bootcall_metadata_unchanged=True,
        syscall_start_mixed_native_prelink_gate_claimed=False,bootcall_aggregate=aggregates[0])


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
        sealing=dict(objects=98,object_sha256=objects['sha256'],seals=objects['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,linker=linker_id,
        sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result);return result
