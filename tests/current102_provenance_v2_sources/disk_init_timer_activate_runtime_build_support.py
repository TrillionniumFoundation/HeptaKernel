# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append timer activation to the authenticated 98-object runtime prefix.

Only the released timercall coordinator enters the final object inventory.
The separately compiled component terminal proves producer identity; the final
call resolves to the original timer provider already present in the prefix.
"""
from __future__ import annotations
import json
import sys
import time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_syscall_start_runtime_build_support as base
import disk_init_timer_activate_build_support as component
import disk_init_timercall_runtime_binding as timercall
import disk_init_bootcall_runtime_binding as bootcall
import author_disk_init_timer_activate_boot as boot_author
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk,unified=base._run,base.disk,base.unified
frame_owner,STACK_SOURCE=base.frame_owner,base.STACK_SOURCE
native_metadata_offset=base.native_metadata_offset
SOURCE,ABI,EXPORT,TIMER=component.SOURCE,component.ABI,component.EXPORT,component.TIMER
PROFILE=component.contract.PROFILE
EXPORTS={**base.EXPORTS,'timer_activate':EXPORT}
SCHEMA='heptakernel.disk-init-timer-activate-runtime-native-build.v1'


def own_source_paths():
    return {Path(__file__).resolve(),Path(boot_author.__file__).resolve(),
            boot_author.ORIGINAL,boot_author.TARGET,*timercall.source_paths()}


def source_paths():
    return sorted(set(base.source_paths())|set(component.source_paths())|own_source_paths())


def original_provider(original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==98
    row=original['timer']['standalone']['timer_start']
    assert row['export']==TIMER and row['compiler_profile']=='kernel'
    assert row['original_source_relative']=='src/disk_init_timer_start.hepta'
    assert row['original_source']==identity(component.terminal_source(TIMER))
    assert row['source_body_unchanged'] is True
    assert row['compiler']==original['compiler_identities']['kernel']
    assert original['object_paths'].count(row['path'])==1
    index=original['object_paths'].index(row['path'])
    assert 0<=index<98 and original['object_sha256'][index]==row['object_sha256']
    return row


def verify_component(part,original):
    assert original['schema']==base.SCHEMA and original['linked_object_count']==98
    component.verify(part)
    assert part['binding']['contract']['profile']==PROFILE
    assert (part['new_native_object_count'],part['component_native_object_count'],
            part['original_terminal_count'])==(1,2,1)
    assert part['compilers']['kernel']==original['compiler_identities']['kernel']
    assert part['compiler_qualifications']['kernel']==original['toolchains']['kernel']
    assert 'timercall' not in original['compiler_identities']
    assert 'timercall' not in original['toolchains']
    assert all(part['tools'][name]==original['tools'][name] for name in ('ld','nm','objcopy'))
    provider=original_provider(original);terminal=part['terminals'][TIMER]
    # Complete producer bytes, including symbols and non-text sections, must
    # agree. These report rows intentionally have different source-copy paths.
    raw=Path(provider['path']).read_bytes()
    assert raw==Path(terminal['path']).read_bytes()
    assert sha(raw)==provider['object_sha256']==terminal['object_sha256']
    assert Path(provider['native']['path']).read_bytes()==Path(terminal['native']['path']).read_bytes()
    # Each observer authenticates its own adaptation receipt; complete raw and
    # renamed producer bytes above provide the cross-observer identity bridge.
    assert terminal['source']==provider['original_source']
    assert terminal['compiler']==provider['compiler']
    caller=part['caller']
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    assert len(original['object_paths'])==len(set(original['object_paths']))==98
    assert '.hia.babi' not in object_elf(Path(caller['path']).read_bytes())['sections']
    boot_author.check()
    return part


def component_sources(part):
    result={}
    for relative,row in part['source_inputs'].items():
        path=(ROOT/relative).resolve()
        assert not Path(relative).is_absolute() and path.is_relative_to(ROOT)
        assert relative==str(path.relative_to(ROOT))
        assert row==identity(path)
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


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'syscall-start-runtime',args)
        assert original['linked_object_count']==98
        part=component.build(output/'timer-activate',
            timercall_compiler_dir=args.timercall_compiler_dir,
            kernel_compiler_dir=args.kernel_compiler_dir)
        verify_component(part,original)
        caller=part['caller'];sources=merged_sources(original,part);report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            timer_activate_predecessor_storage='sha256-bound-json-report',
            preserved_syscall_start_runtime_report=identity(output/'syscall-start-runtime/report.json'),
            timer_activate=part,timer_activate_report=identity(output/'timer-activate/report.json'),
            source_inputs=sources,exports=EXPORTS,
            compiler_identities={**original['compiler_identities'],'timercall':part['compilers']['timercall']},
            toolchains={**original['toolchains'],'timercall':part['compiler_qualifications']['timercall']},
            object_paths=original['object_paths']+[caller['path']],
            object_sha256=original['object_sha256']+[caller['object_sha256']],
            base_native_object_count=98,new_native_object_count=1,linked_object_count=99,
            new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'],
            timer_activate_added_object_count=1,timer_activate_existing_objects_unchanged=98,
            timer_activation_coordination_owned_by_hia=True,
            assembly_direct_timer_start_calls=0,assembly_timer_activation_publications=False,
            timer_activate_compiler_profile=PROFILE,
            timer_activate_existing_provider_count=1,
            timer_activate_independent_terminal_compiled_for_identity_only=True,
            timer_activate_original_provider_linked_once=True,
            timer_activate_ordinary_graphs_unchanged=True,
            timer_activate_bootcall_metadata_unchanged=True,
            timer_activate_bootcall_metadata_bytes=2656,timer_activate_bootcall_metadata_blocks=3,
            timer_activate_timercall_metadata_bytes=672,
            timer_activate_mixed_native_prelink_gate_claimed=False)
        write_json(output/'timercall-inputs.json',timercall_inputs(report))
        report['timercall_runtime_inputs_file']=identity(output/'timercall-inputs.json')
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def read_preserved_runtime(built):
    assert built['timer_activate_predecessor_storage']=='sha256-bound-json-report'
    assert 'preserved_syscall_start_runtime_native' not in built
    receipt=built['preserved_syscall_start_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'syscall-start-runtime/report.json').resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    original=json.loads(raw)
    assert original['schema']==base.SCHEMA and original['status']=='COMPILED'
    assert Path(original['output']).resolve()==path.parent
    assert len(original['object_paths'])==len(original['object_sha256'])==original['linked_object_count']==98
    return original


def bootcall_inputs(built):
    previous=base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'],built['object_sha256'],previous['callers'])


def timercall_inputs(built):
    original=read_preserved_runtime(built)
    return timercall.make_inputs(built['object_paths'],built['object_sha256'],
        built['timer_activate']['caller'],original_provider(original))


def verify_build(built, *, _v2):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original=_v2.predecessor('disk_init_timer_activate_runtime_build_support', built);part=built['timer_activate']
    _v2.verify_child('disk_init_syscall_start_runtime_build_support', original);verify_component(part,original)
    receipt=built['timer_activate_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'timer-activate/report.json').resolve()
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
    assert built['object_paths']==original['object_paths']+[caller['path']]
    assert built['object_sha256']==original['object_sha256']+[caller['object_sha256']]
    assert len(built['object_paths'])==len(set(built['object_paths']))==built['linked_object_count']==99
    assert part['terminals'][TIMER]['path'] not in built['object_paths']
    assert built['object_paths'].count(provider['path'])==1
    assert built['exports']==EXPORTS and built['ordinary_graph_sizes']==original['ordinary_graph_sizes']
    assert (built['base_native_object_count'],built['new_native_object_count'])==(98,1)
    assert (built['timer_activate_existing_objects_unchanged'],built['timer_activate_added_object_count'])==(98,1)
    assert built['new_object_paths']==[caller['path']] and built['new_object_sha256']==[caller['object_sha256']]
    assert built['timer_activate_compiler_profile']==PROFILE
    assert built['compiler_identities']=={**original['compiler_identities'],'timercall':part['compilers']['timercall']}
    assert built['toolchains']=={**original['toolchains'],'timercall':part['compiler_qualifications']['timercall']}
    for key in ('timer_activation_coordination_owned_by_hia',
            'timer_activate_independent_terminal_compiled_for_identity_only',
            'timer_activate_original_provider_linked_once','timer_activate_ordinary_graphs_unchanged',
            'timer_activate_bootcall_metadata_unchanged'):
        assert built[key] is True
    assert built['assembly_timer_activation_publications'] is False
    assert built['timer_activate_mixed_native_prelink_gate_claimed'] is False
    assert built['assembly_direct_timer_start_calls']==0 and built['timer_activate_existing_provider_count']==1
    assert (built['timer_activate_bootcall_metadata_blocks'],built['timer_activate_bootcall_metadata_bytes'])==(3,2656)
    assert built['timer_activate_timercall_metadata_bytes']==672
    previous=base.bootcall_inputs(original)
    inputs=bootcall.require_extension(previous,bootcall_inputs(built))
    assert len(inputs['object_paths'])==99 and inputs['callers']==previous['callers']
    assert [row['path'] for row in inputs['callers']]==built['object_paths'][91:94]
    timer_inputs=timercall_inputs(built);timercall.validate_inputs(timer_inputs)
    receipt=built['timercall_runtime_inputs_file'];path=Path(receipt['path']).resolve()
    assert path==(Path(built['output'])/'timercall-inputs.json').resolve()
    assert receipt==identity(path) and json.loads(path.read_bytes())==timer_inputs
    replaced={'schema','output','source_inputs','exports','object_paths','object_sha256',
        'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
        'new_object_paths','new_object_sha256','compiler_identities','toolchains'}
    for name,value in original.items():
        if name not in replaced:assert built[name]==value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    return built


def linked_binding(built,linked,image, *, _v2):
    _v2.require_qualified('disk_init_timer_activate_runtime_build_support', built)
    previous=_v2.bind_child('disk_init_syscall_start_runtime_build_support', _v2.predecessor('disk_init_timer_activate_runtime_build_support', built),linked,image)
    boot_inputs=bootcall_inputs(built);timer_inputs=timercall_inputs(built)
    images=[];rows=[];aggregates=[];timer_proofs=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        assert len(retained['native'])==98
        timer_proof=timercall.bind_image(timer_inputs,final)
        row=timercall.caller_binding(timer_proof)
        bound_provider=timercall.provider_binding(timer_proof)
        originals=[old for old in retained['native'] if old['path']==bound_provider['path']]
        assert len(originals)==1
        assert {key:originals[0][key] for key in timercall.NATIVE_FIELDS}==bound_provider
        aggregate=bootcall.bind_image(boot_inputs,final);prior=previous['bootcall_aggregate']
        assert set(aggregate)==set(prior)
        assert all(aggregate[key]==prior[key] for key in prior
                   if key not in ('object_inventory_count','input_sha256'))
        assert prior['object_inventory_count']==98 and aggregate['input_sha256']!=prior['input_sha256']
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(99,3,2656,8,5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
        for old in retained['native']:
            assert row['text_base']+row['text_bytes']<=old['text_base'] or old['text_base']+old['text_bytes']<=row['text_base']
        rows.append(row);aggregates.append(aggregate);timer_proofs.append(timer_proof)
        images.append({**retained,'native':retained['native']+[row]})
    assert [item['bits'] for item in images]==[64,32]
    assert [item['validated_image_bits'] for item in timer_proofs]==[64,32]
    normalized=[{key:value for key,value in proof.items() if key!='validated_image_bits'}
                for proof in timer_proofs]
    assert normalized[0]==normalized[1]
    assert rows[0]==rows[1] and aggregates[0]==aggregates[1] and all(len(item['native'])==99 for item in images)
    return dict(previous,images=images,base_native_object_count=98,new_native_object_count=1,total_native_object_count=99,
        timer_activate_existing_objects_unchanged=98,timer_activate_complete_added_native_text_bound=True,
        timer_activate_native_text=rows[0],timer_activate_binding=built['timer_activate']['binding'],
        timer_activate_existing_provider_count=1,timer_activate_original_provider_linked_once=True,
        timer_activate_ordinary_graphs_unchanged=True,timer_activate_bootcall_metadata_unchanged=True,
        timer_activate_mixed_native_prelink_gate_claimed=False,bootcall_aggregate=aggregates[0],
        timercall_aggregate=normalized[0],timercall_images=timer_proofs)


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
