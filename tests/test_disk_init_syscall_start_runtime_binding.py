#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind GS/SYSCALL startup custody, transport and complete loaded native bytes.

Changed ELF payloads are unexecuted static controls. This campaign does not
claim guest execution or full Linux acceptance.
"""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as timer_owner
import disk_init_syscall_start_runtime_build_support as owner
import disk_init_syscall_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
REMOVED_LABELS=('gs_arguments_site','gs_call_site','gs_call_return','setup_call_site','setup_call_return')


def reject(name,action,controls,**evidence):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,
            exception=type(error).__name__,**evidence))
    else:raise AssertionError(('changed syscall-start binding accepted',name))


def custody_controls(layer,output):
    controls=[];key='preserved_import_prepare_runtime_report'
    previous=owner.read_preserved_runtime(layer)
    changed=dict(layer);changed.pop(key)
    reject('custody-missing-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (('digest','sha256','0'*64),('size','bytes',layer[key]['bytes']+1),
            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        reject('custody-predecessor-'+name,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['syscall_start_predecessor_storage']='unbound-copy'
    reject('custody-predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['preserved_import_prepare_runtime_native']={}
    reject('custody-embedded-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    cases=(('schema','schema',owner.SCHEMA),('status','status','FAIL'),
        ('output','output',str(output/'wrong-predecessor-output')),
        ('count','linked_object_count',98),('paths','object_paths',previous['object_paths'][:-1]),
        ('digests','object_sha256',previous['object_sha256'][:-1]))
    for name,field,value in cases:
        directory=output/('custody-authenticated-'+name)
        target=directory/'import-prepare-runtime/report.json'
        target.parent.mkdir(parents=True,exist_ok=False)
        altered=dict(previous,output=str(target.parent));altered[field]=value
        target.write_text(json.dumps(altered,indent=2,sort_keys=True)+'\n')
        changed=dict(layer,output=str(directory));changed[key]=owner.identity(target)
        reject('custody-authenticated-'+name,lambda:owner.read_preserved_runtime(changed),controls,
            changed_predecessor=changed[key])
    assert len(controls)==12
    return controls


def transport_controls(paths,symbols,output):
    controls=[]
    chunks=(('arguments',symbols['syscall_start_arguments_site'],35),
        ('call',symbols['syscall_start_call_site'],5),('guard',symbols['syscall_start_call_return'],9))
    scratch=output/'unexecuted-transport-control.elf';assert not scratch.exists()
    try:
        for index,path in enumerate(paths):
            original=path.read_bytes();parsed=runtime.elf(original);text=parsed['sections']['.text']
            for name,address,size in chunks:
                for byte in range(size):
                    offset=text['offset']+address+byte-text['address']
                    assert text['offset']<=offset<text['offset']+text['size']
                    changed=bytearray(original);changed[offset]^=1;scratch.write_bytes(changed)
                    pair=list(paths);pair[index]=scratch
                    reject(f'transport-{parsed["bits"]}-{name}-byte-{byte}',
                        lambda:runtime.syscall_start_binding(*pair,symbols),controls,
                        image_bits=parsed['bits'],file_offset=offset,original_byte=original[offset],
                        changed_byte=changed[offset],changed_image_sha256=owner.sha(changed))
    finally:
        if scratch.exists():scratch.unlink()
    names=('syscall_start_arguments_site','syscall_start_call_site','syscall_start_call_return',
        'syscall_start_guard_return','gs_descriptor','syscall_callback','syscall_top','gdt',
        'native_syscall_capture','fatal_status',owner.EXPORT,'user_context_guard_return','timer_activate_arguments_site')
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('transport-symbol-'+name,lambda:runtime.syscall_start_binding(*paths,changed),controls)
    for name in REMOVED_LABELS:
        assert name not in symbols
        changed=dict(symbols);changed[name]=symbols['syscall_start_arguments_site']
        reject('transport-removed-label-'+name,lambda:runtime.syscall_start_binding(*paths,changed),controls)
    assert len(controls)==2*(35+5+9)+13+5==116 and not scratch.exists()
    return controls


def native_controls(layer,paths,inputs):
    controls=[];retained=layer['syscall_start']['retained_machine_bodies']
    assert set(retained)=={'gs','setup'}
    for path in paths:
        original=path.read_bytes();parsed=runtime.elf(original)
        row=owner.syscall_start_text_binding(layer,parsed)
        text=parsed['sections']['.text'];metadata=parsed['sections']['.hia.babi']
        bootcall.bind_image(inputs,parsed)
        positions=[('first',0),('last',row['text_bytes']-1)]
        for name in ('gs','setup'):
            body=retained[name];start=body['coordinator_offset']
            assert body['exact_all_internal_function_bytes'] is True and body['bytes']>0
            positions.extend(((name+'-first',start),(name+'-last',start+body['bytes']-1)))
        positions.append(('public-adapter',row['exports'][owner.EXPORT]-row['text_base']))
        assert len(positions)==len({offset for _,offset in positions})==7
        for name,relative in positions:
            assert 0<=relative<row['text_bytes']
            offset=text['offset']+row['text_base']+relative-text['address']
            changed=bytearray(original);changed[offset]^=1
            reject(f'native-{parsed["bits"]}-text-{name}',
                lambda:owner.syscall_start_text_binding(layer,runtime.elf(bytes(changed))),controls,
                file_offset=offset,changed_image_sha256=owner.sha(changed))
        assert metadata['size']==2656
        for relative in (0,671,672,1663,1664,2655):
            offset=metadata['offset']+relative;changed=bytearray(original);changed[offset]^=1
            reject(f'native-{parsed["bits"]}-metadata-byte-{relative}',
                lambda:bootcall.bind_image(inputs,runtime.elf(bytes(changed))),controls,
                file_offset=offset,changed_image_sha256=owner.sha(changed))
        for field in ('info','other','size','section','value'):
            changed=copy.deepcopy(parsed);changed['symbols'][owner.EXPORT][field]+=1
            reject(f'native-{parsed["bits"]}-export-{field}',
                lambda:owner.syscall_start_text_binding(layer,changed),controls)
    assert len(controls)==2*(7+6+5)==36
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-syscall-start-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),checker=owner.identity(__file__),
        native_executions=0,guest_executions=0,changed_image_executions=0,
        privileged_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);current=built['native']
        runtime_count={loader_owner.SCHEMA:100,dispatch_owner.SCHEMA:101}[built['native']['schema']]
        assert built['native_linked_object_count']==built['native']['linked_object_count']==runtime_count
        loader=current
        if current['schema']==dispatch_owner.SCHEMA:
            assert current['linked_object_count']==101
            loader=dispatch_owner.read_preserved_runtime(current)
        assert loader['schema']==loader_owner.SCHEMA and loader['linked_object_count']==100
        timer_activate=loader_owner.read_preserved_runtime(loader)
        assert timer_activate['schema']==timer_owner.SCHEMA and timer_activate['linked_object_count']==99
        layer=timer_owner.read_preserved_runtime(timer_activate)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==98
        previous=owner.read_preserved_runtime(layer);part=layer['syscall_start']
        assert previous['schema']==owner.base.SCHEMA and previous['linked_object_count']==97
        component.verify(part)
        assert layer['object_paths']==previous['object_paths']+[part['caller']['path']]
        assert layer['object_sha256']==previous['object_sha256']+[part['caller']['object_sha256']]
        assert len(layer['object_paths'])==len(set(layer['object_paths']))==98
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        assert layer['compiler_identities']==previous['compiler_identities']
        assert layer['toolchains']==previous['toolchains']
        assert part['compiler']==previous['compiler_identities']['kernel']
        assert part['compiler_qualification']==previous['toolchains']['kernel']
        for field in ('compilers','compiler_qualifications'):
            assert layer['timer'][field]==previous['timer'][field]
        assert set(layer['timer']['compilers'])=={'kernel','irq'}
        assert len(layer['compiler_identities'])==11
        assert layer['timer']['compilers']['kernel']==layer['compiler_identities']['kernel']
        assert layer['timer']['compiler_qualifications']['kernel']==layer['toolchains']['kernel']
        for identity in [*layer['compiler_identities'].values(),layer['timer']['compilers']['irq']]:
            assert owner.identity(identity['path'])==identity
        contract=part['binding']['contract']
        assert contract['status_bits']==64 and contract['provider_order']==['gs','setup']
        assert contract['gs_nonzero_returns_before_setup'] is True
        assert contract['profile']==owner.PROFILE and contract['parameters']==[
            'descriptor:u64','callback:u64','stack:u64','gdt:u64','capture:u64']
        assert part['native_object_count']==1 and part['external_imports']==0
        retained=part['retained_machine_bodies']
        assert set(retained)=={'gs','setup'}
        assert all(row['exact_all_internal_function_bytes'] is True for row in retained.values())
        assert retained==component.retained_machine_bodies(part['caller'],part['predecessors'])
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        symbols=built['physical_binding']['symbols']
        transport=runtime.syscall_start_binding(*paths,symbols)
        assert transport==built['native_syscall_start_binding']
        assert transport['native_export']==owner.EXPORT and transport['status_bits']==64
        expected_names=['gs_descriptor','syscall_callback','syscall_top','gdt','native_syscall_capture']
        assert transport['argument_names']==expected_names
        assert transport['argument_values']==[symbols[name] for name in expected_names]
        assert len(transport['argument_values'])==5
        for field,size in (('argument_bytes_hex',35),('call_bytes_hex',5),('status_guard_bytes_hex',9)):
            assert len(bytes.fromhex(transport[field]))==size
        for name in ('gs_before_setup_owned_by_hia','setup_arguments_owned_by_hia',
                'original_provider_bodies_retained','one_coordinator_call_site',
                'continuation_only_after_full64_success','context_success_immediately_before_arguments',
                'timer_immediately_after_success'):
            assert transport[name] is True,name
        assert transport['assembly_direct_provider_calls']==0
        assert built['syscall_start_coordination_owned_by_hia'] is True
        assert built['assembly_direct_gs_setup_calls']==0 and built['assembly_syscall_setup_arguments'] is False
        assert built['syscall_start_compiler_profile']==owner.PROFILE
        calls=built['native_call_binding']
        assert len(calls)==25 and calls['syscall_start']['target_symbol']==owner.EXPORT
        assert not {'gs','setup'} & set(calls)
        assert not {'native_vfs_syscall_gs','native_syscall_setup'} & {
            row['target_symbol'] for row in calls.values()}
        context=built['native_boot_policy_binding']['user_context']
        assert context['syscall_start_arguments_reloaded_bytes_hex']==transport['argument_bytes_hex']
        assert 'gs_arguments_reloaded_bytes_hex' not in context
        assert symbols['user_context_guard_return']==symbols['syscall_start_arguments_site']
        assert symbols['syscall_start_arguments_site']+35==symbols['syscall_start_call_site']
        assert symbols['syscall_start_call_site']+5==symbols['syscall_start_call_return']
        assert symbols['syscall_start_call_return']+9==symbols['syscall_start_guard_return']==symbols['timer_activate_arguments_site']
        old_inputs=owner.base.bootcall_inputs(previous);layer_inputs=owner.bootcall_inputs(layer)
        inputs=(dispatch_owner if current['schema']==dispatch_owner.SCHEMA else loader_owner).bootcall_inputs(current)
        bootcall.require_extension(old_inputs,layer_inputs)
        bootcall.require_extension(layer_inputs,inputs)
        assert len(old_inputs['object_paths'])==97 and len(layer_inputs['object_paths'])==98 and len(inputs['object_paths'])==runtime_count
        assert inputs['callers']==old_inputs['callers']
        rows=[];aggregates=[];checks=[]
        for path in paths:
            parsed=runtime.elf(path.read_bytes())
            assert not set(REMOVED_LABELS) & set(parsed['symbols'])
            row=owner.syscall_start_text_binding(layer,parsed)
            aggregate=bootcall.bind_image(inputs,parsed)
            assert row['relocations']==[] and row['original_text_sha256']==row['loaded_text_sha256']
            assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],
                aggregate['metadata_bytes'],aggregate['metadata_records'],aggregate['external_call_sites'])==(runtime_count,3,2656,8,5)
            assert [entry['object_index'] for entry in aggregate['metadata_blocks']]==[91,92,93]
            rows.append(row);aggregates.append(aggregate)
            checks.append(dict(image=owner.identity(path),bits=parsed['bits'],
                complete_added_text_bound=True,complete_metadata_bound=True,executed=False))
        assert [check['bits'] for check in checks]==[64,32]
        assert rows[0]==rows[1] and aggregates[0]==aggregates[1]
        executable=built['executable']['executable_binding']
        assert (executable['base_native_object_count'],executable['new_native_object_count'],
            executable['total_native_object_count'])==(runtime_count-1,1,runtime_count)
        assert executable['syscall_start_native_text']==rows[0]
        assert executable['syscall_start_binding']==part['binding']
        assert executable['syscall_start_existing_objects_unchanged']==97
        assert executable['syscall_start_complete_added_native_text_bound'] is True
        assert executable['bootcall_aggregate']==aggregates[0]
        assert all(len(image['native'])==runtime_count and image['native'][97]==rows[0] for image in executable['images'])
        stack=built['boot_stack_proof']
        assert not stack['candidate_only']
        assert stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        groups=dict(custody=custody_controls(layer,output),
            transport=transport_controls(paths,symbols,output),native=native_controls(layer,paths,inputs))
        controls=[row for group in groups.values() for row in group]
        assert {name:len(group) for name,group in groups.items()}==dict(custody=12,transport=116,native=36)
        assert len(controls)==len({row['name'] for row in controls})==164
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert owner.identity(runtime_report)==report['runtime_report']
        assert owner.identity(__file__)==report['checker']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        assert not (output/'unexecuted-transport-control.elf').exists()
        report.update(status='PASS',native_object_count=98,current_runtime_native_object_count=runtime_count,
            preserved_predecessor_objects=97,assembly_call_sites=25,
            native_report=layer['syscall_start_report'],
            preserved_predecessor_report=layer['preserved_import_prepare_runtime_report'],
            rejected_controls=len(controls),controls=controls,
            control_groups={name:len(group) for name,group in groups.items()},
            changed_image_payloads=124,transport_image_payloads=98,
            in_memory_native_image_payloads=26,changed_image_files_retained=0,
            image_consistency_checks=len(checks),image_checks=checks,transport=transport,
            native_text=rows[0],bootcall_aggregate=aggregates[0],retained_machine_bodies=retained,
            new_closed_ordinary_graphs=0,external_provider_count=0,
            aggregate_bootcall_metadata_bound=True,bootcall_metadata_blocks=3,bootcall_metadata_bytes=2656,
            gs_then_setup_owned_by_hia=True,full64_gs_refusal_returns_before_setup=True,
            assembly_direct_provider_calls=0,original_97_objects_preserved=True,
            all_twelve_compiler_identities_preserved=True,compiler_profile_count=12,
            original_images_objects_and_sources_preserved=True,
            boot_stack={name:stack[name] for name in ('maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')})
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report,args.output)
    print(json.dumps({name:report[name] for name in ('status','native_object_count',
        'preserved_predecessor_objects','assembly_call_sites','rejected_controls','image_consistency_checks')}))


if __name__=='__main__':main()
