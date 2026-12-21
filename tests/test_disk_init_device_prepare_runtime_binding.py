#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify device-preparation custody, ordinary contracts and static image consistency."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as timer_owner
import disk_init_syscall_start_runtime_build_support as syscall_owner
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as owner
import disk_init_device_prepare_build_support as component
import disk_init_bootcall_runtime_binding as bootcall


def device_prepare_layer(current):
    if current['schema']==owner.SCHEMA:return current
    if current['schema']==dispatch_owner.SCHEMA:
        assert current['linked_object_count']==101
        current=dispatch_owner.read_preserved_runtime(current)
        assert current['schema']==loader_owner.SCHEMA and current['linked_object_count']==100
    if current['schema']==loader_owner.SCHEMA:
        assert current['linked_object_count']==100
        current=loader_owner.read_preserved_runtime(current)
    if current['schema']==timer_owner.SCHEMA:
        assert current['linked_object_count']==99
        current=timer_owner.read_preserved_runtime(current)
    if current['schema']==syscall_owner.SCHEMA:
        assert current['linked_object_count']==98
        current=syscall_owner.read_preserved_runtime(current)
    assert current['schema']==importing.SCHEMA and current['linked_object_count']==97
    layer=importing.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==96
    return layer


def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,exception=type(error).__name__))
    else:raise AssertionError(('invalid ordinary contract accepted',name))


def custody_controls(layer,output):
    controls=[];key='preserved_descriptor_start_runtime_report'
    changed=dict(layer);changed.pop(key)
    reject('missing-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (('digest','sha256','0'*64),('size','bytes',layer[key]['bytes']+1),
            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        reject('predecessor-'+name,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['device_prepare_predecessor_storage']='unbound-copy'
    reject('predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['preserved_descriptor_start_runtime_native']={}
    reject('embedded-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    assert len(controls)==6
    return controls


def physical_contract_controls(physical):
    symbols=physical['symbols'];loads=physical['allocated_load_segments']
    roots=physical['resident_roots'];reservations=physical['ownership_reservations']
    controls=[]
    def check(s=symbols,p=loads,r=roots,q=reservations):
        return runtime.device_prepare_physical_views(s,p,r,q)
    check()
    for name in ('CTX','runtime_state','exec_fetch_context_end'):
        changed=dict(symbols);changed[name]+=8
        reject('contract-symbol-'+name,lambda:check(s=changed),controls)
    missing=[row for row in reservations if row['name']!='device-context']
    reject('missing-external-reservation',lambda:check(q=missing),controls)
    changed=copy.deepcopy(reservations)
    next(row for row in changed if row['name']=='device-context')['start']+=4096
    reject('changed-external-reservation',lambda:check(q=changed),controls)
    changed=copy.deepcopy(reservations)
    changed.append(dict(next(row for row in reservations if row['name']=='device-context')))
    reject('duplicate-external-reservation',lambda:check(q=changed),controls)
    changed=copy.deepcopy(roots)
    changed.append(dict(name='false-device-elf-root',start=0x5f0000,end=0x5f0100,bytes=256,kind='mutable'))
    reject('external-device-as-elf-root',lambda:check(r=changed),controls)
    for label,field,value in (('kind','kind','readonly'),('size','bytes',520)):
        changed=copy.deepcopy(roots)
        next(row for row in changed if row['name']=='exec_fetch_context')[field]=value
        reject('runtime-root-'+label,lambda:check(r=changed),controls)
    changed=copy.deepcopy(loads)
    for row in changed:
        if row['flags']==6:row['flags']=4
    reject('runtime-load-not-writable',lambda:check(p=changed),controls)
    changed=copy.deepcopy(loads)
    changed.append(dict(physical=0x5f0000,memory_bytes=256,file_bytes=0,flags=6))
    reject('external-device-as-elf-load',lambda:check(p=changed),controls)
    changed=dict(symbols);changed['boot_stack']=0x5f0000;changed['boot_top']=0x600000
    reject('device-stack-overlap',lambda:check(s=changed),controls)
    assert len(controls)==12
    return controls


def image_consistency(layer,paths,inputs):
    rows=[];aggregates=[];checks=[]
    for path in paths:
        image=runtime.elf(Path(path).read_bytes())
        row=owner.device_prepare_text_binding(layer,image)
        aggregate=bootcall.bind_image(inputs,image)
        assert row['relocations']==[]
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(len(inputs['object_paths']),3,2656,8,5)
        rows.append(row);aggregates.append(aggregate)
        checks.append(dict(image=owner.identity(path),bits=image['bits'],
            complete_added_text_bound=True,complete_metadata_bound=True,executed=False))
    assert [row['bits'] for row in checks]==[64,32]
    assert rows[0]==rows[1] and aggregates[0]==aggregates[1]
    return rows[0],aggregates[0],checks


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-device-prepare-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,changed_images_created=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=device_prepare_layer(built['native']);part=layer['device_prepare']
        runtime_count={loader_owner.SCHEMA:100,dispatch_owner.SCHEMA:101}[built['native']['schema']]
        assert built['native_linked_object_count']==built['native']['linked_object_count']==runtime_count
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==96
        previous=owner.read_preserved_runtime(layer)
        assert previous['linked_object_count']==95
        assert layer['object_paths']==previous['object_paths']+[part['caller']['path']]
        assert layer['object_sha256']==previous['object_sha256']+[part['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[1]
        roles={'core','kernel','views','subviews','disjoint','capture','frame',
            'vm_views','user_views','anoncall','bootcall'}
        assert set(layer['compiler_identities'])==roles
        assert layer['compiler_identities']==previous['compiler_identities']
        assert set(layer['toolchains'])==roles-{'core'}
        assert layer['toolchains']==previous['toolchains']
        for field in ('compilers','compiler_qualifications'):
            assert set(layer['timer'][field])=={'kernel','irq'}
            assert layer['timer'][field]==previous['timer'][field]
        assert layer['timer']['compilers']['kernel']==layer['compiler_identities']['kernel']
        assert layer['timer']['compiler_qualifications']['kernel']==layer['toolchains']['kernel']
        irq=layer['timer']['compilers']['irq']
        assert owner.identity(irq['path'])==irq
        irq_qualification=layer['timer']['compiler_qualifications']['irq']
        assert set(irq_qualification)=={'lock_sha256','commit','profile','artifacts',
            'qualification_report_sha256','overlay_sha256'}
        irq_lock_bytes=(ROOT/'compatibility/hia-irq-user-toolchain-lock.json').read_bytes()
        irq_lock=json.loads(irq_lock_bytes)
        assert irq_lock['schema']=='heptakernel.hia-irq-user-toolchain-lock.v1'
        assert irq_qualification['profile']==irq_lock['profile']=='hia-asm.v1 hepta.hia.program.irq-user.v1 selfhost_elf'
        assert irq_qualification['lock_sha256']==owner.sha(irq_lock_bytes)
        assert irq_qualification['commit']==irq_lock['commit']
        assert irq_qualification['overlay_sha256']==irq_lock['overlay_sha256']
        assert irq_qualification['artifacts']['compiler-rebuilt-2']==irq['sha256']==irq_lock['compiler_sha256']
        assert owner.identity(Path(irq['path']).parent/'report.json')['sha256']==irq_qualification['qualification_report_sha256']
        qualified_profiles={**layer['compiler_identities'],'irq':irq}
        assert len(qualified_profiles)==12
        assert part['providers']=={} and part['native_object_count']==1 and part['external_provider_count']==0
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        physical=built['physical_binding'];symbols=physical['symbols']
        transport=runtime.device_prepare_binding(*paths,symbols)
        assert transport==built['native_device_prepare_binding']
        assert transport['root_bytes']==[512,256] and transport['machine_argument_words']==4
        assert len(bytes.fromhex(transport['argument_bytes_hex']))==22
        assert len(bytes.fromhex(transport['call_bytes_hex']))==5
        assert len(bytes.fromhex(transport['status_guard_bytes_hex']))==9
        assert len(bytes.fromhex(transport['snapshot_argument_bytes_hex']))==23
        assert transport['status_bits']==64 and transport['external_component_imports']==0
        assert transport['only_after_paging_activate_zero'] and transport['snapshot_only_after_device_prepare_zero']
        assert transport['original_snapshot_arguments_preserved'] and transport['original_snapshot_provider_unchanged']
        assert transport['device_preparation_owned_by_hia']
        assert transport['assembly_device_context_zeroing'] is False and transport['assembly_device_prepare_publications'] is False
        assert len(built['native_call_binding'])==25
        assert built['native_call_binding']['device_prepare']['target_symbol']==component.EXPORT
        pic=runtime.pic_binding(*paths,symbols)
        assert pic==built['native_pic_mask_binding'] and pic['device_prepare_binding']==transport
        views=runtime.device_prepare_physical_views(symbols,physical['allocated_load_segments'],
            physical['resident_roots'],physical['ownership_reservations'])
        assert views==physical['native_device_prepare_containment']
        assert views['views']==physical['native_device_prepare_views']
        assert views['device_external_reservation']==dict(name='device-context',start=0x5ef000,end=0x5f1000)
        assert views['device_address']==0x5f0000 and views['device_bytes']==256
        assert views['device_view_outside_every_elf_load'] and views['device_view_outside_every_elf_resident_root']
        assert views['mapping']['identity_pde_index']==2 and views['mapping']['global_table_word_index']==1026
        assert views['new_allocations']==views['new_elf_resident_roots']==0
        inputs=(dispatch_owner if built['native']['schema']==dispatch_owner.SCHEMA else loader_owner).bootcall_inputs(built['native'])
        bootcall.require_extension(owner.bootcall_inputs(layer),inputs)
        prior_inputs=owner.base.bootcall_inputs(previous)
        bootcall.require_extension(prior_inputs,inputs)
        assert inputs['callers']==prior_inputs['callers'] and len(inputs['object_paths'])==runtime_count
        text,aggregate,checks=image_consistency(layer,paths,inputs)
        assert [row['object_index'] for row in aggregate['metadata_blocks']]==[91,92,93]
        executable=built['executable']['executable_binding']
        assert (executable['base_native_object_count'],executable['new_native_object_count'],
            executable['total_native_object_count'])==(runtime_count-1,1,runtime_count)
        assert text==executable['device_prepare_native_text'] and aggregate==executable['bootcall_aggregate']
        for image in executable['images']:
            assert len(image['native'])==runtime_count and image['native'][95]==text
        stack=built['boot_stack_proof']
        assert not stack['candidate_only'] and stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        groups=dict(custody=custody_controls(layer,output),physical=physical_contract_controls(physical))
        controls=[row for group in groups.values() for row in group]
        assert len(controls)==len({row['name'] for row in controls})==18
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        report.update(status='PASS',native_object_count=96,current_runtime_native_object_count=runtime_count,
            preserved_predecessor_objects=95,assembly_call_sites=25,native_report=layer['device_prepare_report'],
            preserved_predecessor_report=layer['preserved_descriptor_start_runtime_report'],
            rejected_controls=len(controls),controls=controls,
            control_groups={name:len(rows) for name,rows in groups.items()},
            image_consistency_checks=len(checks),image_checks=checks,transport=transport,physical=views,
            native_text=text,bootcall_aggregate=aggregate,new_closed_ordinary_graphs=1,
            closed_graph_objects=1,closed_graph_abi_records=1,closed_graph_relocations=0,
            ordinary_graph_capacity=24,external_provider_count=0,
            aggregate_bootcall_metadata_bound=True,bootcall_metadata_blocks=3,bootcall_metadata_bytes=2656,
            device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
            assembly_device_prepare_publications=False,device_view_outside_every_elf_load=True,
            external_device_reservation_bound=True,original_snapshot_arguments_preserved=True,
            snapshot_only_after_device_prepare_zero=True,all_twelve_compiler_identities_preserved=True,
            top_level_compiler_identity_count=len(roles),compiler_profile_count=len(qualified_profiles),
            original_images_and_sources_preserved=True,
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
