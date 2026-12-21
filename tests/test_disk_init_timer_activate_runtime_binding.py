#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify default timer activation custody, transport and static refusals.

Every changed ELF is an unexecuted input to a byte observer. This campaign
does not execute privileged code or grant guest/scheduler qualification.
"""
from __future__ import annotations
import argparse
import copy
import json
import struct
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as owner
import disk_init_bootcall_runtime_binding as bootcall
import test_disk_init_timercall_runtime_binding as metadata_test
REMOVED_LABELS=('timer_start_count_site','timer_start_arguments_site',
    'timer_start_call_site','timer_start_call_return','timer_start_guard_return')
SYMBOLS=('syscall_start_call_return','syscall_start_guard_return',
    'timer_activate_arguments_site','timer_activate_call_site','timer_activate_call_return',
    'timer_activate_guard_return','timer_start_state','irq_state','gs_descriptor','irq_top',
    'irq_stack','fatal_status','runtime_state','initial_frame','enter_call_site',
    'native_disk_init_timer_activate','native_disk_init_timer_start',
    'native_disk_init_irq_user','native_disk_init_timer_irq','user_context')


def reject(name,operation,controls,**evidence):
    try:operation()
    except (AssertionError,KeyError,ValueError,IndexError,struct.error) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,
            exception=type(error).__name__,**evidence))
    else:raise AssertionError(('changed timer-activate evidence accepted',name))


def custody_controls(layer,output):
    controls=[];key='preserved_syscall_start_runtime_report'
    previous=owner.read_preserved_runtime(layer)
    changed=dict(layer);changed.pop(key)
    reject('custody-missing-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (('digest','sha256','0'*64),('size','bytes',layer[key]['bytes']+1),
            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        reject('custody-predecessor-'+name,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['timer_activate_predecessor_storage']='unbound-copy'
    reject('custody-predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['preserved_syscall_start_runtime_native']={}
    reject('custody-embedded-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    cases=(('schema','schema',owner.SCHEMA),('status','status','FAIL'),
        ('output','output',str(output/'wrong-predecessor-output')),
        ('count','linked_object_count',99),('paths','object_paths',previous['object_paths'][:-1]),
        ('digests','object_sha256',previous['object_sha256'][:-1]))
    for name,field,value in cases:
        directory=output/('custody-authenticated-'+name)
        target=directory/'syscall-start-runtime/report.json'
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
    chunks=(('preceding-gs-guard',symbols['syscall_start_call_return'],9),
        ('arguments',symbols['timer_activate_arguments_site'],33),
        ('call',symbols['timer_activate_call_site'],5),
        ('guard',symbols['timer_activate_call_return'],9),
        ('success-continuation',symbols['timer_activate_guard_return'],25))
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
                        lambda:runtime.timer_binding(*pair,symbols),controls,
                        image_bits=parsed['bits'],file_offset=offset,original_byte=original[offset],
                        changed_byte=changed[offset],changed_image_sha256=owner.sha(changed))
    finally:
        if scratch.exists():scratch.unlink()
    assert len(SYMBOLS)==len(set(SYMBOLS))==20
    for name in SYMBOLS:
        changed=dict(symbols);changed[name]+=1
        reject('transport-symbol-'+name,lambda:runtime.timer_binding(*paths,changed),controls)
    for name in REMOVED_LABELS:
        assert name not in symbols
        changed=dict(symbols);changed[name]=symbols['timer_activate_arguments_site']
        reject('transport-removed-label-'+name,lambda:runtime.timer_binding(*paths,changed),controls)
    assert len(controls)==2*(9+33+5+9+25)+20+5==187
    return controls


def physical_controls(parsed,physical):
    symbols=physical['symbols']
    loads=[row for row in parsed['segments'] if row['type']==1]
    roots=physical['resident_roots'];controls=[]
    baseline=runtime.timer_activate_physical_views(symbols,loads,roots)
    assert baseline==physical['native_timer_activate_containment']

    def run(name,change):
        state=[copy.deepcopy(symbols),copy.deepcopy(loads),copy.deepcopy(roots)]
        change(*state)
        reject('physical-'+name,lambda:runtime.timer_activate_physical_views(*state),controls)

    for name,delta in (('timer_start_state',8),('irq_state',8),('gs_descriptor',16),
                       ('irq_stack',16),('irq_top',-16)):
        run('symbol-'+name,lambda s,l,r,name=name,delta=delta:s.__setitem__(name,s[name]+delta))
    for name,key,delta in (('timer_start_state','bytes',-8),('timer_start_state','start',8),
            ('timer_start_state','end',-8),('irq_state','bytes',-8),
            ('user_context','bytes',-16),('irq_stack','bytes',-16)):
        def change(s,l,r,name=name,key=key,delta=delta):
            row=next(row for row in r if row['name']==name);row[key]+=delta
        run('resident-'+name+'-'+key,change)
    def permissions(s,l,r):
        row=next(row for row in l if row['physical']<=s['timer_start_state']<row['physical']+row['memory_bytes'])
        row['flags']=4
    run('writable-load-permissions',permissions)
    def extent(s,l,r):
        row=next(row for row in l if row['physical']<=s['timer_start_state']<row['physical']+row['memory_bytes'])
        row['memory_bytes']=s['timer_start_state']+15-row['physical']
    run('complete-observation-load-extent',extent)
    def file_backed(s,l,r):
        row=next(row for row in l if row['physical']<=s['timer_start_state']<row['physical']+row['memory_bytes'])
        row['file_bytes']=s['timer_start_state']-row['physical']+1
    run('observation-partly-file-backed',file_backed)
    def alias(s,l,r):
        s['timer_start_state']=s['boot_stack']
        row=next(row for row in r if row['name']=='timer_start_state')
        row.update(start=s['boot_stack'],end=s['boot_stack']+16,bytes=16)
    run('observation-overlaps-boot-stack',alias)
    run('missing-observation-resident-root',
        lambda s,l,r:r.remove(next(row for row in r if row['name']=='timer_start_state')))
    assert len(controls)==16
    assert runtime.timer_activate_physical_views(symbols,loads,roots)==baseline
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-timer-activate-runtime-binding.v1',status='FAIL',
        output=str(output),runtime_report=owner.identity(runtime_report),checker=owner.identity(__file__),
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);current=built['native']
        runtime_count={loader_owner.SCHEMA:100,dispatch_owner.SCHEMA:101}[built['native']['schema']]
        assert built['native_linked_object_count']==built['native']['linked_object_count']==runtime_count
        loader=current
        if current['schema']==dispatch_owner.SCHEMA:
            assert current['linked_object_count']==101
            loader=dispatch_owner.read_preserved_runtime(current)
        assert loader['schema']==loader_owner.SCHEMA and loader['linked_object_count']==100
        layer=loader_owner.read_preserved_runtime(loader)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==99
        previous=owner.read_preserved_runtime(layer);part=layer['timer_activate']
        assert previous['linked_object_count']==98 and previous['schema']==owner.base.SCHEMA
        assert layer['object_paths']==previous['object_paths']+[part['caller']['path']]
        assert layer['object_sha256']==previous['object_sha256']+[part['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        provider=owner.original_provider(previous)
        assert layer['object_paths'].count(provider['path'])==1
        assert part['terminals'][owner.TIMER]['path'] not in layer['object_paths']
        # Core has a binary identity; directory qualifications exclude core.
        # verify_runtime above rereads each preserved profile qualification.
        previous_roles={'anoncall','bootcall','capture','core','disjoint','frame',
            'kernel','subviews','user_views','views','vm_views'}
        qualified_roles=previous_roles-{'core'}
        assert set(previous['compiler_identities'])==previous_roles
        assert set(previous['toolchains'])==qualified_roles
        assert set(previous['timer']['compilers'])=={'kernel','irq'}
        assert set(previous['timer']['compiler_qualifications'])=={'kernel','irq'}
        assert layer['timer']['compilers']==previous['timer']['compilers']
        assert layer['timer']['compiler_qualifications']==previous['timer']['compiler_qualifications']
        for name in ('kernel','irq'):
            identity=previous['timer']['compilers'][name]
            assert owner.identity(identity['path'])==identity
            assert previous['timer']['compiler_qualifications'][name]['artifacts']['compiler-rebuilt-2']==identity['sha256']
        assert previous['timer']['compilers']['kernel']==previous['compiler_identities']['kernel']
        assert previous['timer']['compiler_qualifications']['kernel']==previous['toolchains']['kernel']
        assert set(layer['compiler_identities'])==previous_roles|{'timercall'}
        assert set(layer['toolchains'])==qualified_roles|{'timercall'}
        assert len(previous_roles|{'irq','timercall'})==13
        for name in previous_roles:
            identity=previous['compiler_identities'][name]
            assert layer['compiler_identities'][name]==identity
            assert owner.identity(identity['path'])==identity
        for name in qualified_roles:
            qualification=previous['toolchains'][name]
            assert layer['toolchains'][name]==qualification
            expected_sha=previous['compiler_identities'][name]['sha256']
            if name in {'kernel','capture','frame'}:
                assert qualification['artifacts']['compiler-rebuilt-2']==expected_sha
            else:assert qualification['compiler_sha256']==expected_sha
        timer_identity=layer['compiler_identities']['timercall']
        assert timer_identity==part['compilers']['timercall']
        assert owner.identity(timer_identity['path'])==timer_identity
        assert layer['toolchains']['timercall']==part['compiler_qualifications']['timercall']
        assert layer['toolchains']['timercall']['compiler_sha256']==timer_identity['sha256']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        physical=built['physical_binding'];symbols=physical['symbols']
        transport=runtime.timer_binding(*paths,symbols)
        assert transport==built['native_timer_binding']
        assert transport['argument_values']==[symbols['timer_start_state'],16,symbols['irq_state'],
            symbols['gs_descriptor'],symbols['irq_top']]
        for key,size in (('argument_bytes_hex',33),('call_bytes_hex',5),
                         ('status_guard_bytes_hex',9),('success_continuation_bytes_hex',25)):
            assert len(bytes.fromhex(transport[key]))==size
        assert transport['status_bits']==64
        assert transport['assembly_direct_provider_calls']==transport['assembly_count_and_status_writes']==0
        assert transport['full64_refusal_before_phase11_and_user_entry'] is True
        assert built['timer_activation_coordination_owned_by_hia'] is True
        assert built['assembly_timer_activation_publications'] is False
        assert built['assembly_direct_timer_start_calls']==0
        assert built['timer_activate_compiler_profile']=='hepta.hia.program.timercall.v1'
        calls=built['native_call_binding']
        assert len(calls)==25 and calls['timer_activate']['target_symbol']==owner.EXPORT
        assert 'timer_start' not in calls
        assert owner.TIMER not in {row['target_symbol'] for row in calls.values()}
        inputs=owner.timercall_inputs(layer)
        timer_campaign=metadata_test.run(inputs,*images,output=output/'timercall-controls')
        assert timer_campaign['status']=='PASS' and timer_campaign['total_refusals']==93
        old_inputs=owner.base.bootcall_inputs(previous);new_inputs=owner.bootcall_inputs(layer)
        bootcall.require_extension(old_inputs,new_inputs)
        assert len(old_inputs['object_paths'])==98 and len(new_inputs['object_paths'])==99
        assert old_inputs['callers']==new_inputs['callers']
        complete=built['executable']['executable_binding']
        assert (complete['base_native_object_count'],complete['new_native_object_count'],
            complete['total_native_object_count'])==(runtime_count-1,1,runtime_count)
        if runtime_count==101:
            assert complete['callback_dispatch_inventory_extension']==dispatch_owner.inventory_extension(current)
            loader_binding=loader_owner.linked_binding(loader,*paths)
            assert (loader_binding['base_native_object_count'],loader_binding['new_native_object_count'],
                loader_binding['total_native_object_count'])==(99,1,100)
            for loader_image,current_image in zip(loader_binding['images'],complete['images'],strict=True):
                assert len(loader_image['native'])==100 and current_image['native'][:100]==loader_image['native']
        executable=owner.linked_binding(layer,*paths)
        assert executable['timercall_aggregate']==complete['timercall_aggregate']
        assert executable['timercall_images']==complete['timercall_images']
        for prefix_image,current_image in zip(executable['images'],complete['images'],strict=True):
            assert len(prefix_image['native'])==99 and len(current_image['native'])==runtime_count
            assert current_image['native'][:99]==prefix_image['native']
        assert complete['loader_alias_start_inventory_extension']==loader_owner.inventory_extension(loader)
        assert (executable['base_native_object_count'],executable['new_native_object_count'],
            executable['total_native_object_count'])==(98,1,99)
        for parsed,image_proof in zip(images,executable['images'],strict=True):
            old=bootcall.bind_image(old_inputs,parsed);new=bootcall.bind_image(new_inputs,parsed)
            assert set(old)==set(new)
            assert all(old[key]==new[key] for key in old if key not in ('object_inventory_count','input_sha256'))
            assert (old['object_inventory_count'],new['object_inventory_count'])==(98,99)
            assert old['input_sha256']!=new['input_sha256']
            assert new==executable['bootcall_aggregate']
            assert len(image_proof['native'])==99
            assert [row['path'] for row in image_proof['native'][:98]]==previous['object_paths']
            assert [row['object_sha256'] for row in image_proof['native'][:98]]==previous['object_sha256']
            timer=owner.timercall.bind_image(inputs,parsed)
            assert owner.timercall.caller_binding(timer)==image_proof['native'][98]
            assert {key:value for key,value in timer.items() if key!='validated_image_bits'}==executable['timercall_aggregate']
        assert physical['native_timer_activate_containment']['all_four_view_intervals_disjoint'] is True
        assert built['boot_stack_bytes']==65536 and built['fault_stack_bytes']==16384
        assert built['syscall_exit_stack_bytes']==262144
        stack=built['boot_stack_proof']
        assert not stack['candidate_only'] and stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        groups=dict(custody=custody_controls(layer,output),
            transport=transport_controls(paths,symbols,output),
            physical=physical_controls(images[0],physical))
        controls=[row for group in groups.values() for row in group]
        assert {name:len(rows) for name,rows in groups.items()}==dict(custody=12,transport=187,physical=16)
        assert len(controls)==len({row['name'] for row in controls})==215
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert len(controls)+timer_campaign['total_refusals']==308
        assert owner.identity(runtime_report)==report['runtime_report']
        assert owner.identity(__file__)==report['checker']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        assert not (output/'unexecuted-transport-control.elf').exists()
        report.update(status='PASS',native_object_count=99,current_runtime_native_object_count=runtime_count,
            preserved_predecessor_objects=98,assembly_call_sites=25,
            native_report=layer['timer_activate_report'],
            preserved_predecessor_report=layer['preserved_syscall_start_runtime_report'],
            rejected_controls=308,direct_rejected_controls=len(controls),controls=controls,
            control_groups={name:len(rows) for name,rows in groups.items()},
            timercall_rejected_controls=timer_campaign['total_refusals'],
            timercall_campaign=owner.identity(output/'timercall-controls/report.json'),
            changed_image_payloads=162,changed_image_files_retained=0,image_consistency_checks=2,
            transport=transport,physical=physical['native_timer_activate_containment'],
            original_98_objects_preserved=True,ordinary_graphs_unchanged=True,
            all_twelve_original_compiler_identities_preserved=True,compiler_profile_count=13,
            unique_existing_timer_provider=True,new_timercall_metadata_bytes=672,
            unchanged_bootcall_metadata_bytes=2656,original_images_objects_and_sources_preserved=True,
            complete_default_stack_proofs_recomputed=True,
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
    args=parser.parse_args();result=run(args.runtime_report,args.output)
    print(json.dumps({key:result[key] for key in ('status','native_object_count',
        'preserved_predecessor_objects','assembly_call_sites','rejected_controls',
        'timercall_rejected_controls','image_consistency_checks')},sort_keys=True))

if __name__=='__main__':main()
