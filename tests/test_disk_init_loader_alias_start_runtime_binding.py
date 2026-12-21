#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime100 loader custody, complete transport and physical refusals.

Every altered object or image is an unexecuted input to a structural observer.
No production privileged code is executed by this campaign.
"""
from __future__ import annotations
import argparse
import copy
import json
import struct
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-start runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as owner
SYMBOLS=('paging_request','pml4','loader_alias_retire_receipt','loader_alias_retire_state',
    'pages_call_return','elf_pages_guard_return','fatal_status',
    'loader_alias_retire_arguments_site','loader_alias_retire_call_site',
    'loader_alias_retire_call_return','loader_alias_retire_guard_return',
    'anon_init_arguments_site','anon_init_guard_return','stack_arguments_site',
    'native_disk_init_loader_alias_retire_start','native_disk_init_loader_alias_retire')


def reject(name,operation,controls,**evidence):
    try:operation()
    except (AssertionError,KeyError,ValueError,IndexError,struct.error) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,
            exception=type(error).__name__,**evidence))
    else:raise AssertionError(('changed loader-start evidence accepted',name))


def custody_controls(layer,output):
    controls=[];key='preserved_timer_activate_runtime_report'
    previous=owner.read_preserved_runtime(layer)
    changed=dict(layer);changed.pop(key)
    reject('custody-missing-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (('digest','sha256','0'*64),('size','bytes',layer[key]['bytes']+1),
            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        reject('custody-predecessor-'+name,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['loader_alias_start_predecessor_storage']='unbound-copy'
    reject('custody-predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['preserved_timer_activate_runtime_native']={}
    reject('custody-embedded-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    cases=(('schema','schema',owner.SCHEMA),('status','status','FAIL'),
        ('output','output',str(output/'wrong-predecessor-output')),
        ('count','linked_object_count',100),('paths','object_paths',previous['object_paths'][:-1]),
        ('digests','object_sha256',previous['object_sha256'][:-1]))
    for name,field,value in cases:
        directory=output/('custody-authenticated-'+name)
        target=directory/'timer-activate-runtime/report.json'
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
    chunks=(('preceding-pages-guard',symbols['pages_call_return'],9),
        ('arguments',symbols['loader_alias_retire_arguments_site'],28),
        ('call',symbols['loader_alias_retire_call_site'],5),
        ('guard',symbols['loader_alias_retire_call_return'],9))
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
                        lambda:runtime.loader_alias_retire_binding(*pair,symbols),controls,
                        image_bits=parsed['bits'],file_offset=offset,original_byte=original[offset],
                        changed_byte=changed[offset],changed_image_sha256=owner.sha(changed))
            targeted=[('low32-status',symbols['loader_alias_retire_call_return'],0x48,0x40),
                ('reversed-success',symbols['loader_alias_retire_call_return']+4,0x85,0x84)]
            targeted += [(f'low32-argument-{n}',symbols['loader_alias_retire_arguments_site']+7*n,0x48,0x40)
                         for n in range(4)]
            for name,address,before,after in targeted:
                offset=text['offset']+address-text['address']
                assert original[offset]==before
                changed=bytearray(original);changed[offset]=after;scratch.write_bytes(changed)
                pair=list(paths);pair[index]=scratch
                reject(f'transport-{parsed["bits"]}-{name}',
                    lambda:runtime.loader_alias_retire_binding(*pair,symbols),controls,
                    image_bits=parsed['bits'],file_offset=offset,original_byte=before,
                    changed_byte=after,changed_image_sha256=owner.sha(changed))
        for name in SYMBOLS:
            changed=dict(symbols);changed[name]+=1
            reject('transport-symbol-'+name,
                lambda:runtime.loader_alias_retire_binding(*paths,changed),controls)
        changed=dict(symbols,loader_alias_retire_count_site=symbols['elf_pages_guard_return'])
        reject('transport-old-assembly-publication-label',
            lambda:runtime.loader_alias_retire_binding(*paths,changed),controls)
    finally:
        if scratch.exists():scratch.unlink()
    assert len(controls)==131
    return controls


def text_controls(layer,paths,output):
    controls=[];scratch=output/'unexecuted-text-control.elf'
    caller=layer['loader_alias_start']['caller']
    keep=layer['loader_alias_start']['retained_machine_bodies']['provider']
    for path in paths:
        raw=path.read_bytes();parsed=runtime.elf(raw)
        baseline=owner.loader_alias_start_text_binding(layer,parsed)
        section=parsed['sections']['.text']
        offsets=(0,keep['coordinator_offset'],baseline['text_bytes']-1)
        assert len(set(offsets))==3
        for n,relative in enumerate(offsets):
            at=section['offset']+baseline['text_base']-section['address']+relative
            changed=bytearray(raw);changed[at]^=1;scratch.write_bytes(changed)
            altered=runtime.elf(scratch.read_bytes())
            reject(f'complete-text-{parsed["bits"]}-{n}',
                lambda:owner.loader_alias_start_text_binding(layer,altered),controls,
                image_bits=parsed['bits'],file_offset=at,relative_text_offset=relative,
                changed_image_sha256=owner.sha(changed))
    if scratch.exists():scratch.unlink()
    assert len(controls)==6 and owner.identity(caller['path'])['sha256']==caller['object_sha256']
    return controls


def inventory_controls(layer,output):
    controls=[];previous=owner.read_preserved_runtime(layer)
    baseline=owner.inventory_extension(layer)
    def alter(name,change):
        current=dict(layer,object_paths=list(layer['object_paths']),
            object_sha256=list(layer['object_sha256']))
        change(current)
        reject('inventory-'+name,lambda:owner.inventory_extension(current),controls)
    alter('reported-count',lambda r:r.update(linked_object_count=99))
    alter('truncated-paths',lambda r:r['object_paths'].pop())
    alter('truncated-digests',lambda r:r['object_sha256'].pop())
    def reorder(r):
        r['object_paths'][0],r['object_paths'][1]=r['object_paths'][1],r['object_paths'][0]
        r['object_sha256'][0],r['object_sha256'][1]=r['object_sha256'][1],r['object_sha256'][0]
    alter('prefix-order',reorder)
    alter('duplicate-appended',lambda r:r['object_paths'].__setitem__(-1,r['object_paths'][0]))
    alter('prefix-digest',lambda r:r['object_sha256'].__setitem__(0,'0'*64))
    alter('appended-digest',lambda r:r['object_sha256'].__setitem__(-1,'0'*64))
    def extra(r):
        r['object_paths'].append(str(output/'unaccounted.o'))
        r['object_sha256'].append('0'*64)
    alter('extra-object',extra)
    caller=layer['loader_alias_start']['caller'];raw=Path(caller['path']).read_bytes()
    parsed=owner.closed_object(raw)
    assert parsed['sections']['.note.GNU-stack']['size']==0
    marker=b'.note.GNU-stack\x00'
    assert raw.count(marker)==1
    for name in ('.hia.babi','.hia.tabi','.hia.abi','.extra'):
        replacement=name.encode()+b'\x00'
        assert len(replacement)<=len(marker)
        changed=raw.replace(marker,replacement+bytes(len(marker)-len(replacement)))
        target=output/('unexecuted-'+name[1:].replace('.','-')+'.o')
        target.write_bytes(changed)
        assert owner.object_elf(changed)['sections'][name]['size']==0
        reject('closed-empty-section-'+name,lambda:owner.closed_object(changed),controls,
            changed_object=owner.identity(target),introduced_section=name)
        altered=dict(layer,object_paths=list(layer['object_paths']),
            object_sha256=list(layer['object_sha256']))
        altered['loader_alias_start']=dict(layer['loader_alias_start'])
        altered['loader_alias_start']['caller']=dict(caller,path=str(target),object_sha256=owner.sha(changed))
        altered['object_paths'][-1]=str(target);altered['object_sha256'][-1]=owner.sha(changed)
        reject('extension-empty-section-'+name,lambda:owner.inventory_extension(altered),controls,
            changed_object=owner.identity(target),introduced_section=name)
    fixed=owner.timercall_inputs(layer)
    assert fixed==owner.base.timercall_inputs(previous)
    reject('fixed-timercall-rejects-current100',
        lambda:owner.timercall.make_inputs(layer['object_paths'],layer['object_sha256'],
            fixed['caller'],fixed['provider']),controls)
    assert owner.inventory_extension(layer)==baseline and len(controls)==17
    return controls


def physical_controls(physical):
    symbols=physical['symbols'];loads=physical['allocated_load_segments']
    roots=physical['resident_roots'];controls=[]
    baseline=runtime.loader_alias_start_physical_views(symbols,loads,roots)
    assert baseline==physical['native_loader_alias_start_containment']
    def alter(name,change):
        state=copy.deepcopy((symbols,loads,roots));change(*state)
        reject('physical-'+name,lambda:runtime.loader_alias_start_physical_views(*state),controls)
    def owner_row(rows):
        return next(row for row in rows if row['name']=='loader_alias_retire_state')
    def segment(s,rows):
        return next(row for row in rows if row['physical']<=s['loader_alias_retire_state']<
                    row['physical']+row['memory_bytes'])
    def relocate(s,rows,address):
        s['loader_alias_retire_state']=address
        row=owner_row(rows);row.update(start=address,end=address+16,bytes=16)
    alter('state-misaligned',lambda s,l,r:s.__setitem__('loader_alias_retire_state',s['loader_alias_retire_state']+1))
    alter('request-misaligned',lambda s,l,r:s.__setitem__('paging_request',s['paging_request']+1))
    alter('tables-misaligned',lambda s,l,r:s.__setitem__('pml4',s['pml4']+8))
    alter('receipt-misaligned',lambda s,l,r:s.__setitem__('loader_alias_retire_receipt',s['loader_alias_retire_receipt']+1))
    alter('short-declared-state',lambda s,l,r:owner_row(r).__setitem__('bytes',15))
    alter('partial-state-root',lambda s,l,r:owner_row(r).__setitem__('end',s['loader_alias_retire_state']+15))
    alter('missing-state-root',lambda s,l,r:r.remove(owner_row(r)))
    alter('state-before-window',lambda s,l,r:relocate(s,r,0xffff8))
    alter('state-past-window',lambda s,l,r:relocate(s,r,0x5deff8))
    alter('state-wrapping-address',lambda s,l,r:relocate(s,r,0xfffffffffffffff8))
    alter('state-readonly-load',lambda s,l,r:segment(s,l).__setitem__('flags',5))
    alter('partial-state-load',lambda s,l,r:segment(s,l).__setitem__(
        'memory_bytes',s['loader_alias_retire_state']+15-segment(s,l)['physical']))
    alter('one-file-backed-state-byte',lambda s,l,r:segment(s,l).__setitem__(
        'file_bytes',s['loader_alias_retire_state']+1-segment(s,l)['physical']))
    alter('fully-file-backed-state',lambda s,l,r:segment(s,l).__setitem__(
        'file_bytes',s['loader_alias_retire_state']+16-segment(s,l)['physical']))
    alter('state-overlaps-receipt',lambda s,l,r:relocate(s,r,s['loader_alias_retire_receipt']))
    alter('state-overlaps-request',lambda s,l,r:relocate(s,r,s['paging_request']))
    alter('state-overlaps-tables',lambda s,l,r:relocate(s,r,s['pml4']))
    alter('state-overlaps-live-stack',lambda s,l,r:s.update(
        boot_stack=s['loader_alias_retire_state']-8,boot_top=s['loader_alias_retire_state']+24))
    alter('expanded-state-root',lambda s,l,r:owner_row(r).__setitem__('end',s['loader_alias_retire_state']+24))
    alter('state-outside-owner',lambda s,l,r:owner_row(r).__setitem__('start',s['loader_alias_retire_state']+8))
    assert len(controls)==20
    assert runtime.loader_alias_start_physical_views(symbols,loads,roots)==baseline
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-loader-alias-start-runtime-binding.v1',
        status='FAIL',output=str(output),runtime_report=owner.identity(runtime_report),
        checker=owner.identity(__file__),native_executions=0,privileged_host_executions=0,
        guest_executions=0,changed_image_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);current=built['native'];layer=current
        runtime_count={owner.SCHEMA:100,dispatch_owner.SCHEMA:101}[current['schema']]
        assert built['native_linked_object_count']==current['linked_object_count']==runtime_count
        if current['schema']==dispatch_owner.SCHEMA:
            assert current['linked_object_count']==101
            layer=dispatch_owner.read_preserved_runtime(current)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==100
        previous=owner.read_preserved_runtime(layer);part=layer['loader_alias_start']
        assert previous['schema']==owner.base.SCHEMA and previous['linked_object_count']==99
        assert layer['object_paths']==previous['object_paths']+[part['caller']['path']]
        assert layer['object_sha256']==previous['object_sha256']+[part['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        assert layer['compiler_identities']==previous['compiler_identities']
        assert layer['toolchains']==previous['toolchains']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in parsed]==[64,32]
        physical=built['physical_binding'];symbols=physical['symbols']
        transport=runtime.loader_alias_retire_binding(*paths,symbols)
        assert transport==built['native_loader_alias_retire_binding']
        assert transport['root_bytes']==[320,24576,64,16]
        assert transport['argument_values']==[symbols[name] for name in
            ('paging_request','pml4','loader_alias_retire_receipt','loader_alias_retire_state')]
        assert transport['status_bits']==64 and transport['continuation_only_after_full64_success'] is True
        assert transport['assembly_direct_provider_calls']==transport['assembly_count_and_status_writes']==0
        assert built['loader_alias_retirement_coordination_owned_by_hia'] is True
        assert built['assembly_loader_alias_retirement_publications'] is False
        assert built['assembly_direct_loader_alias_retire_calls']==0
        assert built['loader_alias_start_compiler_profile']==owner.PROFILE
        calls=built['native_call_binding']
        assert len(calls)==25 and calls['loader_alias_retire']['target_symbol']==owner.EXPORT
        assert owner.PROVIDER not in {row['target_symbol'] for row in calls.values()}
        extension=owner.inventory_extension(layer)
        receipt=layer['loader_alias_start_inventory_extension_file']
        assert receipt==owner.identity(receipt['path'])
        assert json.loads(Path(receipt['path']).read_bytes())==extension
        old_inputs=owner.base.bootcall_inputs(previous);inputs=owner.bootcall_inputs(layer)
        owner.bootcall.require_extension(old_inputs,inputs)
        assert len(old_inputs['object_paths'])==99 and len(inputs['object_paths'])==100
        assert inputs['callers']==old_inputs['callers']
        timer_inputs=owner.timercall_inputs(layer)
        assert timer_inputs==owner.base.timercall_inputs(previous)
        assert len(timer_inputs['object_paths'])==99
        complete=built['executable']['executable_binding']
        executable=complete
        if runtime_count==101:
            executable=owner.linked_binding(layer,*paths)
            assert (complete['base_native_object_count'],complete['new_native_object_count'],
                complete['total_native_object_count'])==(100,1,101)
            assert complete['loader_alias_start_inventory_extension']==extension
            assert complete['callback_dispatch_inventory_extension']==dispatch_owner.inventory_extension(current)
            assert complete['timercall_aggregate']==executable['timercall_aggregate']
            assert complete['timercall_images']==executable['timercall_images']
            full_inputs=dispatch_owner.bootcall_inputs(current)
            owner.bootcall.require_extension(inputs,full_inputs)
            assert len(full_inputs['object_paths'])==101 and full_inputs['callers']==inputs['callers']
            assert [image['bits'] for image in complete['images']]==[64,32]
            for image,loader_image,current_image in zip(parsed,executable['images'],complete['images'],strict=True):
                assert len(loader_image['native'])==100 and len(current_image['native'])==101
                assert current_image['native'][:100]==loader_image['native']
                assert current_image['native'][100]==dispatch_owner.callback_dispatch_graph_text_binding(current,image)[dispatch_owner.EXPORT]
                assert owner.bootcall.bind_image(full_inputs,image)==complete['bootcall_aggregate']
            old_aggregate,new_aggregate=executable['bootcall_aggregate'],complete['bootcall_aggregate']
            assert (old_aggregate['object_inventory_count'],new_aggregate['object_inventory_count'])==(100,101)
            assert set(old_aggregate)==set(new_aggregate)
            assert all(old_aggregate[key]==new_aggregate[key] for key in old_aggregate
                if key not in ('object_inventory_count','input_sha256'))
        assert (executable['base_native_object_count'],executable['new_native_object_count'],
                executable['total_native_object_count'])==(99,1,100)
        assert executable['loader_alias_start_inventory_extension']==extension
        prefix=owner.base.linked_binding(previous,*paths)
        assert prefix['total_native_object_count']==99
        assert executable['timercall_aggregate']==prefix['timercall_aggregate']
        assert executable['timercall_images']==prefix['timercall_images']
        assert executable['timercall_aggregate']['object_inventory_count']==99
        for image,old_image,loaded in zip(parsed,prefix['images'],executable['images'],strict=True):
            old=owner.bootcall.bind_image(old_inputs,image)
            current=owner.bootcall.bind_image(inputs,image)
            assert (old['object_inventory_count'],current['object_inventory_count'])==(99,100)
            assert set(old)==set(current)
            assert all(old[key]==current[key] for key in old
                       if key not in ('object_inventory_count','input_sha256'))
            assert current==executable['bootcall_aggregate']
            assert len(loaded['native'])==100 and loaded['native'][:-1]==old_image['native']
            assert loaded['native'][-1]==owner.loader_alias_start_text_binding(layer,image)
            timer=owner.timercall.bind_image(timer_inputs,image)
            assert timer['object_inventory_count']==99
            assert {key:value for key,value in timer.items() if key!='validated_image_bits'}==executable['timercall_aggregate']
        assert physical['native_loader_alias_start_containment']['all_four_view_intervals_disjoint'] is True
        assert physical['native_loader_alias_start_containment']['state_wholly_in_pt_load_zero_fill'] is True
        assert built['boot_stack_bytes']==65536 and built['fault_stack_bytes']==16384
        assert built['syscall_exit_stack_bytes']==262144
        stack=built['boot_stack_proof']
        assert not stack['candidate_only']
        assert stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        groups=dict(custody=custody_controls(layer,output),
            inventory=inventory_controls(layer,output),transport=transport_controls(paths,symbols,output),
            complete_text=text_controls(layer,paths,output),physical=physical_controls(physical))
        controls=[row for group in groups.values() for row in group]
        assert {name:len(rows) for name,rows in groups.items()}==dict(
            custody=12,inventory=17,transport=131,complete_text=6,physical=20)
        assert len(controls)==len({row['name'] for row in controls})==186
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert owner.identity(runtime_report)==report['runtime_report']
        assert owner.identity(__file__)==report['checker']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        assert not (output/'unexecuted-transport-control.elf').exists()
        assert not (output/'unexecuted-text-control.elf').exists()
        report.update(status='PASS',native_object_count=100,current_runtime_native_object_count=runtime_count,
            preserved_predecessor_objects=99,assembly_call_sites=25,
            native_report=layer['loader_alias_start_report'],
            preserved_predecessor_report=layer['preserved_timer_activate_runtime_report'],
            rejected_controls=len(controls),controls=controls,
            control_groups={name:len(rows) for name,rows in groups.items()},
            changed_transport_image_payloads=114,changed_image_files_retained=0,image_consistency_checks=2,
            transport=transport,physical=physical['native_loader_alias_start_containment'],
            inventory_extension=extension,original_99_objects_preserved=True,
            ordinary_graphs_unchanged=True,original_compiler_identities_preserved=True,
            fixed_timercall_input_inventory=99,preserved_loader_bootcall_input_inventory=100,
            current_bootcall_input_inventory=runtime_count,
            appended_abi_sections_absent=True,unchanged_bootcall_metadata_bytes=2656,
            unchanged_timercall_metadata_bytes=672,complete_original_provider_retained=True,
            complete_default_stack_proofs_recomputed=True,
            boot_stack={name:stack[name] for name in ('maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')})
        report['artifacts']={str(path.relative_to(output)):owner.identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def verify_saved(path):
    import tempfile
    path=Path(path).resolve();before=owner.identity(path)
    saved=json.loads(path.read_bytes())
    assert saved['schema']=='heptakernel.disk-init-loader-alias-start-runtime-binding.v1'
    assert saved['status']=='PASS' and saved['checker']==owner.identity(__file__)
    assert saved['runtime_report']==owner.identity(saved['runtime_report']['path'])
    output=Path(saved['output']);assert path==output/'report.json'
    artifacts={str(item.relative_to(output)):owner.identity(item)
        for item in sorted(output.rglob('*')) if item.is_file() and item!=path}
    assert artifacts==saved['artifacts']
    assert not any(item.is_symlink() for item in output.rglob('*'))
    with tempfile.TemporaryDirectory(prefix='loader-static-replay-',dir=output.parent) as directory:
        replay=run(saved['runtime_report']['path'],Path(directory)/'controls')
        for key in ('control_groups','rejected_controls','transport','physical','inventory_extension',
                    'boot_stack','native_executions','guest_executions','privileged_host_executions'):
            assert replay[key]==saved[key],key
        fields=('name','status','executed','exception')
        assert [{k:row[k] for k in fields} for row in replay['controls']]==[
            {k:row[k] for k in fields} for row in saved['controls']]
    assert owner.identity(path)==before
    assert {name:owner.identity(output/name) for name in artifacts}==artifacts
    return dict(status='VERIFIED',saved_report=before,replayed_static_controls=186,
        native_executions=0,guest_executions=0,privileged_host_executions=0,
        unchanged_saved_artifacts=len(artifacts),runtime_qualified=False,full_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--runtime-report',type=Path)
    group.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        result=verify_saved(args.verify_only)
        if args.output:
            args.output.mkdir(parents=True,exist_ok=False)
            owner.write_json(args.output/'report.json',result)
    else:
        if not args.output:parser.error('--runtime-report requires --output')
        result=run(args.runtime_report,args.output)
    keys=('status','native_object_count','rejected_controls','replayed_static_controls',
          'native_executions','guest_executions')
    print(json.dumps({key:result[key] for key in keys if key in result},sort_keys=True))


if __name__=='__main__':main()
