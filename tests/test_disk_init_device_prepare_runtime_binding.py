#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed device-preparation roots, prerequisite guards and custody."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_device_prepare_runtime_build_support as owner

def device_prepare_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_device_prepare_runtime_report'];raw=Path(receipt['path']).read_bytes()
    assert len(raw)==receipt['bytes'] and owner.sha(raw)==receipt['sha256']
    layer=json.loads(raw);assert layer['schema']==owner.SCHEMA
    return layer

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed binding accepted',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-device-prepare-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=device_prepare_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==90
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==89
        assert layer['object_sha256'][:89]==predecessor['object_sha256']
        assert layer['object_paths'][:89]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[1]
        part=layer['device_prepare'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert part['native_object_count']==1 and part['external_provider_count']==0
        assert owner.component.source_binding()['source']['sha256']=='7ddcdb12d18628c7a4205d9eb601fc626ed70b9079a2eaf73e395364827ab8db'
        assert owner.EXPORTS['snapshot']==owner.base.EXPORTS['snapshot']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.device_prepare_binding(*paths,symbols)
        assert binding==built['native_device_prepare_binding']
        assert binding['root_bytes']==[512,256] and binding['context_address']==0x5f0000 and binding['status_bits']==64
        assert binding['runtime_fields']==dict(phase=16,snapshot_calls=48,device_context_initialized=144)
        assert binding['publication_order']==['zero_context','mark_context_initialized','publish_phase3','increment_snapshot_calls']
        assert binding['phase_before_snapshot']==3 and binding['initialized_value']==1
        assert not binding['assembly_context_clear_or_publications'] and not binding['device_io_performed']
        assert binding['external_provider_calls']==0 and binding['strict_memory_paging_pic_prerequisite_binding_required']
        strict=runtime.device_prepare_prerequisite_binding(*paths,symbols)
        assert strict==built['native_device_prepare_prerequisite_binding'] and strict['preparation_export']==owner.EXPORT
        assert set(strict['prerequisite_call_bytes'])=={'memory','memory_start','paging','paging_activate'}
        assert strict['admission_claim_paging_cr3_and_pic_guards_verified']
        snapshot=runtime.import_start_snapshot_binding(*paths,symbols)
        assert snapshot==built['native_import_start_snapshot_binding']
        assert snapshot['device_preparation_export']==owner.EXPORT and snapshot['device_preparation_guard_before_snapshot']
        import_transport=runtime.import_start_binding(*paths,symbols)
        assert import_transport==built['native_import_start_binding']
        assert len(built['native_call_binding'])==len(runtime.CALLS)
        views=runtime.device_prepare_physical_views(symbols,physical['allocated_load_segments'],
            physical['resident_roots'],physical['ownership_reservations'])
        assert views==physical['native_device_prepare_containment'] and views['views']==physical['native_device_prepare_views']
        assert views['runtime_preserved_regions']==[[0,16],[24,24],[56,88],[152,360]]
        assert views['device_context_initialized_bytes']==256 and views['all_four_active_stacks_excluded']
        assert views['device_context_reservation']==dict(name='device-context',start=0x5ef000,end=0x5f1000)
        assert views['runtime_root']['name']=='exec_fetch_context' and views['runtime_root']['bytes']==512
        assert views['device_context_disjoint_from_all_kernel_pt_loads'] and views['new_resident_roots']==0
        assert views['device_context_disjoint_from_all_resident_roots']
        assert runtime.physical_binding(paths[0])==physical
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.device_prepare_graph_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and len(texts[0])==1 and not texts[0][owner.EXPORT]['relocations']
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_descriptor_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_descriptor_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_descriptor_start_runtime_report'].update(bytes=x['preserved_descriptor_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_descriptor_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_descriptor_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(device_prepare_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_descriptor_start_runtime_report']=dict(layer['preserved_descriptor_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tests/disk_init_exec_start_build_support.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_device_prepare_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['device_prepare_arguments_site'];returned=symbols['device_prepare_call_return']
        targets=[('runtime-base',site+3),('runtime-length',site+8),
            ('context-base',site+13),('context-length',site+18),
            ('owner-target',symbols['device_prepare_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4)]
        prerequisite_targets=[('memory-target',symbols['memory_call_site']+1),
            ('memory-status-width',symbols['memory_call_return']),
            ('first-claim-target',symbols['memory_start_call_site']+1),
            ('first-claim-status-width',symbols['memory_start_call_return']),
            ('paging-target',symbols['paging_call_site']+1),
            ('paging-status-width',symbols['paging_call_return']),
            ('activation-target',symbols['paging_activate_call_site']+1),
            ('cr3-expected-root',symbols['paging_activate_arguments_site']+15),
            ('activation-status-width',symbols['paging_activate_call_return']),
            ('cr3-candidate-root',symbols['paging_activate_arguments_site']+22),
            ('physical-width',symbols['paging_activate_arguments_site']+28)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.device_prepare_binding(*pair,symbols),controls)
            row=texts[index][owner.EXPORT];target=corrupt('native-owner',row['text_base'])
            reject(str(image['bits'])+'-native-owner',
                lambda:owner.device_prepare_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            for label,address in prerequisite_targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                assert runtime.device_prepare_binding(*pair,symbols)==binding
                assert runtime.import_start_binding(*pair,symbols)==import_transport
                reject(str(image['bits'])+'-'+label,lambda:runtime.device_prepare_prerequisite_binding(*pair,symbols),controls)
                if label=='activation-status-width':
                    reject(str(image['bits'])+'-snapshot-requires-activation-guard',
                        lambda:runtime.import_start_snapshot_binding(*pair,symbols),controls)
        for label,change in (
            ('old-context-clear',lambda s:s.update(device_context_clear_site=s['device_prepare_arguments_site'])),
            ('old-initialized-store',lambda s:s.update(device_context_initialized_store_site=s['device_prepare_arguments_site'])),
            ('old-snapshot-phase',lambda s:s.update(snapshot_phase_site=s['device_prepare_arguments_site'])),
            ('old-snapshot-count',lambda s:s.update(snapshot_count_site=s['device_prepare_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(device_prepare_arguments_site=s['device_prepare_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(device_prepare_guard_return=s['device_prepare_guard_return']+7)),
            ('preparation-before-pic-success',lambda s:s.update(pic_mask_guard_return=s['device_prepare_arguments_site']+1)),
            ('gap-before-snapshot-arguments',lambda s:s.update(snapshot_arguments_site=s['snapshot_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.device_prepare_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None,changed_reservations=None):
            reject(label,lambda:runtime.device_prepare_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots,
                physical['ownership_reservations'] if changed_reservations is None else changed_reservations),controls)
        for name in ('runtime_state','exec_fetch_context','exec_fetch_context_end','boot_request'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=0x5f0000;changed[name+'_top']=0x5f0000+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        loads=[dict(row) for row in physical['allocated_load_segments']]
        for row in loads:
            if row['flags']==6:row['flags']=7
        physical_reject('writable-load-executable',changed_loads=loads)
        for label,change in (
            ('runtime-root-extent',lambda r:r.update(end=r['end']+1,bytes=r['bytes']+1)),
            ('runtime-root-kind',lambda r:r.update(kind='readonly'))):
            roots=[dict(row) for row in physical['resident_roots']]
            change(next(r for r in roots if r['name']=='exec_fetch_context'))
            physical_reject(label,changed_roots=roots)
        for label,change in (
            ('missing-device-reservation',lambda rows:rows.remove(next(r for r in rows if r['name']=='device-context'))),
            ('device-reservation-start',lambda rows:next(r for r in rows if r['name']=='device-context').update(start=0x5f0000)),
            ('device-reservation-end',lambda rows:next(r for r in rows if r['name']=='device-context').update(end=0x5f0100))):
            reservations=[dict(row) for row in physical['ownership_reservations']];change(reservations)
            physical_reject(label,changed_reservations=reservations)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='device_prepare_runtime',start=symbols['runtime_state'],
            end=symbols['runtime_state']+512,bytes=512,kind='mutable'))
        physical_reject('added-overlapping-runtime-root',changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='device_prepare_context',start=0x5f0000,end=0x5f0100,bytes=256,kind='mutable'))
        physical_reject('resident-root-aliases-device-context',changed_roots=roots)
        loads=[dict(row) for row in physical['allocated_load_segments']]
        for row in loads:
            if row['flags']==6:row['memory_bytes']=0x5f0100-row['physical']
        physical_reject('kernel-load-aliases-device-context',changed_loads=loads)
        changed=dict(symbols);changed['__kernel_end']=0x5f1000
        physical_reject('kernel-extent-aliases-device-reservation',changed_symbols=changed)
        assert len(controls)==74
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        stack=runtime.boot_stack.prove(built['executable'],symbols)
        assert stack==built['boot_stack_proof']
        assert stack['configured_stack_bytes']==stack['evaluated_stack_bytes']==65536
        assert (stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(3,4096)
        assert stack['required_stack_bytes']<=65536 and stack['candidate_only'] is False
        report.update(status='PASS',rejected_controls=len(controls),controls=controls,
            native_object_count=90,preserved_predecessor_objects=89,closed_graph_objects=1,
            closed_graph_abi_records=1,closed_graph_relocations=0,external_provider_count=0,gate_capacity=24,
            predecessor_report=layer['preserved_descriptor_start_runtime_report'],
            device_prepare_binding=binding,normal_prerequisite_binding=strict,normal_snapshot_binding=snapshot,
            physical_views=views,complete_owner_text_binding=texts[0],boot_stack_proof=stack,
            prerequisite_mutations_keep_narrow_preparation_and_import_bindings=True,
            narrow_transport_not_normal_runtime_qualification=True,
            original_snapshot_provider_and_all_predecessor_objects_preserved=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
