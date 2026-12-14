#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed import roots, snapshot admission, full-width guards and custody."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_import_start_runtime_build_support as owner

def import_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_import_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-import-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=import_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==88
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==87
        assert layer['object_sha256'][:87]==predecessor['object_sha256']
        assert layer['object_paths'][:87]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[2]
        part=layer['import_start'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        original_provider=part['providers'][owner.component.PROVIDER]
        assert predecessor['object_sha256'].count(original_provider['object_sha256'])==1
        assert owner.component.source_binding()['provider_source']['sha256']=='63811423240006faa71a8116b81e0e918575970f61d03e4e7f01300de1e71ea7'
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.import_start_binding(*paths,symbols)
        assert binding==built['native_import_start_binding']
        assert binding['root_bytes']==[4194304,107,184240] and binding['provider_root_bytes']==[4194304,107,9024]
        assert (binding['phase_offset'],binding['phase'],binding['counter_offset'],binding['state_offset'],binding['state_bytes'])==(48,4,88,74128,9024)
        assert binding['provider_status_bits']==binding['coordinator_status_bits']==64
        assert not binding['assembly_phase_count_or_status_publications'] and not binding['new_status_field']
        assert binding['snapshot_success_precedes_import'] and binding['strict_snapshot_argument_binding_required']
        assert binding['next_native_export']==runtime.native.EXPORTS['exec_start']
        strict=runtime.import_start_snapshot_binding(*paths,symbols)
        assert strict==built['native_import_start_snapshot_binding'] and strict['coordinator_export']==owner.EXPORT
        assert (strict['image_address'],strict['image_bytes'],strict['first_sector'],strict['sectors'],strict['poll_budget'])==(0x800000,4194304,0,8192,1000000)
        assert strict['actual_snapshot_contents_require_guest_observation']
        views=runtime.import_start_physical_views(symbols,physical['allocated_load_segments'],
            physical['resident_roots'],physical['ownership_reservations'])
        assert views==physical['native_import_start_containment'] and views['views']==physical['native_import_start_views']
        assert views['provider_regions']==dict(state=[74128,9024])
        assert views['startup_preserved_regions']==[[0,48],[56,32],[96,74032],[83152,101088]]
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['snapshot_reservation']==dict(name='snapshot',start=0x7ff000,end=0xc01000)
        assert views['request_root']['bytes']==107 and views['request_root']['kind']=='readonly'
        assert views['readonly_disk_borrow_is_not_hardware_write_protection']
        assert views['provider_views'][2]['address']==symbols['state']
        assert runtime.physical_binding(paths[0])==physical
        assert runtime.pages_start_alias_binding(*paths,symbols)==built['native_pages_start_alias_binding']
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.import_start_graph_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and len(texts[0])==2
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_paging_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_paging_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_paging_start_runtime_report'].update(bytes=x['preserved_paging_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_paging_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_paging_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(import_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_paging_start_runtime_report']=dict(layer['preserved_paging_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tools/bootstrap_hia_link_subviews.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_import_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['import_arguments_site'];returned=symbols['import_call_return']
        targets=[('image-base',site+1),('image-length',site+6),
            ('request-base',site+13),('request-length',site+18),
            ('startup-base',site+25),('startup-length',site+31),
            ('coordinator-target',symbols['import_call_site']+1),
            ('snapshot-status-width',symbols['snapshot_call_return']),
            ('snapshot-refusal-branch',symbols['snapshot_call_return']+4),
            ('status-width',returned),('refusal-branch',returned+4)]
        snapshot_site=strict['snapshot_argument_site']
        snapshot_targets=[('snapshot-image-base',snapshot_site+1),
            ('snapshot-image-length',snapshot_site+6),('snapshot-first-sector',snapshot_site+11),
            ('snapshot-sector-count',snapshot_site+13),('snapshot-poll-budget',snapshot_site+19),
            ('snapshot-native-target',symbols['snapshot_call_site']+1)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.import_start_binding(*pair,symbols),controls)
            for name,row in texts[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.import_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            for label,address in snapshot_targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                assert runtime.import_start_binding(*pair,symbols)==binding
                assert runtime.boot_policy_binding(*pair,symbols)==built['native_boot_policy_binding']
                reject(str(image['bits'])+'-'+label,lambda:runtime.import_start_snapshot_binding(*pair,symbols),controls)
        for label,change in (
            ('old-phase-in-assembly',lambda s:s.update(import_phase_site=s['import_arguments_site'])),
            ('old-count-in-assembly',lambda s:s.update(import_count_site=s['import_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(import_arguments_site=s['import_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(import_guard_return=s['import_guard_return']+7)),
            ('import-before-snapshot-success',lambda s:s.update(snapshot_call_return=s['import_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.import_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None,changed_reservations=None):
            reject(label,lambda:runtime.import_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots,
                physical['ownership_reservations'] if changed_reservations is None else changed_reservations),controls)
        for name in ('boot_request','boot_stack','runtime_state','exec_fetch_context','system_context',
            'system_context_end','bridge_context','bridge_context_end','state','import_request',
            'import_request_end','pml4','paging_request','user_memory_work'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['boot_request'];changed[name+'_top']=symbols['boot_request']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=dict(symbols);changed['import_request']=symbols['boot_request']
        changed['import_request_end']=symbols['boot_request']+107
        physical_reject('request-aliases-startup',changed_symbols=changed)
        for label,old,new in (('writable-load-executable',6,7),('request-load-writable',5,7)):
            loads=[dict(row) for row in physical['allocated_load_segments']]
            for row in loads:
                if row['flags']==old:row['flags']=new
            physical_reject(label,changed_loads=loads)
        for name in ('boot_work','import_request'):
            roots=[dict(row) for row in physical['resident_roots']]
            for row in roots:
                if row['name']==name:row['end']+=1;row['bytes']+=1
            physical_reject('resident-extent-'+name,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='import_start_startup',start=symbols['boot_request'],
            end=symbols['boot_stack'],bytes=184240,kind='mutable'))
        physical_reject('added-overlapping-resident-root',changed_roots=roots)
        for label,change in (
            ('missing-snapshot-reservation',lambda rows:rows.remove(next(r for r in rows if r['name']=='snapshot'))),
            ('snapshot-reservation-start',lambda rows:next(r for r in rows if r['name']=='snapshot').update(start=0x800000)),
            ('snapshot-reservation-end',lambda rows:next(r for r in rows if r['name']=='snapshot').update(end=0xc00000))):
            reservations=[dict(row) for row in physical['ownership_reservations']];change(reservations)
            physical_reject(label,changed_reservations=reservations)
        assert len(controls)==78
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
            native_object_count=88,preserved_predecessor_objects=87,closed_graph_objects=2,
            closed_graph_abi_records=3,closed_graph_relocations=1,gate_capacity=24,
            predecessor_report=layer['preserved_paging_start_runtime_report'],
            import_start_binding=binding,normal_snapshot_binding=strict,
            physical_views=views,complete_caller_and_provider_text_binding=texts[0],boot_stack_proof=stack,
            controlled_snapshot_variants_keep_caller_transport_binding=True,
            narrow_transport_not_normal_runtime_qualification=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
